"""Blind reproduction, patch verification, composite chain live verify, and rule distillation routes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import decrypt_sensitive_data
from app.core.permissions import ProjectPermission, is_system_admin
from app.db.session import async_session_factory, get_db
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents.prompts import normalize_output_language
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    ManagedStackHttpTransport,
    apply_blind_repro_to_finding_row,
    deserialize_live_verification_from_storage,
    redact_blind_repro_payload,
    run_composite_chain_live_verification,
    run_single_finding_blind_reproduction,
)
from app.services.audit_engine.live_authz_prober import (
    LoopBoundStackAdapter,
    provision_multirole_sessions,
)
from app.services.audit_engine.patch_auto_verifier import verify_single_finding_patch
from app.services.audit_engine.persistence import (
    _decrypt_role_models,
    _load_user_config_bundle,
    compute_verification_breakdown,
)
from app.services.audit_engine.pipeline import build_role_llm_service, merge_role_models
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.rule_distiller import distill_finding_to_private_pack
from app.services.audit_engine.sandbox import ManagedLiveStack, detect_stack_blueprint
from app.services.audit_engine.workspace_loader import cleanup_workspace
from app.services.audit_log_service import record_audit_event
from app.services.fp_memory_service import annotate_findings_with_fp_memory
from app.services.git_ssh_service import GitSSHOperations
from app.services.llm import LLMService
from app.services.nornelle_stream_hub import publish_nornelle_event_sync_or_async
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from . import _at_attr
from .lifecycle import (
    _REPO_ROOT,
    BlindReproduceRequest,
    BlindReproduceResponse,
    ChainVerifyLiveRequest,
    DistillRuleRequest,
    VerifyPatchRequest,
    _finding_row_to_dict,
    _get_authorized_task,
    _get_project_root,
    _require_private_staging_allowed,
    _serialize_finding,
    _stage_task_workspace,
    _task_tree_hash,
    logger,
)


async def blind_reproduce_agent_finding(task_id: str, finding_id: str, body: BlindReproduceRequest | None=None, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> BlindReproduceResponse:
    """Run zero-source blind live reproduction for a single finding (with optional config overrides)."""
    task, project = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, allow_creator_member=True)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    stored_raw = task.agent_config.get('live_verification') if isinstance(task.agent_config, dict) else None
    try:
        base_cfg = _at_attr('deserialize_live_verification_from_storage', deserialize_live_verification_from_storage)(stored_raw) if stored_raw is not None else _at_attr('LiveVerificationConfig', LiveVerificationConfig)(mode='disabled')
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f'无效的实境验证配置: {exc}') from exc
    merged_data = base_cfg.model_dump()
    if body is not None:
        _at_attr('_require_private_staging_allowed', _require_private_staging_allowed)(body.allow_private_staging, current_user)
        overrides = body.model_dump(exclude_none=True)
        staging_url_changed = 'staging_url' in overrides and (overrides['staging_url'] or '').strip().rstrip('/') != (base_cfg.staging_url or '').strip().rstrip('/')
        if staging_url_changed and 'staging_credentials' not in overrides:
            merged_data['staging_credentials'] = None
        if staging_url_changed and 'role_credentials' not in overrides:
            merged_data['role_credentials'] = None
        merged_data.update(overrides)
    try:
        effective_cfg = _at_attr('LiveVerificationConfig', LiveVerificationConfig).model_validate(merged_data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f'实境验证参数校验失败: {exc}') from exc
    if effective_cfg.mode == 'external_staging':
        _at_attr('_require_private_staging_allowed', _require_private_staging_allowed)(effective_cfg.allow_private_staging, current_user)
    if effective_cfg.mode == 'disabled':
        raise HTTPException(status_code=400, detail='请指定复现模式 (managed_stack 或 external_staging) 或在任务中启用实境验证')
    user_bundle = await _at_attr('_load_user_config_bundle', _load_user_config_bundle)(_at_attr('async_session_factory', async_session_factory), current_user.id)
    llm_cfg = user_bundle.get('llmConfig') or {}
    other_cfg = user_bundle.get('otherConfig') or {}
    llm_service = _at_attr('LLMService', LLMService)(user_config=user_bundle)
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    task_role_models = _at_attr('_decrypt_role_models', _decrypt_role_models)(plan.get('role_models')) if isinstance(plan.get('role_models'), dict) else None
    user_role_models = llm_cfg.get('roleModels') if isinstance(llm_cfg.get('roleModels'), dict) else None
    role_routing = llm_cfg.get('roleRouting') if isinstance(llm_cfg.get('roleRouting'), dict) else {}
    merged_roles = _at_attr('merge_role_models', merge_role_models)(user_role_models, task_role_models)
    repro_llm = _at_attr('build_role_llm_service', build_role_llm_service)(llm_service, 'reproducer', role_models=merged_roles or None, legacy_role_routing=role_routing) or llm_service
    output_language = _at_attr('normalize_output_language', normalize_output_language)(plan.get('output_language') or other_cfg.get('outputLanguage'))
    workspace_id: str | None = None
    project_root: Path | None = None
    needs_workspace = effective_cfg.mode == 'managed_stack' or effective_cfg.enable_enrichment_retry
    try:
        if needs_workspace:
            workspace_id = f'repro-{uuid4().hex[:12]}'
            is_admin = _at_attr('is_system_admin', is_system_admin)(current_user)
            ssh_private_key = None
            if other_cfg.get('sshPrivateKey') and _at_attr('GitSSHOperations', GitSSHOperations).is_ssh_url(project.repository_url or ''):
                ssh_private_key = _at_attr('decrypt_sensitive_data', decrypt_sensitive_data)(other_cfg.get('sshPrivateKey', ''))
            try:
                loaded = await _at_attr('_get_project_root', _get_project_root)(project, task_id, branch_name=task.branch_name, github_token=_at_attr('repository_token', repository_token)('github', other_cfg, is_superuser=is_admin), gitlab_token=_at_attr('repository_token', repository_token)('gitlab', other_cfg, is_superuser=is_admin), gitea_token=_at_attr('repository_token', repository_token)('gitea', other_cfg, is_superuser=is_admin), bitbucket_token=_at_attr('repository_token', repository_token)('bitbucket', other_cfg, is_superuser=is_admin), gitblit_token=_at_attr('repository_token', repository_token)('gitblit', other_cfg, is_superuser=is_admin), ssh_private_key=ssh_private_key, workspace_id=workspace_id)
                project_root = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
            except Exception as exc:
                if effective_cfg.mode == 'managed_stack':
                    logger.warning('Workspace unavailable for managed_stack blind-reproduce on task %s: %s', task_id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
                project_root = None
        repro_result = await _at_attr('run_single_finding_blind_reproduction', run_single_finding_blind_reproduction)(finding, config=effective_cfg, llm_service=repro_llm, task_id=task_id, project_root=project_root, output_language=output_language)
    finally:
        if workspace_id is not None:
            _at_attr('cleanup_workspace', cleanup_workspace)(workspace_id)
    _at_attr('apply_blind_repro_to_finding_row', apply_blind_repro_to_finding_row)(finding, repro_result)
    await db.flush()
    all_findings = (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))).scalars().all()
    active_findings = [f for f in all_findings if f.critic_verdict != CriticVerdict.REJECTED_FP]
    task.verified_count = sum(1 for f in active_findings if f.is_verified)
    repo_stats = dict(task.repo_stats or {})
    raw_telemetry = repo_stats.get('stage_telemetry')
    telemetry = dict(raw_telemetry) if isinstance(raw_telemetry, dict) else {}
    raw_vb = telemetry.get('verification_breakdown')
    existing_vb = dict(raw_vb) if isinstance(raw_vb, dict) else {}
    telemetry['verification_breakdown'] = {**existing_vb, **_at_attr('compute_verification_breakdown', compute_verification_breakdown)(active_findings)}
    repo_stats['stage_telemetry'] = telemetry
    task.repo_stats = repo_stats
    await _at_attr('record_audit_event', record_audit_event)(db, action='finding.blind_reproduce', resource_type='agent_finding', resource_id=finding.id, actor=current_user, status='success', summary=f'实境盲测复现发现 {finding.id}: {repro_result.verdict}', details={'task_id': task_id, 'project_id': task.project_id, 'mode': effective_cfg.mode, 'verdict': repro_result.verdict, 'verification_tier': finding.verification_tier, 'attempts': repro_result.attempts, 'enrichment_used': repro_result.enrichment_used}, commit=False)
    await db.commit()
    await db.refresh(finding)
    annotations = await _at_attr('annotate_findings_with_fp_memory', annotate_findings_with_fp_memory)(db, task.project_id, [finding], current_tree_hash=_at_attr('_task_tree_hash', _task_tree_hash)(task))
    serialized = _at_attr('_serialize_finding', _serialize_finding)(finding, annotations.get(finding.id))
    return BlindReproduceResponse(task_id=task_id, finding_id=finding.id, verdict=repro_result.verdict, verification_tier=serialized.verification_tier, status=serialized.status, is_verified=serialized.is_verified, framework_caveat=serialized.framework_caveat, blind_repro=serialized.blind_repro or repro_result.to_public_dict(), finding=serialized)


def _apply_patch_verification_outcome(finding: AgentFinding, outcome_dict: dict[str, Any]) -> None:
    meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
    meta["patch_verification"] = outcome_dict
    patch_status = str(outcome_dict.get("patch_status") or "").strip()
    if patch_status:
        meta["patch_status"] = patch_status
    patch_summary = outcome_dict.get("summary_excerpt")
    if isinstance(patch_summary, str) and patch_summary.strip():
        meta["patch_summary"] = patch_summary.strip()
    meta["patch_repaired"] = bool(outcome_dict.get("repaired", False))
    applied_diff_sha256 = outcome_dict.get("applied_diff_sha256")
    if isinstance(applied_diff_sha256, str) and applied_diff_sha256.strip():
        meta["applied_diff_sha256"] = applied_diff_sha256.strip()
    finding.finding_metadata = meta
    vr = dict(finding.verification_result) if isinstance(finding.verification_result, dict) else {}
    vr["patch_verification"] = outcome_dict
    finding.verification_result = vr


async def _background_verify_finding_patch(task_id: str, finding_id: str, user_id: str) -> None:
    workspace_id = f'patch-{uuid4().hex[:12]}'
    try:
        async with _at_attr('async_session_factory', async_session_factory)() as db:
            task = await db.get(AgentTask, task_id)
            if task is None:
                return
            project = await db.get(Project, task.project_id)
            finding = await db.get(AgentFinding, finding_id)
            user = await db.get(User, user_id)
            if project is None or finding is None or finding.task_id != task_id or (user is None) or (not (finding.fix_code or '').strip()):
                return
            project_id = task.project_id
            finding_dict = _at_attr('_finding_row_to_dict', _finding_row_to_dict)(finding)
            project_root = await _at_attr('_stage_task_workspace', _stage_task_workspace)(project, task, user, workspace_id)
        outcome = await _at_attr('asyncio', asyncio).to_thread(_at_attr('verify_single_finding_patch', verify_single_finding_patch), finding_dict, project_root, test_command=None, timeout_seconds=120)
        outcome_dict = outcome.to_dict()
        async with _at_attr('async_session_factory', async_session_factory)() as db:
            task = await db.get(AgentTask, task_id)
            finding = await db.get(AgentFinding, finding_id)
            user = await db.get(User, user_id)
            if task is None or finding is None or finding.task_id != task_id or (user is None):
                return
            _at_attr('_apply_patch_verification_outcome', _apply_patch_verification_outcome)(finding, outcome_dict)
            await _at_attr('record_audit_event', record_audit_event)(db, action='finding.verify_patch', resource_type='agent_finding', resource_id=finding.id, actor=user, status='success', summary=f"补丁验证 {finding.id}: {outcome_dict['patch_status']}", details={'task_id': task_id, 'project_id': project_id, 'patch_status': outcome_dict['patch_status'], 'tests_passed': outcome_dict['tests_passed'], 'background': True}, commit=False)
            await db.commit()
        _at_attr('publish_nornelle_event_sync_or_async', publish_nornelle_event_sync_or_async)(project_id, 'patch_verification_completed', {'task_id': task_id, 'finding_id': finding_id, 'patch_status': outcome_dict.get('patch_status'), 'tests_passed': outcome_dict.get('tests_passed')})
    except Exception as exc:
        logger.warning('Background patch verification failed for task %s finding %s: %s', task_id, finding_id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
    finally:
        _at_attr('cleanup_workspace', cleanup_workspace)(workspace_id)


async def verify_agent_finding_patch(task_id: str, finding_id: str, body: VerifyPatchRequest | None=None, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    """Verify a finding's fix_diff in an isolated workspace copy and persist the outcome."""
    task, project = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, allow_creator_member=True)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    finding_dict = _at_attr('_finding_row_to_dict', _finding_row_to_dict)(finding)
    timeout_seconds = body.timeout_seconds if body is not None else 120
    test_command = body.test_command if body is not None else None
    workspace_id = f'patch-{uuid4().hex[:12]}'
    try:
        try:
            project_root = await _at_attr('_stage_task_workspace', _stage_task_workspace)(project, task, current_user, workspace_id)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=_at_attr('redact_secrets', redact_secrets)(f'无法加载任务工作区: {exc}')) from exc
        outcome = await _at_attr('asyncio', asyncio).to_thread(_at_attr('verify_single_finding_patch', verify_single_finding_patch), finding_dict, project_root, test_command=test_command, timeout_seconds=timeout_seconds)
    finally:
        _at_attr('cleanup_workspace', cleanup_workspace)(workspace_id)
    outcome_dict: dict[str, Any] = outcome.to_dict()
    _at_attr('_apply_patch_verification_outcome', _apply_patch_verification_outcome)(finding, outcome_dict)
    await _at_attr('record_audit_event', record_audit_event)(db, action='finding.verify_patch', resource_type='agent_finding', resource_id=finding.id, actor=current_user, status='success', summary=f"补丁验证 {finding.id}: {outcome_dict['patch_status']}", details={'task_id': task_id, 'project_id': task.project_id, 'patch_status': outcome_dict['patch_status'], 'tests_passed': outcome_dict['tests_passed']}, commit=False)
    await db.commit()
    return outcome_dict


async def verify_composite_chain_live(task_id: str, chain_id: str, body: ChainVerifyLiveRequest | None=None, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    """Run live state-threaded verification for a composed attack chain."""
    task, project = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, allow_creator_member=True)
    summary_map = dict(task.attack_surface_summary) if isinstance(task.attack_surface_summary, dict) else {}
    repo_stats_map = dict(task.repo_stats) if isinstance(task.repo_stats, dict) else {}
    source_chains = summary_map.get('composed_attack_chains')
    if not isinstance(source_chains, list):
        source_chains = repo_stats_map.get('composed_attack_chains')
    if not isinstance(source_chains, list):
        raise HTTPException(status_code=404, detail='组合攻击链不存在')
    target_idx = next((idx for idx, item in enumerate(source_chains) if isinstance(item, dict) and str(item.get('chain_id') or '') == chain_id), None)
    if target_idx is None:
        raise HTTPException(status_code=404, detail='组合攻击链不存在')
    chain = source_chains[target_idx]
    stored_raw = task.agent_config.get('live_verification') if isinstance(task.agent_config, dict) else None
    try:
        base_cfg = _at_attr('deserialize_live_verification_from_storage', deserialize_live_verification_from_storage)(stored_raw) if stored_raw is not None else _at_attr('LiveVerificationConfig', LiveVerificationConfig)(mode='disabled')
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f'无效的实境验证配置: {exc}') from exc
    merged_data = base_cfg.model_dump()
    max_steps = 5
    if body is not None:
        _at_attr('_require_private_staging_allowed', _require_private_staging_allowed)(body.allow_private_staging, current_user)
        max_steps = body.max_steps
        overrides = body.model_dump(exclude_none=True, exclude={'max_steps'})
        if 'staging_url' in overrides and (overrides['staging_url'] or '').strip().rstrip('/') != (base_cfg.staging_url or '').strip().rstrip('/'):
            merged_data['staging_credentials'] = None
            merged_data['role_credentials'] = None
        merged_data.update(overrides)
    try:
        effective_cfg = _at_attr('LiveVerificationConfig', LiveVerificationConfig).model_validate(merged_data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f'实境验证参数校验失败: {exc}') from exc
    if effective_cfg.mode == 'external_staging':
        _at_attr('_require_private_staging_allowed', _require_private_staging_allowed)(effective_cfg.allow_private_staging, current_user)
    if effective_cfg.mode == 'disabled':
        raise HTTPException(status_code=400, detail='请指定验证模式 (managed_stack 或 external_staging) 或在任务中启用实境验证')
    rows = (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))).scalars().all()
    findings_by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        item = _at_attr('_finding_row_to_dict', _finding_row_to_dict)(row)
        findings_by_id[row.id] = item
        cand_id = item.get('candidate_id')
        if isinstance(cand_id, str) and cand_id:
            findings_by_id[cand_id] = item
    if effective_cfg.mode == 'external_staging':
        try:
            transport = _at_attr('ExternalStagingHttpTransport', ExternalStagingHttpTransport)(effective_cfg.staging_url or '', allow_private_staging=effective_cfg.allow_private_staging)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=_at_attr('redact_secrets', redact_secrets)(f'无效的外部验证目标: {exc}')) from exc
        async with transport:
            ext_sessions: Any = None
            if effective_cfg.role_credentials:
                try:
                    adapter = _at_attr('LoopBoundStackAdapter', LoopBoundStackAdapter)(transport, _at_attr('asyncio', asyncio).get_running_loop())
                    ext_sessions = await _at_attr('asyncio', asyncio).to_thread(_at_attr('provision_multirole_sessions', provision_multirole_sessions), adapter, None, None, seed_accounts=False, role_credentials=effective_cfg.role_credentials)
                except Exception as exc:
                    logger.warning('Role credential provisioning unavailable for chain %s on task %s: %s', chain_id, task_id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
                    ext_sessions = None
            updated_chain = await _at_attr('run_composite_chain_live_verification', run_composite_chain_live_verification)(chain, findings_by_id, transport, sessions=ext_sessions, max_steps=max_steps)
    else:
        workspace_id = f'chain-{uuid4().hex[:12]}'
        framework_truth = summary_map.get('framework_truth')
        stack = None
        try:
            try:
                project_root = await _at_attr('_stage_task_workspace', _stage_task_workspace)(project, task, current_user, workspace_id)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=_at_attr('redact_secrets', redact_secrets)(f'无法加载任务工作区: {exc}')) from exc
            blueprint = await _at_attr('asyncio', asyncio).to_thread(_at_attr('detect_stack_blueprint', detect_stack_blueprint), project_root, framework_truth=framework_truth)
            if blueprint is None:
                raise HTTPException(status_code=400, detail='未检测到可启动的应用运行栈蓝图')
            stack = _at_attr('ManagedLiveStack', ManagedLiveStack)(blueprint, project_root, task_id=task.id, allow_dependency_cache=effective_cfg.allow_dependency_cache, framework_truth=framework_truth)
            try:
                await stack.start()
            except Exception as exc:
                raise HTTPException(status_code=400, detail=_at_attr('redact_secrets', redact_secrets)(f'运行栈启动失败: {exc}')) from exc
            transport = _at_attr('ManagedStackHttpTransport', ManagedStackHttpTransport)(stack)
            sessions: Any = None
            try:
                route_matrix = await _at_attr('asyncio', asyncio).to_thread(_at_attr('extract_route_matrix', extract_route_matrix), project_root)
                sessions = await _at_attr('asyncio', asyncio).to_thread(_at_attr('provision_multirole_sessions', provision_multirole_sessions), stack, framework_truth, route_matrix, project_root=project_root, role_credentials=effective_cfg.role_credentials)
            except Exception as exc:
                logger.warning('Session provisioning unavailable for chain %s on task %s: %s', chain_id, task_id, _at_attr('redact_secrets', redact_secrets)(str(exc)))
                sessions = None
            updated_chain = await _at_attr('run_composite_chain_live_verification', run_composite_chain_live_verification)(chain, findings_by_id, transport, sessions=sessions, max_steps=max_steps)
        finally:
            if stack is not None:
                await stack.close()
            _at_attr('cleanup_workspace', cleanup_workspace)(workspace_id)
    sanitized_chain: dict[str, Any] = _at_attr('redact_blind_repro_payload', redact_blind_repro_payload)(updated_chain)
    next_chains = list(source_chains)
    next_chains[target_idx] = sanitized_chain
    summary_map['composed_attack_chains'] = next_chains
    task.attack_surface_summary = summary_map
    if isinstance(repo_stats_map.get('composed_attack_chains'), list):
        repo_chains = list(repo_stats_map['composed_attack_chains'])
        for idx, item in enumerate(repo_chains):
            if isinstance(item, dict) and str(item.get('chain_id') or '') == chain_id:
                repo_chains[idx] = sanitized_chain
                break
        repo_stats_map['composed_attack_chains'] = repo_chains
        task.repo_stats = repo_stats_map
    await _at_attr('record_audit_event', record_audit_event)(db, action='chain.verify_live', resource_type='agent_task', resource_id=task.id, actor=current_user, status='success', summary=f"组合攻击链实境验证 {chain_id}: {sanitized_chain.get('verification_status')}", details={'task_id': task_id, 'project_id': task.project_id, 'chain_id': chain_id, 'mode': effective_cfg.mode, 'live_verified': bool(sanitized_chain.get('live_verified'))}, commit=False)
    await db.commit()
    return sanitized_chain


async def distill_agent_finding_rule(task_id: str, finding_id: str, body: DistillRuleRequest, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    """Distill a human-triaged finding into an isolated private-pack YAML rule (system admin only)."""
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).TRIAGE)
    if not _at_attr('is_system_admin', is_system_admin)(current_user):
        raise HTTPException(status_code=403, detail='仅系统管理员可执行规则沉淀')
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail='发现不存在')
    try:
        result: dict[str, Any] = await _at_attr('asyncio', asyncio).to_thread(_at_attr('distill_finding_to_private_pack', distill_finding_to_private_pack), _at_attr('_finding_row_to_dict', _finding_row_to_dict)(finding), verdict=body.verdict, triage_reason=body.triage_reason, repo_root=_at_attr('_REPO_ROOT', _REPO_ROOT))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=_at_attr('redact_secrets', redact_secrets)(str(exc))) from exc
    await _at_attr('record_audit_event', record_audit_event)(db, action='finding.distill_rule', resource_type='agent_finding', resource_id=finding.id, actor=current_user, status='success', summary=f"沉淀私有规则 {result.get('rule_id')} ({body.verdict})", details={'task_id': task_id, 'project_id': task.project_id, 'verdict': body.verdict, 'rule_id': result.get('rule_id'), 'rule_kind': result.get('rule_kind')}, commit=False)
    await db.commit()
    return result
