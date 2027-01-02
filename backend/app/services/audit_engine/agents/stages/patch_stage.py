"""Post-processing, red/blue patch verification, repair LLM routing, and repro lesson recording."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any

from app.services.llm import LLMService
from app.services.llm.factory import LLMFactory
from app.utils.redaction import redact_secrets

from ...attack_chain_composer import compose_attack_chains
from ...audit_domain import classify_finding_domain, normalize_audit_domain
from ...blackboard import CandidateFinding
from ...blind_reproducer import (
    ManagedStackHttpTransport,
    deserialize_live_verification_from_storage,
    run_blind_reproduction_for_finding,
)
from ...grounding import (
    RepoSymbolIndex,
    _line_is_entrypoint,
    _resolve_safe_path,
    anchor_finding_to_disk,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from ...live_authz_prober import MultiRoleSessionJar, provision_multirole_sessions
from ...patch_auto_verifier import (
    _prepare_poc_script,
    _resolve_unified_fix_diff,
    auto_verify_top_patches,
)
from ...poc_template_synthesizer import (
    build_verification_artifact,
    synthesize_static_verification_template,
)
from ...rule_distiller import distill_repro_failure_lessons
from ...runtime import ModelRole
from ...sandbox import ManagedLiveStack, detect_stack_blueprint
from ...sandbox.client import create_docker_client
from ...tools.submissions import merge_preserved_verification_artifact
from . import (
    _AUTO_PATCH_SEVERITIES,
    _LIVE_CONFIRMED_TIERS,
    _STATIC_TIERS,
    _append_reasoning_notes,
    _extract_recon_routes,
    _LoopBoundRepairLLM,
    _orch_attr,
    _project_repro_lessons_path,
)
from .contracts import _StageHostMixin

_SCRIPT_RED_BLUE_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})

def _merge_missing_roles(target_jar: Any, source_jar: Any) -> None:
    """Copy freshly authenticated roles from ``source_jar`` into ``target_jar`` without overwriting."""
    if not (
        callable(getattr(source_jar, "available_roles", None))
        and callable(getattr(source_jar, "get_session", None))
        and callable(getattr(target_jar, "available_roles", None))
        and callable(getattr(target_jar, "set_session", None))
    ):
        return
    existing_roles = set(target_jar.available_roles())
    add_secret = getattr(target_jar, "add_redaction_secret", None)
    if callable(add_secret) and callable(getattr(source_jar, "secret_values", None)):
        for sec in source_jar.secret_values() or ():
            add_secret(sec)
    for role in source_jar.available_roles():
        if role in existing_roles:
            continue
        sess = source_jar.get_session(role)
        if not sess:
            continue
        headers = sess.get("headers") or {}
        cookies = sess.get("cookies") or {}
        if not headers and not cookies:
            continue
        target_jar.set_session(
            role,
            headers=headers,
            cookies=cookies,
            user_id=sess.get("user_id"),
            username=sess.get("username"),
        )

def _format_counter_evidence(items: list[dict]) -> list[str]:
    formatted: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            text = str(item).strip()
            if text:
                formatted.append(text)
            continue
        primary = str(
            item.get("evidence") or item.get("reason") or item.get("detail") or ""
        ).strip()
        loc = str(item.get("file_path") or "").strip()
        line = item.get("line_start") or item.get("line")
        if loc and line:
            prefix = f"{loc}:{line}"
            formatted.append(f"{prefix} {primary}".strip() if primary else prefix)
        elif primary:
            formatted.append(primary)
        else:
            formatted.append(json.dumps(item, ensure_ascii=False))
    return formatted


class PatchStageMixin(_StageHostMixin):
    """Finding post-processing, patch verification, and repro lesson distillation."""

    async def _postprocess_findings(self) -> None:
        if not hasattr(self, "board"):
            return
        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        if not raw_findings:
            return

        repo_index = await asyncio.to_thread(lambda: RepoSymbolIndex(self.root).build())
        updated: dict[str, CandidateFinding] = {}
        active_findings: list[CandidateFinding] = []
        route_matrix = _orch_attr("_extract_recon_routes", _extract_recon_routes)(getattr(self, "recon_model", None))

        def _read_source(file_path: str | None) -> str:
            if not file_path:
                return ""
            resolved, _, err = _resolve_safe_path(self.root, file_path)
            if err or resolved is None:
                return ""
            try:
                return resolved.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""

        for fid, raw in raw_findings.items():
            cand = CandidateFinding.model_validate(raw)
            primary_snippet = cand.evidence_chain[-1].code_snippet if cand.evidence_chain else None
            grounded = await asyncio.to_thread(
                anchor_finding_to_disk,
                self.root,
                cand.file_path or "",
                cand.line_start,
                cand.line_end,
                primary_snippet,
                cand.symbol_name,
            )
            if cand.file_path:
                cand.line_start = grounded.line_start
                cand.line_end = grounded.line_end
            cand.code_context = grounded.code_context
            cand.grounding_status = grounded.grounding_status
            if cand.evidence_chain and grounded.code_snippet:
                if (
                    not cand.evidence_chain[-1].code_snippet
                    or grounded.grounding_status == "reanchored"
                ):
                    cand.evidence_chain[-1].code_snippet = grounded.code_snippet

            if (
                cand.critic_verdict is not None
                or self.status == "completed"
                or (self.config.audit_profile == "quick" and cand.hard_gate_passed)
            ):
                target_path = grounded.file_path or cand.file_path or ""
                source_text = await asyncio.to_thread(_read_source, target_path)
                cross_file_ctx = repo_index.lookup_file_context(target_path, source_text)

                effective_reachability = cand.reachability
                if effective_reachability is None and cand.evidence_chain:
                    for step in cand.evidence_chain:
                        if step.role != "source":
                            continue
                        _, step_rel, step_err = _resolve_safe_path(self.root, step.file_path)
                        indexed = (
                            repo_index.files.get(step_rel) if not step_err and step_rel else None
                        )
                        if indexed is not None and _line_is_entrypoint(indexed, step.line_start):
                            effective_reachability = "external_proven"
                            cand.reachability = "external_proven"
                            break

                cur_audit_domain = normalize_audit_domain(
                    getattr(self, "audit_domain", None)
                    or getattr(getattr(self, "config", None), "audit_domain", None)
                )
                default_issue_domain = (
                    cur_audit_domain if cur_audit_domain != "all" else "security"
                )
                cand.issue_domain = classify_finding_domain(
                    cand, default_domain=default_issue_domain
                )
                existing_evidence_strs = _orch_attr("_format_counter_evidence", _format_counter_evidence)(list(cand.counter_evidence))
                is_deterministic_artifact = (
                    isinstance(cand.verification_artifact, Mapping)
                    and cand.verification_artifact.get("deterministic_artifact_finding") is True
                )
                if is_deterministic_artifact:
                    decision = None
                else:
                    decision = evaluate_balanced_fp_gate(
                        file_path=cand.file_path or target_path,
                        severity=cand.severity,
                        reachability=effective_reachability,
                        counter_evidence=existing_evidence_strs,
                        grounding_status=cand.grounding_status,
                        cross_file_ctx=cross_file_ctx,
                        critic_verdict=cand.critic_verdict,
                        caller_checked=cand.caller_checked,
                        defense_checked=cand.defense_checked,
                        issue_type=cand.issue_domain,
                        vulnerability_type=cand.vulnerability_type,
                        cwe_id=cand.cwe_id,
                        output_language=self.config.output_language,
                    )
                if decision is not None and decision.verdict == "rejected_fp":
                    cand.critic_verdict = "rejected_fp"
                    seen_ev = set(existing_evidence_strs)
                    for item in decision.counter_evidence:
                        if item not in seen_ev:
                            cand.counter_evidence.append(
                                {"source": "balanced_fp_gate", "evidence": item}
                            )
                            seen_ev.add(item)
                    cand.critic_reasoning = _orch_attr("_append_reasoning_notes", _append_reasoning_notes)(
                        cand.critic_reasoning, decision.notes
                    )
                    if cand.verification_status == "confirmed":
                        cand.verification_status = "rejected_fp"
                elif decision is not None and decision.verdict == "needs_review":
                    cand.critic_verdict = "downgraded"
                    cand.original_severity = cand.original_severity or cand.severity
                    cand.severity = decision.severity
                    if cand.verification_status == "confirmed":
                        cand.verification_status = "needs_review"
                    cand.critic_reasoning = _orch_attr("_append_reasoning_notes", _append_reasoning_notes)(
                        cand.critic_reasoning, decision.notes
                    )

            if (
                self.config.audit_profile == "quick"
                and cand.hard_gate_passed
                and cand.critic_verdict != "rejected_fp"
            ):
                if cand.critic_verdict is None:
                    cand.critic_verdict = "accepted"
                cand.verification_tier = "tier_c_static"
                if not cand.verification_status or cand.verification_status == "unverified":
                    cand.verification_status = "static_reviewed"

            if cand.critic_verdict != "rejected_fp":
                snippet = grounded.code_snippet or (
                    cand.evidence_chain[-1].code_snippet if cand.evidence_chain else None
                )
                remediation, fix_diff = ensure_remediation_and_diff(
                    cand.file_path or grounded.file_path or "unknown",
                    cand.line_start,
                    cand.line_end,
                    snippet,
                    cand.remediation_guide,
                    cand.fix_diff,
                    cand.vulnerability_type,
                    output_language=self.config.output_language,
                )
                cand.remediation_guide = remediation
                cand.fix_diff = fix_diff

                is_deterministic_artifact = (
                    isinstance(cand.verification_artifact, Mapping)
                    and cand.verification_artifact.get("deterministic_artifact_finding") is True
                )
                is_static_tier = cand.verification_tier in _STATIC_TIERS
                has_poc = bool((cand.poc_script or "").strip())
                has_steps = bool(cand.reproduction_steps)
                if not is_deterministic_artifact and is_static_tier and not has_poc and not has_steps:
                    poc_script, repro_steps, expected_obs, artifact = await asyncio.to_thread(
                        synthesize_static_verification_template,
                        cand,
                        route_matrix=route_matrix,
                        output_language=self.config.output_language,
                        project_root=getattr(self, "root", None),
                        recon_model=getattr(self, "recon_model", None),
                    )
                    if poc_script:
                        cand.poc_script = poc_script
                    if repro_steps:
                        cand.reproduction_steps = repro_steps
                    if expected_obs and not (cand.expected_observation or "").strip():
                        cand.expected_observation = expected_obs
                    cand.verification_artifact = merge_preserved_verification_artifact(
                        cand.verification_artifact, artifact
                    )
                    cand.poc_output = None
                elif not is_deterministic_artifact and (has_poc or has_steps) and cand.verification_artifact is None:
                    cand.verification_artifact = build_verification_artifact(
                        cand,
                        not_executed=is_static_tier,
                    )
                active_findings.append(cand)

            if cand.model_dump() != raw:
                updated[fid] = cand

        if updated:
            async with self.board._lock:
                for fid, cand in updated.items():
                    if fid in self.board._state.findings:
                        cand.fingerprint = self.board._state.findings[fid].fingerprint
                        self.board._state.findings[fid] = cand

        self.repo_stats["composed_attack_chains"] = compose_attack_chains(
            active_findings,
            route_matrix=route_matrix,
            output_language=self.config.output_language,
        )
        all_findings = [
            updated[fid].model_dump() if fid in updated else raw
            for fid, raw in raw_findings.items()
        ]
        self._refresh_live_confirmation_gate(all_findings)

    async def _record_patch_verification_outcomes(self, outcomes: Mapping[str, Any]) -> None:
        if not outcomes:
            return
        serialized = {
            str(fid): (out.to_dict() if hasattr(out, "to_dict") else dict(out))
            for fid, out in outcomes.items()
        }
        self.repo_stats["patch_verification"] = serialized
        persisted_diffs = {
            str(fid): out.applied_diff
            for fid, out in outcomes.items()
            if getattr(out, "applied_diff", None)
            and (
                getattr(out, "patch_status", "") == "patch_verified"
                or (
                    not getattr(out, "repaired", False)
                    and getattr(out, "patch_status", "") != "patch_apply_error"
                )
            )
        }
        async with self.board._lock:
            for fid, entry in serialized.items():
                cand = self.board._state.findings.get(fid)
                if cand is None:
                    continue
                if fid in persisted_diffs:
                    cand.fix_diff = persisted_diffs[fid]
                artifact = (
                    dict(cand.verification_artifact)
                    if isinstance(cand.verification_artifact, dict)
                    else {}
                )
                patch_status = str(entry.get("patch_status") or "").strip()
                if patch_status:
                    artifact["patch_status"] = patch_status
                patch_summary = entry.get("summary_excerpt")
                if isinstance(patch_summary, str) and patch_summary.strip():
                    artifact["patch_summary"] = patch_summary.strip()
                artifact["patch_repaired"] = bool(entry.get("repaired", False))
                applied_diff_sha256 = entry.get("applied_diff_sha256")
                if isinstance(applied_diff_sha256, str) and applied_diff_sha256.strip():
                    artifact["applied_diff_sha256"] = applied_diff_sha256.strip()
                artifact["patch_verification"] = entry
                cand.verification_artifact = artifact
                self.board._state.findings[fid] = cand
        patch_failures = [
            {
                "finding_id": str(fid),
                "verdict": getattr(out, "patch_status", ""),
                "error": getattr(out, "summary_excerpt", ""),
            }
            for fid, out in outcomes.items()
            if getattr(out, "patch_status", "") in {"patch_apply_error", "patch_failed"}
        ]
        if patch_failures:
            try:
                distill_repro_failure_lessons(
                    patch_failures,
                    storage_path=_orch_attr("_project_repro_lessons_path", _project_repro_lessons_path)(
                        getattr(self.config, "project_id", None)
                    ),
                )
            except Exception as exc:
                await self._warn(redact_secrets(f"Patch failure distillation skipped: {exc}"))

    def _resolve_patch_repair_llm(self) -> Any:
        return (
            getattr(self, "_repro_llm", None)
            or getattr(self.config, "reproducer_llm", None)
            or (
                self.gateway.for_role(ModelRole.VERIFIER)
                if getattr(self, "gateway", None) is not None
                else getattr(self, "_default_llm", None)
            )
        )

    async def _run_script_red_blue_patch_verification(
        self,
        raw_findings: Mapping[str, Any],
        cur_audit_domain: str,
    ) -> None:
        script_eligible = [
            raw
            for raw in raw_findings.values()
            if isinstance(raw, Mapping)
            and raw.get("critic_verdict") != "rejected_fp"
            and (
                cur_audit_domain != "all"
                or classify_finding_domain(raw, default_domain="security") == "security"
            )
            and str(raw.get("severity") or "").strip().lower() in _AUTO_PATCH_SEVERITIES
            and str(raw.get("verification_tier") or "").strip().lower() in _SCRIPT_RED_BLUE_TIERS
            and _resolve_unified_fix_diff(raw) is not None
            and _prepare_poc_script(raw.get("poc_script")) is not None
        ]
        if not script_eligible:
            return
        if not (
            getattr(self.config, "use_sandbox", False)
            and getattr(self.config, "verification_level", "") == "sandbox"
        ):
            return
        patch_kwargs: dict[str, Any] = {
            "max_auto": 3,
            "allow_script_red_blue": True,
            "docker_client_factory": create_docker_client,
            "max_repair_rounds": 1,
        }
        repair_llm = self._resolve_patch_repair_llm()
        if repair_llm is not None:
            if callable(getattr(repair_llm, "chat_completion", None)) or callable(
                getattr(repair_llm, "chat_completion_raw", None)
            ):
                patch_kwargs["llm_service"] = _orch_attr("_LoopBoundRepairLLM", _LoopBoundRepairLLM)(
                    repair_llm, asyncio.get_running_loop()
                )
            else:
                patch_kwargs["llm_service"] = repair_llm
        try:
            outcomes = await asyncio.to_thread(
                _orch_attr("auto_verify_top_patches", auto_verify_top_patches),
                script_eligible,
                self.root,
                **patch_kwargs,
            )
        except Exception as exc:
            await self._warn(redact_secrets(f"Red+Blue patch verification skipped: {exc}"))
            return
        await self._record_patch_verification_outcomes(outcomes)

    async def _run_auto_patch_verification(self) -> None:
        if (
            self.cancel.is_set()
            or self.status in {"cancelled", "failed", "timed_out"}
            or not hasattr(self, "board")
        ):
            return
        cur_audit_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_audit_domain in {"quality", "performance"}:
            return
        raw_findings = (await self.board.to_snapshot()).get("findings") or {}
        if not raw_findings:
            return

        blind_summary = self.repo_stats.get("blind_live_reproduction")
        live_cfg = getattr(self, "_live_cfg_last", None)
        if live_cfg is None:
            raw_live = getattr(self.config, "live_verification", None)
            if raw_live:
                try:
                    live_cfg = _orch_attr(
    "deserialize_live_verification_from_storage",
    deserialize_live_verification_from_storage,
)(raw_live)
                except Exception:
                    live_cfg = None
        sandbox_available = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        can_run_managed_stack = (
            isinstance(blind_summary, Mapping)
            and blind_summary.get("mode") not in (None, "", "disabled")
            and (
                int(blind_summary.get("attempted") or 0) > 0
                or int(blind_summary.get("live_reproduced") or 0) > 0
            )
            and sandbox_available
            and live_cfg is not None
            and live_cfg.mode == "managed_stack"
        )
        if not can_run_managed_stack or live_cfg is None:
            await self._run_script_red_blue_patch_verification(raw_findings, cur_audit_domain)
            return
        active_live_cfg = live_cfg

        eligible_dicts = [
            raw
            for raw in raw_findings.values()
            if isinstance(raw, Mapping)
            and raw.get("critic_verdict") != "rejected_fp"
            and (
                cur_audit_domain != "all"
                or classify_finding_domain(raw, default_domain="security") == "security"
            )
            and str(raw.get("severity") or "").strip().lower() in _AUTO_PATCH_SEVERITIES
            and str(raw.get("verification_tier") or "").strip().lower() in _LIVE_CONFIRMED_TIERS
            and _resolve_unified_fix_diff(raw) is not None
        ]
        if not eligible_dicts:
            await self._run_script_red_blue_patch_verification(raw_findings, cur_audit_domain)
            return

        framework_truth = getattr(self, "framework_truth", None)
        raw_route_matrix = getattr(self, "_raw_route_matrix", None)
        prior_sessions = getattr(self, "_live_sessions", None)
        repro_llm = (
            getattr(self, "_repro_llm", None)
            or getattr(self.config, "reproducer_llm", None)
            or (
                self.gateway.for_role(ModelRole.VERIFIER)
                if getattr(self, "gateway", None) is not None
                else getattr(self, "_default_llm", None)
            )
        )
        clamped_cfg = active_live_cfg.model_copy(
            update={
                "max_steps_per_finding": min(int(active_live_cfg.max_steps_per_finding), 6),
                "enable_enrichment_retry": False,
            }
        )
        role_creds = getattr(active_live_cfg, "role_credentials", None)

        def _poc_runner_factory(finding_dict: Mapping[str, Any]) -> Callable[..., bool]:
            raw_fid = str(finding_dict.get("finding_id") or finding_dict.get("id") or "unknown")
            fid_slug = re.sub(r"[^a-z0-9-]+", "-", raw_fid.lower()).strip("-")[:24] or "finding"

            def _poc_runner(patched_copy: Path, phase: str = "after", **_kw: Any) -> bool:
                async def _run_on_patched_stack() -> bool:
                    if framework_truth is not None:
                        blueprint = _orch_attr(
                            "detect_stack_blueprint", detect_stack_blueprint
                        )(patched_copy, framework_truth=framework_truth)
                    else:
                        blueprint = _orch_attr(
                            "detect_stack_blueprint", detect_stack_blueprint
                        )(patched_copy)
                    if blueprint is None:
                        raise RuntimeError(
                            f"Could not detect runnable stack blueprint for patched copy ({fid_slug})"
                        )
                    task_suffix = fid_slug if phase == "after" else f"{fid_slug}-{phase}"
                    stack_kwargs: dict[str, Any] = {
                        "task_id": f"{self.config.task_id}-pv-{task_suffix}",
                        "allow_dependency_cache": active_live_cfg.allow_dependency_cache,
                    }
                    if framework_truth is not None:
                        stack_kwargs["framework_truth"] = framework_truth
                    stack = _orch_attr("ManagedLiveStack", ManagedLiveStack)(
                        blueprint, patched_copy, **stack_kwargs
                    )
                    worker_adapters: dict[str, Any] = {}
                    try:
                        await stack.start()
                        transport = ManagedStackHttpTransport(stack)
                        prov_kwargs: dict[str, Any] = {"project_root": patched_copy}
                        if role_creds is not None:
                            prov_kwargs["role_credentials"] = role_creds
                        fresh_sessions: Any = None
                        try:
                            fresh_sessions = await asyncio.to_thread(
                                _orch_attr(
                                    "provision_multirole_sessions",
                                    provision_multirole_sessions,
                                ),
                                stack,
                                framework_truth,
                                raw_route_matrix,
                                **prov_kwargs,
                            )
                        except Exception as exc:
                            fresh_sessions = MultiRoleSessionJar()
                            fresh_sessions.notes.append(
                                redact_secrets(f"Patched stack session provisioning skipped: {exc}")
                            )
                        if fresh_sessions is None:
                            fresh_sessions = MultiRoleSessionJar()

                        if prior_sessions is not None and callable(
                            getattr(prior_sessions, "replay_login_recipes", None)
                        ):
                            try:
                                replayed = await asyncio.to_thread(
                                    prior_sessions.replay_login_recipes, stack
                                )
                            except Exception as exc:
                                fresh_sessions.notes.append(
                                    redact_secrets(f"Login recipe replay skipped: {exc}")
                                )
                                replayed = None
                            if replayed is not None:
                                _orch_attr("_merge_missing_roles", _merge_missing_roles)(fresh_sessions, replayed)

                        worker_llm = repro_llm
                        if isinstance(repro_llm, LLMService):
                            repro_cfg = repro_llm.config

                            def _worker_adapter_factory(cfg: Any) -> Any:
                                key = LLMFactory._get_cache_key(cfg)
                                adapter = worker_adapters.get(key)
                                if adapter is None:
                                    adapter = LLMFactory.create_adapter(cfg, use_cache=False)
                                    worker_adapters[key] = adapter
                                return adapter

                            worker_llm = LLMService(
                                user_config=getattr(repro_llm, "_user_config", None),
                                masking_scope=getattr(repro_llm, "_masking_scope", None),
                            )
                            worker_llm._config = repro_cfg
                            worker_llm.adapter_factory = _worker_adapter_factory

                        repro_kwargs: dict[str, Any] = {
                            "transport": transport,
                            "llm_service": worker_llm,
                            "config": clamped_cfg,
                            "project_root": patched_copy,
                            "runtime_credentials": stack.runtime_credentials,
                            "runtime_notes": stack.runtime_notes,
                            "output_language": self.config.output_language,
                            "sessions": fresh_sessions,
                        }
                        repro_fn = _orch_attr(
                            "run_blind_reproduction_for_finding",
                            run_blind_reproduction_for_finding,
                        )
                        if (
                            "patch_verify_mode"
                            in inspect.signature(repro_fn).parameters
                        ):
                            repro_kwargs["patch_verify_mode"] = True
                        res = await repro_fn(
                            finding_dict,
                            **repro_kwargs,
                        )
                        verdict = getattr(res, "verdict", None)
                        if verdict == "live_reproduced":
                            return True
                        if verdict == "unreproducible_likely_fp":
                            transcript = getattr(res, "http_transcript", None) or []
                            statuses = [
                                int(step.get("status_code") or 0)
                                for step in transcript
                                if isinstance(step, Mapping)
                            ]
                            if statuses and all(
                                code in {401, 404, 429} or code >= 500 for code in statuses
                            ):
                                raise RuntimeError(
                                    "Patched blind repro inconclusive: all recorded HTTP responses returned 401/404/429/5xx"
                                )
                            return False
                        detail = (
                            getattr(res, "error", None)
                            or getattr(res, "evidence_summary", None)
                            or ""
                        )[:160]
                        raise RuntimeError(f"Patched blind repro inconclusive: {verdict}: {detail}")
                    finally:

                        async def _cleanup() -> None:
                            try:
                                await stack.close()
                            finally:
                                for adapter in list(worker_adapters.values()):
                                    close = getattr(adapter, "close", None)
                                    if close is not None:
                                        with suppress(Exception):
                                            await close()

                        cleanup = asyncio.create_task(_cleanup())
                        try:
                            await asyncio.shield(cleanup)
                        finally:
                            await cleanup

                return asyncio.run(_run_on_patched_stack())

            return _poc_runner

        patch_kwargs: dict[str, Any] = {
            "max_auto": 3,
            "poc_runner_factory": _poc_runner_factory,
            "known_live_confirmed": True,
            "max_repair_rounds": 1,
        }
        if prior_sessions is not None:
            patch_kwargs["sessions"] = prior_sessions
        if repro_llm is not None:
            if callable(getattr(repro_llm, "chat_completion", None)) or callable(
                getattr(repro_llm, "chat_completion_raw", None)
            ):
                patch_kwargs["llm_service"] = _orch_attr("_LoopBoundRepairLLM", _LoopBoundRepairLLM)(
                    repro_llm, asyncio.get_running_loop()
                )
            else:
                patch_kwargs["llm_service"] = repro_llm
        try:
            outcomes = await asyncio.to_thread(
                _orch_attr("auto_verify_top_patches", auto_verify_top_patches),
                eligible_dicts,
                self.root,
                **patch_kwargs,
            )
        except Exception as exc:
            await self._warn(redact_secrets(f"Auto patch verification skipped: {exc}"))
            return
        await self._record_patch_verification_outcomes(outcomes)
