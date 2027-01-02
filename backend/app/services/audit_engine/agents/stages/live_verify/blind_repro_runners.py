"""Execution helpers for blind repro, browser, OAST, native, fuzz, topology, and chains."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from ....blackboard import AuditBlackboard, CandidateFinding
from ....blind_reproducer import (
    BlindReproResult,
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from .. import _HIGH_SEVERITIES, _orch_attr, _sanitize_ux_value
from . import _lv_attr
from .fuzz_and_topology import (
    run_coverage_fuzz_verification_for_finding,
    run_topology_verification_for_finding,
)
from .helpers_and_transports import (
    _C_CPP_SUFFIXES,
    _append_repro_lesson_hints,
    _finding_file_path,
    _LiveVerifyHostMixin,
)
from .native_and_oast import (
    _build_oast_http_trigger,
    _classify_blind_oast_vuln_kind,
    _classify_native_verifier_kind,
    run_native_live_verification_for_finding,
    run_oast_live_verification_for_finding,
)
from .protocol_and_browser import _build_browser_finding_payload


async def _persist_board_candidate(board: AuditBlackboard, cand: CandidateFinding) -> None:
    async with board._lock:
        if cand.finding_id in board._state.findings:
            cand.fingerprint = board._state.findings[cand.finding_id].fingerprint
            board._state.findings[cand.finding_id] = cand


def _is_non_http_for_blind_repro(cand: CandidateFinding) -> bool:
    art = (
        cand.verification_artifact
        if isinstance(cand.verification_artifact, Mapping)
        else {}
    )
    if art.get("deterministic_artifact_finding") is True:
        return True
    fpath = _finding_file_path(cand)
    pure = PurePosixPath(fpath)
    lower_name = pure.name.lower()
    suffix = pure.suffix.lower()
    if lower_name in {"dockerfile", "containerfile"} or lower_name.startswith(
        ("dockerfile.", "containerfile.")
    ):
        return True
    if suffix in {".jar", ".war", ".ear", ".class", ".whl", ".pyc", ".wasm"}:
        return True
    if suffix in _C_CPP_SUFFIXES or suffix in {".rs", ".go"}:
        has_http_hint = bool(art.get("url") or art.get("endpoint")) or (
            "http://" in (cand.poc_script or "").lower()
            or "https://" in (cand.poc_script or "").lower()
        )
        return not has_http_hint
    return False


async def _record_env_error_for_all(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    live_cfg: Any,
    summary: dict[str, Any],
    err_text: str,
) -> None:
    safe_err = redact_secrets(err_text)
    summary["error"] = safe_err
    await host._warn(f"Phase 4.5 blind live reproduction unavailable: {safe_err}")
    apply_repro = _lv_attr("apply_blind_repro_to_candidate", apply_blind_repro_to_candidate)
    repro_cls = _lv_attr("BlindReproResult", BlindReproResult)
    for cand in eligible:
        res = repro_cls(
            verdict="env_error",
            mode=live_cfg.mode,
            error=safe_err,
            previous_verification_tier=cand.verification_tier,
            resulting_verification_tier=cand.verification_tier,
        )
        apply_repro(cand, res)
        await _persist_board_candidate(host.board, cand)
        summary["env_error"] += 1
    host.repo_stats["blind_live_reproduction"] = summary


async def _execute_against_transport(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    live_cfg: Any,
    summary: dict[str, Any],
    collected_repro_records: list[dict[str, Any]],
    *,
    repro_llm: Any,
    fallback_repro_llm: Any,
    prior_lessons: Sequence[Mapping[str, Any]],
    transport: Any,
    runtime_credentials: dict[str, str] | None = None,
    runtime_notes: str | None = None,
    sessions: Any = None,
    direct_pass_by_id: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    append_hints = _orch_attr(
        "_append_repro_lesson_hints",
        _lv_attr("_append_repro_lesson_hints", _append_repro_lesson_hints),
    )
    apply_repro = _lv_attr("apply_blind_repro_to_candidate", apply_blind_repro_to_candidate)
    build_direct = _lv_attr("build_direct_pass_repro_result", build_direct_pass_repro_result)
    repro_cls = _lv_attr("BlindReproResult", BlindReproResult)
    run_repro = _orch_attr(
        "run_blind_reproduction_for_finding",
        _lv_attr("run_blind_reproduction_for_finding", run_blind_reproduction_for_finding),
    )

    effective_notes = append_hints(runtime_notes, prior_lessons)
    for cand in eligible:
        if _is_non_http_for_blind_repro(cand):
            summary["skipped"] += 1
            continue
        if host.cancel.is_set():
            res = repro_cls(
                verdict="skipped",
                mode=live_cfg.mode,
                error="Cancelled before blind reproduction",
                previous_verification_tier=cand.verification_tier,
                resulting_verification_tier=cand.verification_tier,
            )
            apply_repro(cand, res)
            await _persist_board_candidate(host.board, cand)
            summary["skipped"] += 1
            continue

        direct_ev = (direct_pass_by_id or {}).get(str(cand.finding_id))
        if direct_ev is not None:
            direct_res = build_direct(
                cand,
                direct_ev,
                mode=live_cfg.mode,
                target_origin=getattr(transport, "base_url", None),
            )
            if direct_res is not None:
                await host._event(
                    "progress",
                    f"Direct-pass live authz confirmation · {cand.finding_id}",
                    finding_id=cand.finding_id,
                    mode=live_cfg.mode,
                )
                apply_repro(cand, direct_res)
                await _persist_board_candidate(host.board, cand)
                summary["attempted"] += 1
                summary["direct_pass_confirmed"] += 1
                if direct_res.verdict in summary:
                    summary[direct_res.verdict] += 1
                continue

        await host._event(
            "progress",
            f"Blind live reproduction ({live_cfg.mode}) · {cand.finding_id}",
            finding_id=cand.finding_id,
            mode=live_cfg.mode,
        )
        try:
            repro_call_kwargs: dict[str, Any] = {
                "transport": transport,
                "llm_service": repro_llm,
                "config": live_cfg,
                "project_root": host.root,
                "runtime_credentials": runtime_credentials,
                "runtime_notes": effective_notes,
                "output_language": host.config.output_language,
                "sessions": sessions,
            }
            if fallback_repro_llm is not None:
                repro_call_kwargs["fallback_llm_service"] = fallback_repro_llm
            res = await run_repro(cand, **repro_call_kwargs)
        except Exception as exc:
            res = repro_cls(
                verdict="env_error",
                mode=live_cfg.mode,
                error=redact_secrets(f"Blind reproduction error: {exc}"),
                previous_verification_tier=cand.verification_tier,
                resulting_verification_tier=cand.verification_tier,
            )
        collected_repro_records.append(
            {
                "finding_id": cand.finding_id,
                "vulnerability_type": getattr(cand, "vulnerability_type", None),
                "cwe_id": getattr(cand, "cwe_id", None),
                "verdict": res.verdict,
                "error": res.error,
                "evidence_summary": res.evidence_summary,
                "missing_info": list(res.missing_info or ()),
                "http_transcript": list(res.http_transcript or ()),
            }
        )
        apply_repro(cand, res)
        await _persist_board_candidate(host.board, cand)
        summary["attempted"] += 1
        if res.enrichment_used:
            summary["enriched_retries"] += 1
        if res.verdict in summary:
            summary[res.verdict] += 1


async def _run_browser_live_verification_for_stack(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    live_cfg: Any,
    summary: dict[str, Any],
    stack: Any,
    *,
    route_matrix_hint: Any = None,
) -> bool:
    network_name = getattr(stack, "network_name", None)
    target_base_url = getattr(stack, "app_internal_url", None) or getattr(
        stack, "base_url", None
    )
    if not network_name or not target_base_url:
        return False
    try:
        from ....browser_live_verifier import (
            is_browser_sandbox_available,
            is_browser_verifiable_finding,
            run_browser_live_verification,
        )
    except ImportError:
        return False
    try:
        available = bool(await asyncio.to_thread(is_browser_sandbox_available))
    except Exception as exc:
        await host._warn(redact_secrets(f"Browser sandbox check skipped: {exc}")[:240])
        return False
    if not available:
        return False

    active_route_matrix = (
        route_matrix_hint
        if route_matrix_hint is not None
        else getattr(host, "_raw_route_matrix", None)
    )
    task_id_arg = str(getattr(host.config, "task_id", "") or "").strip() or "browser-verify"
    run_id_arg = str(getattr(host.config, "run_id", None) or "").strip() or task_id_arg
    build_payload = _lv_attr("_build_browser_finding_payload", _build_browser_finding_payload)
    confirmed_any = False
    for cand in eligible:
        if host.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
            continue
        cand_payload = build_payload(
            cand,
            raw_route_matrix=active_route_matrix,
            recon_model=getattr(host, "recon_model", None),
        )
        if not bool(is_browser_verifiable_finding(cand_payload)):
            continue
        await host._event(
            "progress",
            f"Browser live verification · {cand.finding_id}",
            finding_id=cand.finding_id,
            mode=live_cfg.mode,
        )
        try:
            proof = await asyncio.to_thread(
                run_browser_live_verification,
                cand_payload,
                network_name=str(network_name),
                target_base_url=str(target_base_url),
                task_id=task_id_arg,
                run_id=run_id_arg,
                timeout_seconds=30,
            )
        except Exception as exc:
            await host._warn(
                redact_secrets(f"Browser live verification failed for {cand.finding_id}: {exc}")[:240]
            )
            continue
        summary["browser_live_attempted"] = int(summary.get("browser_live_attempted") or 0) + 1
        raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else {}
        safe_proof = (
            _sanitize_ux_value(dict(raw_proof), getattr(host, "root", None))
            if isinstance(raw_proof, Mapping)
            else {}
        )
        safe_summary = redact_secrets(str(getattr(proof, "evidence_summary", "") or ""))[:800]
        artifact = (
            dict(cand.verification_artifact)
            if isinstance(cand.verification_artifact, dict)
            else {}
        )
        artifact["browser_live_proof"] = safe_proof
        if safe_summary:
            artifact["evidence_summary"] = safe_summary
        if getattr(proof, "confirmed", False):
            artifact["verification_mode"] = "browser_live_proof"
            artifact["is_verified"] = True
            cand.verification_tier = "tier_a_live_verified"
            cand.verification_status = "live_confirmed"
            probe_output = redact_secrets(str(getattr(proof, "probe_output", "") or ""))[:1600]
            if probe_output and not (cand.poc_output or "").strip():
                cand.poc_output = probe_output
            confirmed_any = True
            summary["browser_live_confirmed"] = (
                int(summary.get("browser_live_confirmed") or 0) + 1
            )
            summary["live_reproduced"] += 1
        cand.verification_artifact = artifact
        await _persist_board_candidate(host.board, cand)
    return confirmed_any


async def _run_oast_live_verification_for_stack(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    summary: dict[str, Any],
    stack: Any,
    transport: Any,
) -> bool:
    if os.getenv("SHADOWLENS_ENABLE_OAST", "1") == "0":
        return False
    network_name = getattr(stack, "network_name", None)
    injected_trigger = getattr(host, "_oast_trigger_fn", None)
    if not network_name and not callable(injected_trigger):
        return False
    classify_oast = _lv_attr("_classify_blind_oast_vuln_kind", _classify_blind_oast_vuln_kind)
    build_trigger = _lv_attr("_build_oast_http_trigger", _build_oast_http_trigger)
    run_oast = _lv_attr(
        "run_oast_live_verification_for_finding", run_oast_live_verification_for_finding
    )
    confirmed_any = False
    for cand in eligible:
        if host.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
            continue
        if classify_oast(cand) is None:
            continue
        running_loop = asyncio.get_running_loop()
        trigger_fn = (
            (lambda urls, _c=cand: injected_trigger(_c, urls))
            if callable(injected_trigger)
            else build_trigger(cand, transport, loop=running_loop)
        )
        if trigger_fn is None:
            continue
        proof = await run_oast(
            cand,
            trigger_fn=trigger_fn,
            timeout_s=5.0,
            project_root=host.root,
        )
        if proof is None:
            continue
        summary["oast_live_attempted"] = int(summary.get("oast_live_attempted") or 0) + 1
        if proof.get("verified"):
            confirmed_any = True
            summary["oast_live_confirmed"] = int(summary.get("oast_live_confirmed") or 0) + 1
            summary["live_reproduced"] += 1
        await _persist_board_candidate(host.board, cand)
    return confirmed_any


async def _run_native_live_verification_for_candidates(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    summary: dict[str, Any],
    *,
    docker_enabled: bool,
) -> bool:
    if os.getenv("SHADOWLENS_ENABLE_NATIVE_VERIFY", "1") == "0":
        return False
    classify_native = _lv_attr("_classify_native_verifier_kind", _classify_native_verifier_kind)
    run_native = _lv_attr(
        "run_native_live_verification_for_finding", run_native_live_verification_for_finding
    )
    confirmed_any = False
    for cand in eligible:
        if host.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
            continue
        kind = classify_native(cand)
        if kind is None:
            continue
        use_docker = bool(docker_enabled)
        if (
            kind == "redos"
            and not use_docker
            and os.getenv("SHADOWLENS_NATIVE_REDOS_LOCAL", "0") != "1"
        ):
            continue
        if kind != "redos" and not use_docker:
            continue
        outcome = await run_native(cand, project_root=host.root, use_docker=use_docker)
        if outcome is None:
            continue
        proof_key, proof = outcome
        attempt_key = "redos_live_attempted" if proof_key == "redos_proof" else "native_live_attempted"
        confirm_key = "redos_live_confirmed" if proof_key == "redos_proof" else "native_live_confirmed"
        summary[attempt_key] = int(summary.get(attempt_key) or 0) + 1
        if proof.get("verified"):
            confirmed_any = True
            summary[confirm_key] = int(summary.get(confirm_key) or 0) + 1
            summary["live_reproduced"] += 1
        await _persist_board_candidate(host.board, cand)
    return confirmed_any


async def _run_coverage_fuzz_verification_for_candidates(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    summary: dict[str, Any],
    *,
    docker_enabled: bool,
) -> bool:
    if os.getenv("SHADOWLENS_ENABLE_COVERAGE_FUZZ", "1") == "0":
        return False
    run_fuzz = _lv_attr(
        "run_coverage_fuzz_verification_for_finding", run_coverage_fuzz_verification_for_finding
    )
    confirmed_any = False
    for cand in eligible:
        if host.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
            continue
        art = (
            cand.verification_artifact
            if isinstance(cand.verification_artifact, Mapping)
            else {}
        )
        suffix = PurePosixPath(_finding_file_path(cand)).suffix.lower()
        is_c_cpp = suffix in _C_CPP_SUFFIXES or isinstance(art.get("libfuzzer_harness"), str)
        has_py_opt_in = (
            isinstance(art.get("fuzz_python_source"), str)
            or isinstance(art.get("fuzz_target_func"), str)
            or os.getenv("SHADOWLENS_FUZZ_PYTHON_LOCAL", "0") == "1"
        )
        if is_c_cpp and not docker_enabled:
            continue
        if not is_c_cpp and not (suffix == ".py" and has_py_opt_in):
            continue
        proof = await run_fuzz(cand, project_root=host.root, use_docker=bool(docker_enabled))
        if proof is None:
            continue
        summary["fuzz_live_attempted"] = int(summary.get("fuzz_live_attempted") or 0) + 1
        if proof.get("verified"):
            confirmed_any = True
            summary["fuzz_live_confirmed"] = int(summary.get("fuzz_live_confirmed") or 0) + 1
            summary["live_reproduced"] += 1
        await _persist_board_candidate(host.board, cand)
    return confirmed_any


async def _run_topology_verification_for_candidates(
    host: _LiveVerifyHostMixin,
    eligible: Sequence[CandidateFinding],
    summary: dict[str, Any],
) -> bool:
    if os.getenv("SHADOWLENS_ENABLE_TOPOLOGY_VERIFY", "1") == "0":
        return False
    injected_topo = getattr(host, "_topology_instance", None)
    run_topo = _lv_attr(
        "run_topology_verification_for_finding", run_topology_verification_for_finding
    )
    confirmed_any = False
    for cand in eligible:
        if host.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
            continue
        art = (
            cand.verification_artifact
            if isinstance(cand.verification_artifact, Mapping)
            else {}
        )
        if not isinstance(art.get("topology_spec"), Mapping):
            continue
        proof = await run_topo(cand, topology=injected_topo, project_root=host.root)
        if proof is None:
            continue
        summary["topology_live_attempted"] = int(summary.get("topology_live_attempted") or 0) + 1
        if proof.get("verified"):
            confirmed_any = True
            summary["topology_live_confirmed"] = (
                int(summary.get("topology_live_confirmed") or 0) + 1
            )
            summary["live_reproduced"] += 1
        await _persist_board_candidate(host.board, cand)
    return confirmed_any


async def _verify_composite_chains_live(
    host: _LiveVerifyHostMixin,
    transport: Any,
    *,
    sessions: Any = None,
) -> None:
    chains = list(host.repo_stats.get("composed_attack_chains") or ())
    if not chains or host.cancel.is_set():
        return
    current_findings = (await host.board.to_snapshot()).get("findings") or {}
    updated_chains: list[dict[str, Any]] = []
    verified_any = False
    run_chain = _orch_attr(
        "run_composite_chain_live_verification",
        _lv_attr("run_composite_chain_live_verification", run_composite_chain_live_verification),
    )
    for attack_chain in chains:
        if (
            isinstance(attack_chain, Mapping)
            and str(
                attack_chain.get("composite_severity") or attack_chain.get("severity") or ""
            )
            .strip()
            .lower()
            in _HIGH_SEVERITIES
            and not host.cancel.is_set()
        ):
            verified_any = True
            try:
                updated_chain = await run_chain(
                    attack_chain,
                    current_findings,
                    transport,
                    sessions=sessions,
                )
                updated_chains.append(updated_chain)
            except Exception as exc:
                await host._warn(
                    redact_secrets(f"Composite chain live verification failed: {exc}")
                )
                updated_chains.append(dict(attack_chain))
        else:
            updated_chains.append(
                dict(attack_chain) if isinstance(attack_chain, Mapping) else attack_chain
            )
    if verified_any:
        host.repo_stats["composed_attack_chains"] = updated_chains
        host._refresh_live_confirmation_gate(list(current_findings.values()))
