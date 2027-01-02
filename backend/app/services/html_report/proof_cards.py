"""Proof-artifact extractors, finding normalizer, and expandable HTML finding card renderer."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from app.services.finding_localization_service import apply_translation_overlay
from app.utils.redaction import _CREDENTIAL_KEY, _REDACTED

from . import _hr_attr
from .diff_and_charts import (
    _render_evidence_chain_dag,
    _render_redos_sparkline_svg,
    render_side_by_side_diff,
)
from .styles_and_scripts import (
    CWE_TOP_25_2024,
    _esc,
    _extract_dual_proof_outcome,
    _parse_json_list,
    _patch_status_badge_class,
    domain_label,
    extract_domain_metrics,
    extract_issue_domain,
    extract_patch_status,
    extract_poc_commands,
    infer_cwe,
    map_cwe_to_owasp,
    norm_severity,
    resolve_finding_priority,
    safe_redact,
)


def _extract_optional_count(source: Mapping[str, Any] | None, keys: Sequence[str]) -> int | None:
    if not isinstance(source, Mapping):
        return None
    for key in keys:
        val = source.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            return len(val)
    return None


def _parse_chain_steps(raw_chain: Any) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for step in _hr_attr('_parse_json_list', _parse_json_list)(raw_chain):
        if isinstance(step, Mapping):
            raw_dispatch = step.get("dispatch_kind") or ""
            if not raw_dispatch:
                edge_k = str(step.get("edge_kind") or "").strip()
                if edge_k in {"virtual_dispatch", "di_injection", "closure", "ambiguous_candidate"}:
                    raw_dispatch = edge_k
            steps.append(
                {
                    "step": step.get("step"),
                    "role": _hr_attr('safe_redact', safe_redact)(step.get("role") or ""),
                    "file_path": _hr_attr('safe_redact', safe_redact)(step.get("file_path") or step.get("file") or ""),
                    "line_start": step.get("line_start") or step.get("line"),
                    "symbol": _hr_attr('safe_redact', safe_redact)(step.get("symbol") or step.get("name") or ""),
                    "access_path": _hr_attr('safe_redact', safe_redact)(step.get("access_path") or ""),
                    "dispatch_kind": _hr_attr('safe_redact', safe_redact)(raw_dispatch),
                    "code_snippet": _hr_attr('safe_redact', safe_redact)(step.get("code_snippet") or step.get("snippet") or ""),
                    "explanation": _hr_attr('safe_redact', safe_redact)(step.get("explanation") or ""),
                }
            )
    return steps


def _extract_proof_mapping(raw: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    direct = raw.get(key)
    if isinstance(direct, Mapping):
        return direct
    for container_key in ("verification_artifact", "finding_metadata"):
        container = raw.get(container_key)
        if isinstance(container, Mapping):
            nested = container.get(key)
            if isinstance(nested, Mapping):
                return nested
    return None


def _extract_oast_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _hr_attr('_extract_proof_mapping', _extract_proof_mapping)(raw, "oast_proof")
    if not data:
        return {}
    protos: list[str] = []
    raw_protos = data.get("protocols_observed")
    if isinstance(raw_protos, Sequence) and not isinstance(raw_protos, (str, bytes)):
        for p in raw_protos[:10]:
            clean = _hr_attr('safe_redact', safe_redact)(p).strip().upper()
            if clean and clean not in protos:
                protos.append(clean)
    events: list[dict[str, str]] = []
    raw_events = data.get("events")
    if isinstance(raw_events, Sequence) and not isinstance(raw_events, (str, bytes)):
        for ev in raw_events[:20]:
            if isinstance(ev, Mapping):
                events.append(
                    {
                        "protocol": _hr_attr('safe_redact', safe_redact)(ev.get("protocol") or ev.get("proto") or "").upper(),
                        "timestamp": _hr_attr('safe_redact', safe_redact)(ev.get("timestamp") or ev.get("ts") or ""),
                        "peer": _hr_attr('safe_redact', safe_redact)(ev.get("peer") or ev.get("remote_addr") or ev.get("src") or ""),
                        "detail": _hr_attr('safe_redact', safe_redact)(
                            ev.get("detail") or ev.get("path") or ev.get("query") or ev.get("raw") or ""
                        ),
                    }
                )
    raw_hits = data.get("hit_count")
    hit_count = raw_hits if isinstance(raw_hits, int) and not isinstance(raw_hits, bool) and raw_hits >= 0 else len(events)
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    return {
        "verified": bool(data.get("verified") is True),
        "tier": _hr_attr('safe_redact', safe_redact)(data.get("tier") or ""),
        "vuln_kind": _hr_attr('safe_redact', safe_redact)(data.get("vuln_kind") or ""),
        "token": _hr_attr('safe_redact', safe_redact)(data.get("token") or ""),
        "protocols_observed": protos,
        "events": events,
        "hit_count": hit_count,
        "elapsed_ms": elapsed_ms,
        "network_isolated": bool(data.get("network_isolated", True)),
        "error": _hr_attr('safe_redact', safe_redact)(data.get("error") or ""),
    }


def _extract_symbolic_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _hr_attr('_extract_proof_mapping', _extract_proof_mapping)(raw, "symbolic_proof")
    if not data:
        return {}
    status = _hr_attr('safe_redact', safe_redact)(data.get("status") or "").strip().lower()
    if not status:
        return {}
    raw_core = data.get("unsat_core")
    unsat_core = (
        [_hr_attr('safe_redact', safe_redact)(item) for item in raw_core[:16] if item is not None]
        if isinstance(raw_core, Sequence) and not isinstance(raw_core, (str, bytes))
        else []
    )
    raw_notes = data.get("notes")
    if isinstance(raw_notes, Sequence) and not isinstance(raw_notes, (str, bytes)):
        notes = [_hr_attr('safe_redact', safe_redact)(n) for n in raw_notes[:8] if n is not None]
    elif isinstance(raw_notes, str) and raw_notes.strip():
        notes = [_hr_attr('safe_redact', safe_redact)(raw_notes.strip())]
    else:
        notes = []
    raw_preds = data.get("predicates_count")
    preds_count = raw_preds if isinstance(raw_preds, int) and not isinstance(raw_preds, bool) else 0
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    witness_raw = data.get("witness_input")
    return {
        "status": status,
        "solver": _hr_attr('safe_redact', safe_redact)(data.get("solver") or ""),
        "witness_input": _hr_attr('safe_redact', safe_redact)(witness_raw) if witness_raw is not None else "",
        "unsat_core": unsat_core,
        "sink_kind": _hr_attr('safe_redact', safe_redact)(data.get("sink_kind") or ""),
        "predicates_count": preds_count,
        "elapsed_ms": elapsed_ms,
        "notes": notes,
        "reason": _hr_attr('safe_redact', safe_redact)(data.get("reason") or ""),
    }


def _extract_native_proof(raw: Mapping[str, Any], key: str) -> dict[str, Any]:
    data = _hr_attr('_extract_proof_mapping', _extract_proof_mapping)(raw, key)
    if not data:
        return {}
    raw_frames = data.get("crash_frames")
    frames = (
        [_hr_attr('safe_redact', safe_redact)(f) for f in raw_frames[:20] if f is not None]
        if isinstance(raw_frames, Sequence) and not isinstance(raw_frames, (str, bytes))
        else []
    )
    raw_tc = data.get("timing_curve")
    timing_curve: dict[str, Any] = {}
    if isinstance(raw_tc, Mapping):
        lengths = raw_tc.get("lengths")
        timings = raw_tc.get("timings_ms")
        timing_curve = {
            "lengths": [
                int(x) for x in (lengths or ()) if isinstance(x, int) and not isinstance(x, bool)
            ][:16]
            if isinstance(lengths, Sequence) and not isinstance(lengths, (str, bytes))
            else [],
            "timings_ms": [
                (float(x) if isinstance(x, int | float) and not isinstance(x, bool) else None)
                for x in (timings or ())
            ][:16]
            if isinstance(timings, Sequence) and not isinstance(timings, (str, bytes))
            else [],
            "timed_out_at": (
                raw_tc["timed_out_at"]
                if isinstance(raw_tc.get("timed_out_at"), int)
                and not isinstance(raw_tc.get("timed_out_at"), bool)
                else None
            ),
            "growth_ratio": (
                float(raw_tc["growth_ratio"])
                if isinstance(raw_tc.get("growth_ratio"), int | float)
                and not isinstance(raw_tc.get("growth_ratio"), bool)
                else None
            ),
            "catastrophic": bool(raw_tc.get("catastrophic") is True),
        }
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    witness_raw = data.get("witness_input")
    return {
        "verified": bool(data.get("verified") is True),
        "tier": _hr_attr('safe_redact', safe_redact)(data.get("tier") or ""),
        "mode": _hr_attr('safe_redact', safe_redact)(data.get("mode") or ""),
        "sanitizer": _hr_attr('safe_redact', safe_redact)(data.get("sanitizer") or ""),
        "error_type": _hr_attr('safe_redact', safe_redact)(data.get("error_type") or ""),
        "crash_frames": frames,
        "witness_input": _hr_attr('safe_redact', safe_redact)(witness_raw) if witness_raw is not None else "",
        "timing_curve": timing_curve,
        "elapsed_ms": elapsed_ms,
        "image": _hr_attr('safe_redact', safe_redact)(data.get("image") or ""),
        "error": _hr_attr('safe_redact', safe_redact)(data.get("error") or ""),
    }


def _extract_fuzz_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, "fuzz_proof")
    if not data:
        return {}
    redact = _hr_attr("safe_redact", safe_redact)
    raw_min = data.get("minimized_len")
    minimized_len = (
        raw_min
        if isinstance(raw_min, int) and not isinstance(raw_min, bool) and raw_min >= 0
        else None
    )
    raw_exec = data.get("executions")
    executions = (
        raw_exec
        if isinstance(raw_exec, int) and not isinstance(raw_exec, bool) and raw_exec >= 0
        else 0
    )
    raw_edges = data.get("coverage_edges")
    coverage_edges = (
        raw_edges
        if isinstance(raw_edges, int) and not isinstance(raw_edges, bool) and raw_edges >= 0
        else 0
    )
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = (
        float(raw_elapsed)
        if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool)
        else 0.0
    )
    return {
        "verified": bool(data.get("verified") is True),
        "engine": redact(data.get("engine") or ""),
        "sanitizer": redact(data.get("sanitizer") or ""),
        "error_type": redact(data.get("error_type") or ""),
        "crash_input_preview": redact(data.get("crash_input_preview") or ""),
        "minimized_len": minimized_len,
        "executions": executions,
        "coverage_edges": coverage_edges,
        "elapsed_ms": elapsed_ms,
        "error": redact(data.get("error") or ""),
    }


def _redact_evidence_value(value: Any, redact: Callable[[Any], str]) -> Any:
    if isinstance(value, Mapping):
        name = value.get("name")
        sensitive_header = isinstance(name, str) and bool(_CREDENTIAL_KEY.search(name))
        return {
            redact(k): (
                _REDACTED
                if (isinstance(k, str) and _CREDENTIAL_KEY.search(k))
                or (k == "value" and sensitive_header)
                else _redact_evidence_value(v, redact)
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        if len(value) == 2 and isinstance(value[0], str) and _CREDENTIAL_KEY.search(value[0]):
            return [redact(value[0]), _REDACTED]
        return [_redact_evidence_value(item, redact) for item in value]
    if isinstance(value, int | float | bool) or value is None:
        return value
    return redact(value)


def _extract_topology_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, "topology_proof")
    if not data:
        return {}
    redact = _hr_attr("safe_redact", safe_redact)
    raw_services = data.get("services_started")
    services: list[str] = []
    if isinstance(raw_services, Sequence) and not isinstance(raw_services, (str, bytes)):
        for svc in raw_services[:16]:
            clean = redact(svc).strip()
            if clean:
                services.append(clean)
    raw_obs = data.get("observations")
    observations = (
        [redact(obs) for obs in raw_obs[:8] if obs is not None]
        if isinstance(raw_obs, Sequence) and not isinstance(raw_obs, (str, bytes))
        else []
    )
    raw_evidence = data.get("evidence")
    evidence_text = ""
    if isinstance(raw_evidence, Mapping) and raw_evidence:
        limited = dict(list(raw_evidence.items())[:12])
        safe_ev = _redact_evidence_value(limited, redact)
        evidence_text = json.dumps(safe_ev, ensure_ascii=False, sort_keys=True)
    elif isinstance(raw_evidence, list | tuple) and raw_evidence:
        safe_ev = _redact_evidence_value(raw_evidence[:12], redact)
        evidence_text = json.dumps(safe_ev, ensure_ascii=False, sort_keys=True)
    elif raw_evidence not in (None, "", [], {}):
        evidence_text = redact(raw_evidence)
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = (
        float(raw_elapsed)
        if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool)
        else 0.0
    )
    return {
        "verified": bool(data.get("verified") is True),
        "scenario": redact(data.get("scenario") or ""),
        "services_started": services,
        "network_isolated": bool(data.get("network_isolated", True)),
        "evidence": evidence_text,
        "observations": observations,
        "elapsed_ms": elapsed_ms,
        "error": redact(data.get("error") or ""),
    }


def _extract_regression_summary(
    task: Mapping[str, Any], stats: Mapping[str, Any]
) -> dict[str, int] | None:
    raw = stats.get("regression_summary")
    if not isinstance(raw, Mapping):
        raw = task.get("regression_summary")
    if not isinstance(raw, Mapping):
        return None
    keys = (
        "new_count",
        "fixed_count",
        "persisted_count",
        "reopened_count",
        "verified_patch_count",
    )
    if not any(k in raw for k in keys):
        return None
    summary: dict[str, int] = {}
    for k in keys:
        val = raw.get(k)
        summary[k] = val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else 0
    return summary


def _extract_external_verification(raw: Mapping[str, Any]) -> dict[str, Any]:
    meta = raw.get("finding_metadata")
    ext = meta.get("external_verification") if isinstance(meta, Mapping) else None
    if not isinstance(ext, Mapping):
        return {}
    source = _hr_attr('safe_redact', safe_redact)(ext.get("source") or "").strip()
    verifypack_id = _hr_attr('safe_redact', safe_redact)(ext.get("verifypack_id") or "").strip()
    summary = _hr_attr('safe_redact', safe_redact)(ext.get("summary") or "").strip()
    verdict = _hr_attr('safe_redact', safe_redact)(ext.get("verdict") or "").strip()
    if not (source or verifypack_id or summary):
        return {}
    is_nornelle = not source or source.lower() == "nornelle"
    return {
        "source": source or "nornelle",
        "is_nornelle": is_nornelle,
        "verifypack_id": verifypack_id,
        "summary": summary,
        "verdict": verdict,
    }


def _extract_browser_live_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    va = raw.get("verification_artifact")
    va_map = va if isinstance(va, Mapping) else {}
    blp = va_map.get("browser_live_proof")
    blp_map = blp if isinstance(blp, Mapping) else {}
    ver_mode = _hr_attr('safe_redact', safe_redact)(va_map.get("verification_mode") or "").strip().lower()
    active = ver_mode == "browser_live_proof" or blp_map.get("confirmed") is True
    if not active:
        v31_bp = _hr_attr('_extract_proof_mapping', _extract_proof_mapping)(raw, "browser_proof")
        if v31_bp and (v31_bp.get("verified") is True or v31_bp.get("canary_triggered") is True):
            return {
                "active": True,
                "mode": _hr_attr('safe_redact', safe_redact)(v31_bp.get("mode") or "").strip(),
                "evidence_summary": _hr_attr('safe_redact', safe_redact)(
                    v31_bp.get("evidence_summary") or va_map.get("evidence_summary") or ""
                ).strip(),
            }
        return {}
    mode = _hr_attr('safe_redact', safe_redact)(blp_map.get("mode") or "").strip()
    evidence_summary = _hr_attr('safe_redact', safe_redact)(
        blp_map.get("evidence_summary") or va_map.get("evidence_summary") or ""
    ).strip()
    return {
        "active": True,
        "mode": mode,
        "evidence_summary": evidence_summary,
    }


def _extract_sanitizer_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    va = raw.get("verification_artifact")
    meta = raw.get("finding_metadata")
    sp = va.get("sanitizer_proof") if isinstance(va, Mapping) else None
    if not isinstance(sp, Mapping) and isinstance(meta, Mapping):
        sp = meta.get("sanitizer_proof")
    if not isinstance(sp, Mapping):
        return {}
    verdict = _hr_attr('safe_redact', safe_redact)(sp.get("verdict") or "").strip().lower()
    if not verdict:
        return {}
    reasoning = _hr_attr('safe_redact', safe_redact)(sp.get("reasoning") or sp.get("reason") or "").strip()
    sink_kind = _hr_attr('safe_redact', safe_redact)(sp.get("sink_kind") or "").strip()
    payloads: list[dict[str, str]] = []
    raw_payloads = sp.get("surviving_payloads")
    if isinstance(raw_payloads, Sequence) and not isinstance(raw_payloads, (str, bytes)):
        for entry in raw_payloads[:5]:
            if isinstance(entry, Mapping):
                payloads.append(
                    {
                        "payload": _hr_attr('safe_redact', safe_redact)(entry.get("payload") or ""),
                        "technique": _hr_attr('safe_redact', safe_redact)(entry.get("technique") or ""),
                        "reason": _hr_attr('safe_redact', safe_redact)(entry.get("reason") or ""),
                    }
                )
            elif entry is not None:
                payloads.append({"payload": _hr_attr('safe_redact', safe_redact)(entry), "technique": "", "reason": ""})
    return {
        "verdict": verdict,
        "sink_kind": sink_kind,
        "reasoning": reasoning,
        "surviving_payloads": payloads,
    }


def _normalize_finding_record(
    raw: Mapping[str, Any],
    idx: int,
    dp_by_id: Mapping[str, str],
    *,
    pv_by_id: Mapping[str, str] | None = None,
    locale: str = "zh",
) -> dict[str, Any]:
    raw = apply_translation_overlay(dict(raw), locale)
    issue_domain = _hr_attr('extract_issue_domain', extract_issue_domain)(raw)
    is_security = issue_domain == "security"
    severity = _hr_attr('norm_severity', norm_severity)(raw.get("severity"))
    cwe_id = _hr_attr('infer_cwe', infer_cwe)(raw) if is_security else None
    owasp_id, owasp_name = _hr_attr('map_cwe_to_owasp', map_cwe_to_owasp)(cwe_id) if is_security else ("", "")
    top25 = CWE_TOP_25_2024.get(cwe_id) if cwe_id else None

    file_path = _hr_attr('safe_redact', safe_redact)(raw.get("file_path") or "")
    line_start = (
        raw.get("line_start") if raw.get("line_start") is not None else raw.get("line_number")
    )
    line_end = raw.get("line_end")
    loc = file_path
    if line_start is not None:
        loc = f"{file_path}:{line_start}"
        if line_end is not None and line_end != line_start:
            loc = f"{loc}-{line_end}"

    title = _hr_attr('safe_redact', safe_redact)(
        raw.get("title")
        or raw.get("message")
        or raw.get("vulnerability_type")
        or raw.get("issue_type")
        or f"Finding #{idx + 1}"
    )
    description = _hr_attr('safe_redact', safe_redact)(raw.get("description") or raw.get("summary") or "")
    snippet = _hr_attr('safe_redact', safe_redact)(raw.get("code_snippet") or "")
    fix_diff = _hr_attr('safe_redact', safe_redact)(raw.get("fix_diff") or raw.get("fix_code") or "")
    remediation = _hr_attr('safe_redact', safe_redact)(
        raw.get("remediation_guide") or raw.get("suggestion") or raw.get("fix_description") or ""
    )
    ai_explanation = _hr_attr('safe_redact', safe_redact)(raw.get("ai_explanation") or "")
    preconditions_raw = raw.get("attack_preconditions")
    if isinstance(preconditions_raw, list):
        preconditions = _hr_attr('safe_redact', safe_redact)("; ".join(str(p) for p in preconditions_raw if p))
    else:
        preconditions = _hr_attr('safe_redact', safe_redact)(preconditions_raw or "")
    critic_reasoning = _hr_attr('safe_redact', safe_redact)(raw.get("critic_reasoning") or "")
    critic_verdict = _hr_attr('safe_redact', safe_redact)(raw.get("critic_verdict") or "")
    verification_tier = _hr_attr('safe_redact', safe_redact)(raw.get("verification_tier") or "")
    patch_status = _hr_attr('extract_patch_status', extract_patch_status)(raw, pv_by_id=pv_by_id)
    dp_outcome = _hr_attr('_extract_dual_proof_outcome', _extract_dual_proof_outcome)(raw, dp_by_id) or ""
    status = _hr_attr('safe_redact', safe_redact)(raw.get("status") or "")
    domain_metrics = {
        _hr_attr('safe_redact', safe_redact)(k): _hr_attr('safe_redact', safe_redact)(v) for k, v in _hr_attr('extract_domain_metrics', extract_domain_metrics)(raw).items()
    }
    copy_curl, copy_burp = _hr_attr('extract_poc_commands', extract_poc_commands)(raw) if is_security else ("", "")
    poc_raw = _hr_attr('safe_redact', safe_redact)(raw.get("poc_code") or raw.get("poc_script") or "") if is_security else ""
    priority = _hr_attr('resolve_finding_priority', resolve_finding_priority)(raw)

    step_loc_raw = raw.get("step_locations")
    if step_loc_raw is None:
        va = raw.get("verification_artifact")
        if isinstance(va, Mapping):
            step_loc_raw = va.get("step_locations")
    if step_loc_raw is None:
        meta = raw.get("finding_metadata")
        if isinstance(meta, Mapping):
            step_loc_raw = meta.get("step_locations")
    step_loc_steps = _hr_attr('_parse_chain_steps', _parse_chain_steps)(step_loc_raw)
    evidence_steps = _hr_attr('_parse_chain_steps', _parse_chain_steps)(raw.get("evidence_chain"))
    dataflow_steps = _hr_attr('_parse_chain_steps', _parse_chain_steps)(raw.get("dataflow_path"))
    attack_path_steps = step_loc_steps or evidence_steps or dataflow_steps
    external_verification = _hr_attr('_extract_external_verification', _extract_external_verification)(raw)
    browser_live_proof = _hr_attr('_extract_browser_live_proof', _extract_browser_live_proof)(raw)
    sanitizer_proof = _hr_attr('_extract_sanitizer_proof', _extract_sanitizer_proof)(raw)
    oast_proof = _hr_attr('_extract_oast_proof', _extract_oast_proof)(raw)
    symbolic_proof = _hr_attr('_extract_symbolic_proof', _extract_symbolic_proof)(raw)
    native_crash_proof = _hr_attr('_extract_native_proof', _extract_native_proof)(raw, "native_crash_proof")
    redos_proof = _hr_attr('_extract_native_proof', _extract_native_proof)(raw, "redos_proof")
    fuzz_proof = _hr_attr("_extract_fuzz_proof", _extract_fuzz_proof)(raw)
    topology_proof = _hr_attr("_extract_topology_proof", _extract_topology_proof)(raw)

    verification_sources: list[str] = []
    norm_tier = verification_tier.strip().lower() if verification_tier else "unverified"
    verification_sources.append(norm_tier or "unverified")
    if external_verification.get("is_nornelle"):
        verification_sources.append("nornelle_verified")
    if browser_live_proof.get("active"):
        verification_sources.append("browser_live_proof")
    if oast_proof.get("verified"):
        verification_sources.append("oast_verified")
    if symbolic_proof.get("status") == "sat_bypass_proven":
        verification_sources.append("symbolic_bypass")
    if native_crash_proof.get("verified"):
        verification_sources.append("native_verified")
    if redos_proof.get("verified") or (redos_proof.get("timing_curve") or {}).get("catastrophic"):
        verification_sources.append("redos_verified")
    if fuzz_proof.get("verified"):
        verification_sources.append("fuzz_verified")
    if topology_proof.get("verified"):
        verification_sources.append("topology_verified")
    if patch_status == "patch_verified":
        verification_sources.append("patch_verified")
    if (
        norm_tier in {"", "unverified"}
        and not external_verification.get("is_nornelle")
        and not browser_live_proof.get("active")
        and not oast_proof.get("verified")
        and not native_crash_proof.get("verified")
        and not fuzz_proof.get("verified")
        and not topology_proof.get("verified")
        and "unverified" not in verification_sources
    ):
        verification_sources.append("unverified")
    dedup_sources = list(dict.fromkeys(verification_sources))

    return {
        "index": idx,
        "id": _hr_attr('safe_redact', safe_redact)(raw.get("id") or raw.get("finding_id") or f"f-{idx + 1}"),
        "title": title,
        "severity": severity,
        "priority": priority,
        "issue_domain": issue_domain,
        "domain_metrics": domain_metrics,
        "cwe_id": cwe_id or "",
        "cwe_top25_rank": top25[0] if top25 else None,
        "cwe_top25_label": top25[1] if top25 else "",
        "owasp_id": owasp_id,
        "owasp_name": owasp_name,
        "location": loc,
        "file_path": file_path,
        "description": description,
        "snippet": snippet,
        "fix_diff": fix_diff,
        "remediation": remediation,
        "ai_explanation": ai_explanation,
        "preconditions": preconditions if is_security else "",
        "critic_verdict": critic_verdict,
        "critic_reasoning": critic_reasoning,
        "verification_tier": verification_tier,
        "verification_sources": dedup_sources,
        "patch_status": patch_status,
        "dual_proof_outcome": dp_outcome,
        "status": status,
        "poc_text": poc_raw,
        "copy_curl": copy_curl,
        "copy_burp": copy_burp,
        "evidence_chain": attack_path_steps,
        "external_verification": external_verification,
        "has_nornelle_verifypack": bool(external_verification.get("is_nornelle")),
        "browser_live_proof": browser_live_proof,
        "has_browser_proof": bool(browser_live_proof.get("active")),
        "sanitizer_proof": sanitizer_proof,
        "oast_proof": oast_proof,
        "symbolic_proof": symbolic_proof,
        "native_crash_proof": native_crash_proof,
        "redos_proof": redos_proof,
        "fuzz_proof": fuzz_proof,
        "topology_proof": topology_proof,
    }


def _render_finding_card(item: dict[str, Any], labels: dict[str, str], locale: str) -> str:
    sev = item["severity"]
    dom = item["issue_domain"]
    is_security = dom == "security"

    meta_tokens: list[str] = [
        f'<span class="sev-text sev-{_hr_attr('_esc', _esc)(sev)}">{_hr_attr('_esc', _esc)(sev.upper())}</span>',
        f'<span class="meta-tok">{_hr_attr('_esc', _esc)(item["priority"])}</span>',
        f'<span class="meta-tok">{_hr_attr('_esc', _esc)(_hr_attr('domain_label', domain_label)(dom, locale))}</span>',
    ]
    if is_security and item["owasp_id"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(item["owasp_id"])}</span>')
    if is_security and item["cwe_id"]:
        cwe_txt = item["cwe_id"]
        if item["cwe_top25_rank"] is not None:
            cwe_txt = f"{cwe_txt} (#{item['cwe_top25_rank']})"
        meta_tokens.append(f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(cwe_txt)}</span>')
    if item["dual_proof_outcome"] == "VERIFIED_FIX":
        meta_tokens.append(
            f'<span class="meta-tok verified-text">{_hr_attr('_esc', _esc)(labels["lbl_verified_fix"])}</span>'
        )
    elif item["verification_tier"] and item["verification_tier"] != "unverified":
        meta_tokens.append(f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(item["verification_tier"])}</span>')
    if item["patch_status"]:
        badge_cls = _hr_attr('_patch_status_badge_class', _patch_status_badge_class)(item["patch_status"])
        meta_tokens.append(
            f'<span class="meta-tok patch-badge {badge_cls} mono">'
            f'{_hr_attr('_esc', _esc)(item["patch_status"])}</span>'
        )
    if item["critic_verdict"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(item["critic_verdict"])}</span>')
    if item["status"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(item["status"])}</span>')

    ext = item["external_verification"]
    if ext:
        vp_label = (
            labels["lbl_nornelle_verifypack"]
            if ext["is_nornelle"]
            else f"{ext['source']} VerifyPack"
        )
        vp_id = f" · {ext['verifypack_id']}" if ext.get("verifypack_id") else ""
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-nornelle mono">'
            f'{_hr_attr('_esc', _esc)(vp_label + vp_id)}</span>'
        )
    blp = item["browser_live_proof"]
    if blp.get("active"):
        blp_text = labels["lbl_browser_live_proof"]
        if blp.get("mode"):
            blp_text = f"{blp_text} · {blp['mode']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-browser mono">{_hr_attr('_esc', _esc)(blp_text)}</span>'
        )
    sp = item["sanitizer_proof"]
    sp_verdict = sp.get("verdict") or ""
    if sp_verdict == "bypassable":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-bypass mono">'
            f'{_hr_attr('_esc', _esc)(labels["lbl_sanitizer_bypass"])}</span>'
        )
    elif sp_verdict == "sound":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-sound mono">'
            f'{_hr_attr('_esc', _esc)(labels["lbl_sanitizer_sound"])}</span>'
        )
    elif sp_verdict:
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-inconclusive mono">'
            f'{_hr_attr('_esc', _esc)(labels["lbl_sanitizer_inconclusive"])}</span>'
        )
    oast = item["oast_proof"]
    if oast:
        oast_proto = "/".join(oast["protocols_observed"]) if oast["protocols_observed"] else ""
        oast_lbl = f"OAST · {oast_proto}" if oast_proto else "OAST"
        if oast["verified"]:
            oast_lbl = f"{oast_lbl} ({oast['hit_count']} hits)"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-oast-verified" if oast["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_hr_attr('_esc', _esc)(oast_lbl)}</span>"
        )
    sym_p = item["symbolic_proof"]
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else ("pill-sanitizer-sound" if sym_status == "unsat_guarded" else "pill-sanitizer-inconclusive")
        )
        sym_lbl = f"Z3 · {sym_status}" + (f" ({sym_p['solver']})" if sym_p.get("solver") else "")
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {sym_cls} mono">{_hr_attr('_esc', _esc)(sym_lbl)}</span>'
        )
    nat_p = item["native_crash_proof"]
    if nat_p and (nat_p["verified"] or nat_p["crash_frames"] or nat_p["error_type"]):
        nat_lbl = f"{nat_p['sanitizer'].upper() if nat_p['sanitizer'] else 'NATIVE'}"
        if nat_p["error_type"]:
            nat_lbl = f"{nat_lbl} · {nat_p['error_type']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_hr_attr('_esc', _esc)(nat_lbl)}</span>"
        )
    redos_p = item["redos_proof"]
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        r_ratio = tc.get("growth_ratio")
        r_lbl = "ReDoS"
        if tc.get("catastrophic"):
            r_lbl = f"ReDoS · {r_ratio:.1f}x" if isinstance(r_ratio, float) and r_ratio > 0 else "ReDoS · catastrophic"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-redos" if (redos_p["verified"] or tc.get("catastrophic")) else "pill-sanitizer-inconclusive"} mono">'
            f"{_hr_attr('_esc', _esc)(r_lbl)}</span>"
        )
    fuzz_p = item.get("fuzz_proof") or {}
    if fuzz_p:
        fuzz_lbl = f"FUZZ · {fuzz_p['engine']}" if fuzz_p.get("engine") else "FUZZ"
        if fuzz_p.get("error_type"):
            fuzz_lbl = f"{fuzz_lbl} · {fuzz_p['error_type']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-native" if fuzz_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_hr_attr('_esc', _esc)(fuzz_lbl)}</span>"
        )
    topo_p = item.get("topology_proof") or {}
    if topo_p:
        topo_lbl = f"TOPO · {topo_p['scenario']}" if topo_p.get("scenario") else "TOPO"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-oast-verified" if topo_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_hr_attr('_esc', _esc)(topo_lbl)}</span>"
        )

    actions: list[str] = []
    if item["location"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="location" '
            f'data-idx="{item["index"]}">{_hr_attr('_esc', _esc)(labels["copy_loc"])}</button>'
        )
    if item["fix_diff"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="patch" '
            f'data-idx="{item["index"]}">{_hr_attr('_esc', _esc)(labels["copy_patch"])}</button>'
        )
    if is_security and item["copy_curl"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="curl" '
            f'data-idx="{item["index"]}">{_hr_attr('_esc', _esc)(labels["copy_curl"])}</button>'
        )
    if is_security and item["copy_burp"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="burp" '
            f'data-idx="{item["index"]}">{_hr_attr('_esc', _esc)(labels["copy_burp"])}</button>'
        )
    if is_security and item["poc_text"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="poc" '
            f'data-idx="{item["index"]}">{_hr_attr('_esc', _esc)(labels["copy_poc"])}</button>'
        )

    body_parts: list[str] = []
    if actions:
        body_parts.append(f'<div class="action-bar">{"".join(actions)}</div>')

    if item["domain_metrics"] and not is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{_hr_attr('_esc', _esc)(k)}</span>'
            f'<span class="metric-v mono">{_hr_attr('_esc', _esc)(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )

    if item["description"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_description"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(item['description'])}</p></div>"
        )
    if item["evidence_chain"]:
        svg = _hr_attr('_render_evidence_chain_dag', _render_evidence_chain_dag)(item["evidence_chain"], item["index"])
        steps_html: list[str] = []
        for s_idx, step in enumerate(item["evidence_chain"]):
            s_role = step.get("role") or "step"
            s_loc = step.get("file_path") or ""
            if step.get("line_start"):
                s_loc = f"{s_loc}:{step['line_start']}"
            if step.get("symbol"):
                s_loc = f"{s_loc} ({step['symbol']})"
            step_snip = (
                f'<pre class="code-block"><code>{_hr_attr('_esc', _esc)(step["code_snippet"])}</code></pre>'
                if step.get("code_snippet")
                else ""
            )
            step_expl = (
                f'<p class="muted-note">{_hr_attr('_esc', _esc)(step["explanation"])}</p>'
                if step.get("explanation")
                else ""
            )
            hop_pills: list[str] = []
            if step.get("access_path"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-access mono">path: {_hr_attr('_esc', _esc)(step["access_path"])}</span>'
                )
            if step.get("dispatch_kind"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-dispatch mono">{_hr_attr('_esc', _esc)(step["dispatch_kind"])}</span>'
                )
            pills_html = f' {" ".join(hop_pills)}' if hop_pills else ""
            steps_html.append(
                f'<li class="ev-step"><div class="ev-step-head">'
                f'<span class="mono ev-role">#{s_idx + 1} {_hr_attr('_esc', _esc)(s_role)}</span>'
                f'<span class="mono">{_hr_attr('_esc', _esc)(s_loc)}</span>{pills_html}</div>'
                f"{step_expl}{step_snip}</li>"
            )
        body_parts.append(
            f'<details class="sub-details" open><summary>{_hr_attr('_esc', _esc)(labels["lbl_evidence"])}</summary>'
            f'<div class="dag-scroll">{svg}</div>'
            f'<ol class="ev-list">{"".join(steps_html)}</ol></details>'
        )
    if item["fix_diff"]:
        body_parts.append(
            f'<details class="sub-details" open><summary>{_hr_attr('_esc', _esc)(labels["lbl_diff"])}</summary>'
            f"{_hr_attr('render_side_by_side_diff', render_side_by_side_diff)(item['fix_diff'])}</details>"
        )
    if ext and (ext.get("summary") or ext.get("verifypack_id")):
        vp_bits = [ext["verifypack_id"], ext["summary"]]
        vp_body = " — ".join(bit for bit in vp_bits if bit)
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_external_verify"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(vp_body)}</p></div>"
        )
    if blp.get("active") and blp.get("evidence_summary"):
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_browser_evidence"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(blp['evidence_summary'])}</p></div>"
        )
    if oast:
        iso_badge = (
            '<span class="pill-badge pill-sanitizer-sound mono">Network Isolated</span>'
            if oast["network_isolated"]
            else '<span class="pill-badge pill-sanitizer-bypass mono">Not Isolated</span>'
        )
        proto_chips = "".join(
            f'<span class="meta-tok pill-badge pill-oast-proto mono">{_hr_attr('_esc', _esc)(p)}</span>'
            for p in oast["protocols_observed"]
        )
        ev_rows = "".join(
            f'<li class="oast-event"><span class="mono ev-role">{_hr_attr('_esc', _esc)(ev["protocol"] or "EVENT")}</span> '
            f'<span class="mono">{_hr_attr('_esc', _esc)(ev["timestamp"])}</span> '
            f'<span class="mono muted-note">{_hr_attr('_esc', _esc)(ev["peer"])}</span> '
            f'<span>{_hr_attr('_esc', _esc)(ev["detail"])}</span></li>'
            for ev in oast["events"]
        )
        ev_html = f'<ul class="oast-timeline">{ev_rows}</ul>' if ev_rows else ""
        err_html = f'<p class="muted-note">{_hr_attr('_esc', _esc)(oast["error"])}</p>' if oast["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-oast">'
            f'<div class="proof-card-head"><strong>OAST Multi-Protocol Timeline</strong>'
            f'{iso_badge}</div>'
            f'<div class="proof-kv">'
            f'<span>Token: <code class="mono">{_hr_attr('_esc', _esc)(oast["token"] or "—")}</code></span>'
            f'<span>Kind: <code class="mono">{_hr_attr('_esc', _esc)(oast["vuln_kind"] or "—")}</code></span>'
            f'<span>Hits: <code class="mono">{oast["hit_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{oast["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f'{f"<div class=\"proof-chips\">{proto_chips}</div>" if proto_chips else ""}'
            f"{ev_html}{err_html}</div>"
        )
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else ("pill-sanitizer-sound" if sym_status == "unsat_guarded" else "pill-sanitizer-inconclusive")
        )
        wit_html = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<pre class="code-block"><code>{_hr_attr('_esc', _esc)(sym_p["witness_input"])}</code></pre></div>'
            if sym_p["witness_input"]
            else ""
        )
        core_html = (
            '<div class="proof-sub"><strong>Unsat Core:</strong><ul class="ev-list">'
            + "".join(f'<li><code class="mono">{_hr_attr('_esc', _esc)(c)}</code></li>' for c in sym_p["unsat_core"])
            + "</ul></div>"
            if sym_p["unsat_core"]
            else ""
        )
        rsn_html = f'<p class="muted-note">{_hr_attr('_esc', _esc)(sym_p["reason"])}</p>' if sym_p["reason"] else ""
        notes_html = (
            '<p class="muted-note">' + _hr_attr('_esc', _esc)(" · ".join(sym_p["notes"])) + "</p>"
            if sym_p["notes"]
            else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-symbolic">'
            f'<div class="proof-card-head"><strong>Symbolic Constraint Proof (Z3)</strong>'
            f'<span class="pill-badge {sym_cls} mono">{_hr_attr('_esc', _esc)(sym_status)}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Solver: <code class="mono">{_hr_attr('_esc', _esc)(sym_p["solver"] or "—")}</code></span>'
            f'<span>Sink: <code class="mono">{_hr_attr('_esc', _esc)(sym_p["sink_kind"] or "—")}</code></span>'
            f'<span>Predicates: <code class="mono">{sym_p["predicates_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{sym_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{wit_html}{core_html}{rsn_html}{notes_html}</div>"
        )
    if nat_p:
        frames_html = (
            '<pre class="code-block"><code>'
            + "\n".join(_hr_attr('_esc', _esc)(fr) for fr in nat_p["crash_frames"])
            + "</code></pre>"
            if nat_p["crash_frames"]
            else ""
        )
        wit_nat = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<code class="mono">{_hr_attr('_esc', _esc)(nat_p["witness_input"])}</code></div>'
            if nat_p["witness_input"]
            else ""
        )
        err_nat = f'<p class="muted-note">{_hr_attr('_esc', _esc)(nat_p["error"])}</p>' if nat_p["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-native">'
            f'<div class="proof-card-head"><strong>Native Sanitizer Crash Proof</strong>'
            f'<span class="pill-badge {"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f'{_hr_attr('_esc', _esc)(nat_p["sanitizer"] or nat_p["mode"] or "native")}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Error Type: <code class="mono">{_hr_attr('_esc', _esc)(nat_p["error_type"] or "—")}</code></span>'
            f'<span>Image: <code class="mono">{_hr_attr('_esc', _esc)(nat_p["image"] or "—")}</code></span>'
            f'<span>Elapsed: <code class="mono">{nat_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{wit_nat}{frames_html}{err_nat}</div>"
        )
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        spark_svg = _hr_attr('_render_redos_sparkline_svg', _render_redos_sparkline_svg)(tc)
        gr = tc.get("growth_ratio")
        gr_txt = f"{gr:.2f}x" if isinstance(gr, float) else "—"
        to_txt = str(tc.get("timed_out_at")) if tc.get("timed_out_at") is not None else "—"
        cat_badge = (
            '<span class="pill-badge pill-redos mono">catastrophic</span>'
            if tc.get("catastrophic")
            else '<span class="pill-badge pill-sanitizer-inconclusive mono">non-catastrophic</span>'
        )
        body_parts.append(
            f'<div class="proof-card proof-redos">'
            f'<div class="proof-card-head"><strong>ReDoS Backtracking Timing Curve</strong>{cat_badge}</div>'
            f'<div class="proof-kv">'
            f'<span>Growth Ratio: <code class="mono">{_hr_attr('_esc', _esc)(gr_txt)}</code></span>'
            f'<span>Timed Out At: <code class="mono">{_hr_attr('_esc', _esc)(to_txt)}</code></span>'
            f'<span>Elapsed: <code class="mono">{redos_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{spark_svg}</div>"
        )
    if fuzz_p:
        esc = _hr_attr("_esc", _esc)
        min_len_txt = str(fuzz_p["minimized_len"]) if fuzz_p.get("minimized_len") is not None else "—"
        crash_html = (
            f'<div class="proof-sub"><strong>Crash Input Preview:</strong> '
            f'<pre class="code-block"><code>{esc(fuzz_p["crash_input_preview"])}</code></pre></div>'
            if fuzz_p.get("crash_input_preview")
            else ""
        )
        fuzz_err_html = (
            f'<p class="muted-note">{esc(fuzz_p["error"])}</p>'
            if fuzz_p.get("error")
            else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-fuzz">'
            f'<div class="proof-card-head"><strong>Coverage-Guided Fuzz Proof</strong>'
            f'<span class="pill-badge {"pill-native" if fuzz_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f'{esc(fuzz_p.get("engine") or "fuzzer")}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Engine: <code class="mono">{esc(fuzz_p.get("engine") or "—")}</code></span>'
            f'<span>Sanitizer: <code class="mono">{esc(fuzz_p.get("sanitizer") or "—")}</code></span>'
            f'<span>Error Type: <code class="mono">{esc(fuzz_p.get("error_type") or "—")}</code></span>'
            f'<span>Minimized Len: <code class="mono">{esc(min_len_txt)}</code></span>'
            f'<span>Executions: <code class="mono">{fuzz_p.get("executions", 0)}</code></span>'
            f'<span>Coverage Edges: <code class="mono">{fuzz_p.get("coverage_edges", 0)}</code></span>'
            f'</div>'
            f"{crash_html}{fuzz_err_html}</div>"
        )
    if topo_p:
        esc = _hr_attr("_esc", _esc)
        iso_badge = (
            '<span class="pill-badge pill-sanitizer-sound mono">Network Isolated</span>'
            if topo_p.get("network_isolated")
            else '<span class="pill-badge pill-sanitizer-bypass mono">Not Isolated</span>'
        )
        services_txt = ", ".join(topo_p.get("services_started") or ()) or "—"
        ev_html = (
            f'<div class="proof-sub"><strong>Evidence:</strong> '
            f'<pre class="code-block"><code>{esc(topo_p["evidence"])}</code></pre></div>'
            if topo_p.get("evidence")
            else ""
        )
        obs_html = (
            '<ul class="ev-list">'
            + "".join(f"<li>{esc(o)}</li>" for o in topo_p.get("observations") or ())
            + "</ul>"
            if topo_p.get("observations")
            else ""
        )
        topo_err_html = (
            f'<p class="muted-note">{esc(topo_p["error"])}</p>'
            if topo_p.get("error")
            else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-topology">'
            f'<div class="proof-card-head"><strong>Microservice Topology Proof</strong>'
            f"{iso_badge}</div>"
            f'<div class="proof-kv">'
            f'<span>Scenario: <code class="mono">{esc(topo_p.get("scenario") or "—")}</code></span>'
            f'<span>Services Started: <code class="mono">{esc(services_txt)}</code></span>'
            f'<span>Network Isolated: <code class="mono">{"true" if topo_p.get("network_isolated") else "false"}</code></span>'
            f'</div>'
            f"{ev_html}{obs_html}{topo_err_html}</div>"
        )
    if sp_verdict and (sp.get("reasoning") or sp.get("surviving_payloads")):
        sp_lines: list[str] = []
        if sp.get("reasoning"):
            sp_lines.append(f"<p>{_hr_attr('_esc', _esc)(sp['reasoning'])}</p>")
        if sp.get("surviving_payloads"):
            pl_items = []
            for p_entry in sp["surviving_payloads"]:
                tech = f" ({_hr_attr('_esc', _esc)(p_entry['technique'])})" if p_entry.get("technique") else ""
                rsn = f" — {_hr_attr('_esc', _esc)(p_entry['reason'])}" if p_entry.get("reason") else ""
                pl_items.append(
                    f'<li><code class="mono">{_hr_attr('_esc', _esc)(p_entry["payload"])}</code>{tech}{rsn}</li>'
                )
            sp_lines.append(
                f'<p class="muted-note"><strong>{_hr_attr('_esc', _esc)(labels["lbl_surviving_payloads"])}:</strong></p>'
                f'<ul class="ev-list">{"".join(pl_items)}</ul>'
            )
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_sanitizer_evidence"])}</h4>'
            f'{"".join(sp_lines)}</div>'
        )
    if item["remediation"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_remediation"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(item['remediation'])}</p></div>"
        )
    if item["domain_metrics"] and is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{_hr_attr('_esc', _esc)(k)}</span>'
            f'<span class="metric-v mono">{_hr_attr('_esc', _esc)(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )
    if is_security and item["preconditions"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_preconditions"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(item['preconditions'])}</p></div>"
        )
    if item["critic_reasoning"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_hr_attr('_esc', _esc)(labels["lbl_critic"])}</h4>'
            f"<p>{_hr_attr('_esc', _esc)(item['critic_reasoning'])}</p></div>"
        )
    if item["snippet"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_hr_attr('_esc', _esc)(labels["lbl_snippet"])}</summary>'
            f'<pre class="code-block"><code>{_hr_attr('_esc', _esc)(item["snippet"])}</code></pre></details>'
        )
    if is_security and item["poc_text"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_hr_attr('_esc', _esc)(labels["lbl_poc"])}</summary>'
            f'<pre class="code-block"><code>{_hr_attr('_esc', _esc)(item["poc_text"])}</code></pre></details>'
        )
    if item["ai_explanation"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_hr_attr('_esc', _esc)(labels["lbl_ai_explain"])}</summary>'
            f'<pre class="code-block"><code>{_hr_attr('_esc', _esc)(item["ai_explanation"])}</code></pre></details>'
        )

    return (
        f'<article class="finding-card sev-border-{_hr_attr('_esc', _esc)(sev)}" id="finding-{item["index"]}" '
        f'data-idx="{item["index"]}" data-domain="{_hr_attr('_esc', _esc)(dom)}" data-severity="{_hr_attr('_esc', _esc)(sev)}" '
        f'data-priority="{_hr_attr('_esc', _esc)(item["priority"])}" '
        f'data-tier="{_hr_attr('_esc', _esc)(item["verification_tier"] or "unverified")}" '
        f'data-sources="{_hr_attr('_esc', _esc)(" ".join(item["verification_sources"]))}" '
        f'data-patch-status="{_hr_attr('_esc', _esc)(item["patch_status"])}" '
        f'data-has-nornelle="{"true" if item["has_nornelle_verifypack"] else "false"}" '
        f'data-has-browser-proof="{"true" if item["has_browser_proof"] else "false"}" '
        f'data-sanitizer-verdict="{_hr_attr('_esc', _esc)(sp_verdict)}" '
        f'data-owasp="{_hr_attr('_esc', _esc)(item["owasp_id"])}" data-cwe="{_hr_attr('_esc', _esc)(item["cwe_id"])}">'
        f'<details class="finding-details" open>'
        f'<summary class="finding-head">'
        f'<div class="finding-title-row">'
        f'<span class="finding-title">{_hr_attr('_esc', _esc)(item["title"])}</span>'
        f'<span class="finding-loc mono">{_hr_attr('_esc', _esc)(item["location"])}</span>'
        f"</div>"
        f'<div class="meta-line">{ " · ".join(meta_tokens) }</div>'
        f"</summary>"
        f'<div class="finding-body">{"".join(body_parts)}</div>'
        f"</details></article>"
    )
