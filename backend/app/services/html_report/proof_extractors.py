"""Proof-artifact extractors and finding normalizer for the offline HTML report."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from app.services.finding_localization_service import apply_translation_overlay
from app.utils.redaction import _CREDENTIAL_KEY, _REDACTED

from . import _hr_attr
from .styles_and_scripts import (
    CWE_TOP_25_2024,
    _extract_dual_proof_outcome,
    _parse_json_list,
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

__all__ = [
    "_extract_browser_live_proof",
    "_extract_external_verification",
    "_extract_fuzz_proof",
    "_extract_native_proof",
    "_extract_oast_proof",
    "_extract_optional_count",
    "_extract_proof_mapping",
    "_extract_regression_summary",
    "_extract_sanitizer_proof",
    "_extract_symbolic_proof",
    "_extract_topology_proof",
    "_normalize_finding_record",
    "_parse_chain_steps",
    "_redact_evidence_value",
]


def _finite_nonneg_float(value: Any) -> float:
    if isinstance(value, int | float) and not isinstance(value, bool):
        num = float(value)
        if math.isfinite(num):
            return max(0.0, num)
    return 0.0


def _finite_opt_float(value: Any) -> float | None:
    if isinstance(value, int | float) and not isinstance(value, bool):
        num = float(value)
        if math.isfinite(num):
            return num
    return None


def _extract_optional_count(source: Mapping[str, Any] | None, keys: Sequence[str]) -> int | None:
    if not isinstance(source, Mapping):
        return None
    for key in keys:
        val = source.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            return len(val)
    return None


def _parse_chain_steps(raw_chain: Any) -> list[dict[str, Any]]:
    redact = _hr_attr("safe_redact", safe_redact)
    steps: list[dict[str, Any]] = []
    for step in _hr_attr("_parse_json_list", _parse_json_list)(raw_chain):
        if isinstance(step, Mapping):
            raw_dispatch = step.get("dispatch_kind") or ""
            if not raw_dispatch:
                edge_k = str(step.get("edge_kind") or "").strip()
                if edge_k in {
                    "virtual_dispatch",
                    "di_injection",
                    "closure",
                    "ambiguous_candidate",
                }:
                    raw_dispatch = edge_k
            raw_step_num = step.get("step")
            raw_line = step.get("line_start")
            if raw_line is None:
                raw_line = step.get("line")
            steps.append(
                {
                    "step": redact(raw_step_num) if isinstance(raw_step_num, str) else raw_step_num,
                    "role": redact(step.get("role") or ""),
                    "file_path": redact(step.get("file_path") or step.get("file") or ""),
                    "line_start": redact(raw_line) if isinstance(raw_line, str) else raw_line,
                    "symbol": redact(step.get("symbol") or step.get("name") or ""),
                    "access_path": redact(step.get("access_path") or ""),
                    "dispatch_kind": redact(raw_dispatch),
                    "code_snippet": redact(step.get("code_snippet") or step.get("snippet") or ""),
                    "explanation": redact(step.get("explanation") or ""),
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
    data = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, "oast_proof")
    if not data:
        return {}
    redact = _hr_attr("safe_redact", safe_redact)
    protos: list[str] = []
    raw_protos = data.get("protocols_observed")
    if isinstance(raw_protos, Sequence) and not isinstance(raw_protos, (str, bytes)):
        for p in raw_protos[:10]:
            clean = redact(p).strip().upper()
            if clean and clean not in protos:
                protos.append(clean)
    events: list[dict[str, str]] = []
    raw_events = data.get("events")
    if isinstance(raw_events, Sequence) and not isinstance(raw_events, (str, bytes)):
        for ev in raw_events[:20]:
            if isinstance(ev, Mapping):
                events.append(
                    {
                        "protocol": redact(ev.get("protocol") or ev.get("proto") or "").upper(),
                        "timestamp": redact(ev.get("timestamp") or ev.get("ts") or ""),
                        "peer": redact(
                            ev.get("peer") or ev.get("remote_addr") or ev.get("src") or ""
                        ),
                        "detail": redact(
                            ev.get("detail")
                            or ev.get("path")
                            or ev.get("query")
                            or ev.get("raw")
                            or ""
                        ),
                    }
                )
    raw_hits = data.get("hit_count")
    hit_count = (
        raw_hits
        if isinstance(raw_hits, int) and not isinstance(raw_hits, bool) and raw_hits >= 0
        else len(events)
    )
    return {
        "verified": bool(data.get("verified") is True),
        "tier": redact(data.get("tier") or ""),
        "vuln_kind": redact(data.get("vuln_kind") or ""),
        "token": redact(data.get("token") or ""),
        "protocols_observed": protos,
        "events": events,
        "hit_count": hit_count,
        "elapsed_ms": _finite_nonneg_float(data.get("elapsed_ms")),
        "network_isolated": bool(data.get("network_isolated", True)),
        "error": redact(data.get("error") or ""),
    }


def _extract_symbolic_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, "symbolic_proof")
    if not data:
        return {}
    redact = _hr_attr("safe_redact", safe_redact)
    status = redact(data.get("status") or "").strip().lower()
    if not status:
        return {}
    raw_core = data.get("unsat_core")
    unsat_core = (
        [redact(item) for item in raw_core[:16] if item is not None]
        if isinstance(raw_core, Sequence) and not isinstance(raw_core, (str, bytes))
        else []
    )
    raw_notes = data.get("notes")
    if isinstance(raw_notes, Sequence) and not isinstance(raw_notes, (str, bytes)):
        notes = [redact(n) for n in raw_notes[:8] if n is not None]
    elif isinstance(raw_notes, str) and raw_notes.strip():
        notes = [redact(raw_notes.strip())]
    else:
        notes = []
    raw_preds = data.get("predicates_count")
    preds_count = (
        raw_preds
        if isinstance(raw_preds, int) and not isinstance(raw_preds, bool) and raw_preds >= 0
        else 0
    )
    witness_raw = data.get("witness_input")
    return {
        "status": status,
        "solver": redact(data.get("solver") or ""),
        "witness_input": redact(witness_raw) if witness_raw is not None else "",
        "unsat_core": unsat_core,
        "sink_kind": redact(data.get("sink_kind") or ""),
        "predicates_count": preds_count,
        "elapsed_ms": _finite_nonneg_float(data.get("elapsed_ms")),
        "notes": notes,
        "reason": redact(data.get("reason") or ""),
    }


def _extract_native_proof(raw: Mapping[str, Any], key: str) -> dict[str, Any]:
    data = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, key)
    if not data:
        return {}
    redact = _hr_attr("safe_redact", safe_redact)
    raw_frames = data.get("crash_frames")
    frames = (
        [redact(f) for f in raw_frames[:20] if f is not None]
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
            "timings_ms": [_finite_opt_float(x) for x in (timings or ())][:16]
            if isinstance(timings, Sequence) and not isinstance(timings, (str, bytes))
            else [],
            "timed_out_at": (
                raw_tc["timed_out_at"]
                if isinstance(raw_tc.get("timed_out_at"), int)
                and not isinstance(raw_tc.get("timed_out_at"), bool)
                else None
            ),
            "growth_ratio": _finite_opt_float(raw_tc.get("growth_ratio")),
            "catastrophic": bool(raw_tc.get("catastrophic") is True),
        }
    witness_raw = data.get("witness_input")
    return {
        "verified": bool(data.get("verified") is True),
        "tier": redact(data.get("tier") or ""),
        "mode": redact(data.get("mode") or ""),
        "sanitizer": redact(data.get("sanitizer") or ""),
        "error_type": redact(data.get("error_type") or ""),
        "crash_frames": frames,
        "witness_input": redact(witness_raw) if witness_raw is not None else "",
        "timing_curve": timing_curve,
        "elapsed_ms": _finite_nonneg_float(data.get("elapsed_ms")),
        "image": redact(data.get("image") or ""),
        "error": redact(data.get("error") or ""),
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
    return {
        "verified": bool(data.get("verified") is True),
        "engine": redact(data.get("engine") or ""),
        "sanitizer": redact(data.get("sanitizer") or ""),
        "error_type": redact(data.get("error_type") or ""),
        "crash_input_preview": redact(data.get("crash_input_preview") or ""),
        "minimized_len": minimized_len,
        "executions": executions,
        "coverage_edges": coverage_edges,
        "elapsed_ms": _finite_nonneg_float(data.get("elapsed_ms")),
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
                or (isinstance(k, str) and k.lower() == "value" and sensitive_header)
                else _redact_evidence_value(v, redact)
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        if len(value) == 2 and isinstance(value[0], str) and _CREDENTIAL_KEY.search(value[0]):
            return [redact(value[0]), _REDACTED]
        return [_redact_evidence_value(item, redact) for item in value]
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, int | bool) or value is None:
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
        evidence_text = json.dumps(safe_ev, ensure_ascii=False, sort_keys=True, allow_nan=False)
    elif isinstance(raw_evidence, list | tuple) and raw_evidence:
        safe_ev = _redact_evidence_value(raw_evidence[:12], redact)
        evidence_text = json.dumps(safe_ev, ensure_ascii=False, sort_keys=True, allow_nan=False)
    elif raw_evidence not in (None, "", [], {}):
        evidence_text = redact(raw_evidence)
    return {
        "verified": bool(data.get("verified") is True),
        "scenario": redact(data.get("scenario") or ""),
        "services_started": services,
        "network_isolated": bool(data.get("network_isolated", True)),
        "evidence": evidence_text,
        "observations": observations,
        "elapsed_ms": _finite_nonneg_float(data.get("elapsed_ms")),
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
    redact = _hr_attr("safe_redact", safe_redact)
    source = redact(ext.get("source") or "").strip()
    verifypack_id = redact(ext.get("verifypack_id") or "").strip()
    summary = redact(ext.get("summary") or "").strip()
    verdict = redact(ext.get("verdict") or "").strip()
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
    redact = _hr_attr("safe_redact", safe_redact)
    ver_mode = redact(va_map.get("verification_mode") or "").strip().lower()
    active = ver_mode == "browser_live_proof" or blp_map.get("confirmed") is True
    if not active:
        v31_bp = _hr_attr("_extract_proof_mapping", _extract_proof_mapping)(raw, "browser_proof")
        if v31_bp and (v31_bp.get("verified") is True or v31_bp.get("canary_triggered") is True):
            return {
                "active": True,
                "mode": redact(v31_bp.get("mode") or "").strip(),
                "evidence_summary": redact(
                    v31_bp.get("evidence_summary") or va_map.get("evidence_summary") or ""
                ).strip(),
            }
        return {}
    mode = redact(blp_map.get("mode") or "").strip()
    evidence_summary = redact(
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
    redact = _hr_attr("safe_redact", safe_redact)
    verdict = redact(sp.get("verdict") or "").strip().lower()
    if not verdict:
        return {}
    reasoning = redact(sp.get("reasoning") or sp.get("reason") or "").strip()
    sink_kind = redact(sp.get("sink_kind") or "").strip()
    payloads: list[dict[str, str]] = []
    raw_payloads = sp.get("surviving_payloads")
    if isinstance(raw_payloads, Sequence) and not isinstance(raw_payloads, (str, bytes)):
        for entry in raw_payloads[:5]:
            if isinstance(entry, Mapping):
                payloads.append(
                    {
                        "payload": redact(entry.get("payload") or ""),
                        "technique": redact(entry.get("technique") or ""),
                        "reason": redact(entry.get("reason") or ""),
                    }
                )
            elif entry is not None:
                payloads.append({"payload": redact(entry), "technique": "", "reason": ""})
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
    redact = _hr_attr("safe_redact", safe_redact)
    issue_domain = _hr_attr("extract_issue_domain", extract_issue_domain)(raw)
    is_security = issue_domain == "security"
    severity = _hr_attr("norm_severity", norm_severity)(raw.get("severity"))
    cwe_id = _hr_attr("infer_cwe", infer_cwe)(raw) if is_security else None
    owasp_id, owasp_name = (
        _hr_attr("map_cwe_to_owasp", map_cwe_to_owasp)(cwe_id) if is_security else ("", "")
    )
    top25 = CWE_TOP_25_2024.get(cwe_id) if cwe_id else None

    file_path = redact(raw.get("file_path") or "")
    line_start = (
        raw.get("line_start") if raw.get("line_start") is not None else raw.get("line_number")
    )
    line_end = raw.get("line_end")
    loc = file_path
    if line_start is not None:
        ls_txt = redact(line_start)
        loc = f"{file_path}:{ls_txt}"
        if line_end is not None and line_end != line_start:
            loc = f"{loc}-{redact(line_end)}"

    title = redact(
        raw.get("title")
        or raw.get("message")
        or raw.get("vulnerability_type")
        or raw.get("issue_type")
        or f"Finding #{idx + 1}"
    )
    description = redact(raw.get("description") or raw.get("summary") or "")
    snippet = redact(raw.get("code_snippet") or "")
    fix_diff = redact(raw.get("fix_diff") or raw.get("fix_code") or "")
    remediation = redact(
        raw.get("remediation_guide") or raw.get("suggestion") or raw.get("fix_description") or ""
    )
    ai_explanation = redact(raw.get("ai_explanation") or "")
    preconditions_raw = raw.get("attack_preconditions")
    if isinstance(preconditions_raw, list):
        preconditions = redact("; ".join(str(p) for p in preconditions_raw if p))
    else:
        preconditions = redact(preconditions_raw or "")
    critic_reasoning = redact(raw.get("critic_reasoning") or "")
    critic_verdict = redact(raw.get("critic_verdict") or "")
    verification_tier = redact(raw.get("verification_tier") or "")
    patch_status = _hr_attr("extract_patch_status", extract_patch_status)(raw, pv_by_id=pv_by_id)
    dp_outcome = (
        _hr_attr("_extract_dual_proof_outcome", _extract_dual_proof_outcome)(raw, dp_by_id) or ""
    )
    status = redact(raw.get("status") or "")
    domain_metrics = {
        redact(k): redact(v)
        for k, v in _hr_attr("extract_domain_metrics", extract_domain_metrics)(raw).items()
    }
    copy_curl, copy_burp = (
        _hr_attr("extract_poc_commands", extract_poc_commands)(raw) if is_security else ("", "")
    )
    poc_raw = redact(raw.get("poc_code") or raw.get("poc_script") or "") if is_security else ""
    priority = _hr_attr("resolve_finding_priority", resolve_finding_priority)(raw)

    step_loc_raw = raw.get("step_locations")
    if step_loc_raw is None:
        va = raw.get("verification_artifact")
        if isinstance(va, Mapping):
            step_loc_raw = va.get("step_locations")
    if step_loc_raw is None:
        meta = raw.get("finding_metadata")
        if isinstance(meta, Mapping):
            step_loc_raw = meta.get("step_locations")
    parse_steps = _hr_attr("_parse_chain_steps", _parse_chain_steps)
    attack_path_steps = (
        parse_steps(step_loc_raw)
        or parse_steps(raw.get("evidence_chain"))
        or parse_steps(raw.get("dataflow_path"))
    )
    external_verification = _hr_attr(
        "_extract_external_verification", _extract_external_verification
    )(raw)
    browser_live_proof = _hr_attr("_extract_browser_live_proof", _extract_browser_live_proof)(raw)
    sanitizer_proof = _hr_attr("_extract_sanitizer_proof", _extract_sanitizer_proof)(raw)
    oast_proof = _hr_attr("_extract_oast_proof", _extract_oast_proof)(raw)
    symbolic_proof = _hr_attr("_extract_symbolic_proof", _extract_symbolic_proof)(raw)
    native_crash_proof = _hr_attr("_extract_native_proof", _extract_native_proof)(
        raw, "native_crash_proof"
    )
    redos_proof = _hr_attr("_extract_native_proof", _extract_native_proof)(raw, "redos_proof")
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

    return {
        "index": idx,
        "id": redact(raw.get("id") or raw.get("finding_id") or f"f-{idx + 1}"),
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
        "verification_sources": list(dict.fromkeys(verification_sources)),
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
