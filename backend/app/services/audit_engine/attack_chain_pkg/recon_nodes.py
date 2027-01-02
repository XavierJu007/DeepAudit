"""Phase 0 reconnaissance context node synthesis (reachable CVEs and authz/IDOR anomalies)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from . import _ac_attr
from .assets import _normalize_route_prefix, extract_shared_assets
from .models import _norm_path, _norm_severity, _PreparedFinding, _safe_int
from .primitives import _classify_cve_primitive

_RECON_ANOMALY_KINDS = frozenset({"sibling_missing_authz", "horizontal_idor_candidate"})


def _parse_evidence_ref(raw_ref: Any) -> tuple[str | None, int | None]:
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    text = str(raw_ref or "").strip()
    if not text:
        return None, None
    if ":" in text:
        maybe_path, maybe_line = text.rsplit(":", 1)
        if maybe_line.isascii() and maybe_line.isdigit():
            return norm_path_fn(maybe_path), int(maybe_line)
    return norm_path_fn(text), None


def _build_effective_route_matrix(
    route_matrix: list[dict[str, Any]] | None,
    recon_model: Mapping[str, Any] | None,
) -> list[dict[str, Any]] | None:
    if recon_model is None:
        return route_matrix
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    merged: list[dict[str, Any]] = [dict(r) for r in (route_matrix or ()) if isinstance(r, Mapping)]
    seen: set[tuple[str, int, str]] = {
        (
            norm_path_fn(r.get("file_path")) or "",
            _safe_int(r.get("line"), 0) or 0,
            str(r.get("path") or ""),
        )
        for r in merged
    }

    def _add_route(fp: Any, line: Any, path: Any, symbol: Any = "") -> None:
        norm_fp = norm_path_fn(fp)
        clean_path = str(path or "").strip()
        if not norm_fp or not clean_path.startswith("/"):
            return
        ln = _safe_int(line, 0) or 0
        key = (norm_fp, ln, clean_path)
        if key in seen:
            return
        seen.add(key)
        merged.append(
            {
                "file_path": norm_fp,
                "line": ln,
                "path": clean_path,
                "symbol": str(symbol or clean_path),
            }
        )

    for ep in recon_model.get("entrypoints") or ():
        if not isinstance(ep, Mapping) or ep.get("kind") != "route":
            continue
        sym = str(ep.get("symbol") or "")
        path = sym.split(" ", 1)[1] if " " in sym else sym
        _add_route(ep.get("file_path"), ep.get("line"), path, sym)

    for bucket in ("route_anomalies", "business_logic_anomalies"):
        for item in recon_model.get(bucket) or ():
            if not isinstance(item, Mapping):
                continue
            _add_route(item.get("file_path"), item.get("line"), item.get("path"))

    return merged or None


def _prepare_recon_nodes(
    recon_model: Mapping[str, Any],
    effective_route_matrix: list[dict[str, Any]] | None,
) -> list[_PreparedFinding]:
    """Build read-only context nodes from reachable high/critical CVEs and authz/IDOR anomalies."""
    norm_severity_fn: Callable[[Any], str] = _ac_attr("_norm_severity", _norm_severity)
    classify_cve_fn: Callable[[Mapping[str, Any]], str | None] = _ac_attr(
        "_classify_cve_primitive", _classify_cve_primitive
    )
    parse_ref_fn: Callable[[Any], tuple[str | None, int | None]] = _ac_attr(
        "_parse_evidence_ref", _parse_evidence_ref
    )
    extract_assets_fn: Any = _ac_attr("extract_shared_assets", extract_shared_assets)
    recon_anomaly_kinds: frozenset[str] = _ac_attr("_RECON_ANOMALY_KINDS", _RECON_ANOMALY_KINDS)
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    norm_route_fn: Callable[[str | None], str | None] = _ac_attr(
        "_normalize_route_prefix", _normalize_route_prefix
    )

    nodes: list[_PreparedFinding] = []
    seen_ids: set[str] = set()

    # 1. Reachable high/critical CVEs with concrete file:line evidence.
    for idx, raw_cve in enumerate(recon_model.get("dependency_cves") or (), 1):
        if not isinstance(raw_cve, Mapping):
            continue
        if str(raw_cve.get("reachability") or "").strip().lower() != "reachable":
            continue
        sev = norm_severity_fn(raw_cve.get("severity"))
        if sev not in {"high", "critical"}:
            continue
        primitive = classify_cve_fn(raw_cve)
        if primitive is None:
            continue

        parsed_refs: list[tuple[str, int | None]] = []
        for raw_ref in raw_cve.get("reachability_evidence") or ():
            fp, ln = parse_ref_fn(raw_ref)
            if fp:
                parsed_refs.append((fp, ln))
        if not parsed_refs:
            continue

        primary_fp, primary_ln = parsed_refs[0]
        ev_refs = tuple(
            dict.fromkeys(f"{fp}:{ln}" if ln is not None else fp for fp, ln in parsed_refs)
        )
        ev_files = frozenset(fp for fp, _ in parsed_refs)
        cve_id = str(raw_cve.get("id") or f"cve-{idx}").strip()
        pkg = str(raw_cve.get("package") or "dependency").strip()
        fid = f"sca:{cve_id}"
        if fid in seen_ids:
            fid = f"sca:{cve_id}:{idx}"
        seen_ids.add(fid)

        summary = str(raw_cve.get("summary") or "")
        reason = str(raw_cve.get("reachability_reason") or "")
        synthetic = {
            "title": f"Reachable {cve_id} in {pkg}",
            "summary": f"{summary}\n{reason}".strip(),
            "file_path": primary_fp,
            "line_start": primary_ln,
            "evidence_chain": [
                {"file_path": fp, "line_start": ln} for fp, ln in parsed_refs if ln is not None
            ],
        }
        assets: set[str] = extract_assets_fn(synthetic, route_matrix=effective_route_matrix)
        nodes.append(
            _PreparedFinding(
                finding_id=fid,
                title=f"Reachable {cve_id} ({pkg})",
                primitive=primitive,
                severity=sev,
                file_path=primary_fp,
                line_start=primary_ln,
                line_end=primary_ln,
                hard_gate_passed=False,
                dynamically_confirmed=False,
                evidence_refs=ev_refs,
                assets=frozenset(assets),
                source_kind="recon_cve",
                recon_kind="reachable_cve",
                evidence_files=ev_files,
            )
        )

    # 2. Sibling missing-authz and horizontal IDOR anomalies.
    for idx, raw_anom in enumerate(recon_model.get("business_logic_anomalies") or (), 1):
        if not isinstance(raw_anom, Mapping):
            continue
        kind = str(raw_anom.get("kind") or "").strip().lower()
        if kind not in recon_anomaly_kinds:
            continue
        fp = norm_path_fn(raw_anom.get("file_path"))
        if not fp:
            continue
        ln = _safe_int(raw_anom.get("line"))
        aid = str(raw_anom.get("anomaly_id") or f"bla-{idx:03d}").strip()
        fid = f"recon:{aid}"
        if fid in seen_ids:
            fid = f"recon:{aid}:{idx}"
        seen_ids.add(fid)

        method = str(raw_anom.get("method") or "ANY").upper()
        route_path = str(raw_anom.get("path") or "").strip()
        evidence = str(raw_anom.get("evidence") or "")
        synthetic = {
            "title": f"{kind} on {method} {route_path}".strip(),
            "summary": f"{method} {route_path}\n{evidence}".strip(),
            "file_path": fp,
            "line_start": ln,
        }
        assets = extract_assets_fn(synthetic, route_matrix=effective_route_matrix)
        if prefix := norm_route_fn(route_path):
            assets.add(prefix)
        ev_refs = (f"{fp}:{ln}",) if ln is not None else (fp,)
        nodes.append(
            _PreparedFinding(
                finding_id=fid,
                title=f"{kind}: {method} {route_path}".strip(),
                primitive="auth_bypass",
                severity=norm_severity_fn(raw_anom.get("severity") or "medium"),
                file_path=fp,
                line_start=ln,
                line_end=ln,
                hard_gate_passed=False,
                dynamically_confirmed=False,
                evidence_refs=ev_refs,
                assets=frozenset(assets),
                source_kind="recon_anomaly",
                recon_kind=kind,
                evidence_files=frozenset({fp}),
            )
        )

    return nodes


__all__ = [
    "_RECON_ANOMALY_KINDS",
    "_build_effective_route_matrix",
    "_parse_evidence_ref",
    "_prepare_recon_nodes",
]
