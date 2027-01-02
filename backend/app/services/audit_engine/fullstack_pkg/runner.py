"""Public entrypoints for fullstack gap analysis and slice seed generation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .constants import _PRIORITY_RANK
from .extractors import _extract_api_calls, _extract_client_guards, _extract_dom_sinks
from .matcher import (
    _build_authz_gaps,
    _build_client_sinks,
    _build_stored_dom_xss,
    _parse_route_matrix,
)
from .source_scanner import (
    _build_scope_index,
    _collect_frontend_files,
    _dedupe,
    _empty_report,
    _prepare_vue_sections,
    _strip_js_comments,
)
from .url_and_flow import _collect_var_dataflow


def analyze_fullstack_gaps(
    repo_root: Path,
    route_matrix: Any = None,
    *,
    max_files: int = 3000,
) -> dict[str, Any]:
    """Scan frontend sources under ``repo_root`` and cross-reference ``route_matrix``."""
    root = Path(repo_root)
    files = _collect_frontend_files(root, max_files)
    if not files:
        return _empty_report()

    api_calls: list[dict[str, Any]] = []
    client_guards: list[dict[str, Any]] = []
    dom_sinks: list[dict[str, Any]] = []
    var_aliases_by_file: dict[str, dict[str, set[str]]] = {}

    for rel_path, full_path in files:
        try:
            raw_text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_vue = rel_path.lower().endswith(".vue")
        if is_vue:
            template_text, script_text, combined_text = _prepare_vue_sections(raw_text)
        else:
            script_text = _strip_js_comments(raw_text)
            template_text = ""
            combined_text = script_text

        scopes, default_comp = _build_scope_index(rel_path, script_text, is_vue)
        var_aliases, _setters, sanitized_vars = _collect_var_dataflow(script_text)
        var_aliases_by_file[rel_path] = var_aliases

        api_calls.extend(_extract_api_calls(rel_path, script_text, scopes, default_comp))
        client_guards.extend(
            _extract_client_guards(
                rel_path, template_text, script_text, combined_text, scopes, default_comp, is_vue
            )
        )
        dom_sinks.extend(
            _extract_dom_sinks(
                rel_path,
                root,
                template_text,
                script_text,
                scopes,
                default_comp,
                sanitized_vars,
                is_vue,
            )
        )

    api_calls.sort(key=lambda c: (c["file_path"], c["line_start"], c["method"], c["path"]))
    client_guards.sort(key=lambda g: (g["file_path"], g["line_start"], g["guard_type"], g["label"]))
    dom_sinks.sort(key=lambda s: (s["file_path"], s["line_start"], s["sink_type"]))

    backend_routes = _parse_route_matrix(route_matrix)
    authz_gaps = _build_authz_gaps(api_calls, client_guards, backend_routes)
    xss_candidates = _build_stored_dom_xss(
        api_calls, dom_sinks, backend_routes, var_aliases_by_file
    )
    client_sinks = _build_client_sinks(dom_sinks)

    return {
        "api_calls": api_calls,
        "client_guards": client_guards,
        "dom_sinks": dom_sinks,
        "frontend_only_authz_gaps": authz_gaps,
        "stored_dom_xss_candidates": xss_candidates,
        "client_sinks": client_sinks,
        "summary": {
            "files_scanned": len(files),
            "api_calls": len(api_calls),
            "client_guards": len(client_guards),
            "dom_sinks": len(dom_sinks),
            "frontend_only_authz_gaps": len(authz_gaps),
            "stored_dom_xss_candidates": len(xss_candidates),
            "client_sinks": len(client_sinks),
            "postmessage_origin_missing": sum(
                1 for s in client_sinks if s["kind"] == "postmessage_origin_missing"
            ),
            "prototype_pollution_sink": sum(
                1 for s in client_sinks if s["kind"] == "prototype_pollution_sink"
            ),
        },
    }


def build_fullstack_slice_seeds(report: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Convert a fullstack analyzer report into deterministic ``AuditSlice``-shaped seeds."""
    if not isinstance(report, Mapping):
        return []

    seeds: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...], tuple[str, ...]]] = set()

    def _emit(
        *,
        kind: str,
        slice_type: str,
        title: str,
        priority: str,
        target_files: Sequence[str],
        entry_points: Sequence[str],
        cwe_id: str,
        reason: str,
    ) -> None:
        files = _dedupe([f for f in target_files if f])
        entries = _dedupe([e for e in entry_points if e])
        if not files:
            return
        dedupe_key = (kind, tuple(sorted(files)), tuple(entries))
        if dedupe_key in seen:
            return
        seen.add(dedupe_key)
        seeds.append(
            {
                "slice_id": "",
                "slice_type": slice_type,
                "title": title[:140],
                "priority": priority,
                "target_files": files,
                "entry_points": entries,
                "signal_ids": [],
                "kind": kind,
                "cwe_id": cwe_id,
                "reason": reason[:280],
            }
        )

    for gap in report.get("frontend_only_authz_gaps") or ():
        if not isinstance(gap, Mapping):
            continue
        method = str(gap.get("method") or "ANY")
        backend_path = str(gap.get("backend_path") or gap.get("frontend_path") or "")
        priority = "P0" if gap.get("severity") == "high" else "P1"
        _emit(
            kind="frontend_only_authz_gap",
            slice_type="entrypoint_module",
            title=f"Frontend-only authz gap: {method} {backend_path}",
            priority=priority,
            target_files=[str(gap.get("backend_file") or ""), str(gap.get("frontend_file") or "")],
            entry_points=[f"{method} {backend_path}"],
            cwe_id=str(gap.get("cwe_id") or "CWE-862"),
            reason=str(gap.get("reason") or ""),
        )

    for xss in report.get("stored_dom_xss_candidates") or ():
        if not isinstance(xss, Mapping):
            continue
        method = str(xss.get("method") or "GET")
        backend_path = str(xss.get("backend_path") or xss.get("frontend_path") or "")
        sink_type = str(xss.get("sink_type") or "dom_sink")
        priority = "P0" if xss.get("severity") == "high" else "P1"
        _emit(
            kind="stored_dom_xss_candidate",
            slice_type="call_chain",
            title=f"Stored DOM XSS via {sink_type}: {backend_path}",
            priority=priority,
            target_files=[str(xss.get("frontend_file") or ""), str(xss.get("backend_file") or "")],
            entry_points=[f"{method} {backend_path}"],
            cwe_id=str(xss.get("cwe_id") or "CWE-79"),
            reason=str(xss.get("reason") or ""),
        )

    for sink in report.get("client_sinks") or ():
        if not isinstance(sink, Mapping):
            continue
        kind = str(sink.get("kind") or "client_sink")
        file_path = str(sink.get("file_path") or "")
        line_start = int(sink.get("line_start") or 1)
        _emit(
            kind=kind,
            slice_type="sink_family",
            title=f"Client sink ({kind}): {file_path}:{line_start}",
            priority="P1",
            target_files=[file_path],
            entry_points=[f"{file_path}:{line_start}"],
            cwe_id=str(sink.get("cwe_id") or ""),
            reason=str(sink.get("reason") or ""),
        )

    seeds.sort(
        key=lambda s: (
            _PRIORITY_RANK.get(s["priority"], 9),
            s["kind"],
            tuple(s["target_files"]),
            tuple(s["entry_points"]),
        )
    )
    for idx, seed in enumerate(seeds, 1):
        seed["slice_id"] = f"fullstack-{idx:03d}"
    return seeds
