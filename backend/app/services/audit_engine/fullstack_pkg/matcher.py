"""Backend route matching and fullstack gap/sink synthesis."""

from __future__ import annotations

import posixpath
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from .constants import (
    _EXPLICIT_AUTHZ_GUARD_RE,
    _HIGH_RISK_PATH_RE,
    _PUBLIC_PATH_SEGMENTS,
    _SEVERITY_RANK,
    _STATE_CHANGING_METHODS,
    _UNGUARDED_STATUSES,
)
from .source_scanner import _dedupe
from .url_and_flow import (
    _candidate_match_keys,
    _expand_reachable_vars,
    _normalize_api_path,
    _resource_base_key,
)


def _parse_route_matrix(route_matrix: Any) -> list[dict[str, Any]]:
    if not route_matrix:
        return []
    if isinstance(route_matrix, Mapping):
        raw_routes = route_matrix.get("routes") or ()
    elif isinstance(route_matrix, Sequence) and not isinstance(route_matrix, (str, bytes)):
        raw_routes = route_matrix
    else:
        return []

    parsed: list[dict[str, Any]] = []
    for item in raw_routes:
        if not isinstance(item, Mapping):
            continue
        raw_path = str(item.get("path") or "").strip()
        if not raw_path:
            continue
        norm_path = _normalize_api_path(raw_path)
        raw_guards = item.get("guards")
        if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes)):
            guards = [str(g) for g in raw_guards if g]
        elif item.get("guard"):
            guards = [str(item["guard"])]
        else:
            guards = []
        status = (
            str(
                item.get("guard_status")
                or item.get("auth_status")
                or item.get("authz_status")
                or "unknown"
            )
            .strip()
            .lower()
        )
        file_path = str(item.get("file_path") or "").replace("\\", "/").strip()
        parsed.append(
            {
                "method": str(item.get("method") or "ANY").strip().upper(),
                "path": norm_path,
                "raw_path": raw_path,
                "match_keys": _candidate_match_keys(norm_path),
                "base_key": _resource_base_key(norm_path),
                "file_path": posixpath.normpath(file_path).lstrip("./")
                if file_path and not file_path.startswith("/")
                else file_path,
                "line": max(1, int(item.get("line") or item.get("line_start") or 1)),
                "handler": str(item.get("handler") or ""),
                "guard_status": status,
                "guards": guards,
                "has_explicit_guard_symbol": any(
                    _EXPLICIT_AUTHZ_GUARD_RE.search(g) for g in guards
                ),
                "returns_data": bool(
                    item.get("returns") or item.get("response_fields") or item.get("stores")
                ),
            }
        )
    return parsed


def _segments_match(call_segs: tuple[str, ...], route_segs: tuple[str, ...]) -> tuple[bool, int]:
    """Match frontend segments against backend template segments.

    Returns ``(matched, wildcard_count)`` where backend ``"{}"`` matches a single
    concrete or dynamic frontend segment (e.g. ``/comments/7`` vs ``/comments/{id}``).
    """
    if len(call_segs) != len(route_segs):
        return False, 0
    wildcards = 0
    for cseg, rseg in zip(call_segs, route_segs, strict=True):
        if cseg == rseg:
            continue
        if rseg == "{}":
            wildcards += 1
            continue
        return False, 0
    return True, wildcards


def _match_backend_routes(
    call: dict[str, Any], backend_routes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    call_keys = _candidate_match_keys(call["path"])
    if not call_keys:
        return []
    call_method = call["method"]
    exact_matches: list[tuple[int, int, dict[str, Any]]] = []
    for route in backend_routes:
        rmethod = route["method"]
        if rmethod not in {call_method, "ANY", "ALL", ""}:
            continue
        rkeys = route["match_keys"]
        best_wildcards: int | None = None
        exact_prefix = False
        for c_idx, ckey in enumerate(call_keys):
            for r_idx, rkey in enumerate(rkeys):
                ok, wildcards = _segments_match(ckey, rkey)
                if not ok:
                    continue
                if best_wildcards is None or wildcards < best_wildcards:
                    best_wildcards = wildcards
                    exact_prefix = c_idx == 0 and r_idx == 0
        if best_wildcards is None:
            continue
        score = 0
        if exact_prefix:
            score += 2
        if rmethod == call_method:
            score += 1
        exact_matches.append((-score, best_wildcards, route))
    exact_matches.sort(
        key=lambda item: (item[0], item[1], item[2]["file_path"], item[2]["line"], item[2]["path"])
    )
    return [item[2] for item in exact_matches]


def _is_public_path(path: str) -> bool:
    segs = [s.lower() for s in path.split("/") if s]
    return any(seg in _PUBLIC_PATH_SEGMENTS for seg in segs)


def _matching_guards_for_call(
    call: dict[str, Any],
    all_guards: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """Return ``(scope, guard)`` tuples protecting ``call``."""
    matched: list[tuple[str, dict[str, Any]]] = []
    call_file = call["file_path"]
    call_comp = call["enclosing_component"]
    call_enc = call["enclosing"]
    call_stem = PurePosixPath(call_file).stem
    call_path_low = call["path"].lower()

    for guard in all_guards:
        g_file = guard["file_path"]
        g_comp = guard["enclosing_component"]
        g_enc = guard["enclosing"]
        p_comps = set(guard["protected_components"])
        p_routes = [r.lower().rstrip("/") for r in guard["protected_routes"] if r and r != "/"]

        if p_comps and (call_comp in p_comps or call_stem in p_comps):
            matched.append(("route_component", guard))
            continue

        if g_file == call_file:
            # Avoid attributing route-scoped meta guards to unrelated sibling components.
            if guard["guard_type"] == "meta_roles" and p_comps and call_comp not in p_comps:
                continue
            if call_comp and g_comp and call_comp == g_comp:
                matched.append(("component", guard))
            elif call_enc and g_enc and call_enc == g_enc:
                matched.append(("component", guard))
            elif guard["guard_type"] in {
                "ProtectedRoute",
                "RequireAuth",
                "router.beforeEach",
                "meta_roles",
            }:
                matched.append(("file", guard))
            elif not g_comp:
                matched.append(("file", guard))
            continue

        if p_routes and any(call_path_low.startswith(r) or r in call_path_low for r in p_routes):
            matched.append(("route_component", guard))

    return matched


def _build_authz_gaps(
    api_calls: list[dict[str, Any]],
    client_guards: list[dict[str, Any]],
    backend_routes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int, str]] = set()

    for call in api_calls:
        if _is_public_path(call["path"]):
            continue
        guard_pairs = _matching_guards_for_call(call, client_guards)
        if not guard_pairs:
            continue
        matched_routes = _match_backend_routes(call, backend_routes)
        if not matched_routes:
            continue

        has_role_guard = any(g["authz_kind"] == "role_guard" for _, g in guard_pairs)
        scope_order = {"component": 0, "route_component": 1, "file": 2}
        best_scope = min(scope_order.get(s, 9) for s, _ in guard_pairs)
        scope_label = next(s for s, _ in guard_pairs if scope_order.get(s, 9) == best_scope)
        guard_labels = _dedupe([g["label"] for _, g in guard_pairs])[:5]

        for route in matched_routes:
            status = route["guard_status"]
            if status in {"explicit_authz", "router_inherited", "public_declared", "unknown"}:
                continue
            is_unguarded = status in _UNGUARDED_STATUSES
            is_auth_only_gap = (
                status == "authenticated_only"
                and has_role_guard
                and not route["has_explicit_guard_symbol"]
            )
            if not (is_unguarded or is_auth_only_gap):
                continue

            key = (
                call["file_path"],
                call["line_start"],
                route["file_path"],
                route["line"],
                route["method"],
            )
            if key in seen:
                continue
            seen.add(key)

            is_high = (
                is_unguarded
                or has_role_guard
                or call["method"] in _STATE_CHANGING_METHODS
                or bool(_HIGH_RISK_PATH_RE.search(route["path"]))
            )
            if (
                is_auth_only_gap
                and call["method"] == "GET"
                and not _HIGH_RISK_PATH_RE.search(route["path"])
            ):
                is_high = False

            gaps.append(
                {
                    "kind": "frontend_only_authz_gap",
                    "severity": "high" if is_high else "medium",
                    "cwe_id": "CWE-862",
                    "method": call["method"],
                    "frontend_path": call["path"],
                    "backend_path": route["raw_path"],
                    "frontend_file": call["file_path"],
                    "frontend_line": call["line_start"],
                    "backend_file": route["file_path"],
                    "backend_line": route["line"],
                    "backend_handler": route["handler"],
                    "backend_guard_status": status,
                    "frontend_guards": guard_labels,
                    "enclosing": call["enclosing"],
                    "guard_scope": scope_label,
                    "reason": (
                        f"Frontend enforces {', '.join(guard_labels)} ({scope_label}) before calling "
                        f"{call['method']} {call['path']}, but backend {route['file_path']}:{route['line']} "
                        f"reports guard_status={status}."
                    ),
                }
            )
            break

    gaps.sort(
        key=lambda g: (
            _SEVERITY_RANK.get(g["severity"], 9),
            g["backend_file"],
            g["backend_line"],
            g["frontend_file"],
            g["frontend_line"],
        )
    )
    return gaps


def _build_stored_dom_xss(
    api_calls: list[dict[str, Any]],
    dom_sinks: list[dict[str, Any]],
    backend_routes: list[dict[str, Any]],
    var_aliases_by_file: dict[str, dict[str, set[str]]],
) -> list[dict[str, Any]]:
    xss_sink_types = {
        "v-html",
        "dangerouslySetInnerHTML",
        "innerHTML",
        "outerHTML",
        "document.write",
    }
    store_base_keys = {
        r["base_key"]
        for r in backend_routes
        if r["method"] in {"POST", "PUT", "PATCH"} and r["base_key"]
    }

    calls_by_file: dict[str, list[dict[str, Any]]] = {}
    for call in api_calls:
        calls_by_file.setdefault(call["file_path"], []).append(call)

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    for sink in dom_sinks:
        if sink["sink_type"] not in xss_sink_types:
            continue
        if sink["is_sanitized"] or sink["is_static_literal"]:
            continue
        file_calls = calls_by_file.get(sink["file_path"], ())
        if not file_calls:
            continue
        sink_vars = set(sink["referenced_vars"])
        file_aliases = var_aliases_by_file.get(sink["file_path"], {})

        for call in file_calls:
            matched_routes = _match_backend_routes(call, backend_routes)
            if not matched_routes:
                continue
            route = matched_routes[0]
            has_store_sibling = route["base_key"] in store_base_keys
            is_data_route = (
                route["method"] in {"GET", "POST", "PUT", "PATCH", "ANY", "ALL"}
                or route["returns_data"]
            )
            if not is_data_route:
                continue

            derived_vars = _expand_reachable_vars(set(call["assigned_vars"]), file_aliases)
            shared_vars = sorted(sink_vars & derived_vars)
            same_component = bool(
                sink["enclosing_component"]
                and call["enclosing_component"]
                and sink["enclosing_component"] == call["enclosing_component"]
            )
            same_func = bool(
                sink["enclosing"] and call["enclosing"] and sink["enclosing"] == call["enclosing"]
            )
            if not shared_vars and not (same_component or same_func):
                continue

            key = (sink["file_path"], sink["line_start"], route["file_path"], route["line"])
            if key in seen:
                continue
            seen.add(key)

            severity = (
                "high"
                if (
                    shared_vars
                    or has_store_sibling
                    or sink["sink_type"] in {"v-html", "dangerouslySetInnerHTML", "innerHTML"}
                )
                else "medium"
            )
            link_desc = (
                f"shared var(s) {', '.join(shared_vars)}"
                if shared_vars
                else f"same component {sink['enclosing_component'] or sink['enclosing']}"
            )
            candidates.append(
                {
                    "kind": "stored_dom_xss_candidate",
                    "severity": severity,
                    "cwe_id": "CWE-79",
                    "sink_type": sink["sink_type"],
                    "frontend_file": sink["file_path"],
                    "frontend_line": sink["line_start"],
                    "backend_file": route["file_path"],
                    "backend_line": route["line"],
                    "method": call["method"],
                    "frontend_path": call["path"],
                    "backend_path": route["raw_path"],
                    "backend_handler": route["handler"],
                    "has_store_sibling": has_store_sibling,
                    "shared_vars": shared_vars,
                    "expression": sink["expression"],
                    "enclosing": sink["enclosing"],
                    "reason": (
                        f"Unsanitized {sink['sink_type']} sink ({sink['expression']}) consumes data from "
                        f"{call['method']} {call['path']} ({route['file_path']}:{route['line']}) via {link_desc}."
                    ),
                }
            )
            break

    candidates.sort(
        key=lambda c: (
            _SEVERITY_RANK.get(c["severity"], 9),
            c["frontend_file"],
            c["frontend_line"],
            c["backend_file"],
            c["backend_line"],
        )
    )
    return candidates


def _build_client_sinks(dom_sinks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    standalone: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for sink in dom_sinks:
        st = sink["sink_type"]
        if st not in {"postmessage_origin_missing", "prototype_pollution_sink"}:
            continue
        key = (st, sink["file_path"], sink["line_start"])
        if key in seen:
            continue
        seen.add(key)
        if st == "postmessage_origin_missing":
            cwe_id = "CWE-346"
            reason = (
                f"Message event listener at {sink['file_path']}:{sink['line_start']} "
                "does not verify event.origin before handling message data."
            )
        else:
            cwe_id = "CWE-1321"
            reason = (
                f"Prototype pollution sink ({sink['expression']}) at "
                f"{sink['file_path']}:{sink['line_start']} accesses __proto__ or constructor.prototype."
            )
        standalone.append(
            {
                "kind": st,
                "severity": "high",
                "cwe_id": cwe_id,
                "file_path": sink["file_path"],
                "line_start": sink["line_start"],
                "enclosing": sink["enclosing"],
                "sink_type": st,
                "snippet": sink["snippet"],
                "reason": reason,
            }
        )
    standalone.sort(key=lambda item: (item["kind"], item["file_path"], item["line_start"]))
    return standalone
