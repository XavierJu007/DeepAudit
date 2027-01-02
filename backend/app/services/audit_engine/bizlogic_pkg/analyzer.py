"""Orchestration entrypoints for business logic anomaly analysis and slice seeding."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .constants import (
    _CHECKLIST_TEMPLATES,
    _HIGH_RISK_WORKFLOW_ACTIONS,
    _INLINE_AUTH_GUARD_RE,
    _OWNERSHIP_CHECK_RE,
    _PATH_PARAM_RE,
    _PRIORITY_RANK,
    _PRIVILEGED_PATH_RE,
    _PROTECTED_GUARD_STATUSES,
    _ROLE_MUTATION_VERBS,
    _ROLE_PERM_GUARD_RE,
    _SENSITIVE_READ_PATH_RE,
    _SEVERITY_RANK,
    _SLICE_PRIORITY_BY_SEVERITY,
    _STATE_CHANGING_METHODS,
    _STRONG_SCOPE_GUARD_RE,
    _WORKFLOW_ACTIONS,
    _WORKFLOW_STATE_CHECK_RE,
)
from .context_extractor import (
    _extract_handler_context,
    _extract_object_id_params,
    _is_public_route,
    _read_lines_safe,
    _safe_rel,
    _sanitize_text,
    _tokenize_identifier,
)
from .mass_assignment import _detect_mass_assignment
from .model_inspector import _make_model_lookup
from .numeric_tampering import _detect_numeric_tampering
from .race_and_state import _detect_race_condition_toctou, _detect_state_machine_skip


def _matched_workflow_action(method: str, path: str, handler: str) -> str | None:
    path_tokens: list[str] = []
    for seg in path.split("/"):
        if not seg or seg.startswith(("{", ":", "<", "[")):
            continue
        path_tokens.extend(_tokenize_identifier(seg))
    handler_tokens = _tokenize_identifier(handler)
    all_tokens = path_tokens + handler_tokens
    token_set = set(all_tokens)

    # Prefer non-'role' explicit transition verbs first.
    for tok in all_tokens:
        if tok in _WORKFLOW_ACTIONS and tok != "role":
            return tok
    if "role" in token_set or "roles" in token_set:
        if method in _STATE_CHANGING_METHODS or bool(token_set & _ROLE_MUTATION_VERBS):
            return "role"
    return None


def analyze_business_logic_anomalies(
    root: Path,
    routes: list[Any],
    code_index: Any = None,
    *,
    max_anomalies: int = 40,
) -> list[dict[str, Any]]:
    """Deterministically detect Business Logic / IDOR / Sibling Missing-Authz anomalies."""
    if not routes or max_anomalies <= 0:
        return []

    root_path = Path(root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    # Normalize in-scope routes and group by controller/router file.
    normalized_routes: list[dict[str, Any]] = []
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw in routes:
        if not isinstance(raw, dict):
            continue
        rel = _safe_rel(raw.get("file_path"), root_path)
        if not rel:
            continue
        item = {
            "method": str(raw.get("method") or "ANY").upper(),
            "path": _sanitize_text(raw.get("path") or "/", root_path)[:180],
            "file_path": rel,
            "line": max(1, int(raw.get("line") or 1)),
            "handler": str(raw.get("handler") or ""),
            "guard_status": str(raw.get("guard_status") or "unknown"),
            "guards": [str(g) for g in (raw.get("guards") or ()) if g],
        }
        normalized_routes.append(item)
        by_file[rel].append(item)

    anomalies: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()

    def _emit(
        *,
        kind: str,
        severity: str,
        route: dict[str, Any],
        peer_protected_ratio: float | None,
        evidence: str,
        cwe_id: str,
    ) -> None:
        key = (kind, route["file_path"], route["line"], route["method"], route["path"])
        if key in seen_keys:
            return
        seen_keys.add(key)
        anomalies.append(
            {
                "anomaly_id": "",
                "kind": kind,
                "severity": severity,
                "method": route["method"],
                "path": route["path"],
                "file_path": route["file_path"],
                "line": route["line"],
                "peer_protected_ratio": peer_protected_ratio,
                "evidence": _sanitize_text(evidence, root_path)[:280],
                "cwe_id": cwe_id,
            }
        )

    # Pre-extract handler context per route when source file is readable under root.
    route_contexts: dict[tuple[str, int, str, str], tuple[str, str] | None] = {}
    for route in normalized_routes:
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        lines = _read_lines_safe(root_path, root_resolved, route["file_path"], file_cache)
        if lines is None:
            route_contexts[rkey] = None
        else:
            route_contexts[rkey] = _extract_handler_context(
                lines, route["line"], route["handler"], route["file_path"], code_index
            )
    model_lookup = _make_model_lookup(root_path, root_resolved, file_cache)

    # 1. Sibling Missing Authz differential analysis (grouped by file_path).
    for rel_path, file_routes in by_file.items():
        total = len(file_routes)
        if total < 3:
            continue
        protected_count = sum(
            1 for r in file_routes if r["guard_status"] in _PROTECTED_GUARD_STATUSES
        )
        ratio = protected_count / total
        if ratio < 0.6:
            continue
        rounded_ratio = round(ratio, 3)

        for route in file_routes:
            if route["guard_status"] in _PROTECTED_GUARD_STATUSES or _is_public_route(route):
                continue
            rkey = (route["file_path"], route["line"], route["method"], route["path"])
            ctx = route_contexts.get(rkey)
            if ctx is not None:
                header_text, body_text = ctx
                if _INLINE_AUTH_GUARD_RE.search(f"{header_text}\n{body_text}"):
                    continue

            is_mutating = route["method"] in _STATE_CHANGING_METHODS
            is_sensitive_read = bool(
                _SENSITIVE_READ_PATH_RE.search(route["path"])
                or _PATH_PARAM_RE.search(route["path"])
            )
            if not is_mutating and not is_sensitive_read:
                continue

            severity = (
                "high" if is_mutating or _PRIVILEGED_PATH_RE.search(route["path"]) else "medium"
            )
            _emit(
                kind="sibling_missing_authz",
                severity=severity,
                route=route,
                peer_protected_ratio=rounded_ratio,
                evidence=(
                    f"{protected_count}/{total} sibling routes in {rel_path} enforce auth/authz "
                    f"({ratio:.0%}), but {route['method']} {route['path']} has "
                    f"guard_status={route['guard_status']} without detected authorization."
                ),
                cwe_id="CWE-862",
            )

    # 2. Horizontal IDOR candidate & 3. Workflow guard missing & 4-7 deep business logic.
    for route in normalized_routes:
        rkey = (route["file_path"], route["line"], route["method"], route["path"])
        ctx = route_contexts.get(rkey)
        same_file_lines = file_cache.get(route["file_path"])

        # Detector 4: mass_assignment_candidate (still inspects /register & /signup).
        if ctx is not None:
            header_text, body_text = ctx
            mass_hit = _detect_mass_assignment(
                route, header_text, body_text, same_file_lines, model_lookup
            )
            if mass_hit is not None:
                sev, ev = mass_hit
                _emit(
                    kind="mass_assignment_candidate",
                    severity=sev,
                    route=route,
                    peer_protected_ratio=None,
                    evidence=ev,
                    cwe_id="CWE-915",
                )

        if _is_public_route(route):
            continue
        guard_blob = " ".join(route["guards"])

        # Detector 2: horizontal_idor_candidate (requires readable handler source to avoid noise).
        if ctx is not None:
            header_text, body_text = ctx
            id_params = _extract_object_id_params(route["path"], header_text, body_text)
            if id_params:
                has_strong_scope = bool(
                    _STRONG_SCOPE_GUARD_RE.search(guard_blob)
                    or _STRONG_SCOPE_GUARD_RE.search(header_text)
                )
                has_body_owner_check = bool(_OWNERSHIP_CHECK_RE.search(body_text))
                if not has_strong_scope and not has_body_owner_check:
                    is_high = (
                        route["method"] in _STATE_CHANGING_METHODS
                        or route["guard_status"] not in _PROTECTED_GUARD_STATUSES
                    )
                    params_label = ", ".join(id_params[:3])
                    _emit(
                        kind="horizontal_idor_candidate",
                        severity="high" if is_high else "medium",
                        route=route,
                        peer_protected_ratio=None,
                        evidence=(
                            f"Route {route['method']} {route['path']} accepts object-ID parameter(s) "
                            f"[{params_label}], but handler body at {route['file_path']}:{route['line']} "
                            "lacks detected ownership/tenant scoping checks."
                        ),
                        cwe_id="CWE-639",
                    )

        # Detector 3: workflow_guard_missing.
        action = _matched_workflow_action(route["method"], route["path"], route["handler"])
        if action:
            has_explicit_role = route["guard_status"] == "explicit_authz" or bool(
                _ROLE_PERM_GUARD_RE.search(guard_blob)
            )
            has_state_check = False
            if ctx is not None:
                header_text, body_text = ctx
                combined = f"{header_text}\n{body_text}"
                if _ROLE_PERM_GUARD_RE.search(combined):
                    has_explicit_role = True
                if _WORKFLOW_STATE_CHECK_RE.search(body_text):
                    has_state_check = True

            is_authenticated = route["guard_status"] in _PROTECTED_GUARD_STATUSES
            # Explicit role/perm guard OR (authenticated + workflow state-check guard) suppresses.
            is_guarded = has_explicit_role or (is_authenticated and has_state_check)
            if not is_guarded:
                is_high = action in _HIGH_RISK_WORKFLOW_ACTIONS or not is_authenticated
                _emit(
                    kind="workflow_guard_missing",
                    severity="high" if is_high else "medium",
                    route=route,
                    peer_protected_ratio=None,
                    evidence=(
                        f"Sensitive workflow action '{action}' on {route['method']} {route['path']} "
                        f"({route['file_path']}:{route['line']}, guard_status={route['guard_status']}) "
                        "lacks explicit role/permission or workflow state-check guard."
                    ),
                    cwe_id="CWE-841",
                )

        # Detectors 5-7 require readable handler source.
        if ctx is not None:
            header_text, body_text = ctx
            for kind, cwe_id, result in (
                (
                    "race_condition_toctou",
                    "CWE-362",
                    _detect_race_condition_toctou(
                        route, header_text, body_text, same_file_lines, model_lookup
                    ),
                ),
                (
                    "state_machine_skip",
                    "CWE-841",
                    _detect_state_machine_skip(route, header_text, body_text),
                ),
                (
                    "numeric_tampering",
                    "CWE-840",
                    _detect_numeric_tampering(
                        route, header_text, body_text, same_file_lines, model_lookup
                    ),
                ),
            ):
                if result is not None:
                    sev, ev = result
                    _emit(
                        kind=kind,
                        severity=sev,
                        route=route,
                        peer_protected_ratio=None,
                        evidence=ev,
                        cwe_id=cwe_id,
                    )

    anomalies.sort(
        key=lambda item: (
            -_SEVERITY_RANK.get(item["severity"], 0),
            item["kind"],
            item["file_path"],
            item["line"],
            item["method"],
            item["path"],
        )
    )
    bounded = anomalies[:max_anomalies]
    for idx, item in enumerate(bounded, 1):
        item["anomaly_id"] = f"bla-{idx:03d}"
    return bounded


def build_business_logic_slice_seeds(report: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Emit deterministic ``business_logic`` slice seeds from an analyzer/recon report dict."""
    if not isinstance(report, Mapping):
        return []
    raw_anomalies = (
        report.get("business_logic_anomalies")
        if "business_logic_anomalies" in report
        else report.get("anomalies")
    )
    if not isinstance(raw_anomalies, (list, tuple)):
        return []

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in raw_anomalies:
        if not isinstance(item, dict):
            continue
        file_path = str(item.get("file_path") or "").replace("\\", "/").strip()
        if not file_path:
            continue
        grouped[file_path].append(item)

    seeds: list[dict[str, Any]] = []
    for file_path in sorted(grouped):
        items = grouped[file_path]
        kinds = sorted({str(it.get("kind") or "unknown") for it in items})
        best_priority = min(
            (
                _SLICE_PRIORITY_BY_SEVERITY.get(str(it.get("severity") or "").lower(), "P2")
                for it in items
            ),
            key=lambda p: _PRIORITY_RANK.get(p, 9),
        )
        entry_points = sorted(
            {
                f"{str(it.get('method') or 'ANY').upper()} {str(it.get('path') or '/')}"
                for it in items
            }
        )
        checklist_items: list[str] = []
        seen_checks: set[str] = set()
        for it in sorted(
            items,
            key=lambda x: (
                str(x.get("kind") or ""),
                str(x.get("method") or "ANY").upper(),
                str(x.get("path") or "/"),
                int(x.get("line") or 0),
            ),
        ):
            kind = str(it.get("kind") or "")
            route_label = f"{str(it.get('method') or 'ANY').upper()} {str(it.get('path') or '/')}"
            template = _CHECKLIST_TEMPLATES.get(
                kind,
                "Review business logic invariants and authorization controls on {route}.",
            )
            text = template.format(route=route_label)
            if text not in seen_checks:
                seen_checks.add(text)
                checklist_items.append(text)
        seeds.append(
            {
                "slice_type": "business_logic",
                "title": f"Business logic review: {file_path} ({', '.join(kinds)})",
                "priority": best_priority,
                "target_files": [file_path],
                "entry_points": entry_points,
                "checklist": checklist_items,
            }
        )

    seeds.sort(key=lambda s: (_PRIORITY_RANK.get(s["priority"], 9), s["target_files"][0]))
    return seeds
