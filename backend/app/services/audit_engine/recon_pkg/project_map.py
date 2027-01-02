"""Phase 0 deterministic scan breakdown metrics and baseline project security map builders."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

from .common import (
    _ADMIN_HINT_RE,
    _CRED_FILE_RE,
    _DATA_FILE_RE,
    _FILE_HIT_RE,
    _IAC_STORAGE_RE,
    _MAX_DANGEROUS_OPS,
    _MAX_ENTRYPOINT_DIRS,
    _MAX_SIGNAL_RULES,
    _RBAC_HINT_RE,
    _SQL_HIT_RE,
    MAX_DEFENSES,
    _rm_attr,
)
from .sanitizers import _clean_text, _safe_rel, _safe_secret_preview, _severity_rank


def _build_scan_breakdown(
    *,
    files_indexed: int,
    all_entrypoints: list[dict[str, Any]],
    all_hits: list[dict[str, Any]],
    iac_findings: list[dict[str, Any]],
    secret_findings: list[dict[str, Any]],
    all_paths: list[dict[str, Any]],
    root: Path,
) -> dict[str, Any]:
    """Build deterministic Phase 0 scan breakdown metrics (host-path & secret safe)."""
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    clean_fn = _rm_attr("_clean_text", _clean_text)
    max_ep_dirs = _rm_attr("_MAX_ENTRYPOINT_DIRS", _MAX_ENTRYPOINT_DIRS)
    max_dangerous_ops = _rm_attr("_MAX_DANGEROUS_OPS", _MAX_DANGEROUS_OPS)
    max_signal_rules = _rm_attr("_MAX_SIGNAL_RULES", _MAX_SIGNAL_RULES)

    dir_counts: dict[str, int] = defaultdict(int)
    for ep in all_entrypoints:
        rel = safe_rel_fn(ep.get("file_path"), root)
        if not rel:
            continue
        parent = PurePosixPath(rel).parent.as_posix()
        dir_label = "." if parent in ("", ".") else parent
        dir_counts[dir_label] += 1

    entrypoint_dirs = [
        {"dir": d, "count": c}
        for d, c in sorted(dir_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:max_ep_dirs]
    ]

    op_counts: dict[tuple[str, str], int] = defaultdict(int)
    seen_op_locs: set[tuple[str, int, str]] = set()
    rule_hits: dict[str, int] = defaultdict(int)
    rule_files: dict[str, set[str]] = defaultdict(set)
    rule_labels: dict[str, str] = {}

    def _record_op(name: str, category: str, rel: str, line: int) -> None:
        clean_name = clean_fn(name, root, 120) or "dangerous_op"
        clean_cat = clean_fn(category, root, 80) or "code_pattern"
        if rel:
            loc_key = (rel, int(line or 0), clean_name)
            if loc_key in seen_op_locs:
                return
            seen_op_locs.add(loc_key)
        op_counts[(clean_name, clean_cat)] += 1

    for hit in all_hits:
        rel = safe_rel_fn(hit.get("file_path"), root)
        line = int(hit.get("line") or 0)
        rid = clean_fn(hit.get("pattern_id") or hit.get("cwe_id") or "offline_hit", root, 120)
        cat = clean_fn(hit.get("category") or hit.get("cwe_id") or "code_pattern", root, 80)
        _record_op(rid, cat, rel, line)
        rule_hits[rid] += 1
        if rel:
            rule_files[rid].add(rel)
        if rid not in rule_labels:
            rule_labels[rid] = clean_fn(hit.get("title") or rid, root, 120) or rid

    for item in iac_findings:
        rel = safe_rel_fn(item.get("file_path"), root)
        line = int(item.get("line") or 0)
        rid = clean_fn(item.get("rule_id") or item.get("title") or "iac_misconfig", root, 120)
        cat = clean_fn(item.get("category") or "iac", root, 80) or "iac"
        _record_op(rid, cat, rel, line)

    for item in secret_findings:
        rel = safe_rel_fn(item.get("file_path"), root)
        line = int(item.get("line") or 0)
        rid = clean_fn(item.get("rule_id") or item.get("title") or "secret", root, 120)
        _record_op(rid, "secrets", rel, line)

    for path in all_paths:
        sink_file = safe_rel_fn(path.get("sink_file"), root)
        sink_line = int(path.get("sink_line") or 0)
        rid = clean_fn(path.get("pattern_id") or path.get("cwe_id") or "builtin_sink", root, 120)
        cat = clean_fn(path.get("cwe_id") or "call_chain_sink", root, 80) or "call_chain_sink"
        loc_key = (sink_file, sink_line, rid)
        if sink_file and loc_key not in seen_op_locs:
            _record_op(rid, cat, sink_file, sink_line)
            rule_hits[rid] += 1
            rule_files[rid].add(sink_file)
            rule_labels.setdefault(rid, rid)

    dangerous_ops = [
        {"name": name, "category": cat, "count": count}
        for (name, cat), count in sorted(
            op_counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1])
        )[:max_dangerous_ops]
    ]

    signal_rules = [
        {
            "rule_id": rid,
            "label": rule_labels.get(rid) or rid,
            "files_count": len(rule_files[rid]),
            "hits": hits,
            "triaged": 0,
        }
        for rid, hits in sorted(rule_hits.items(), key=lambda kv: (-kv[1], kv[0]))[
            :max_signal_rules
        ]
    ]

    return {
        "files_scanned": int(files_indexed),
        "entrypoints_total": len(all_entrypoints),
        "entrypoint_dir_count": len(dir_counts),
        "entrypoint_dirs": entrypoint_dirs,
        "dangerous_ops_total": sum(op_counts.values()),
        "dangerous_op_categories": len({cat for _, cat in op_counts}),
        "dangerous_ops": dangerous_ops,
        "signal_rules": signal_rules,
    }


def _build_baseline_project_map(
    *,
    in_scope_files: list[str],
    languages: list[str],
    frameworks: list[str],
    files_indexed: int,
    in_scope_routes: list[dict[str, Any]],
    all_entrypoints: list[dict[str, Any]],
    all_anomalies: list[dict[str, Any]],
    all_defenses: list[dict[str, Any]],
    all_hits: list[dict[str, Any]],
    iac_findings: list[dict[str, Any]],
    secret_findings: list[dict[str, Any]],
    root: Path,
) -> dict[str, Any]:
    """Build deterministic Phase 0 baseline project security map (zero LLM, zero raw secrets)."""
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    clean_fn = _rm_attr("_clean_text", _clean_text)
    preview_fn = _rm_attr("_safe_secret_preview", _safe_secret_preview)
    sev_rank_fn = _rm_attr("_severity_rank", _severity_rank)
    admin_re = _rm_attr("_ADMIN_HINT_RE", _ADMIN_HINT_RE)
    rbac_re = _rm_attr("_RBAC_HINT_RE", _RBAC_HINT_RE)
    data_file_re = _rm_attr("_DATA_FILE_RE", _DATA_FILE_RE)
    cred_file_re = _rm_attr("_CRED_FILE_RE", _CRED_FILE_RE)
    sql_hit_re = _rm_attr("_SQL_HIT_RE", _SQL_HIT_RE)
    file_hit_re = _rm_attr("_FILE_HIT_RE", _FILE_HIT_RE)
    iac_storage_re = _rm_attr("_IAC_STORAGE_RE", _IAC_STORAGE_RE)
    max_defenses = _rm_attr("MAX_DEFENSES", MAX_DEFENSES)

    top_dirs = {
        PurePosixPath(rel).parts[0] for rel in in_scope_files if len(PurePosixPath(rel).parts) > 1
    }
    single_root_dir = next(iter(top_dirs)) if len(top_dirs) == 1 else None
    descend_single_root = bool(
        single_root_dir and any(len(PurePosixPath(rel).parts) >= 3 for rel in in_scope_files)
    )

    def _module_key(rel: str) -> str:
        parts = PurePosixPath(rel).parts
        if len(parts) <= 1:
            return "."
        if descend_single_root and parts[0] == single_root_dir and len(parts) >= 3:
            return f"{parts[0]}/{parts[1]}"
        return parts[0]

    mod_files: dict[str, int] = defaultdict(int)
    mod_eps: dict[str, int] = defaultdict(int)
    for rel in in_scope_files:
        mod_files[_module_key(rel)] += 1
    for ep in all_entrypoints:
        rel = safe_rel_fn(ep.get("file_path"), root)
        if rel:
            mod_eps[_module_key(rel)] += 1

    module_names = set(mod_files) | set(mod_eps)
    modules = [
        {
            "name": name,
            "files_count": mod_files.get(name, 0),
            "entrypoints_count": mod_eps.get(name, 0),
        }
        for name in sorted(
            module_names,
            key=lambda n: (-mod_eps.get(n, 0), -mod_files.get(n, 0), n),
        )[:25]
    ]

    langs_str = ", ".join(languages[:5]) or "unknown"
    fw_str = ", ".join(frameworks[:6])
    named_mods = [str(m["name"]) for m in modules if m["name"] != "."][:5]
    overview_parts = [f"Indexed {files_indexed} file(s) ({langs_str})"]
    if fw_str:
        overview_parts.append(f"using {fw_str}")
    if modules:
        mod_hint = f" ({', '.join(named_mods)})" if named_mods else ""
        overview_parts.append(f"across {len(modules)} module(s){mod_hint}")
    overview_parts.append(
        f"with {len(in_scope_routes)} route(s), {len(all_entrypoints)} entrypoint(s), "
        f"and {len(all_defenses)} detected security control(s)."
    )
    system_overview = clean_fn(" ".join(overview_parts), root, 400)

    # Roles & identities strictly inferred from detected auth routes/defenses/anomalies.
    admin_refs: list[str] = []
    rbac_refs: list[str] = []
    auth_refs: list[str] = []
    auth_guards: list[str] = []
    anon_refs: list[str] = []
    public_count = 0
    unguarded_count = 0

    def _add_ref(bucket: list[str], rel: str, line: int | None) -> None:
        if not rel:
            return
        ref = f"{rel}:{int(line)}" if line else rel
        if ref not in bucket:
            bucket.append(ref)

    for route in in_scope_routes:
        rel = safe_rel_fn(route.get("file_path"), root)
        line = int(route.get("line") or 1)
        status = str(route.get("guard_status") or "")
        path_text = clean_fn(route.get("path"), root, 160)
        guards = [clean_fn(g, root, 64) for g in (route.get("guards") or ()) if g]
        guard_text = " ".join(guards)
        if status == "explicit_authz":
            _add_ref(rbac_refs, rel, line)
            if admin_re.search(path_text) or admin_re.search(guard_text):
                _add_ref(admin_refs, rel, line)
        elif status in {"authenticated_only", "router_inherited"}:
            _add_ref(auth_refs, rel, line)
            for g in guards:
                if g not in auth_guards:
                    auth_guards.append(g)
            if admin_re.search(path_text):
                _add_ref(admin_refs, rel, line)
        elif status == "public_declared":
            public_count += 1
            _add_ref(anon_refs, rel, line)
        elif status == "missing_guard" or route.get("anomaly"):
            unguarded_count += 1
            _add_ref(anon_refs, rel, line)
            if admin_re.search(path_text):
                _add_ref(admin_refs, rel, line)

    for defense in all_defenses:
        rel = safe_rel_fn(defense.get("file_path"), root)
        line = int(defense.get("line") or 1)
        cat = str(defense.get("category") or "")
        text = f"{defense.get('name') or ''} {defense.get('scope') or ''}"
        if cat in {"explicit_authz", "authz"} or rbac_re.search(text):
            _add_ref(rbac_refs, rel, line)
        if admin_re.search(text):
            _add_ref(admin_refs, rel, line)
        if cat in {"auth", "authenticated_only", "router_inherited"}:
            _add_ref(auth_refs, rel, line)
            dname = clean_fn(defense.get("name"), root, 64)
            if dname and dname not in auth_guards:
                auth_guards.append(dname)

    for anomaly in all_anomalies:
        rel = safe_rel_fn(anomaly.get("file_path"), root)
        _add_ref(anon_refs, rel, int(anomaly.get("line") or 1))

    roles_and_identities: list[dict[str, Any]] = []
    if admin_refs:
        roles_and_identities.append(
            {
                "role": "Admin / Privileged Role",
                "summary": f"Privileged or admin-scoped routes/controls detected across {len(admin_refs)} location(s).",
                "evidence_refs": admin_refs[:6],
            }
        )
    if rbac_refs:
        roles_and_identities.append(
            {
                "role": "Role-Authorized User (RBAC)",
                "summary": f"Explicit role/permission authorization checks detected across {len(rbac_refs)} location(s).",
                "evidence_refs": rbac_refs[:6],
            }
        )
    if auth_refs:
        guard_hint = f" via {', '.join(auth_guards[:3])}" if auth_guards else ""
        roles_and_identities.append(
            {
                "role": "Authenticated User",
                "summary": clean_fn(
                    f"Authentication checks detected across {len(auth_refs)} location(s){guard_hint}.",
                    root,
                    220,
                ),
                "evidence_refs": auth_refs[:6],
            }
        )
    if anon_refs:
        roles_and_identities.append(
            {
                "role": "Unauthenticated / External Caller",
                "summary": (
                    f"External caller surface spanning {public_count} public route(s) and "
                    f"{max(unguarded_count, len(all_anomalies))} unguarded/anomalous route(s)."
                ),
                "evidence_refs": anon_refs[:6],
            }
        )

    # Trust boundaries derived from route_anomalies + high-sev offline_hits + IaC exposure.
    trust_boundaries: list[dict[str, Any]] = []
    seen_tb: set[tuple[str, int | None, str]] = set()

    def _add_tb(title: str, detail: str, raw_path: str | None, line: Any) -> None:
        rel = safe_rel_fn(raw_path, root)
        if not rel or len(trust_boundaries) >= 20:
            return
        ln = int(line) if line else None
        clean_title = clean_fn(title, root, 140)
        key = (rel, ln, clean_title)
        if key in seen_tb or not clean_title:
            return
        seen_tb.add(key)
        trust_boundaries.append(
            {
                "title": clean_title,
                "detail": clean_fn(detail, root, 240),
                "file_path": rel,
                "line": ln,
            }
        )

    for anomaly in all_anomalies[:8]:
        method = str(anomaly.get("method") or "ANY")
        path = clean_fn(anomaly.get("path") or "/", root, 120)
        status = str(anomaly.get("guard_status") or "missing_guard")
        reason = clean_fn(anomaly.get("anomaly_reason") or "Missing authorization guard", root, 200)
        _add_tb(
            f"Authz boundary: {method} {path}",
            f"[{status}] {reason}",
            anomaly.get("file_path"),
            anomaly.get("line"),
        )

    for hit in (h for h in all_hits if h.get("severity") in {"critical", "high"}):
        if len(trust_boundaries) >= 16:
            break
        cwe_suffix = f" ({hit['cwe_id']})" if hit.get("cwe_id") else ""
        _add_tb(
            f"{hit.get('title') or hit.get('pattern_id')}{cwe_suffix}",
            f"[{str(hit.get('severity') or 'high').upper()}] "
            f"{hit.get('category') or 'code_pattern'} sink ({hit.get('pattern_id')})",
            hit.get("file_path"),
            hit.get("line"),
        )

    for item in sorted(
        iac_findings, key=lambda x: (-sev_rank_fn(x.get("severity")), x["file_path"])
    ):
        if len(trust_boundaries) >= 20:
            break
        _add_tb(
            f"Infrastructure exposure: {item.get('title') or item.get('rule_id')}",
            f"[{str(item.get('severity') or 'medium').upper()}] "
            f"{item.get('rule_id')} ({item.get('cwe_id') or item.get('category') or 'iac'})",
            item.get("file_path"),
            item.get("line"),
        )

    # Crown jewels: data_and_storage + credentials_and_secrets (REDACTED previews only).
    data_and_storage: list[dict[str, Any]] = []
    sql_refs: list[str] = []
    file_refs: list[str] = []
    for hit in all_hits:
        rel = safe_rel_fn(hit.get("file_path"), root)
        line = int(hit.get("line") or 1)
        cwe = str(hit.get("cwe_id") or "")
        cat_pat = f"{hit.get('category') or ''} {hit.get('pattern_id') or ''}"
        if cwe in {"CWE-89", "CWE-943"} or sql_hit_re.search(cat_pat):
            _add_ref(sql_refs, rel, line)
        if cwe in {"CWE-22", "CWE-23", "CWE-73", "CWE-434"} or file_hit_re.search(cat_pat):
            _add_ref(file_refs, rel, line)

    if sql_refs:
        data_and_storage.append(
            {
                "label": "Database & Query Surface",
                "detail": f"Detected {len(sql_refs)} database/query pattern hit(s) in Phase 0.",
                "evidence_refs": sql_refs[:6],
            }
        )
    if file_refs:
        data_and_storage.append(
            {
                "label": "Filesystem & Upload Storage",
                "detail": f"Detected {len(file_refs)} file/path access pattern hit(s) in Phase 0.",
                "evidence_refs": file_refs[:6],
            }
        )

    data_files = [rel for rel in sorted(in_scope_files) if data_file_re.search(rel)]
    if data_files:
        data_and_storage.append(
            {
                "label": "Data Models & Persistence Layer",
                "detail": f"Identified {len(data_files)} persistence/schema source file(s).",
                "evidence_refs": data_files[:6],
            }
        )

    iac_storage_refs: list[str] = []
    for item in iac_findings:
        text = f"{item.get('rule_id') or ''} {item.get('title') or ''} {item.get('category') or ''}"
        if iac_storage_re.search(text):
            _add_ref(
                iac_storage_refs,
                safe_rel_fn(item.get("file_path"), root),
                int(item.get("line") or 1),
            )
    if iac_storage_refs:
        data_and_storage.append(
            {
                "label": "Infrastructure Storage Configuration",
                "detail": f"Detected {len(iac_storage_refs)} storage/encryption IaC finding(s).",
                "evidence_refs": iac_storage_refs[:6],
            }
        )

    credentials_and_secrets: list[dict[str, Any]] = []
    secrets_by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in secret_findings:
        rid = str(item.get("rule_id") or "secret")
        secrets_by_rule[rid].append(item)

    for rid, items in sorted(
        secrets_by_rule.items(),
        key=lambda kv: (-max(sev_rank_fn(i.get("severity")) for i in kv[1]), kv[0]),
    )[:10]:
        first = items[0]
        preview = preview_fn(first.get("match_preview"), root)
        severity = str(first.get("severity") or "high").upper()
        refs: list[str] = []
        for it in items:
            _add_ref(refs, safe_rel_fn(it.get("file_path"), root), int(it.get("line") or 1))
        credentials_and_secrets.append(
            {
                "label": clean_fn(first.get("title") or rid, root, 120) or rid,
                "detail": clean_fn(
                    f"{len(items)} occurrence(s) [{severity}] ({rid}); redacted preview: {preview}",
                    root,
                    220,
                ),
                "evidence_refs": refs[:6],
            }
        )

    cred_refs: list[str] = []
    for defense in all_defenses:
        if str(defense.get("category") or "") in {
            "auth",
            "authz",
            "authenticated_only",
            "explicit_authz",
        }:
            _add_ref(
                cred_refs,
                safe_rel_fn(defense.get("file_path"), root),
                int(defense.get("line") or 1),
            )
    for rel in sorted(in_scope_files):
        if cred_file_re.search(rel):
            _add_ref(cred_refs, rel, None)
    if cred_refs:
        credentials_and_secrets.append(
            {
                "label": "Authentication & Credential Handling",
                "detail": f"Detected credential/session verification references across {len(cred_refs)} location(s).",
                "evidence_refs": cred_refs[:6],
            }
        )

    # Security controls from detected defenses.
    anomaly_files = {safe_rel_fn(a.get("file_path"), root) for a in all_anomalies}
    security_controls: list[dict[str, Any]] = []
    for defense in all_defenses[:max_defenses]:
        rel = safe_rel_fn(defense.get("file_path"), root)
        if not rel:
            continue
        security_controls.append(
            {
                "name": clean_fn(
                    defense.get("name") or defense.get("category") or "control", root, 120
                ),
                "category": clean_fn(defense.get("category") or "other", root, 64),
                "scope": clean_fn(defense.get("scope") or "", root, 160),
                "file_path": rel,
                "line": int(defense["line"]) if defense.get("line") else None,
                "status": "partial" if rel in anomaly_files else "detected",
            }
        )

    return {
        "source": "phase0_static",
        "system_overview": system_overview,
        "modules": modules,
        "roles_and_identities": roles_and_identities,
        "trust_boundaries": trust_boundaries,
        "crown_jewels": {
            "data_and_storage": data_and_storage,
            "credentials_and_secrets": credentials_and_secrets,
        },
        "security_controls": security_controls,
    }
