"""Deterministic Phase 0 repository reconnaissance modeling.

Aggregates route authorization anomalies, offline vulnerability database code
and dependency matches, detected security defenses, and bounded
entrypoint-to-sink candidate paths without LLM calls.
"""

from __future__ import annotations

import logging
import os
import re
from collections import defaultdict, deque
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .audit_domain import domain_includes, normalize_audit_domain
from .business_logic_analyzer import analyze_business_logic_anomalies
from .grounding import RepoSymbolIndex, _is_test_or_dead_path, _line_is_entrypoint
from .intelligence._detection import TEST_PATH
from .intelligence.indexer import excluded_path, normalized_exclude_patterns
from .intelligence.languages import LANGUAGE_BY_SUFFIX
from .prompt_defense import scan_code_poisoning
from .reachable_sca import classify_cve_reachability
from .route_matrix import extract_route_matrix
from .vuln_db.iac_secrets import redact_secret_text

MAX_ENTRYPOINTS = 100
MAX_ROUTE_ANOMALIES = 50
MAX_BUSINESS_LOGIC_ANOMALIES = 40
MAX_OFFLINE_HITS = 100
MAX_DEPENDENCY_CVES = 50
MAX_DEFENSES = 40
MAX_CANDIDATE_PATHS = 60
MAX_KNOWLEDGE_CARDS = 12
MAX_IAC_FINDINGS = 80
MAX_SECRET_FINDINGS = 80
MAX_POISONING_ALERTS = 50
_MAX_POISONING_FILE_BYTES = 512 * 1024
_MAX_HOPS = 8
_REACHABILITY_ORDER = {"reachable": 3, "imported_only": 2, "unreachable": 1}
_IAC_SECRET_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_PROTECTED_GUARD_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_MAX_ENTRYPOINT_DIRS = 30
_MAX_DANGEROUS_OPS = 40
_MAX_SIGNAL_RULES = 50
_ADMIN_HINT_RE = re.compile(r"(?:admin|superuser|root|staff|operator|system_manage)", re.I)
_RBAC_HINT_RE = re.compile(
    r"(?:role|permission|authority|preauthorize|secured|rolesallowed|policy|rbac|acl|scope|authz)",
    re.I,
)
_DATA_FILE_RE = re.compile(
    r"(?:^|/)(?:db|database|models?|schema|migrations?|repositories?|dao|mappers?|storage|prisma)(?:/|[._-])|\.sql$",
    re.I,
)
_CRED_FILE_RE = re.compile(
    r"(?:^|/)(?:auth|oauth|jwt|token|session|credential|secret|kms|vault)[a-z0-9_.-]*\.[a-z]+$",
    re.I,
)
_SQL_HIT_RE = re.compile(r"(?:sql|db|database|nosql|orm|query)", re.I)
_FILE_HIT_RE = re.compile(r"(?:path|file|traversal|upload|storage)", re.I)
_IAC_STORAGE_RE = re.compile(r"(?:storage|encrypt|acl|s3|rds|db|bucket)", re.I)


def _clean_text(value: Any, root: Path, limit: int = 240) -> str:
    return _sanitize_text(redact_secret_text(str(value or "")), root).strip()[:limit]


def _safe_secret_preview(value: Any, root: Path) -> str:
    cleaned = _clean_text(value, root, 64)
    if not cleaned:
        return "****"
    if (
        "****" not in cleaned
        and "<redacted" not in cleaned
        and not cleaned.startswith("-----BEGIN ")
        and len(cleaned) > 8
    ):
        return f"{cleaned[:4]}****"
    return cleaned


def _sanitize_text(value: Any, root: Path) -> str:
    text = str(value or "")
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in text:
            text = text.replace(candidate, "<repo>")
    return text


def _safe_rel(raw: str | None, root: Path) -> str:
    """Convert a path to a normalized repo-relative POSIX path with no host prefix."""
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _in_scope(
    rel_path: str,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
) -> bool:
    if not rel_path:
        return False
    if exclude_tuple:
        parsed = PurePosixPath(rel_path)
        if any(excluded_path(p.as_posix(), exclude_tuple) for p in (parsed, *parsed.parents)):
            return False
    if target_set is not None and rel_path not in target_set:
        return False
    return True


def _severity_rank(value: Any) -> int:
    return _SEVERITY_ORDER.get(str(value or "").strip().lower(), 0)


def _sanitize_offline_hit(hit: dict[str, Any], root: Path) -> dict[str, Any]:
    return {
        "pattern_id": str(hit.get("pattern_id") or ""),
        "title": _sanitize_text(hit.get("title"), root),
        "title_zh": _sanitize_text(hit.get("title_zh"), root),
        "cwe_id": hit.get("cwe_id"),
        "severity": str(hit.get("severity") or "medium").lower(),
        "category": str(hit.get("category") or ""),
        "file_path": _safe_rel(hit.get("file_path"), root),
        "line": int(hit.get("line") or 1),
        "snippet": _sanitize_text(redact_secret_text(str(hit.get("snippet") or "")), root)[:240],
        "remediation": _sanitize_text(hit.get("remediation"), root)[:300],
        "engine": str(hit.get("engine") or "regex"),
    }


def _collect_iac_and_secret_paths(
    root: Path,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
    max_files: int,
) -> list[str]:
    if not root.is_dir():
        return []
    if target_set is not None:
        return [
            rel
            for rel in sorted(target_set)
            if _in_scope(rel, target_set, exclude_tuple)
            and not any(part in _IAC_SECRET_SKIP_DIRS for part in PurePosixPath(rel).parts)
        ]

    priority_iac: list[str] = []
    regular: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _IAC_SECRET_SKIP_DIRS:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(root).as_posix()
            if exclude_tuple and excluded_path(rel_dir, exclude_tuple):
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = _safe_rel(fpath.relative_to(root).as_posix(), root)
            if not rel_posix or not _in_scope(rel_posix, target_set, exclude_tuple):
                continue
            lower_rel = rel_posix.lower()
            lower_name = filename.lower()
            is_iac_hint = (
                lower_name == "dockerfile"
                or lower_name.startswith(("dockerfile.", "docker-compose", "compose"))
                or lower_name.endswith((".dockerfile", ".tf", ".yml", ".yaml"))
                or ".github/workflows/" in lower_rel
            )
            if is_iac_hint:
                priority_iac.append(rel_posix)
            elif len(regular) < max(1, max_files):
                regular.append(rel_posix)
    return [*priority_iac, *regular]


def _sanitize_iac_finding(item: dict[str, Any], root: Path) -> dict[str, Any]:
    return {
        "rule_id": str(item.get("rule_id") or ""),
        "title": _clean_text(item.get("title"), root, 200),
        "cwe_id": item.get("cwe_id"),
        "severity": str(item.get("severity") or "medium").lower(),
        "category": str(item.get("category") or ""),
        "file_path": _safe_rel(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "snippet": _clean_text(item.get("snippet"), root, 200),
        "remediation": _clean_text(item.get("remediation"), root, 280),
    }


def _sanitize_secret_finding(item: dict[str, Any], root: Path) -> dict[str, Any]:
    return {
        "rule_id": str(item.get("rule_id") or ""),
        "title": _clean_text(item.get("title"), root, 200),
        "cwe_id": item.get("cwe_id") or "CWE-798",
        "severity": str(item.get("severity") or "high").lower(),
        "category": "secrets",
        "file_path": _safe_rel(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "match_preview": _safe_secret_preview(item.get("match_preview"), root),
        "entropy": item.get("entropy"),
        "snippet": _clean_text(item.get("snippet"), root, 200),
        "remediation": _clean_text(item.get("remediation"), root, 280),
    }


def _sanitize_poisoning_alert(item: dict[str, Any], root: Path) -> dict[str, Any]:
    return {
        "kind": str(item.get("kind") or ""),
        "file_path": _safe_rel(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "severity": str(item.get("severity") or "medium").lower(),
        "excerpt": _clean_text(item.get("excerpt"), root, 160),
    }


def _scan_repo_poisoning(
    root: Path,
    candidate_paths: Collection[str],
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
    max_files: int,
) -> list[dict[str, Any]]:
    """Scan confined repository text files in Phase 0 for Trojan Source & prompt-injection payloads."""
    if not root.is_dir():
        return []
    root_resolved = root.resolve(strict=False)
    alerts: list[dict[str, Any]] = []
    scanned = 0
    cap = max(1, max_files)

    for raw_rel in dict.fromkeys(candidate_paths):
        if scanned >= cap or len(alerts) >= MAX_POISONING_ALERTS:
            break
        rel = _safe_rel(raw_rel, root)
        if not rel or not _in_scope(rel, target_set, exclude_tuple):
            continue
        if any(part in _IAC_SECRET_SKIP_DIRS for part in PurePosixPath(rel).parts):
            continue
        current = root_resolved
        symlink_hit = False
        for part in PurePosixPath(rel).parts:
            current = current / part
            if current.is_symlink():
                symlink_hit = True
                break
        if symlink_hit:
            continue
        resolved = current.resolve(strict=False)
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            continue
        try:
            if resolved.stat().st_size > _MAX_POISONING_FILE_BYTES:
                continue
            raw_bytes = resolved.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:8192]:
            continue
        scanned += 1
        text = raw_bytes.decode("utf-8", errors="replace")
        remaining = MAX_POISONING_ALERTS - len(alerts)
        for raw_alert in scan_code_poisoning(text, file_path=rel, max_alerts=remaining):
            sanitized = _sanitize_poisoning_alert(raw_alert, root)
            if sanitized["file_path"] and _in_scope(
                sanitized["file_path"], target_set, exclude_tuple
            ):
                alerts.append(sanitized)

    alerts.sort(
        key=lambda a: (-_severity_rank(a["severity"]), a["file_path"], a["line"], a["kind"])
    )
    return alerts


def _sanitize_cve(cve: dict[str, Any], root: Path) -> dict[str, Any]:
    return {
        "id": str(cve.get("id") or ""),
        "ecosystem": str(cve.get("ecosystem") or ""),
        "package": str(cve.get("package") or ""),
        "installed_version": str(cve.get("installed_version") or ""),
        "fixed_version": str(cve.get("fixed_version") or ""),
        "severity": str(cve.get("severity") or "medium").lower(),
        "cvss": cve.get("cvss"),
        "cwe_ids": list(cve.get("cwe_ids") or ()),
        "manifest_path": _safe_rel(cve.get("manifest_path"), root),
        "summary": _sanitize_text(cve.get("summary"), root)[:280],
        "remediation": _sanitize_text(cve.get("remediation"), root)[:280],
    }


def _sanitize_card(card: Any, root: Path) -> dict[str, Any]:
    if hasattr(card, "model_dump"):
        data = card.model_dump()
    elif isinstance(card, dict):
        data = dict(card)
    else:
        return {}
    out: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, str):
            out[key] = _sanitize_text(val, root)[:400]
        elif isinstance(val, list):
            out[key] = [
                _sanitize_text(item, root)[:240] if isinstance(item, str) else item
                for item in val[:12]
            ]
        else:
            out[key] = val
    return out


def _trace_candidate_paths(
    hits: list[dict[str, Any]],
    entrypoint_by_file: dict[str, list[dict[str, Any]]],
    repo_index: RepoSymbolIndex,
    code_index: Any | None,
    *,
    call_supergraph: Any | None = None,
) -> list[dict[str, Any]]:
    """Correlate offline vuln DB hits to entrypoints via CallSupergraph (<=8 hops) and fallbacks."""
    seen: set[tuple[str, str, int, str]] = set()
    paths: list[dict[str, Any]] = []
    callers_cache: dict[str, list[Any]] = {}

    graph = call_supergraph
    if graph is None and code_index is not None and hits:
        from .call_chain_engine import CallSupergraph

        graph = CallSupergraph.from_code_index(code_index)

    if graph is not None:
        merged_hits = list(hits)
        seen_hit_locs = {
            (str(h.get("file_path") or "").replace("\\", "/"), int(h.get("line") or 0))
            for h in merged_hits
        }
        for bs in graph.discover_builtin_sinks():
            loc = (bs["file_path"], bs["line"])
            if loc not in seen_hit_locs:
                merged_hits.append(bs)
                seen_hit_locs.add(loc)
        flat_eps = [ep for eps in entrypoint_by_file.values() for ep in eps]
        chains = graph.trace_multi_hop_chains(
            flat_eps, merged_hits, max_hops=_MAX_HOPS, max_chains=MAX_CANDIDATE_PATHS
        )
        for chain in chains:
            key = (chain.entrypoint_label, chain.sink_file, chain.sink_line, chain.pattern_id or "")
            if key in seen:
                continue
            seen.add(key)
            hop_labels = [f"{h['file_path']}:{h['line']} {h['symbol']}" for h in chain.hops]
            paths.append(
                {
                    "entrypoint": chain.entrypoint_label,
                    "file_path": chain.entrypoint_file,
                    "sink_file": chain.sink_file,
                    "sink_line": chain.sink_line,
                    "pattern_id": chain.pattern_id or "",
                    "cwe_id": chain.cwe_id,
                    "hops": hop_labels,
                    "edge_kinds": list(chain.edge_kinds),
                    "hop_count": chain.hop_count,
                }
            )

    def file_callers(rel_path: str) -> list[Any]:
        if rel_path not in callers_cache:
            if rel_path in repo_index.files:
                ctx = repo_index.lookup_file_context(rel_path, max_callers=12, max_defenses=0)
                callers_cache[rel_path] = [c for c in ctx.callers if not c.is_test]
            else:
                callers_cache[rel_path] = []
        return callers_cache[rel_path]

    def trace_via_code_index(
        sink_file: str, sink_line: int, sink_label: str
    ) -> tuple[str, str, list[str]] | None:
        if code_index is None:
            return None
        enclosing = None
        for sym in code_index.get_file_outline(sink_file):
            if sym.line_start <= sink_line <= sym.line_end:
                if enclosing is None or sym.line_start >= enclosing.line_start:
                    enclosing = sym
        if enclosing is None:
            return None
        tree = code_index.get_call_hierarchy(
            enclosing.name, sink_file, direction="incoming", depth=_MAX_HOPS, max_nodes=40
        )
        if not tree:
            return None
        queue = deque([(tree, [f"{tree['file_path']}:{tree['line_start']} {tree['name']}"])])
        while queue:
            node, chain = queue.popleft()
            node_file = node["file_path"]
            if node_file in entrypoint_by_file and node_file != sink_file:
                ep = entrypoint_by_file[node_file][0]
                hops = list(reversed(chain)) + [sink_label]
                return ep["symbol"], ep["file_path"], hops
            for parent in node.get("incoming", ()):
                p_label = f"{parent['file_path']}:{parent['line_start']} {parent['name']}"
                queue.append((parent, [*chain, p_label]))
        return None

    def trace_via_repo_index(
        sink_file: str, sink_label: str
    ) -> tuple[str, str, list[str]] | None:
        queue = deque([(sink_file, [sink_label])])
        visited = {sink_file}
        while queue:
            current, chain = queue.popleft()
            if len(chain) > _MAX_HOPS + 1:
                continue
            for caller in file_callers(current):
                c_file = caller.file_path
                if c_file in visited:
                    continue
                visited.add(c_file)
                hop = f"{c_file}:{caller.line}"
                next_chain = [hop, *chain]
                if c_file in entrypoint_by_file:
                    ep = entrypoint_by_file[c_file][0]
                    return ep["symbol"], c_file, next_chain
                if caller.is_entrypoint:
                    return hop, c_file, next_chain
                queue.append((c_file, next_chain))
        return None

    matched_sinks = {(p["sink_file"], p["sink_line"], p["pattern_id"]) for p in paths}
    for hit in hits:
        sink_file = hit["file_path"]
        sink_line = hit["line"]
        pattern_id = hit["pattern_id"]
        if not sink_file or _is_test_or_dead_path(sink_file):
            continue
        if (sink_file, sink_line, pattern_id) in matched_sinks:
            continue
        sink_label = f"{sink_file}:{sink_line} {pattern_id}"
        result = None
        if sink_file in entrypoint_by_file:
            ep = entrypoint_by_file[sink_file][0]
            ep_hop = f"{ep['file_path']}:{ep['line']} {ep['symbol']}"
            hops = [ep_hop] if ep["line"] == sink_line else [ep_hop, sink_label]
            result = (ep["symbol"], ep["file_path"], hops)
        if result is None:
            result = trace_via_code_index(sink_file, sink_line, sink_label)
        if result is None:
            result = trace_via_repo_index(sink_file, sink_label)
        if result is None:
            continue
        ep_symbol, ep_file, hops = result
        key = (ep_symbol, sink_file, sink_line, pattern_id)
        if key in seen:
            continue
        seen.add(key)
        paths.append(
            {
                "entrypoint": ep_symbol,
                "file_path": ep_file,
                "sink_file": sink_file,
                "sink_line": sink_line,
                "pattern_id": pattern_id,
                "cwe_id": hit.get("cwe_id"),
                "hops": hops,
                "edge_kinds": ["direct"] * max(0, len(hops) - 1),
                "hop_count": len(hops),
            }
        )
    return paths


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
    dir_counts: dict[str, int] = defaultdict(int)
    for ep in all_entrypoints:
        rel = _safe_rel(ep.get("file_path"), root)
        if not rel:
            continue
        parent = PurePosixPath(rel).parent.as_posix()
        dir_label = "." if parent in ("", ".") else parent
        dir_counts[dir_label] += 1

    entrypoint_dirs = [
        {"dir": d, "count": c}
        for d, c in sorted(dir_counts.items(), key=lambda kv: (-kv[1], kv[0]))[
            :_MAX_ENTRYPOINT_DIRS
        ]
    ]

    op_counts: dict[tuple[str, str], int] = defaultdict(int)
    seen_op_locs: set[tuple[str, int, str]] = set()
    rule_hits: dict[str, int] = defaultdict(int)
    rule_files: dict[str, set[str]] = defaultdict(set)
    rule_labels: dict[str, str] = {}

    def _record_op(name: str, category: str, rel: str, line: int) -> None:
        clean_name = _clean_text(name, root, 120) or "dangerous_op"
        clean_cat = _clean_text(category, root, 80) or "code_pattern"
        if rel:
            loc_key = (rel, int(line or 0), clean_name)
            if loc_key in seen_op_locs:
                return
            seen_op_locs.add(loc_key)
        op_counts[(clean_name, clean_cat)] += 1

    for hit in all_hits:
        rel = _safe_rel(hit.get("file_path"), root)
        line = int(hit.get("line") or 0)
        rid = _clean_text(hit.get("pattern_id") or hit.get("cwe_id") or "offline_hit", root, 120)
        cat = _clean_text(hit.get("category") or hit.get("cwe_id") or "code_pattern", root, 80)
        _record_op(rid, cat, rel, line)
        rule_hits[rid] += 1
        if rel:
            rule_files[rid].add(rel)
        if rid not in rule_labels:
            rule_labels[rid] = _clean_text(hit.get("title") or rid, root, 120) or rid

    for item in iac_findings:
        rel = _safe_rel(item.get("file_path"), root)
        line = int(item.get("line") or 0)
        rid = _clean_text(item.get("rule_id") or item.get("title") or "iac_misconfig", root, 120)
        cat = _clean_text(item.get("category") or "iac", root, 80) or "iac"
        _record_op(rid, cat, rel, line)

    for item in secret_findings:
        rel = _safe_rel(item.get("file_path"), root)
        line = int(item.get("line") or 0)
        rid = _clean_text(item.get("rule_id") or item.get("title") or "secret", root, 120)
        _record_op(rid, "secrets", rel, line)

    for path in all_paths:
        sink_file = _safe_rel(path.get("sink_file"), root)
        sink_line = int(path.get("sink_line") or 0)
        rid = _clean_text(path.get("pattern_id") or path.get("cwe_id") or "builtin_sink", root, 120)
        cat = _clean_text(path.get("cwe_id") or "call_chain_sink", root, 80) or "call_chain_sink"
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
        )[:_MAX_DANGEROUS_OPS]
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
            :_MAX_SIGNAL_RULES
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
        rel = _safe_rel(ep.get("file_path"), root)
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
    system_overview = _clean_text(" ".join(overview_parts), root, 400)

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
        rel = _safe_rel(route.get("file_path"), root)
        line = int(route.get("line") or 1)
        status = str(route.get("guard_status") or "")
        path_text = _clean_text(route.get("path"), root, 160)
        guards = [_clean_text(g, root, 64) for g in (route.get("guards") or ()) if g]
        guard_text = " ".join(guards)
        if status == "explicit_authz":
            _add_ref(rbac_refs, rel, line)
            if _ADMIN_HINT_RE.search(path_text) or _ADMIN_HINT_RE.search(guard_text):
                _add_ref(admin_refs, rel, line)
        elif status in {"authenticated_only", "router_inherited"}:
            _add_ref(auth_refs, rel, line)
            for g in guards:
                if g not in auth_guards:
                    auth_guards.append(g)
            if _ADMIN_HINT_RE.search(path_text):
                _add_ref(admin_refs, rel, line)
        elif status == "public_declared":
            public_count += 1
            _add_ref(anon_refs, rel, line)
        elif status == "missing_guard" or route.get("anomaly"):
            unguarded_count += 1
            _add_ref(anon_refs, rel, line)
            if _ADMIN_HINT_RE.search(path_text):
                _add_ref(admin_refs, rel, line)

    for defense in all_defenses:
        rel = _safe_rel(defense.get("file_path"), root)
        line = int(defense.get("line") or 1)
        cat = str(defense.get("category") or "")
        text = f"{defense.get('name') or ''} {defense.get('scope') or ''}"
        if cat in {"explicit_authz", "authz"} or _RBAC_HINT_RE.search(text):
            _add_ref(rbac_refs, rel, line)
        if _ADMIN_HINT_RE.search(text):
            _add_ref(admin_refs, rel, line)
        if cat in {"auth", "authenticated_only", "router_inherited"}:
            _add_ref(auth_refs, rel, line)
            dname = _clean_text(defense.get("name"), root, 64)
            if dname and dname not in auth_guards:
                auth_guards.append(dname)

    for anomaly in all_anomalies:
        rel = _safe_rel(anomaly.get("file_path"), root)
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
                "summary": _clean_text(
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
        rel = _safe_rel(raw_path, root)
        if not rel or len(trust_boundaries) >= 20:
            return
        ln = int(line) if line else None
        clean_title = _clean_text(title, root, 140)
        key = (rel, ln, clean_title)
        if key in seen_tb or not clean_title:
            return
        seen_tb.add(key)
        trust_boundaries.append(
            {
                "title": clean_title,
                "detail": _clean_text(detail, root, 240),
                "file_path": rel,
                "line": ln,
            }
        )

    for anomaly in all_anomalies[:8]:
        method = str(anomaly.get("method") or "ANY")
        path = _clean_text(anomaly.get("path") or "/", root, 120)
        status = str(anomaly.get("guard_status") or "missing_guard")
        reason = _clean_text(
            anomaly.get("anomaly_reason") or "Missing authorization guard", root, 200
        )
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
        iac_findings, key=lambda x: (-_severity_rank(x.get("severity")), x["file_path"])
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
        rel = _safe_rel(hit.get("file_path"), root)
        line = int(hit.get("line") or 1)
        cwe = str(hit.get("cwe_id") or "")
        cat_pat = f"{hit.get('category') or ''} {hit.get('pattern_id') or ''}"
        if cwe in {"CWE-89", "CWE-943"} or _SQL_HIT_RE.search(cat_pat):
            _add_ref(sql_refs, rel, line)
        if cwe in {"CWE-22", "CWE-23", "CWE-73", "CWE-434"} or _FILE_HIT_RE.search(cat_pat):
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

    data_files = [rel for rel in sorted(in_scope_files) if _DATA_FILE_RE.search(rel)]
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
        if _IAC_STORAGE_RE.search(text):
            _add_ref(
                iac_storage_refs, _safe_rel(item.get("file_path"), root), int(item.get("line") or 1)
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
        key=lambda kv: (-max(_severity_rank(i.get("severity")) for i in kv[1]), kv[0]),
    )[:10]:
        first = items[0]
        preview = _safe_secret_preview(first.get("match_preview"), root)
        severity = str(first.get("severity") or "high").upper()
        refs: list[str] = []
        for it in items:
            _add_ref(refs, _safe_rel(it.get("file_path"), root), int(it.get("line") or 1))
        credentials_and_secrets.append(
            {
                "label": _clean_text(first.get("title") or rid, root, 120) or rid,
                "detail": _clean_text(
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
                cred_refs, _safe_rel(defense.get("file_path"), root), int(defense.get("line") or 1)
            )
    for rel in sorted(in_scope_files):
        if _CRED_FILE_RE.search(rel):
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
    anomaly_files = {_safe_rel(a.get("file_path"), root) for a in all_anomalies}
    security_controls: list[dict[str, Any]] = []
    for defense in all_defenses[:MAX_DEFENSES]:
        rel = _safe_rel(defense.get("file_path"), root)
        if not rel:
            continue
        security_controls.append(
            {
                "name": _clean_text(
                    defense.get("name") or defense.get("category") or "control", root, 120
                ),
                "category": _clean_text(defense.get("category") or "other", root, 64),
                "scope": _clean_text(defense.get("scope") or "", root, 160),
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


def _filter_hotspot_payload(
    payload: dict[str, Any],
    root: Path,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
) -> dict[str, Any]:
    if not payload or (target_set is None and not exclude_tuple):
        return payload
    out = dict(payload)
    raw_hotspots = payload.get("hotspots")
    if isinstance(raw_hotspots, dict):
        filtered_hotspots: dict[str, float] = {}
        for raw_path, score in raw_hotspots.items():
            rel = _safe_rel(raw_path, root)
            if rel and _in_scope(rel, target_set, exclude_tuple):
                filtered_hotspots[rel] = score
        out["hotspots"] = dict(
            sorted(filtered_hotspots.items(), key=lambda kv: (-float(kv[1]), kv[0]))
        )
    raw_findings = payload.get("findings")
    if isinstance(raw_findings, list):
        out["findings"] = [
            item
            for item in raw_findings
            if isinstance(item, dict)
            and (rel := _safe_rel(item.get("file_path"), root))
            and _in_scope(rel, target_set, exclude_tuple)
        ]
    return out


def _run_quality_analyzer(root: Path, *, max_files: int) -> dict[str, Any]:
    try:
        from .quality_analyzer import analyze_code_quality
    except ModuleNotFoundError as exc:
        expected = f"{__package__}.quality_analyzer" if __package__ else "quality_analyzer"
        if exc.name not in {expected, "quality_analyzer"}:
            raise
        return {}
    result = analyze_code_quality(root, max_files=max_files)
    return result if isinstance(result, dict) else {}


def _run_performance_analyzer(root: Path, *, max_files: int) -> dict[str, Any]:
    try:
        from .performance_analyzer import analyze_performance_hotspots
    except ModuleNotFoundError as exc:
        expected = (
            f"{__package__}.performance_analyzer" if __package__ else "performance_analyzer"
        )
        if exc.name not in {expected, "performance_analyzer"}:
            raise
        return {}
    result = analyze_performance_hotspots(root, max_files=max_files)
    return result if isinstance(result, dict) else {}


def build_recon_model(
    project_root: Path,
    *,
    exclude_patterns: Collection[str] | None = None,
    target_files: Collection[str] | None = None,
    code_index: Any | None = None,
    call_supergraph: Any | None = None,
    route_matrix: dict[str, Any] | None = None,
    store: Any | None = None,
    max_files: int = 500,
    audit_domain: str = "security",
) -> dict[str, Any]:
    """Build a bounded, host-path-free Phase 0 reconnaissance model."""
    from .vuln_db import (
        OfflineVulnDbStore,
        scan_code_with_offline_db,
        scan_dependencies_offline,
    )

    root = Path(project_root).resolve(strict=False)
    exclude_list = list(exclude_patterns or ())
    exclude_tuple = normalized_exclude_patterns(exclude_list)
    target_set: set[str] | None = None
    if target_files is not None:
        target_set = {norm for raw in target_files if (norm := _safe_rel(raw, root))}

    # 1. Symbol/defense index across the workspace (lightweight, pure Python).
    repo_index = RepoSymbolIndex(root)
    repo_index.build()

    # 2. Route x Authz matrix.
    if route_matrix is None:
        route_matrix = extract_route_matrix(root, max_files=max_files)
    in_scope_routes = [
        r
        for r in route_matrix.get("routes", ())
        if _in_scope(_safe_rel(r.get("file_path"), root), target_set, exclude_tuple)
    ]

    # 3. Languages, frameworks, and indexed file count.
    lang_counts: dict[str, int] = defaultdict(int)
    frameworks_set: set[str] = set(route_matrix.get("frameworks", ()))
    files_indexed = 0
    if code_index is not None:
        repo_map = code_index.get_repo_map(max_depth=0, top_risk_limit=0)
        files_indexed = int(repo_map.indexed_files)
        for lang, count in repo_map.languages.items():
            lang_counts[str(lang)] += int(count)
        frameworks_set.update(str(fw) for fw in repo_map.frameworks)
    else:
        for rel in repo_index.files:
            if not _in_scope(rel, target_set, exclude_tuple):
                continue
            files_indexed += 1
            lang = LANGUAGE_BY_SUFFIX.get(PurePosixPath(rel).suffix.lower())
            if lang:
                lang_counts[lang] += 1

    languages = sorted(lang_counts, key=lambda lang: (-lang_counts[lang], lang))
    frameworks = sorted(frameworks_set)

    # 4. Entrypoints (CodeIndex + Route Matrix).
    ep_seen: set[tuple[str, int, str]] = set()
    all_entrypoints: list[dict[str, Any]] = []

    def add_entrypoint(raw_path: str | None, line: int, symbol: str, kind: str) -> None:
        rel = _safe_rel(raw_path, root)
        if not rel or TEST_PATH.search(rel) or not _in_scope(rel, target_set, exclude_tuple):
            return
        clean_sym = _sanitize_text(symbol, root)[:120]
        key = (rel, int(line), clean_sym)
        if key in ep_seen:
            return
        ep_seen.add(key)
        all_entrypoints.append(
            {"file_path": rel, "line": int(line), "symbol": clean_sym, "kind": kind}
        )

    if code_index is not None:
        for sym in code_index.list_entrypoints(limit=200):
            add_entrypoint(sym.file_path, sym.line_start, sym.qualified_name, sym.kind)
    for route in in_scope_routes:
        handler = f"{route.get('method', 'ANY')} {route.get('path', '/')}"
        add_entrypoint(route.get("file_path"), int(route.get("line") or 1), handler, "route")
    all_entrypoints.sort(key=lambda e: (e["file_path"], e["line"], e["symbol"]))

    # 5. Route authorization anomalies.
    all_anomalies = [
        {
            "method": str(r.get("method") or ""),
            "path": _sanitize_text(r.get("path"), root)[:160],
            "file_path": _safe_rel(r.get("file_path"), root),
            "line": int(r.get("line") or 1),
            "guard_status": str(r.get("guard_status") or "missing_guard"),
            "anomaly_reason": _sanitize_text(r.get("anomaly_reason"), root)[:240],
        }
        for r in in_scope_routes
        if r.get("anomaly")
    ]

    # 5b. Business Logic / IDOR / Sibling Missing-Authz differential anomalies.
    business_logic_anomalies = [
        item
        for item in analyze_business_logic_anomalies(
            root,
            in_scope_routes,
            code_index=code_index,
            max_anomalies=MAX_BUSINESS_LOGIC_ANOMALIES,
        )
        if _in_scope(item.get("file_path", ""), target_set, exclude_tuple)
    ]

    # 6. Defenses & guards (RepoSymbolIndex + route matrix explicit/auth guards).
    def_seen: set[tuple[str, int, str]] = set()
    all_defenses: list[dict[str, Any]] = []

    def add_defense(category: str, name: str, raw_path: str | None, line: int, scope: str) -> None:
        rel = _safe_rel(raw_path, root)
        if not rel or TEST_PATH.search(rel) or not _in_scope(rel, target_set, exclude_tuple):
            return
        key = (rel, int(line), category)
        if key in def_seen:
            return
        def_seen.add(key)
        all_defenses.append(
            {
                "category": category,
                "name": name,
                "file_path": rel,
                "line": int(line),
                "scope": _sanitize_text(redact_secret_text(scope), root)[:160],
            }
        )

    for ref in repo_index.defenses:
        add_defense(ref.kind, ref.kind, ref.file_path, ref.line, ref.snippet)
    for route in in_scope_routes:
        if route.get("guard_status") in _PROTECTED_GUARD_STATUSES:
            guards = ", ".join(str(g) for g in (route.get("guards") or ())[:3])
            add_defense(
                str(route["guard_status"]),
                guards or str(route["guard_status"]),
                route.get("file_path"),
                int(route.get("line") or 1),
                f"{route.get('method', '')} {route.get('path', '')}".strip(),
            )

    # 7. Offline vuln DB scans (code patterns + dependency CVEs + knowledge cards).
    vuln_store = store if store is not None else OfflineVulnDbStore()
    raw_hits = scan_code_with_offline_db(
        root,
        exclude_patterns=exclude_list or None,
        target_files=sorted(target_set) if target_set is not None else None,
        store=vuln_store,
        max_files=max_files,
    )
    all_hits = [
        sanitized
        for item in raw_hits
        if (sanitized := _sanitize_offline_hit(item, root))["file_path"]
        and _in_scope(sanitized["file_path"], target_set, exclude_tuple)
    ]
    all_hits.sort(
        key=lambda h: (-_severity_rank(h["severity"]), h["file_path"], h["line"], h["pattern_id"])
    )

    raw_cves = scan_dependencies_offline(root, store=vuln_store)
    all_cves = [_sanitize_cve(item, root) for item in raw_cves]

    active_supergraph = call_supergraph
    if active_supergraph is None and code_index is not None and (all_hits or all_cves):
        from .call_chain_engine import CallSupergraph

        active_supergraph = CallSupergraph.from_code_index(code_index)

    all_cves = classify_cve_reachability(
        root,
        all_cves,
        code_index=code_index,
        call_supergraph=active_supergraph,
    )
    all_cves.sort(
        key=lambda c: (
            -_REACHABILITY_ORDER.get(str(c.get("reachability") or ""), 0),
            -_severity_rank(c["severity"]),
            -(float(c.get("cvss") or 0)),
            c["id"],
        )
    )
    reachable_cves_count = sum(1 for c in all_cves if c.get("reachability") == "reachable")
    imported_only_cves_count = sum(1 for c in all_cves if c.get("reachability") == "imported_only")
    unreachable_cves_count = sum(1 for c in all_cves if c.get("reachability") == "unreachable")

    cwes = list(
        dict.fromkeys(
            cwe
            for cwe in (
                *(h.get("cwe_id") for h in all_hits),
                *(cid for c in all_cves for cid in c.get("cwe_ids", ())),
            )
            if cwe
        )
    )
    matched_cards = [
        sanitized
        for card in vuln_store.match_knowledge_cards(
            languages=tuple(languages),
            frameworks=tuple(frameworks),
            cwes=tuple(cwes),
            limit=MAX_KNOWLEDGE_CARDS,
        )
        if (sanitized := _sanitize_card(card, root))
    ]

    # 8. IaC misconfiguration and redacted secret scan (kept separate from board.signals).
    from .vuln_db.iac_secrets import scan_iac_and_secrets

    iac_secret_paths = _collect_iac_and_secret_paths(root, target_set, exclude_tuple, max_files)
    raw_iac, raw_secrets = scan_iac_and_secrets(
        root, iac_secret_paths, max_findings=MAX_IAC_FINDINGS
    )
    iac_findings = [
        sanitized
        for item in raw_iac
        if (sanitized := _sanitize_iac_finding(item, root))["file_path"]
        and _in_scope(sanitized["file_path"], target_set, exclude_tuple)
    ]
    secret_findings = [
        sanitized
        for item in raw_secrets
        if (sanitized := _sanitize_secret_finding(item, root))["file_path"]
        and _in_scope(sanitized["file_path"], target_set, exclude_tuple)
    ]

    # 9. Correlate entrypoints to offline hits (bounded candidate paths).
    entrypoint_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ep in all_entrypoints:
        entrypoint_by_file[ep["file_path"]].append(ep)
    if not entrypoint_by_file:
        for rel, indexed in repo_index.files.items():
            if (
                not indexed.is_test
                and indexed.has_entrypoint_marker
                and _in_scope(rel, target_set, exclude_tuple)
            ):
                for line_no in sorted(indexed.symbol_lines):
                    if _line_is_entrypoint(indexed, line_no):
                        entrypoint_by_file[rel].append(
                            {
                                "file_path": rel,
                                "line": line_no,
                                "symbol": f"{rel}:{line_no}",
                                "kind": "entrypoint",
                            }
                        )
                        break

    all_paths = _trace_candidate_paths(
        all_hits, entrypoint_by_file, repo_index, code_index, call_supergraph=active_supergraph
    )

    if code_index is not None and hasattr(code_index, "file_paths"):
        in_scope_file_list = [
            rel
            for raw in code_index.file_paths()
            if (rel := _safe_rel(raw, root)) and _in_scope(rel, target_set, exclude_tuple)
        ]
    else:
        in_scope_file_list = [
            rel for rel in sorted(repo_index.files) if _in_scope(rel, target_set, exclude_tuple)
        ]

    poisoning_alerts = _scan_repo_poisoning(
        root,
        [*in_scope_file_list, *iac_secret_paths],
        target_set,
        exclude_tuple,
        max_files,
    )

    scan_breakdown = _build_scan_breakdown(
        files_indexed=files_indexed,
        all_entrypoints=all_entrypoints,
        all_hits=all_hits,
        iac_findings=iac_findings,
        secret_findings=secret_findings,
        all_paths=all_paths,
        root=root,
    )
    baseline_project_map = _build_baseline_project_map(
        in_scope_files=in_scope_file_list,
        languages=languages,
        frameworks=frameworks,
        files_indexed=files_indexed,
        in_scope_routes=in_scope_routes,
        all_entrypoints=all_entrypoints,
        all_anomalies=all_anomalies,
        all_defenses=all_defenses,
        all_hits=all_hits,
        iac_findings=iac_findings,
        secret_findings=secret_findings,
        root=root,
    )

    result: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "languages": languages,
        "frameworks": frameworks,
        "summary": {
            "files_indexed": files_indexed,
            "entrypoints_count": len(all_entrypoints),
            "routes_count": len(in_scope_routes),
            "authz_anomalies_count": len(all_anomalies),
            "business_logic_anomalies_count": len(business_logic_anomalies),
            "offline_hits_count": len(all_hits),
            "cve_hits_count": len(all_cves),
            "reachable_cves_count": reachable_cves_count,
            "imported_only_cves_count": imported_only_cves_count,
            "unreachable_cves_count": unreachable_cves_count,
            "defenses_count": len(all_defenses),
            "candidate_paths_count": len(all_paths),
            "iac_findings_count": len(iac_findings),
            "secret_findings_count": len(secret_findings),
            "poisoning_alerts_count": len(poisoning_alerts),
        },
        "entrypoints": all_entrypoints[:MAX_ENTRYPOINTS],
        "route_anomalies": all_anomalies[:MAX_ROUTE_ANOMALIES],
        "business_logic_anomalies": business_logic_anomalies[:MAX_BUSINESS_LOGIC_ANOMALIES],
        "offline_hits": all_hits[:MAX_OFFLINE_HITS],
        "dependency_cves": all_cves[:MAX_DEPENDENCY_CVES],
        "defenses": all_defenses[:MAX_DEFENSES],
        "candidate_paths": all_paths[:MAX_CANDIDATE_PATHS],
        "matched_knowledge_cards": matched_cards[:MAX_KNOWLEDGE_CARDS],
        "iac_findings": iac_findings[:MAX_IAC_FINDINGS],
        "secret_findings": secret_findings[:MAX_SECRET_FINDINGS],
        "poisoning_alerts": poisoning_alerts[:MAX_POISONING_ALERTS],
        "scan_breakdown": scan_breakdown,
        "baseline_project_map": baseline_project_map,
    }

    domain = normalize_audit_domain(audit_domain, "security")
    if domain_includes(domain, "security"):
        try:
            from app.services.reachable_sca import analyze_reachable_sca

            sca_result = analyze_reachable_sca(root, online_osv=False)
            sca_findings = sca_result.get("findings") if isinstance(sca_result, dict) else []
            priority_findings = [
                {
                    "cve_id": item.get("cve_id"),
                    "ecosystem": item.get("ecosystem"),
                    "package": item.get("package"),
                    "installed_version": item.get("installed_version"),
                    "fixed_version": item.get("fixed_version"),
                    "severity": item.get("severity"),
                    "reachability": item.get("reachability"),
                    "manifest_path": _safe_rel(item.get("manifest_path"), root),
                    "import_sites": list(item.get("import_sites") or ())[:3],
                    "call_sites": list(item.get("call_sites") or ())[:3],
                }
                for item in (sca_findings or ())
                if isinstance(item, dict)
                and item.get("reachability") in {"reachable_confirmed", "imported_only"}
            ][:15]
            result["reachable_sca"] = {
                "summary": dict(sca_result.get("summary") or {})
                if isinstance(sca_result, dict)
                else {},
                "top_reachable_cves": priority_findings,
            }
        except Exception:
            logging.getLogger(__name__).warning(
                "Non-fatal reachable SCA scan failed during recon_model build",
                exc_info=True,
            )
    if domain_includes(domain, "quality"):
        result["quality_hotspots"] = _filter_hotspot_payload(
            _run_quality_analyzer(root, max_files=max_files),
            root,
            target_set,
            exclude_tuple,
        )
    if domain_includes(domain, "performance"):
        result["performance_hotspots"] = _filter_hotspot_payload(
            _run_performance_analyzer(root, max_files=max_files),
            root,
            target_set,
            exclude_tuple,
        )
    return result


def _prioritize_for_targets(
    items: list[dict[str, Any]],
    targets: set[str] | None,
    file_keys: tuple[str, ...],
    limit: int,
) -> list[dict[str, Any]]:
    if not items:
        return []
    if not targets:
        return items[:limit]
    matched = [item for item in items if any(item.get(k) in targets for k in file_keys)]
    if matched:
        return matched[:limit]
    return items[: min(limit, 3)]


def format_recon_prompt_context(
    recon_model: dict[str, Any] | None,
    *,
    target_files: Collection[str] | None = None,
    max_chars: int = 4500,
) -> str:
    """Format a compact Phase 0 recon context block bounded to max_chars."""
    if not recon_model or max_chars <= 0:
        return ""
    targets: set[str] | None = None
    if target_files is not None:
        targets = {
            str(p).replace("\\", "/").removeprefix("/workspace/").lstrip("./")
            for p in target_files
            if p
        } or None

    summary = recon_model.get("summary") or {}
    languages = ", ".join(recon_model.get("languages") or ()) or "unknown"
    frameworks = ", ".join(recon_model.get("frameworks") or ()) or "none detected"
    lines = [
        "## Phase 0 Recon Summary",
        f"Languages: {languages} | Frameworks: {frameworks}",
        (
            f"Files: {summary.get('files_indexed', 0)}, "
            f"Entrypoints: {summary.get('entrypoints_count', 0)}, "
            f"Routes: {summary.get('routes_count', 0)}, "
            f"Authz anomalies: {summary.get('authz_anomalies_count', 0)}, "
            f"Offline hits: {summary.get('offline_hits_count', 0)}, "
            f"CVEs: {summary.get('cve_hits_count', 0)}, "
            f"Defenses: {summary.get('defenses_count', 0)}, "
            f"Candidate paths: {summary.get('candidate_paths_count', 0)}, "
            f"IaC: {summary.get('iac_findings_count', 0)}, "
            f"Secrets: {summary.get('secret_findings_count', 0)}"
        ),
    ]

    anomalies = _prioritize_for_targets(
        list(recon_model.get("route_anomalies") or ()), targets, ("file_path",), 10
    )
    if anomalies:
        lines.append("\n### Authz Route Anomalies")
        for item in anomalies:
            lines.append(
                f"- {item.get('method')} {item.get('path')} ({item.get('file_path')}:{item.get('line')}) "
                f"[{item.get('guard_status')}]: {item.get('anomaly_reason')}"
            )

    biz_anomalies = _prioritize_for_targets(
        list(recon_model.get("business_logic_anomalies") or ()), targets, ("file_path",), 8
    )
    if biz_anomalies:
        lines.append("\n### Business Logic & IDOR Anomalies")
        for item in biz_anomalies:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] ({item.get('kind')}) "
                f"{item.get('method')} {item.get('path')} ({item.get('file_path')}:{item.get('line')}): "
                f"{item.get('evidence')}"
            )

    server_only_facts = list(recon_model.get("server_only_storage_facts") or ())[:10]
    if server_only_facts:
        lines.append("\n### Server-Only Storage Facts (Counter-Evidence)")
        for fact in server_only_facts:
            cols = ",".join(str(c) for c in (fact.get("columns") or ())[:4])
            col_suffix = f" [{cols}]" if cols else ""
            lines.append(
                f"- {fact.get('storage_kind')}:{fact.get('target_name')}{col_suffix}: "
                f"{fact.get('reason')}"
            )

    paths = _prioritize_for_targets(
        list(recon_model.get("candidate_paths") or ()), targets, ("file_path", "sink_file"), 10
    )
    if paths:
        lines.append("\n### Candidate Entrypoint-to-Sink Paths")
        for item in paths:
            chain = " -> ".join(str(h) for h in (item.get("hops") or ())[:5])
            lines.append(f"- [{item.get('cwe_id') or item.get('pattern_id')}] {chain}")

    hits = _prioritize_for_targets(
        list(recon_model.get("offline_hits") or ()), targets, ("file_path",), 12
    )
    if hits:
        lines.append("\n### Offline Vuln DB Code Hits")
        for item in hits:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('pattern_id')} ({item.get('cwe_id') or 'N/A'}): {item.get('title')}"
            )

    cves = list(recon_model.get("dependency_cves") or ())[:8]
    if cves:
        lines.append("\n### Dependency CVEs")
        for item in cves:
            fixed = f" -> fix {item.get('fixed_version')}" if item.get("fixed_version") else ""
            reach = f" [{item['reachability']}]" if item.get("reachability") else ""
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}]{reach} {item.get('id')} "
                f"{item.get('package')}@{item.get('installed_version')}{fixed} "
                f"({item.get('manifest_path')})"
            )

    entrypoints = _prioritize_for_targets(
        list(recon_model.get("entrypoints") or ()), targets, ("file_path",), 10
    )
    if entrypoints:
        lines.append("\n### Detected Entrypoints")
        for item in entrypoints:
            lines.append(
                f"- {item.get('file_path')}:{item.get('line')} [{item.get('kind')}] {item.get('symbol')}"
            )

    defenses = _prioritize_for_targets(
        list(recon_model.get("defenses") or ()), targets, ("file_path",), 8
    )
    if defenses:
        lines.append("\n### Known Defenses & Guards")
        for item in defenses:
            lines.append(
                f"- [{item.get('category')}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('scope')}"
            )

    cards = list(recon_model.get("matched_knowledge_cards") or ())[:6]
    if cards:
        lines.append("\n### Matched Knowledge Cards")
        for card in cards:
            title = card.get("title") or card.get("name") or card.get("id") or "card"
            cwe = card.get("cwe_id") or ""
            guidance = card.get("remediation") or card.get("summary") or card.get("check") or ""
            suffix = f" ({cwe})" if cwe else ""
            lines.append(f"- {title}{suffix}: {str(guidance)[:140]}")

    iac_items = _prioritize_for_targets(
        list(recon_model.get("iac_findings") or ()), targets, ("file_path",), 6
    )
    if iac_items:
        lines.append("\n### IaC Misconfigurations")
        for item in iac_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('rule_id')}: {item.get('title')}"
            )

    secret_items = _prioritize_for_targets(
        list(recon_model.get("secret_findings") or ()), targets, ("file_path",), 6
    )
    if secret_items:
        lines.append("\n### Redacted Secret Findings")
        for item in secret_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('rule_id')} ({item.get('match_preview') or '****'})"
            )

    poison_items = _prioritize_for_targets(
        list(recon_model.get("poisoning_alerts") or ()), targets, ("file_path",), 6
    )
    if poison_items:
        lines.append("\n### Suspected Prompt Poisoning Alerts")
        for item in poison_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('kind')}"
            )

    def _append_hotspot_section(
        heading: str,
        payload: Any,
        metric_keys: tuple[tuple[str, str], ...],
    ) -> None:
        if not isinstance(payload, dict) or not payload:
            return
        hotspots_raw = payload.get("hotspots")
        raw_metrics = payload.get("metrics_summary")
        metrics = raw_metrics if isinstance(raw_metrics, dict) else {}
        hotspots_list = [
            (str(path), float(score))
            for path, score in (hotspots_raw.items() if isinstance(hotspots_raw, dict) else ())
        ]
        if not hotspots_list and not metrics:
            return
        hotspots_list.sort(key=lambda kv: (-kv[1], kv[0]))
        if targets:
            matched = [pair for pair in hotspots_list if pair[0] in targets]
            selected = matched[:10] if matched else hotspots_list[:3]
        else:
            selected = hotspots_list[:10]
        lines.append(f"\n### {heading}")
        metric_parts = [
            f"{label}: {metrics[key]}"
            for key, label in metric_keys
            if key in metrics and metrics[key] is not None
        ]
        if metric_parts:
            lines.append(", ".join(metric_parts))
        for path, score in selected:
            lines.append(f"- {path} (score {score:.1f})")

    _append_hotspot_section(
        "Code Quality Hotspots",
        recon_model.get("quality_hotspots"),
        (
            ("files_scanned", "Files"),
            ("total_findings", "Findings"),
            ("max_cyclomatic_complexity", "Max CC"),
            ("max_cognitive_complexity", "Max CogC"),
            ("clone_cluster_count", "Clones"),
            ("circular_dependency_count", "Cycles"),
        ),
    )
    _append_hotspot_section(
        "Performance Hotspots",
        recon_model.get("performance_hotspots"),
        (
            ("files_scanned", "Files"),
            ("total_findings", "Findings"),
            ("n_plus_one_count", "N+1"),
            ("blocking_async_count", "Blocking async"),
            ("redos_count", "ReDoS"),
            ("quadratic_count", "O(N^2)"),
        ),
    )

    text = "\n".join(lines).strip()
    if len(text) <= max_chars:
        return text
    cutoff = text.rfind("\n", 0, max(0, max_chars - 4))
    if cutoff > max_chars // 2:
        return text[:cutoff].rstrip() + "\n..."
    return text[: max(0, max_chars - 3)].rstrip() + "..."


__all__ = ["build_recon_model", "format_recon_prompt_context"]
