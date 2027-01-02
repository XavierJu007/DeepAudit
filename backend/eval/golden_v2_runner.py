"""Deterministic runner for the ShadowLens v34 Golden Complex-Chain Benchmark v2."""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Mapping
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.second_order_bridge import build_second_order_bridges
from app.services.audit_engine.vuln_db.iac_secrets import redact_secret_text, scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

BENCHMARK_VERSION = "v34.0-golden-v2"
DEFAULT_GOLDEN_V2_DIR: Path = Path(__file__).resolve().parent / "fixtures" / "golden_v2"

_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_ALLOWED_KINDS = frozenset({"true_positive", "negative_control"})
_ALLOWED_LANGUAGES = frozenset(
    "java python typescript go php csharp ruby rust graphql iac c polyglot".split()
)
_REQUIRED_FIELDS = (
    "case_id",
    "kind",
    "language",
    "framework",
    "category",
    "expected_cwes",
    "expected_rule_prefixes",
    "requires_call_chain",
    "min_chain_hops",
    "entrypoint_hint",
    "sink_hint",
    "description",
)
_SKIP_DIRS = frozenset(
    ".git .hg .svn .venv venv node_modules __pycache__ target dist build "
    ".next .nuxt .gradle .mvn .idea vendor coverage .mypy_cache .pytest_cache .ruff_cache".split()
)
_HOST_PATH_RE = re.compile(
    r"(?:file://|(?<![A-Za-z0-9_.\-/]))(?:/private)?(?:/Users/|/home/|/var/folders/|/tmp/)[^\s\"'`,;:\]\)}<>]*"
    r"|(?<![A-Za-z0-9_.\-\\])[A-Za-z]:\\Users\\[^\s\"'`,;:\]\)}<>]*"
)
_MAX_SNIPPET_CHARS = 220


def _validate_case_id(raw_id: Any) -> str:
    if not isinstance(raw_id, str) or not raw_id:
        raise ValueError("case_id must be a non-empty string")
    if (
        "\x00" in raw_id
        or ".." in raw_id
        or "/" in raw_id
        or "\\" in raw_id
        or PurePosixPath(raw_id).is_absolute()
        or PureWindowsPath(raw_id).is_absolute()
        or bool(PureWindowsPath(raw_id).drive)
    ):
        raise ValueError(f"Invalid case_id (path traversal or absolute path rejected): {raw_id!r}")
    if not _CASE_ID_RE.fullmatch(raw_id):
        raise ValueError(f"Invalid case_id format: {raw_id!r}")
    return raw_id


def _validate_case_meta(raw: Any, *, source_label: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{source_label}: case metadata must be a JSON object")
    missing = [key for key in _REQUIRED_FIELDS if key not in raw]
    if missing:
        raise ValueError(f"{source_label}: missing required field(s): {', '.join(missing)}")

    case_id = _validate_case_id(raw["case_id"])
    kind = raw["kind"]
    if not isinstance(kind, str) or kind not in _ALLOWED_KINDS:
        raise ValueError(f"{case_id}: invalid kind {kind!r}")
    language = raw["language"]
    if not isinstance(language, str) or language not in _ALLOWED_LANGUAGES:
        raise ValueError(f"{case_id}: invalid language {language!r}")

    expected_cwes = raw["expected_cwes"]
    if not isinstance(expected_cwes, list) or not all(
        isinstance(item, str) and _CWE_RE.fullmatch(item) for item in expected_cwes
    ):
        raise ValueError(f"{case_id}: expected_cwes must be a list of CWE-<digits> strings")
    if kind == "true_positive" and not expected_cwes:
        raise ValueError(f"{case_id}: true_positive cases require non-empty expected_cwes")

    prefixes = raw["expected_rule_prefixes"]
    if not isinstance(prefixes, list) or not all(
        isinstance(item, str) and item for item in prefixes
    ):
        raise ValueError(f"{case_id}: expected_rule_prefixes must be a list of non-empty strings")

    requires_call_chain = raw["requires_call_chain"]
    if not isinstance(requires_call_chain, bool):
        raise ValueError(f"{case_id}: requires_call_chain must be a boolean")

    hops = raw["min_chain_hops"]
    if not isinstance(hops, int) or isinstance(hops, bool) or hops < 0:
        raise ValueError(f"{case_id}: min_chain_hops must be a non-negative integer")

    for key in ("framework", "category", "entrypoint_hint", "sink_hint", "description"):
        if not isinstance(raw[key], str):
            raise ValueError(f"{case_id}: {key} must be a string")

    return {
        "case_id": case_id,
        "kind": kind,
        "language": language,
        "framework": raw["framework"],
        "category": raw["category"],
        "expected_cwes": list(expected_cwes),
        "expected_rule_prefixes": list(prefixes),
        "requires_call_chain": requires_call_chain,
        "min_chain_hops": hops,
        "entrypoint_hint": raw["entrypoint_hint"],
        "sink_hint": raw["sink_hint"],
        "description": raw["description"],
    }


def _resolve_case_dir(fixtures_root: Path, case_id: str) -> Path:
    safe_id = _validate_case_id(case_id)
    candidate = fixtures_root / safe_id
    if candidate.is_symlink():
        raise ValueError(f"Case directory symlink rejected for {safe_id!r}")
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(fixtures_root):
        raise ValueError(f"Case directory escapes fixtures root for {safe_id!r}")
    return resolved


def _redact_host_paths(text: str, *, extra_roots: tuple[str, ...] = ()) -> str:
    cleaned = text
    for root_str in extra_roots:
        if root_str:
            cleaned = cleaned.replace(root_str, "<case_root>")
    return _HOST_PATH_RE.sub("<redacted-path>", cleaned)


def _sanitize_value(value: Any, *, extra_roots: tuple[str, ...] = ()) -> Any:
    if isinstance(value, str):
        return _redact_host_paths(value, extra_roots=extra_roots)
    if isinstance(value, dict):
        return {
            _redact_host_paths(str(k), extra_roots=extra_roots): _sanitize_value(
                v, extra_roots=extra_roots
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, extra_roots=extra_roots) for item in value]
    return value


def _relative_finding_path(raw_path: str, root: Path) -> str:
    normalized = raw_path.replace("\\", "/")
    root_posix = root.as_posix().rstrip("/")
    if root_posix and normalized.startswith(f"{root_posix}/"):
        return normalized[len(root_posix) + 1 :]
    if normalized == root_posix:
        return "."
    if normalized.startswith("/") or bool(PureWindowsPath(raw_path).drive):
        return "<redacted-path>"
    return normalized


def _collect_rel_paths(root: Path) -> list[str]:
    rel_paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _SKIP_DIRS:
                continue
            if (current / dirname).is_symlink():
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()
            if rel == "case.json":
                continue
            resolved = fpath.resolve(strict=False)
            if resolved.is_relative_to(root) and resolved.is_file():
                rel_paths.append(rel)
    return rel_paths


def _normalize_finding(raw: Mapping[str, Any], source: str, root: Path) -> dict[str, Any]:
    raw_snippet = str(raw.get("snippet") or "")
    snippet = redact_secret_text(raw_snippet)[:_MAX_SNIPPET_CHARS]
    raw_line = raw.get("line")
    line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) else 0
    return {
        "source": source,
        "rule_id": str(raw.get("rule_id") or raw.get("pattern_id") or ""),
        "cwe_id": str(raw.get("cwe_id") or "").strip().upper(),
        "severity": str(raw.get("severity") or ""),
        "category": str(raw.get("category") or ""),
        "file_path": _relative_finding_path(str(raw.get("file_path") or ""), root),
        "line": line,
        "snippet": snippet,
    }


def _finding_matches(
    finding: Mapping[str, Any],
    expected_cwes: frozenset[str],
    expected_rule_prefixes: tuple[str, ...],
) -> bool:
    cwe_id = str(finding.get("cwe_id") or "").strip().upper()
    if cwe_id not in expected_cwes:
        return False
    if not expected_rule_prefixes:
        return True
    rule_id = str(finding.get("rule_id") or "")
    return any(rule_id.startswith(prefix) for prefix in expected_rule_prefixes)


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def _compute_metrics(
    cases: list[dict[str, Any]], *, wall_ms: float | None = None
) -> dict[str, Any]:
    total = len(cases)
    tp_cases = [c for c in cases if c["kind"] == "true_positive"]
    nc_cases = [c for c in cases if c["kind"] == "negative_control"]
    tp = sum(1 for c in tp_cases if c["matched"])
    fn = len(tp_cases) - tp
    fp = sum(1 for c in nc_cases if int(c["finding_count"]) > 0)
    cc_required = [c for c in cases if c["requires_call_chain"]]
    cc_pool = cc_required if cc_required else cases

    result: dict[str, Any] = {
        "total_cases": total,
        "true_positive_cases": len(tp_cases),
        "negative_control_cases": len(nc_cases),
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "negative_control_fp": fp,
        "recall": _ratio(tp, tp + fn),
        "precision": _ratio(tp, tp + fp),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "call_chain_reachability": _ratio(
            sum(1 for c in cc_pool if c["call_chain_reachable"]), len(cc_pool)
        ),
    }
    if wall_ms is not None:
        result["wall_ms"] = round(wall_ms, 2)
    return result


def discover_golden_v2_cases(fixtures_dir: Path | None = None) -> list[dict[str, Any]]:
    """Discover and validate Golden v2 cases from manifest.json or sorted */case.json dirs."""
    root = (fixtures_dir if fixtures_dir is not None else DEFAULT_GOLDEN_V2_DIR).resolve(
        strict=False
    )
    if not root.exists():
        return []
    if not root.is_dir():
        raise ValueError("fixtures_dir must be a directory")

    manifest_path = root / "manifest.json"
    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    if manifest_path.exists():
        if manifest_path.is_symlink() or not manifest_path.resolve(strict=False).is_relative_to(
            root
        ):
            raise ValueError("manifest.json symlink or path escape rejected")
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(doc, Mapping) or not isinstance(doc.get("cases"), list):
            raise ValueError("manifest.json must contain a 'cases' list")
        for idx, item in enumerate(doc["cases"]):
            meta = _validate_case_meta(item, source_label=f"manifest.json[{idx}]")
            case_id = str(meta["case_id"])
            if case_id in seen_ids:
                raise ValueError(f"Duplicate case_id in manifest.json: {case_id}")
            seen_ids.add(case_id)
            cases.append(meta)
        return cases

    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.name.startswith(".") or not child.is_dir():
            continue
        if child.is_symlink():
            raise ValueError(f"Case directory symlink rejected: {child.name!r}")
        case_json = child / "case.json"
        if not case_json.exists():
            continue
        if case_json.is_symlink() or not case_json.resolve(strict=False).is_relative_to(root):
            raise ValueError(f"case.json symlink or path escape rejected: {child.name!r}")
        raw = json.loads(case_json.read_text(encoding="utf-8"))
        meta = _validate_case_meta(raw, source_label=f"{child.name}/case.json")
        case_id = str(meta["case_id"])
        if case_id != child.name:
            raise ValueError(f"case_id {case_id!r} does not match directory {child.name!r}")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate case_id: {case_id}")
        seen_ids.add(case_id)
        cases.append(meta)
    return cases


def evaluate_golden_v2_case(
    case_dir: Path,
    case_meta: dict[str, Any],
    *,
    store: OfflineVulnDbStore | None = None,
) -> dict[str, Any]:
    """Evaluate one Golden v2 case across static scanners, graph, routes, truth, and 2nd-order."""
    case_id = _validate_case_id(case_meta.get("case_id"))
    kind = case_meta.get("kind")
    if not isinstance(kind, str) or kind not in _ALLOWED_KINDS:
        raise ValueError(f"{case_id}: invalid kind {kind!r}")
    language = str(case_meta.get("language") or "")
    expected_cwes_raw = case_meta.get("expected_cwes", [])
    if not isinstance(expected_cwes_raw, list) or not all(
        isinstance(item, str) for item in expected_cwes_raw
    ):
        raise ValueError(f"{case_id}: expected_cwes must be a list of strings")
    expected_cwes = tuple(c.strip().upper() for c in expected_cwes_raw if c.strip())
    prefixes_raw = case_meta.get("expected_rule_prefixes", [])
    if not isinstance(prefixes_raw, list) or not all(
        isinstance(item, str) for item in prefixes_raw
    ):
        raise ValueError(f"{case_id}: expected_rule_prefixes must be a list of strings")
    expected_rule_prefixes = tuple(p for p in prefixes_raw if p)
    requires_call_chain = bool(case_meta.get("requires_call_chain", False))
    min_chain_hops_raw = case_meta.get("min_chain_hops", 0)
    min_chain_hops = (
        min_chain_hops_raw
        if isinstance(min_chain_hops_raw, int) and not isinstance(min_chain_hops_raw, bool)
        else 0
    )

    raw_dir_str = str(case_dir)
    root = case_dir.resolve(strict=False)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Case directory not found for {case_id}")
    extra_roots = tuple(sorted({root.as_posix(), str(root), raw_dir_str}, key=len, reverse=True))

    t0 = time.perf_counter()
    active_store = store if store is not None else OfflineVulnDbStore()
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    try:
        code_hits = scan_code_with_offline_db(
            root, exclude_patterns=("case.json",), store=active_store
        )
        findings.extend(_normalize_finding(hit, "code_db", root) for hit in code_hits)
    except Exception as exc:
        errors.append(f"scan_code_with_offline_db:{type(exc).__name__}:{exc}")

    try:
        rel_paths = _collect_rel_paths(root)
        iac_hits, secret_hits = scan_iac_and_secrets(root, rel_paths)
        findings.extend(_normalize_finding(hit, "iac", root) for hit in iac_hits)
        findings.extend(_normalize_finding(hit, "secrets", root) for hit in secret_hits)
    except Exception as exc:
        errors.append(f"scan_iac_and_secrets:{type(exc).__name__}:{exc}")

    supergraph: CallSupergraph | None = None
    sg_symbols = 0
    sg_out_edge_sources = 0
    sg_edge_count = 0
    try:
        with CodeIndex(root) as idx:
            idx.build()
            supergraph = CallSupergraph.from_code_index(idx)
        sg_symbols = len(supergraph.symbols)
        sg_out_edge_sources = len(supergraph.out_edges)
        sg_edge_count = sum(len(edges) for edges in supergraph.out_edges.values())
    except Exception as exc:
        errors.append(f"call_supergraph:{type(exc).__name__}:{exc}")

    route_matrix: dict[str, Any] = {}
    routes: list[Any] = []
    try:
        route_matrix = extract_route_matrix(root)
        raw_routes = route_matrix.get("routes")
        if isinstance(raw_routes, list):
            routes = raw_routes
    except Exception as exc:
        errors.append(f"extract_route_matrix:{type(exc).__name__}:{exc}")

    truth_frameworks: list[str] = []
    truth_sql_sites = 0
    truth_filter_rules = 0
    try:
        truth_public = extract_framework_truth(root).to_public_dict()
        raw_frameworks = truth_public.get("frameworks")
        if isinstance(raw_frameworks, list):
            truth_frameworks = [str(fw) for fw in raw_frameworks]
        raw_sql_sites = truth_public.get("sql_binding_sites")
        if isinstance(raw_sql_sites, list):
            truth_sql_sites = len(raw_sql_sites)
        raw_filter_rules = truth_public.get("filter_rules")
        if isinstance(raw_filter_rules, list):
            truth_filter_rules = len(raw_filter_rules)
    except Exception as exc:
        errors.append(f"extract_framework_truth:{type(exc).__name__}:{exc}")

    second_order_chain_count = 0
    second_order_write_count = 0
    second_order_read_sink_count = 0
    try:
        so_report = build_second_order_bridges(
            root,
            route_matrix=route_matrix or None,
            call_supergraph=supergraph,
        )
        second_order_chain_count = len(so_report.second_order_chains)
        second_order_write_count = len(so_report.writes)
        second_order_read_sink_count = len(so_report.read_sinks)
    except Exception as exc:
        errors.append(f"build_second_order_bridges:{type(exc).__name__}:{exc}")

    matched_findings = (
        [
            f
            for f in findings
            if _finding_matches(f, frozenset(expected_cwes), expected_rule_prefixes)
        ]
        if kind == "true_positive"
        else []
    )
    matched = bool(matched_findings) if kind == "true_positive" else False
    negative_control_fp = bool(findings) if kind == "negative_control" else False
    outcome = (
        ("true_positive" if matched else "false_negative")
        if kind == "true_positive"
        else ("false_positive" if negative_control_fp else "true_negative")
    )
    call_chain_reachable = (
        (not requires_call_chain)
        or sg_out_edge_sources > 0
        or second_order_chain_count > 0
        or bool(routes)
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    result: dict[str, Any] = {
        "case_id": case_id,
        "kind": kind,
        "language": language,
        "framework": str(case_meta.get("framework") or ""),
        "category": str(case_meta.get("category") or ""),
        "expected_cwes": list(expected_cwes),
        "expected_rule_prefixes": list(expected_rule_prefixes),
        "requires_call_chain": requires_call_chain,
        "min_chain_hops": min_chain_hops,
        "outcome": outcome,
        "matched": matched,
        "negative_control_fp": negative_control_fp,
        "finding_count": len(findings),
        "matched_findings": matched_findings,
        "findings": findings,
        "call_chain_reachable": call_chain_reachable,
        "supergraph": {
            "symbols": sg_symbols,
            "out_edge_sources": sg_out_edge_sources,
            "edges": sg_edge_count,
        },
        "route_matrix": {
            "route_count": len(routes),
            "frameworks": list(route_matrix.get("frameworks") or []),
        },
        "framework_truth": {
            "frameworks": truth_frameworks,
            "sql_binding_sites": truth_sql_sites,
            "filter_rules": truth_filter_rules,
        },
        "second_order": {
            "chain_count": second_order_chain_count,
            "write_count": second_order_write_count,
            "read_sink_count": second_order_read_sink_count,
        },
        "errors": errors,
        "wall_ms": wall_ms,
    }
    sanitized: dict[str, Any] = _sanitize_value(result, extra_roots=extra_roots)
    return sanitized


def run_golden_v2_benchmark(fixtures_dir: Path | None = None) -> dict[str, Any]:
    """Run all Golden v2 cases and return versioned benchmark metrics and per-case results."""
    t0 = time.perf_counter()
    root = (fixtures_dir if fixtures_dir is not None else DEFAULT_GOLDEN_V2_DIR).resolve(
        strict=False
    )
    metas = discover_golden_v2_cases(root)
    store = OfflineVulnDbStore()
    case_results: list[dict[str, Any]] = []
    for meta in metas:
        case_dir = _resolve_case_dir(root, str(meta["case_id"]))
        case_results.append(evaluate_golden_v2_case(case_dir, meta, store=store))

    wall_ms = (time.perf_counter() - t0) * 1000.0
    metrics = _compute_metrics(case_results, wall_ms=wall_ms)

    by_language: dict[str, dict[str, Any]] = {}
    for lang in sorted({str(c["language"]) for c in case_results}):
        lang_cases = [c for c in case_results if c["language"] == lang]
        by_language[lang] = _compute_metrics(lang_cases)
    metrics["by_language"] = by_language

    payload: dict[str, Any] = {
        "version": BENCHMARK_VERSION,
        "metrics": metrics,
        "cases": case_results,
    }
    sanitized: dict[str, Any] = _sanitize_value(payload, extra_roots=(str(root), root.as_posix()))
    return sanitized


__all__ = [
    "BENCHMARK_VERSION",
    "DEFAULT_GOLDEN_V2_DIR",
    "discover_golden_v2_cases",
    "evaluate_golden_v2_case",
    "run_golden_v2_benchmark",
]
