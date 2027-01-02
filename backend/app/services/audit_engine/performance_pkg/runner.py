"""Repository-wide multi-language performance hotspot orchestration."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from app.services.audit_engine.ast_context import _detect_language

from .constants import _SEVERITY_WEIGHTS
from .csharp_analyzer import _analyze_csharp
from .go_analyzer import _analyze_go
from .java_analyzer import _analyze_java
from .js_ts_analyzer import _analyze_js_ts
from .patterns_and_files import _iter_source_files, _read_source_file
from .php_analyzer import _analyze_php
from .python_analyzer import _analyze_python
from .rust_analyzer import _analyze_rust
from .sql_orm_analyzer import _analyze_sql_orm

_EXTRA_PERF_SUFFIX_LANG: dict[str, str] = {
    ".php": "php",
    ".phtml": "php",
    ".rs": "rust",
    ".cs": "csharp",
    ".sql": "sql",
}


def _detect_perf_language(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in _EXTRA_PERF_SUFFIX_LANG:
        return _EXTRA_PERF_SUFFIX_LANG[ext]
    return _detect_language(rel_path)


def analyze_performance_hotspots(project_root: Path, *, max_files: int = 2500) -> dict[str, Any]:
    """Analyze a repository directory for multi-language performance bottlenecks."""
    root = Path(project_root)
    files = _iter_source_files(root, max_files)
    all_findings: list[dict[str, Any]] = []
    files_scanned = 0

    for rel_path, full_path in files:
        source = _read_source_file(full_path)
        if source is None:
            continue
        files_scanned += 1
        lang = _detect_perf_language(rel_path)
        file_findings: list[dict[str, Any]] = []
        if lang == "python":
            file_findings.extend(_analyze_python(rel_path, source))
        elif lang in {"javascript", "typescript", "tsx"}:
            file_findings.extend(_analyze_js_ts(rel_path, source, lang))
        elif lang == "java":
            file_findings.extend(_analyze_java(rel_path, source))
        elif lang == "go":
            file_findings.extend(_analyze_go(rel_path, source))
        elif lang == "php":
            file_findings.extend(_analyze_php(rel_path, source))
        elif lang == "rust":
            file_findings.extend(_analyze_rust(rel_path, source))
        elif lang == "csharp":
            file_findings.extend(_analyze_csharp(rel_path, source))
        file_findings.extend(_analyze_sql_orm(rel_path, source, lang))
        all_findings.extend(file_findings)

    # Deduplicate overlapping findings emitted by language + cross-language SQL/ORM passes.
    seen_keys: set[tuple[str, str, int]] = set()
    deduped_findings: list[dict[str, Any]] = []
    for finding in all_findings:
        key = (
            str(finding.get("rule_id") or finding.get("vulnerability_type") or ""),
            str(finding["file_path"]),
            int(finding["line_start"]),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped_findings.append(finding)
    all_findings = deduped_findings

    # Normalize per-file hotspot scores to 0..100, sorted descending.
    raw_scores: dict[str, float] = {}
    by_category: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    n_plus_one_count = 0
    blocking_async_count = 0
    redos_count = 0
    quadratic_count = 0
    sql_orm_count = 0

    for finding in all_findings:
        fp = finding["file_path"]
        sev = finding["severity"]
        vtype = finding["vulnerability_type"]
        raw_scores[fp] = raw_scores.get(fp, 0.0) + _SEVERITY_WEIGHTS.get(sev, 5.0)
        by_category[finding["category"]] += 1
        by_severity[sev] += 1
        if vtype == "n_plus_one_query":
            n_plus_one_count += 1
        elif vtype == "blocking_in_async":
            blocking_async_count += 1
        elif vtype == "redos_pattern":
            redos_count += 1
        elif vtype in {"quadratic_lookup", "loop_string_concat"}:
            quadratic_count += 1
        if finding.get("category") == "sql_orm" or str(finding.get("rule_id", "")).startswith(
            "perf-sql-"
        ):
            sql_orm_count += 1

    hotspots = {
        fp: round(min(100.0, score), 1)
        for fp, score in sorted(raw_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    }

    return {
        "hotspots": hotspots,
        "metrics_summary": {
            "files_scanned": files_scanned,
            "total_findings": len(all_findings),
            "by_category": dict(by_category),
            "by_severity": dict(by_severity),
            "n_plus_one_count": n_plus_one_count,
            "blocking_async_count": blocking_async_count,
            "redos_count": redos_count,
            "quadratic_count": quadratic_count,
            "sql_orm_count": sql_orm_count,
        },
        "findings": all_findings,
    }
