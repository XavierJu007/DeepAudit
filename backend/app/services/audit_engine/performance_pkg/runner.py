"""Repository-wide multi-language performance hotspot orchestration."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from app.services.audit_engine.ast_context import _detect_language

from .constants import _SEVERITY_WEIGHTS
from .go_analyzer import _analyze_go
from .java_analyzer import _analyze_java
from .js_ts_analyzer import _analyze_js_ts
from .patterns_and_files import _iter_source_files, _read_source_file
from .python_analyzer import _analyze_python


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
        lang = _detect_language(rel_path)
        if lang == "python":
            all_findings.extend(_analyze_python(rel_path, source))
        elif lang in {"javascript", "typescript", "tsx"}:
            all_findings.extend(_analyze_js_ts(rel_path, source, lang))
        elif lang == "java":
            all_findings.extend(_analyze_java(rel_path, source))
        elif lang == "go":
            all_findings.extend(_analyze_go(rel_path, source))

    # Normalize per-file hotspot scores to 0..100, sorted descending.
    raw_scores: dict[str, float] = {}
    by_category: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    n_plus_one_count = 0
    blocking_async_count = 0
    redos_count = 0
    quadratic_count = 0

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
        },
        "findings": all_findings,
    }
