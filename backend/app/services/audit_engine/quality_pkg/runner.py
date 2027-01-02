"""Public entrypoint orchestrating multi-language code quality analysis."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .clones import _detect_code_clones
from .constants import _SEVERITY_WEIGHT
from .dependencies import _detect_circular_dependencies
from .files_and_metrics import _collect_source_files
from .models import _AnalysisState, _qa_attr
from .python_analyzer import _analyze_python_file
from .ts_lang_analyzer import _analyze_ts_file


def analyze_code_quality(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Run deterministic multi-language code quality analysis under ``project_root``."""
    collect_files = _qa_attr("_collect_source_files", _collect_source_files)
    analyze_python = _qa_attr("_analyze_python_file", _analyze_python_file)
    analyze_ts = _qa_attr("_analyze_ts_file", _analyze_ts_file)
    detect_clones = _qa_attr("_detect_code_clones", _detect_code_clones)
    detect_cycles = _qa_attr("_detect_circular_dependencies", _detect_circular_dependencies)
    severity_weight = _qa_attr("_SEVERITY_WEIGHT", _SEVERITY_WEIGHT)

    root = Path(project_root).resolve()
    sources = collect_files(root, max_files)
    state = _AnalysisState()

    for src in sources:
        if src.language == "python":
            analyze_python(src, state)
        else:
            analyze_ts(src, state)

    clone_cluster_count = detect_clones(sources, state)
    circular_dependency_count = detect_cycles(sources, root, state)

    by_category: dict[str, int] = defaultdict(int)
    by_severity: dict[str, int] = defaultdict(int)
    raw_scores: dict[str, float] = defaultdict(float)

    for finding in state.findings:
        by_category[finding["category"]] += 1
        by_severity[finding["severity"]] += 1
        raw_scores[finding["file_path"]] += severity_weight.get(finding["severity"], 3.0)

    hotspots = {
        path: round(min(100.0, score), 2)
        for path, score in sorted(raw_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    }

    return {
        "hotspots": hotspots,
        "metrics_summary": {
            "files_scanned": len(sources),
            "total_findings": len(state.findings),
            "by_category": dict(sorted(by_category.items())),
            "by_severity": dict(sorted(by_severity.items())),
            "max_cyclomatic_complexity": state.max_cyclomatic,
            "max_cognitive_complexity": state.max_cognitive,
            "clone_cluster_count": clone_cluster_count,
            "circular_dependency_count": circular_dependency_count,
        },
        "findings": state.findings,
    }
