"""Shared data structures, finding builder, and facade monkeypatch lookup."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.quality_analyzer"


def _qa_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


@dataclass
class _SourceFile:
    rel_path: str
    language: str
    text: str
    lines: list[str]
    imports: list[tuple[str, int, str]] = field(default_factory=list)
    # (specifier, line, kind) where kind in {"py_abs", "py_rel:<level>", "js_rel", "go_pkg"}


@dataclass
class _AnalysisState:
    findings: list[dict[str, Any]] = field(default_factory=list)
    max_cyclomatic: int = 0
    max_cognitive: int = 0

    def record_complexity(self, cyclomatic: int, cognitive: int) -> None:
        if cyclomatic > self.max_cyclomatic:
            self.max_cyclomatic = cyclomatic
        if cognitive > self.max_cognitive:
            self.max_cognitive = cognitive


def _make_finding(
    *,
    rule_id: str,
    vulnerability_type: str,
    category: str,
    severity: str,
    title: str,
    title_zh: str,
    file_path: str,
    line_start: int,
    line_end: int,
    symbol_name: str | None,
    summary: str,
    domain_metrics: dict[str, Any],
    remediation: str,
) -> dict[str, Any]:
    start = max(1, int(line_start))
    end = max(start, int(line_end))
    return {
        "rule_id": rule_id,
        "issue_domain": "quality",
        "vulnerability_type": vulnerability_type,
        "category": category,
        "severity": severity,
        "title": title,
        "title_zh": title_zh,
        "file_path": file_path,
        "line_start": start,
        "line_end": end,
        "symbol_name": symbol_name,
        "summary": summary,
        "domain_metrics": domain_metrics,
        "remediation": remediation,
    }
