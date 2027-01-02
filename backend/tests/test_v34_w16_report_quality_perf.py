"""Tests for Quality & Performance domain breakdown, hotspots, metrics, and XSS escaping in reports."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Any
from unittest.mock import patch

import pytest
from jinja2 import Template

from app.services.executive_slide_generator import generate_executive_slides
from app.services.html_report_generator import generate_interactive_html_report
from app.services.report_generator import ReportGenerator
from app.services.report_generator_pkg.publication_context import build_agent_publication_context
from app.services.report_generator_pkg.templates_publication import PUBLICATION_REPORT_TEMPLATE


class _XssHtmlAuditor(HTMLParser):
    """Verify rendered HTML emits zero executable scripts, event handlers, or active external URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.script_count = 0
        self.event_handlers: list[tuple[str, str]] = []
        self.dangerous_urls: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low_tag = tag.lower()
        if low_tag == "script":
            self.script_count += 1
        for k, v in attrs:
            lk = k.lower()
            val = (v or "").strip().lower()
            if lk.startswith("on"):
                self.event_handlers.append((low_tag, lk))
            if lk in {"src", "href", "action", "formaction"} and val.startswith(
                ("javascript:", "vbscript:", "data:text/html")
            ):
                self.dangerous_urls.append((low_tag, lk, v or ""))


def _sample_task(**overrides: Any) -> dict[str, Any]:
    task: dict[str, Any] = {
        "id": "v34-w16-qp7-0001",
        "project_name": "ShadowLens Quality & Perf Demo",
        "engine_version": "v2",
        "engine_mode": "deep_joern",
        "branch_name": "main",
        "commit_sha": "a9e6fbd123456789",
        "security_score": 74.0,
        "analyzed_files": 24,
        "generated_at": "2027-01-02T12:00:00+00:00",
    }
    task.update(overrides)
    return task


def _mixed_findings() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = [
        {
            "id": "sec-1",
            "title": "SQL Injection in Order Query",
            "severity": "critical",
            "issue_domain": "security",
            "vulnerability_type": "sql_injection",
            "cwe_id": "CWE-89",
            "file_path": "api/orders.py",
            "line_start": 42,
            "description": "Unsanitized order_id interpolated into SQL.",
            "is_verified": True,
        },
        {
            "id": "perf-1",
            "title": "N+1 Query in Checkout Service",
            "severity": "high",
            "issue_domain": "performance",
            "vulnerability_type": "n_plus_one_query",
            "file_path": "svc/checkout.py",
            "line_start": 88,
            "description": "Per-item SQL select runs inside loop.",
            "domain_metrics": {
                "bottleneck_kind": "n_plus_one_query",
                "complexity_before": "O(N) DB round-trips",
                "complexity_after": "O(1) batched query",
                "expected_gain": "10x-40x faster p99 checkout latency",
                "loop_depth": 1,
            },
        },
        {
            "id": "qual-1",
            "title": "High Complexity in Settlement Engine",
            "severity": "medium",
            "issue_domain": "quality",
            "vulnerability_type": "high_cyclomatic_complexity",
            "file_path": "svc/settlement.py",
            "line_start": 15,
            "line_end": 180,
            "description": "Deeply nested branching increases regression risk.",
            "domain_metrics": {
                "cyclomatic": 28,
                "cognitive": 34,
                "loc": 165,
            },
        },
    ]
    repo_stats: dict[str, Any] = {
        "quality_hotspots": {
            "hotspots": {"svc/settlement.py": 82.5, "svc/legacy.py": 45.0},
            "metrics_summary": {
                "files_scanned": 24,
                "total_findings": 3,
                "max_cyclomatic_complexity": 28,
                "max_cognitive_complexity": 34,
                "clone_cluster_count": 2,
                "circular_dependency_count": 1,
            },
        },
        "performance_hotspots": {
            "hotspots": {"svc/checkout.py": 91.0},
            "metrics_summary": {
                "files_scanned": 24,
                "total_findings": 2,
                "n_plus_one_count": 2,
                "blocking_async_count": 1,
                "redos_count": 0,
            },
        },
    }
    return findings, repo_stats


def test_security_only_report_stays_crisp_and_uncluttered() -> None:
    sec_findings: list[dict[str, Any]] = [
        {
            "id": "sec-only-1",
            "title": "Command Injection in Runner",
            "severity": "critical",
            "issue_domain": "security",
            "vulnerability_type": "command_injection",
            "cwe_id": "CWE-78",
            "file_path": "app/runner.py",
            "line_start": 19,
            "description": "Shell command constructed from user arg.",
        }
    ]

    for locale in ("en", "zh"):
        ctx = build_agent_publication_context(
            _sample_task(),
            sec_findings,
            locale=locale,
            audit_domain="security",
            repo_stats={},
        )
        assert ctx["domain_counts"] == {"security": 1, "quality": 0, "performance": 0}
        assert ctx["show_qp_summary"] is False
        assert ctx["quality_summary"] is None
        assert ctx["performance_summary"] is None
        assert ctx["qp_hotspot_findings"] == []

        rendered = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=True).render(**ctx)
        assert 'id="qp-section"' not in rendered
        assert "Quality &amp; Performance Breakdown" not in rendered
        assert "质量与性能维度分布及热点" not in rendered
        assert "Top Quality &amp; Performance Metrics" not in rendered
        assert "重点质量与性能指标明细" not in rendered

    empty_ctx = build_agent_publication_context(
        _sample_task(),
        [],
        locale="en",
        audit_domain="security",
        repo_stats={},
    )
    assert empty_ctx["show_qp_summary"] is False
    empty_rendered = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=True).render(**empty_ctx)
    assert 'id="qp-section"' not in empty_rendered


@pytest.mark.parametrize("locale", ["en", "zh"])
def test_quality_and_performance_breakdown_and_hotspots_bilingual(locale: str) -> None:
    findings, repo_stats = _mixed_findings()
    ctx = build_agent_publication_context(
        _sample_task(),
        findings,
        locale=locale,
        audit_domain="all",
        repo_stats=repo_stats,
    )

    assert ctx["domain_counts"] == {"security": 1, "quality": 1, "performance": 1}
    assert ctx["show_qp_summary"] is True
    assert ctx["quality_summary"] is not None
    assert ctx["performance_summary"] is not None
    assert ctx["quality_summary"]["finding_count"] == 1
    assert ctx["quality_summary"]["hotspot_count"] == 2
    assert ctx["quality_summary"]["top_hotspots"][0]["file_path"] == "svc/settlement.py"
    assert ctx["quality_summary"]["top_hotspots"][0]["count"] == 1
    assert ctx["performance_summary"]["finding_count"] == 1
    assert ctx["performance_summary"]["hotspot_count"] == 1
    assert ctx["performance_summary"]["top_hotspots"][0]["file_path"] == "svc/checkout.py"
    assert len(ctx["qp_hotspot_findings"]) == 2

    rendered = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=True).render(**ctx)
    assert 'id="qp-section"' in rendered
    assert "svc/checkout.py" in rendered
    assert "svc/settlement.py" in rendered
    assert "n_plus_one_query" in rendered
    assert "O(N) DB round-trips" in rendered
    assert "O(1) batched query" in rendered
    assert "10x-40x faster p99 checkout latency" in rendered
    assert "28" in rendered
    assert "34" in rendered

    if locale == "en":
        for expected in (
            "Quality &amp; Performance Breakdown &amp; Hotspots",
            "Quality Hotspots",
            "Performance Hotspots",
            "Top Quality &amp; Performance Metrics",
            "Bottleneck Kind",
            "Expected Gain",
            "Cyclomatic Complexity",
            "Cognitive Complexity",
            "Clone Clusters",
            "Circular Dependencies",
            "N+1 Queries",
            "Security",
            "Quality",
            "Performance",
        ):
            assert expected in rendered
    else:
        for expected in (
            "质量与性能维度分布及热点",
            "代码质量热点",
            "性能瓶颈热点",
            "重点质量与性能指标明细",
            "瓶颈类型",
            "预期收益",
            "圈复杂度",
            "认知复杂度",
            "代码克隆簇",
            "循环依赖数",
            "N+1 查询数",
            "安全",
            "质量",
            "性能",
        ):
            assert expected in rendered


def test_finding_derived_hotspots_and_zero_metric_preservation() -> None:
    findings: list[dict[str, Any]] = [
        {
            "id": "q-only-1",
            "title": "Complex Parser",
            "severity": "high",
            "issue_domain": "quality",
            "file_path": "core/parser.py",
            "line_start": 10,
            "domain_metrics": {"cyclomatic": 0, "cognitive": 22},
        },
        {
            "id": "p-only-1",
            "title": "Blocking HTTP Call",
            "severity": "high",
            "issue_domain": "performance",
            "file_path": "core/client.py",
            "line_start": 55,
            "domain_metrics": {
                "bottleneck_kind": "event_loop_blocking",
                "complexity_before": "Serializes loop",
                "complexity_after": "Async offload",
                "expected_gain": "Prevents p99 spikes",
            },
        },
    ]
    # Include only performance_hotspots in repo_stats to ensure quality_summary still
    # aggregates quality findings cleanly rather than misattributing performance hotspots.
    stats = {
        "performance_hotspots": {
            "hotspots": {"core/client.py": 77.0},
            "metrics_summary": {"blocking_async_count": 1},
        }
    }
    ctx = build_agent_publication_context(
        _sample_task(),
        findings,
        locale="en",
        audit_domain="all",
        repo_stats=stats,
    )
    assert ctx["show_qp_summary"] is True
    q_sum = ctx["quality_summary"]
    p_sum = ctx["performance_summary"]
    assert q_sum is not None and p_sum is not None
    assert q_sum["top_hotspots"][0]["file_path"] == "core/parser.py"
    q_labels = {str(m["label"]): str(m["value"]) for m in q_sum["metrics"]}
    assert q_labels["Max Cyclomatic Complexity"] == "0"
    assert q_labels["Max Cognitive Complexity"] == "22"
    assert p_sum["top_hotspots"][0]["file_path"] == "core/client.py"

    # Quality-only domain report preserves zero cyclomatic value in summary table
    rendered = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=True).render(**ctx)
    assert "core/parser.py:10" in rendered
    assert "core/client.py:55" in rendered
    assert "Prevents p99 spikes" in rendered


@pytest.mark.parametrize("autoescape", [True, False])
def test_strict_xss_escaping_and_secret_redaction_across_all_fields(autoescape: bool) -> None:
    xss_script = "<script>alert(1)</script>"
    xss_img = '"><img src=x onerror=alert(1)>'
    xss_style = "</style><script>alert(1)</script><style>"
    dummy_secret = "sk-proj-W16ReportSecretKey1234567890"

    findings: list[dict[str, Any]] = [
        {
            "id": f"perf-{xss_script}",
            "title": f"Slow Loop {xss_script} {dummy_secret}",
            "severity": 'high"><script>alert(1)</script>',
            "issue_domain": "performance",
            "vulnerability_type": "n_plus_one_query",
            "file_path": f"app/{xss_script}/orders{xss_img}.py",
            "line_start": 12,
            "description": f"Desc {xss_script} {dummy_secret}",
            "domain_metrics": {
                "bottleneck_kind": f"n_plus_one_{xss_script}",
                "complexity_before": f"O(N)_{xss_img}",
                "complexity_after": f"O(1)_{xss_script}",
                "expected_gain": f"5x faster {xss_script} with {dummy_secret}",
                f"custom_{xss_script}": f"val_{xss_img}",
            },
        },
        {
            "id": "qual-xss",
            "title": f"Complex Fn {xss_img}",
            "severity": "medium",
            "issue_domain": "quality",
            "file_path": f"svc/{xss_script}.py",
            "line_start": 33,
            "domain_metrics": {
                "cyclomatic": f"25{xss_script}",
                "cognitive": f"30{xss_img}",
            },
        },
    ]
    repo_stats: dict[str, Any] = {
        "quality_hotspots": {
            "hotspots": {f"svc/{xss_script}.py": 90.0},
            "metrics_summary": {
                f"key_{xss_script}": f"val {xss_script} {dummy_secret}",
            },
        },
        "performance_hotspots": {
            "hotspots": {f"app/{xss_script}/orders{xss_img}.py": 85.0},
            "metrics_summary": {
                "expected_gain": f"gain_{xss_script}",
            },
        },
    }
    suppressed = [
        {
            "title": f"Sup {xss_script}",
            "severity": "low",
            "issue_domain": "quality",
            "file_path": f"sup/{xss_script}.py",
            "line_start": 7,
            "suppression_rule": {
                "status": f"wont_fix_{xss_img}",
                "reason": f"Reason {xss_script} {dummy_secret}",
            },
        }
    ]

    task = _sample_task(
        project_name=f"Proj {xss_style} {xss_script} {dummy_secret}",
        branch_name=f"main-{xss_script}",
        commit_sha=f"abc-{xss_script}",
    )
    ctx = build_agent_publication_context(
        task,
        findings,
        project=task["project_name"],
        locale="en",
        audit_domain="all",
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
    )

    rendered = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=autoescape).render(**ctx)
    auditor = _XssHtmlAuditor()
    auditor.feed(rendered)
    auditor.close()
    assert auditor.script_count == 0
    assert auditor.event_handlers == []
    assert auditor.dangerous_urls == []

    assert xss_script not in rendered
    assert "<img src=x onerror=alert(1)>" not in rendered
    assert "</style><script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert dummy_secret not in rendered
    assert "[REDACTED]" in rendered

    # Interactive HTML & Executive Slides also keep quality/performance XSS escaped
    html_doc = generate_interactive_html_report(
        task,
        findings,
        repo_stats=repo_stats,
        audit_domain="all",
        locale="en",
        suppressed_findings=suppressed,
    )
    assert xss_script not in html_doc
    assert "<img src=x onerror=alert(1)>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert dummy_secret not in html_doc

    slides_doc = generate_executive_slides(
        task,
        findings,
        repo_stats=repo_stats,
        audit_domain="all",
        locale="en",
        suppressed_findings=suppressed,
    )
    assert xss_script not in slides_doc
    assert "<img src=x onerror=alert(1)>" not in slides_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in slides_doc
    assert dummy_secret not in slides_doc


def test_agent_pdf_generation_with_quality_perf_findings() -> None:
    findings, repo_stats = _mixed_findings()
    captured_html: list[str] = []

    orig_render_pdf = ReportGenerator._render_pdf

    def _spy_render_pdf(context: dict[str, Any], *, template_str: str | None = None) -> bytes:
        rendered = Template(template_str or ReportGenerator._TEMPLATE, autoescape=True).render(
            **context
        )
        captured_html.append(rendered)
        return orig_render_pdf(context, template_str=template_str)

    with patch.object(ReportGenerator, "_render_pdf", side_effect=_spy_render_pdf):
        try:
            pdf_bytes = ReportGenerator.generate_agent_report(
                _sample_task(),
                findings,
                locale="zh",
                audit_domain="all",
                repo_stats=repo_stats,
            )
            assert pdf_bytes.startswith(b"%PDF")
        except OSError:
            pytest.skip("WeasyPrint native libraries unavailable on host")

    assert len(captured_html) == 1
    assert "质量与性能维度分布及热点" in captured_html[0]
    assert "10x-40x faster p99 checkout latency" in captured_html[0]
