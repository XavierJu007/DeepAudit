"""End-to-end integration tests for Wave 16 quality, performance, and report wiring."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Template

from app.services.audit_engine.performance_pkg import analyze_performance_hotspots
from app.services.audit_engine.quality_pkg import analyze_code_quality
from app.services.report_generator_pkg.publication_context import build_agent_publication_context
from app.services.report_generator_pkg.templates_publication import PUBLICATION_REPORT_TEMPLATE


def test_w16_perf_runner_discovers_php_rust_csharp_sql_and_dedups(tmp_path: Path) -> None:
    (tmp_path / "svc.php").write_text(
        "<?php\nforeach ($ids as $id) {\n    $pdo->query('SELECT * FROM users WHERE id=' . $id);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "lib.rs").write_text(
        'async fn handle() {\n    let _ = std::fs::read_to_string("a.txt");\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "Svc.cs").write_text(
        "public class Svc { public void Run(Task<int> t) { var x = t.Result; } }\n",
        encoding="utf-8",
    )
    (tmp_path / "query.sql").write_text("SELECT * FROM orders;\n", encoding="utf-8")

    result = analyze_performance_hotspots(tmp_path)
    summary = result["metrics_summary"]
    assert summary["files_scanned"] == 4
    assert summary["total_findings"] >= 3
    assert "sql_orm_count" in summary
    assert summary["sql_orm_count"] >= 1
    assert {
        "files_scanned",
        "total_findings",
        "by_category",
        "by_severity",
        "n_plus_one_count",
        "blocking_async_count",
        "redos_count",
        "quadratic_count",
        "sql_orm_count",
    }.issubset(summary.keys())

    keys = [(f["rule_id"], f["file_path"], f["line_start"]) for f in result["findings"]]
    assert len(keys) == len(set(keys))


def test_w16_quality_runner_handles_modern_langs_and_arch_smells(tmp_path: Path) -> None:
    (tmp_path / "a.rb").write_text(
        "def bad\n  f = File.open('x.txt')\n  f.read\nrescue\nend\n",
        encoding="utf-8",
    )
    (tmp_path / "b.rs").write_text(
        "trait Big {\n" + "".join(f"  fn m{i}(&self);\n" for i in range(16)) + "}\n",
        encoding="utf-8",
    )
    (tmp_path / "c.cs").write_text(
        'class C { void F() { try { var s = new FileStream("a", FileMode.Open); } catch {} } }\n',
        encoding="utf-8",
    )
    (tmp_path / "d.php").write_text(
        "<?php\nfunction f($p) { $h = fopen($p, 'r'); return stream_get_contents($h); }\n",
        encoding="utf-8",
    )
    (tmp_path / "cycle_a.py").write_text("import cycle_b\n", encoding="utf-8")
    (tmp_path / "cycle_b.py").write_text("import cycle_a\n", encoding="utf-8")

    result = analyze_code_quality(tmp_path)
    summary = result["metrics_summary"]
    assert summary["files_scanned"] == 6
    assert summary["total_findings"] >= 3
    assert "architecture_smell_count" in summary
    assert {
        "files_scanned",
        "total_findings",
        "by_category",
        "by_severity",
        "max_cyclomatic_complexity",
        "max_cognitive_complexity",
        "clone_cluster_count",
        "circular_dependency_count",
        "architecture_smell_count",
    }.issubset(summary.keys())


def test_w16_publication_report_renders_quality_perf_domains_and_escapes_xss() -> None:
    task_meta = {
        "id": "w16-e2e-001",
        "project_name": "w16-e2e-repo",
        "security_score": 80.0,
        "analyzed_files": 10,
    }
    findings = [
        {
            "id": "perf-1",
            "title": "N+1 Query <script>alert(1)</script>",
            "severity": "high",
            "issue_domain": "performance",
            "vulnerability_type": "n_plus_one_query",
            "file_path": "src/api.rs",
            "line_start": 12,
            "domain_metrics": {
                "bottleneck_kind": "n_plus_one",
                "complexity_before": "O(N)",
                "complexity_after": "O(1)",
                "expected_gain": "10x",
            },
        },
        {
            "id": "qual-1",
            "title": "God Trait",
            "severity": "medium",
            "issue_domain": "quality",
            "vulnerability_type": "god_class",
            "file_path": "src/core.py",
            "line_start": 3,
            "domain_metrics": {"cyclomatic": 18, "cognitive": 24},
        },
    ]
    repo_stats = {
        "quality_hotspots": {"hotspots": {"src/core.py": 82.5}, "metrics_summary": {}},
        "performance_hotspots": {"hotspots": {"src/api.rs": 91.0}, "metrics_summary": {}},
    }
    ctx = build_agent_publication_context(
        task_meta,
        findings,
        locale="zh",
        audit_domain="all",
        repo_stats=repo_stats,
    )
    assert ctx["show_qp_summary"] is True
    html = Template(PUBLICATION_REPORT_TEMPLATE, autoescape=True).render(**ctx)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
