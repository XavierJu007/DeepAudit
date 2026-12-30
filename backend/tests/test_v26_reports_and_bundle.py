"""Tests for v26 publication-grade HTML v2, PDF v2, executive slides, CSV, and deliverable ZIP."""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile

import pytest
from jinja2 import Template

from app.services.deliverable_bundle import build_deliverable_zip, build_findings_csv
from app.services.executive_slide_generator import generate_executive_slides
from app.services.html_report_generator import (
    build_domain_severity_matrix,
    build_remediation_roadmap,
    generate_interactive_html_report,
    resolve_finding_priority,
)
from app.services.report_generator import ReportGenerator


def _sample_task(**overrides) -> dict:
    base = {
        "id": "v26task1-2345-6789-abcd-ef0123456789",
        "project_name": "Acme Payments API",
        "engine_version": "v2",
        "engine_mode": "deep_joern",
        "audit_profile": "deep",
        "status": "completed",
        "branch_name": "main",
        "commit_sha": "abcdef0123456789",
        "security_score": 68.0,
        "analyzed_files": 42,
        "total_files": 50,
        "generated_at": "2026-12-30T08:00:00+00:00",
    }
    base.update(overrides)
    return base


def _sample_findings() -> tuple[list[dict], list[dict], dict]:
    secret_tok = "sk-proj-V26SuperSecret999888"
    gh_tok = "ghp_V26GitHubToken123456789"
    active = [
        {
            "id": "f-crit",
            "title": f"SQL Injection <script>alert(1)</script> {secret_tok}",
            "severity": "critical",
            "issue_domain": "security",
            "vulnerability_type": "sql_injection",
            "cwe_id": "CWE-89",
            "file_path": "api/orders.py",
            "line_start": 42,
            "line_end": 48,
            "description": f"Unsanitized input reaches SQL execution with key {secret_tok}",
            "code_snippet": f'API_KEY = "{secret_tok}"\ncursor.execute(f"SELECT * FROM orders WHERE id={{x}}")',
            "fix_diff": (
                "--- a/api/orders.py\n"
                "+++ b/api/orders.py\n"
                "@@ -42,1 +42,1 @@\n"
                "-cursor.execute(f'SELECT * FROM orders WHERE id={x}')\n"
                "+cursor.execute('SELECT * FROM orders WHERE id=?', (x,))\n"
            ),
            "remediation_guide": "Use parameterized queries.",
            "verification_tier": "tier_a_live_verified",
            "verification_status": "live_confirmed",
            "poc_code": (
                f"curl -H 'Authorization: Bearer {gh_tok}' /api/orders?id=1\n\n"
                f"GET /api/orders?id=1 HTTP/1.1\nHost: target.local\nAuthorization: Bearer {gh_tok}\n"
            ),
            "evidence_chain": [
                {"step": 1, "role": "source", "file_path": "api/orders.py", "line_start": 38, "symbol": "get_order", "explanation": "Query arg"},
                {"step": 2, "role": "sink", "file_path": "api/orders.py", "line_start": 42, "symbol": "execute", "explanation": "SQL sink"},
            ],
        },
        {
            "id": "f-live",
            "title": "Reachable Deserialization CVE",
            "severity": "medium",
            "issue_domain": "security",
            "vulnerability_type": "deserialization",
            "cwe_id": "CWE-502",
            "file_path": "svc/loader.py",
            "line_start": 19,
            "reachability": "reachable_confirmed",
            "verification_tier": "tier_c_static",
        },
        {
            "id": "f-high-perf",
            "title": "N+1 Query in Checkout Loop",
            "severity": "high",
            "issue_domain": "performance",
            "vulnerability_type": "n_plus_one_query",
            "cwe_id": "CWE-400",
            "file_path": "svc/checkout.py",
            "line_start": 105,
            "domain_metrics": {"estimated_complexity": "O(n)", "queries_per_request": 25},
            "poc_code": "curl /should-not-render-on-perf",
            "remediation_guide": "Batch load order items via selectinload.",
        },
        {
            "id": "f-med-qual",
            "title": "Oversized Payment Processor Function",
            "severity": "medium",
            "issue_domain": "quality",
            "vulnerability_type": "oversized_function",
            "file_path": "svc/payment.py",
            "line_start": 12,
            "line_end": 280,
            "domain_metrics": {"cyclomatic_complexity": 34, "loc": 268},
            "remediation_guide": "Extract validation and settlement helpers.",
        },
    ]
    suppressed = [
        {
            "id": "f-sup",
            "title": "Legacy MD5 Checksum",
            "severity": "low",
            "issue_domain": "security",
            "file_path": "legacy/hash.py",
            "line_start": 7,
            "suppression_rule": {
                "status": "accepted_risk",
                "reason": f"Non-crypto cache key; rotated token {secret_tok}",
                "expires_at": "2027-06-30T00:00:00Z",
            },
        }
    ]
    repo_stats = {
        "reachable_sca": {
            "summary": {
                "total_dependencies": 120,
                "total_vulnerabilities": 10,
                "reachable_confirmed": 2,
                "imported_only": 1,
                "unreachable_dependency": 7,
                "noise_reduction_pct": 70.0,
            },
            "top_reachable_cves": [
                {
                    "cve_id": "CVE-2020-14343",
                    "package": "pyyaml",
                    "installed_version": "5.3",
                    "fixed_version": "5.4",
                    "severity": "critical",
                    "reachability": "reachable_confirmed",
                }
            ],
        },
        "quality_hotspots": {
            "hotspots": {"svc/payment.py": 88.0, "svc/checkout.py": 54.0},
            "metrics_summary": {"files_scanned": 42, "max_cyclomatic_complexity": 34},
        },
        "performance_hotspots": {
            "hotspots": {"svc/checkout.py": 76.5},
            "metrics_summary": {"files_scanned": 42, "n_plus_one_count": 3},
        },
    }
    return active, suppressed, repo_stats


def _assert_offline_csp_safe(doc: str, *, expected_script_count: int = 2) -> None:
    assert not re.search(r"<script[^>]+src=", doc, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", doc, re.IGNORECASE)
    assert not re.search(r"<img[^>]+src=", doc, re.IGNORECASE)
    assert "@import" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", doc, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == expected_script_count
    js = scripts[-1]
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in js


def test_priority_roadmap_and_matrix_helpers():
    active, _, _ = _sample_findings()
    assert resolve_finding_priority(active[0]) == "P0"  # critical + live_confirmed
    assert resolve_finding_priority(active[1]) == "P0"  # reachable_confirmed even at medium
    assert resolve_finding_priority(active[2]) == "P1"  # high
    assert resolve_finding_priority(active[3]) == "P2"  # medium
    roadmap = build_remediation_roadmap(active)
    assert [f["id"] for f in roadmap["P0"]] == ["f-crit", "f-live"]
    assert [f["id"] for f in roadmap["P1"]] == ["f-high-perf"]
    assert [f["id"] for f in roadmap["P2"]] == ["f-med-qual"]
    matrix = build_domain_severity_matrix(active)
    assert matrix["security"]["critical"] == 1
    assert matrix["security"]["medium"] == 1
    assert matrix["performance"]["high"] == 1
    assert matrix["quality"]["medium"] == 1


def test_html_report_v2_security_features_redaction_and_suppression():
    active, suppressed, repo_stats = _sample_findings()
    doc = generate_interactive_html_report(
        _sample_task(),
        active,
        repo_stats=repo_stats,
        audit_domain="security",
        suppressed_findings=suppressed,
        locale="en-US",
    )
    _assert_offline_csp_safe(doc, expected_script_count=2)

    # Hero, theme switcher, print, roadmap, SCA, sticky TOC, copy buttons
    assert "ShadowLens Security Audit Report" in doc
    assert 'data-theme="light"' in doc
    assert "sessionStorage" in doc and "prefers-color-scheme" in doc
    assert 'class="score-gauge"' in doc
    assert 'class="matrix-svg"' in doc
    assert "Reachable SCA Noise Reduction" in doc
    assert "70.0%" in doc and "CVE-2020-14343" in doc
    assert "P0 · Immediate Containment" in doc
    assert "P1 · Core Hardening" in doc
    assert "P2 · Technical Debt" in doc
    assert "Copy cURL" in doc and "Copy Burp HTTP" in doc
    assert "Copy Patch" in doc and "Copy Location" in doc
    assert "diff-add" in doc and "diff-del" in doc
    assert "filter-domain" in doc and "filter-tier" in doc
    assert "@media print" in doc

    # Suppressed appendix separated and excluded from active KPI count (4 active, 1 suppressed)
    assert 'id="kpi-total"' in doc
    assert re.search(r'id="kpi-total"[^>]*>.*?<div class="kpi-value[^"]*">4</div>', doc, re.S)
    assert "Suppressed Findings Appendix" in doc
    assert "accepted_risk" in doc and "2027-06-30T00:00:00Z" in doc

    # Pure quality/performance card hides CWE/PoC and shows domain_metrics
    perf_card = re.search(r'<article[^>]*data-domain="performance".*?</article>', doc, re.S)
    assert perf_card is not None
    perf_html = perf_card.group(0)
    assert "CWE-400" not in perf_html
    assert "should-not-render-on-perf" not in perf_html
    assert "Copy cURL" not in perf_html
    assert "queries_per_request" in perf_html and "25" in perf_html

    # Secret redaction & XSS escaping
    assert "sk-proj-V26SuperSecret999888" not in doc
    assert "ghp_V26GitHubToken123456789" not in doc
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "[REDACTED]" in doc


def test_html_report_v2_quality_and_performance_domains():
    active, _, repo_stats = _sample_findings()
    qual_doc = generate_interactive_html_report(
        _sample_task(), active, repo_stats=repo_stats, audit_domain="quality", locale="en-US"
    )
    assert "ShadowLens Code Quality Audit Report" in qual_doc
    assert "Quality Hotspots" in qual_doc
    assert "svc/payment.py" in qual_doc
    assert "OWASP Top 10 (2021) Distribution" not in qual_doc

    perf_doc = generate_interactive_html_report(
        _sample_task(), active, repo_stats=repo_stats, audit_domain="performance", locale="zh"
    )
    assert "ShadowLens 性能审计报告" in perf_doc
    assert "性能瓶颈热点" in perf_doc


def test_pdf_v2_publication_template_context_and_redaction():
    active, suppressed, repo_stats = _sample_findings()
    ctx = ReportGenerator._build_agent_publication_context(
        _sample_task(project_name='Evil "Quote"\nProject'),
        active,
        project='Evil "Quote"\nProject',
        locale="en-US",
        audit_domain="security",
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
    )
    # CSS running strings neutralized against quotes/newlines
    assert "\n" not in ctx["running_project"]
    assert '\\"' in ctx["running_project"]

    rendered = Template(ReportGenerator._PUBLICATION_TEMPLATE, autoescape=True).render(**ctx)
    assert "cover-page" in rendered
    assert "target-counter(attr(href), page)" in rendered
    assert 'class="score-gauge"' in rendered
    assert 'class="matrix-svg"' in rendered
    assert "pdf-diff-block" in rendered and "diff-add" in rendered and "diff-del" in rendered
    assert "Reachable SCA Noise Reduction" in rendered
    assert "Suppressed Findings Appendix" in rendered
    assert "accepted_risk" in rendered
    assert "queries_per_request" in rendered
    assert "should-not-render-on-perf" not in rendered
    assert "sk-proj-V26SuperSecret999888" not in rendered
    assert "ghp_V26GitHubToken123456789" not in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "[REDACTED]" in rendered

    # Real WeasyPrint PDF check (only when native libgobject/pango is installed on the host)
    try:
        pdf_bytes = ReportGenerator.generate_agent_report(
            _sample_task(),
            active,
            project="Acme Payments API",
            locale="en-US",
            audit_domain="security",
            suppressed_findings=suppressed,
            repo_stats=repo_stats,
        )
    except OSError as exc:
        pytest.skip(f"WeasyPrint native libraries unavailable on host: {exc}")
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 10_000
    # WeasyPrint 70 compresses object streams (/ObjStm); decompress streams to count real pages.
    import zlib

    chunks = [pdf_bytes]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.S):
        try:
            chunks.append(zlib.decompress(m.group(1)))
        except zlib.error:
            pass
    assert len(re.findall(rb"/Type\s*/Page\b", b"".join(chunks))) >= 3


def test_executive_slides_structure_controls_and_csp():
    active, suppressed, repo_stats = _sample_findings()

    # Security with reachable_sca -> 5 slides
    sec_deck = generate_executive_slides(
        _sample_task(),
        active,
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
        audit_domain="security",
        locale="en-US",
    )
    _assert_offline_csp_safe(sec_deck, expected_script_count=2)
    assert sec_deck.count('<section class="slide') == 5
    assert "297mm 167mm" in sec_deck
    assert "ArrowRight" in sec_deck and "ArrowLeft" in sec_deck
    assert "grid-mode" in sec_deck and 'e.key === "g"' in sec_deck
    assert "sessionStorage" in sec_deck and "prefers-color-scheme" in sec_deck
    assert "Supply Chain Reachability (SCA)" in sec_deck
    assert "sk-proj-V26SuperSecret999888" not in sec_deck
    assert "<script>alert(1)</script>" not in sec_deck

    # Full-spectrum ("all") with BOTH SCA and hotspots -> 6 focused slides
    all_deck = generate_executive_slides(
        _sample_task(),
        active,
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
        audit_domain="all",
        locale="zh",
    )
    assert all_deck.count('<section class="slide') == 6
    assert "供应链可达性分析" in all_deck
    assert "架构与代码质量热点" in all_deck


def test_findings_csv_bom_formula_neutralization_and_redaction():
    secret = "sk-csv-secret-value-123456"
    active = [
        {
            "title": "=cmd|' /C calc'!A0",
            "severity": "critical",
            "issue_domain": "security",
            "file_path": "+evil.py",
            "line_start": 10,
            "description": f"-formula with {secret}",
            "remediation_guide": "@SUM(1+1)",
        },
        {
            "title": "\tleading-tab",
            "severity": "low",
            "issue_domain": "quality",
            "file_path": "a.py",
            "description": "\rleading-cr",
        },
    ]
    suppressed = [
        {
            "title": "Suppressed item",
            "severity": "info",
            "issue_domain": "security",
            "file_path": "b.py",
            "suppression_rule": {"status": "wont_fix", "reason": f"=HYPERLINK('{secret}')"},
        }
    ]
    csv_bytes = build_findings_csv(active, suppressed_findings=suppressed, locale="en-US")
    assert csv_bytes.startswith(b"\xef\xbb\xbf")
    assert secret.encode("utf-8") not in csv_bytes

    rows = list(csv.reader(io.StringIO(csv_bytes.decode("utf-8-sig"))))
    assert rows[0][0] == "State"
    assert len(rows) == 4  # header + 2 active + 1 suppressed
    assert rows[1][4] == "'=cmd|' /C calc'!A0"
    assert rows[1][5] == "'+evil.py"
    assert rows[1][13].startswith("'-formula with [REDACTED]")
    assert rows[1][14] == "'@SUM(1+1)"
    assert rows[2][4] == "'\tleading-tab"
    assert rows[2][13] == "'\rleading-cr"
    assert rows[3][0] == "suppressed"
    assert rows[3][11].startswith("'=HYPERLINK(")


def test_deliverable_zip_contents_optional_artifacts_and_determinism():
    active, suppressed, repo_stats = _sample_findings()
    task = _sample_task()
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}

    full_zip_1 = build_deliverable_zip(
        task=task,
        project_name="Acme Payments API",
        active_findings=active,
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
        audit_domain="security",
        locale="en-US",
        pdf_bytes=b"%PDF-1.7\nfake-test-pdf",
        sbom_doc=sbom,
    )
    full_zip_2 = build_deliverable_zip(
        task=task,
        project_name="Acme Payments API",
        active_findings=active,
        suppressed_findings=suppressed,
        repo_stats=repo_stats,
        audit_domain="security",
        locale="en-US",
        pdf_bytes=b"%PDF-1.7\nfake-test-pdf",
        sbom_doc=sbom,
    )
    assert full_zip_1 == full_zip_2

    with zipfile.ZipFile(io.BytesIO(full_zip_1)) as zf:
        names = zf.namelist()
        assert names == [
            "01_interactive_report.html",
            "02_executive_report.pdf",
            "03_executive_slides.html",
            "04_audit_report.md",
            "05_findings.sarif.json",
            "06_remediation_tracker.csv",
            "07_fixes.patch",
            "08_sbom.cdx.json",
            "README.txt",
        ]
        assert zf.read("02_executive_report.pdf").startswith(b"%PDF")
        assert zf.read("06_remediation_tracker.csv").startswith(b"\xef\xbb\xbf")
        sarif = json.loads(zf.read("05_findings.sarif.json").decode("utf-8"))
        assert sarif["version"] == "2.1.0"
        assert zf.read("07_fixes.patch").decode("utf-8").startswith("--- a/api/orders.py")
        readme = zf.read("README.txt").decode("utf-8")
        assert "Acme Payments API" in readme and "sha256:" in readme
        assert "sk-proj-V26SuperSecret999888" not in zf.read("01_interactive_report.html").decode("utf-8")
        assert "sk-proj-V26SuperSecret999888" not in zf.read("04_audit_report.md").decode("utf-8")

    # Gracefully skip optional PDF, patch (explicit empty), and SBOM
    minimal_zip = build_deliverable_zip(
        task=task,
        project_name="Acme Minimal",
        active_findings=[],
        audit_domain="quality",
        locale="zh",
        pdf_bytes=None,
        patch_text="",
        sbom_doc=None,
    )
    with zipfile.ZipFile(io.BytesIO(minimal_zip)) as zf:
        names = zf.namelist()
        assert "02_executive_report.pdf" not in names
        assert "07_fixes.patch" not in names
        assert "08_sbom.cdx.json" not in names
        assert "01_interactive_report.html" in names
        assert "03_executive_slides.html" in names
        assert "04_audit_report.md" in names
        assert "05_findings.sarif.json" in names
        assert "06_remediation_tracker.csv" in names
        assert "README.txt" in names
