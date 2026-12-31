"""Tests for ShadowLens v30.0 offline interactive HTML report v2 upgrades."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from app.services.html_report_generator import (
    HTML_REPORT_CSP,
    generate_interactive_html_report,
    render_side_by_side_diff,
)

EXPECTED_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src data:; font-src data:;"
)


def _sample_task(**overrides) -> dict:
    base = {
        "id": "v30-task-0001",
        "project_name": "ShadowLens v30 Target",
        "engine_version": "v2",
        "engine_mode": "deep_joern",
        "audit_profile": "deep",
        "status": "completed",
        "security_score": 58.0,
        "analyzed_files": 20,
        "total_files": 24,
        "generated_at": "2026-12-31T08:00:00+00:00",
    }
    base.update(overrides)
    return base


def _v30_findings() -> list[dict]:
    return [
        {
            "id": "f-dom-xss",
            "title": "DOM XSS via innerHTML sink",
            "severity": "critical",
            "issue_domain": "security",
            "vulnerability_type": "xss",
            "cwe_id": "CWE-79",
            "file_path": "web/viewer.js",
            "line_start": 18,
            "description": "Location hash flows into innerHTML without escaping.",
            "code_snippet": "el.innerHTML = location.hash.slice(1);",
            "fix_code": (
                "--- a/web/viewer.js\n"
                "+++ b/web/viewer.js\n"
                "@@ -17,3 +17,3 @@\n"
                " function render(el) {\n"
                "-  el.innerHTML = location.hash.slice(1);\n"
                "+  el.textContent = location.hash.slice(1);\n"
                " }\n"
            ),
            "verification_tier": "tier_a_live_verified",
            "patch_status": "patch_verified",
            "poc_code": (
                "curl -i -sS 'https://target.example/view#<img src=x onerror=alert(1)>'\n\n"
                "GET /view HTTP/1.1\nHost: target.example\n"
            ),
            "verification_artifact": {
                "verification_mode": "browser_live_proof",
                "browser_live_proof": {
                    "confirmed": True,
                    "mode": "dom_xss",
                    "evidence_summary": "Canary triggered in headless Chromium on hash load.",
                },
                "sanitizer_proof": {
                    "verdict": "bypassable",
                    "sink_kind": "xss",
                    "reasoning": "Single-pass strip misses nested tag mutation.",
                    "surviving_payloads": [
                        {
                            "payload": "<scr<script>ipt>alert(1)</script>",
                            "technique": "nested_strip",
                            "reason": "Tag rebuilt after replace.",
                        }
                    ],
                },
            },
            "finding_metadata": {
                "external_verification": {
                    "source": "nornelle",
                    "verifypack_id": "VP-NORNELLE-2026-001",
                    "summary": "Replayed end-to-end against live preview container.",
                }
            },
            "evidence_chain": [
                {
                    "step": 1,
                    "role": "source",
                    "file_path": "web/viewer.js",
                    "line_start": 10,
                    "symbol": "location.hash",
                    "explanation": "Attacker-controlled URL fragment.",
                },
                {
                    "step": 2,
                    "role": "propagator",
                    "file_path": "web/viewer.js",
                    "line_start": 14,
                    "symbol": "decodeHash",
                    "explanation": "Decodes fragment without sanitizing.",
                },
                {
                    "step": 3,
                    "role": "sink",
                    "file_path": "web/viewer.js",
                    "line_start": 18,
                    "symbol": "el.innerHTML",
                    "explanation": "Unsafe DOM HTML sink.",
                },
            ],
        },
        {
            "id": "f-sqli-df",
            "title": "SQL Injection via dataflow_path",
            "severity": "high",
            "issue_domain": "security",
            "vulnerability_type": "sql_injection",
            "cwe_id": "CWE-89",
            "file_path": "api/search.py",
            "line_start": 44,
            "description": "Search term concatenated into raw SQL.",
            "code_snippet": "cur.execute('SELECT * FROM items WHERE q=' + q)",
            "verification_tier": "tier_a_poc",
            "poc_code": "python3 exploit_sqli.py --id 1",
            "dataflow_path": [
                {
                    "step": 1,
                    "role": "source",
                    "file_path": "api/routes.py",
                    "line_start": 12,
                    "symbol": "search_handler",
                },
                {
                    "step": 2,
                    "role": "sink",
                    "file_path": "api/search.py",
                    "line_start": 44,
                    "symbol": "cur.execute",
                },
            ],
            "finding_metadata": {
                "sanitizer_proof": {
                    "verdict": "sound",
                    "sink_kind": "sql_injection",
                    "reasoning": "Parameterized binding prevents query modification.",
                }
            },
        },
        {
            "id": "f-qual-unv",
            "title": "Large helper function",
            "severity": "medium",
            "issue_domain": "quality",
            "vulnerability_type": "oversized_function",
            "file_path": "svc/billing.py",
            "line_start": 9,
            "description": "Function exceeds recommended cyclomatic complexity.",
            "verification_tier": "unverified",
            "verification_artifact": {
                "browser_live_proof": {
                    "confirmed": False,
                    "mode": "reflected_xss",
                    "evidence_summary": "Should not badge as confirmed.",
                }
            },
        },
        {
            "id": "f-perf-info",
            "title": "Repeated regex compilation in loop",
            "severity": "low",
            "issue_domain": "performance",
            "vulnerability_type": "regex_in_loop",
            "file_path": "svc/parser.py",
            "line_start": 88,
            "description": "Compile regex once at module level.",
        },
    ]


def test_strict_offline_csp_and_zero_external_resources() -> None:
    assert HTML_REPORT_CSP == EXPECTED_CSP
    doc = generate_interactive_html_report(_sample_task(), _v30_findings(), locale="en-US")

    expected_meta = f'<meta http-equiv="Content-Security-Policy" content="{EXPECTED_CSP}">'
    assert expected_meta in doc
    head = doc.split("</head>", 1)[0]
    assert expected_meta in head

    # Zero active external resource references anywhere in the generated report.
    assert not re.search(r"<script[^>]+src\s*=", doc, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href\s*=", doc, re.IGNORECASE)
    assert not re.search(r"<img[^>]+src\s*=", doc, re.IGNORECASE)
    assert not re.search(r"@import\s+url\(", doc, re.IGNORECASE)
    assert "@import" not in doc.lower()
    assert not re.search(r"url\(\s*['\"]?https?:", doc, re.IGNORECASE)
    assert not re.search(r"<a[^>]+href\s*=\s*['\"]?https?:", doc, re.IGNORECASE)
    # The finding's https:// target URL must only exist escaped as text / JSON payload, never active HTML.
    assert "https://target.example/view" in doc
    assert "fonts.googleapis.com" not in doc.lower()
    assert "cdn." not in doc.lower()


def test_inline_script_passes_node_syntax_check_and_safe_dom() -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    doc = generate_interactive_html_report(_sample_task(), _v30_findings(), locale="en-US")
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", doc, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 2

    # First script is strictly JSON payload
    payload = json.loads(scripts[0])
    assert len(payload["findings"]) == 4

    # Second script must parse cleanly with node --check and avoid unsafe sinks
    js_code = scripts[1]
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in js_code
    assert "navigator.clipboard" in js_code
    assert 'document.execCommand("copy")' in js_code

    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(js_code)
        tmp_js = Path(tf.name)
    try:
        proc = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"node --check failed: {proc.stderr}"
    finally:
        tmp_js.unlink(missing_ok=True)


def test_v30_provenance_pills_svg_diagrams_filters_diff_and_roadmap() -> None:
    doc = generate_interactive_html_report(_sample_task(), _v30_findings(), locale="en-US")

    # 1. Provenance pills
    assert "Nornelle VerifyPack · VP-NORNELLE-2026-001" in doc
    assert "Replayed end-to-end against live preview container." in doc
    assert "Browser Live Proof · dom_xss" in doc
    assert "Canary triggered in headless Chromium on hash load." in doc
    assert "Sanitizer Bypass Proven" in doc
    assert "Single-pass strip misses nested tag mutation." in doc
    assert "nested_strip" in doc
    assert "Sanitizer Sound" in doc
    assert "Parameterized binding prevents query modification." in doc
    # Unconfirmed browser_live_proof must NOT badge as proven
    assert "Should not badge as confirmed." not in doc
    assert "Browser Live Proof · reflected_xss" not in doc

    # 2. Inline SVG call-chain / attack-path diagrams rendered for BOTH evidence_chain and dataflow_path
    assert doc.count('<svg class="dag-svg"') == 2
    assert "web/viewer.js:10" in doc
    assert "web/viewer.js:18" in doc
    assert "api/routes.py:12" in doc
    assert "api/search.py:44" in doc
    assert "SOURCE" in doc and "PROPAGATOR" in doc and "SINK" in doc

    # 3. Copyable PoC buttons (cURL, Burp HTTP, raw PoC fallback, Patch, Location)
    assert "Copy cURL" in doc
    assert "Copy Burp HTTP" in doc
    assert "Copy PoC" in doc
    assert "Copy Patch" in doc
    assert "Copy Location" in doc

    # 4. Side-by-side HTML diff table with line numbers and +/- tinting
    assert 'class="diff-sbs-table"' in doc
    assert 'class="diff-ln diff-ln-del mono">18</td>' in doc
    assert 'class="diff-ln diff-ln-add mono">18</td>' in doc
    assert "diff-del" in doc and "diff-add" in doc

    # 5. Interactive filter bar options + data-* attributes
    for opt in (
        'option value="all"',
        'option value="critical"',
        'option value="high"',
        'option value="medium"',
        'option value="low"',
        'option value="info"',
        'option value="security"',
        'option value="quality"',
        'option value="performance"',
        'option value="tier_a_live_verified"',
        'option value="nornelle_verified"',
        'option value="browser_live_proof"',
        'option value="patch_verified"',
        'option value="unverified"',
    ):
        assert opt in doc
    assert "Clear Filters" in doc
    assert 'data-has-nornelle="true"' in doc
    assert 'data-has-browser-proof="true"' in doc
    assert 'data-sanitizer-verdict="bypassable"' in doc
    assert 'data-sanitizer-verdict="sound"' in doc
    assert 'data-sources="tier_a_live_verified nornelle_verified browser_live_proof patch_verified"' in doc
    assert 'data-patch-status="patch_verified"' in doc

    # 6. Executive Remediation Roadmap summary table:
    # P0=1 (f-dom-xss), P1=1 (f-sqli-df), P2=2 (f-qual-unv, f-perf-info)
    # live_verified=1/4 (25.0%), patch_verified=1/4 (25.0%), browser_proof=1, nornelle=1
    rm_match = re.search(
        r'<table[^>]*id="remediation-roadmap-summary".*?</table>', doc, re.DOTALL
    )
    assert rm_match is not None
    rm_html = rm_match.group(0)
    assert "Live-Verified Rate" in rm_html
    assert "Patch-Verified Rate" in rm_html
    assert "Browser Live Proof" in rm_html
    assert "Nornelle Verified" in rm_html
    assert "25.0%" in rm_html
    assert "(1/4)" in rm_html
    assert re.search(
        r'<td class="mono tone-crit">1</td>\s*'
        r'<td class="mono">1</td>\s*'
        r'<td class="mono">2</td>\s*'
        r'<td class="mono tone-verified">25.0%.*?\(1/4\).*?</td>\s*'
        r'<td class="mono tone-verified">25.0%.*?\(1/4\).*?</td>\s*'
        r'<td class="mono">1</td>\s*'
        r'<td class="mono">1</td>',
        rm_html,
        re.DOTALL,
    )


def test_strict_xss_escaping_across_all_v30_fields() -> None:
    p1 = "<script>alert(1)</script>"
    p2 = '"><img src=x onerror=alert(1)>'
    finding = {
        "id": f"xss-{p1}",
        "title": f"Title {p1} {p2}",
        "severity": "critical",
        "issue_domain": "security",
        "vulnerability_type": "xss",
        "cwe_id": "CWE-79",
        "file_path": f"app/{p2}.py",
        "line_start": 5,
        "description": f"Desc {p1} {p2}",
        "code_snippet": f"x = '{p1}'  # {p2}",
        "poc_code": f"curl 'http://target.local/?q={p1}{p2}'",
        "fix_code": (
            "--- a/app/xss.py\n"
            "+++ b/app/xss.py\n"
            "@@ -1,1 +1,1 @@\n"
            f"-render('{p1}')\n"
            f"+render(escape('{p2}'))\n"
        ),
        "evidence_chain": [
            {
                "step": 1,
                "role": f"source {p1}",
                "file_path": f"src/{p2}.py",
                "line_start": 3,
                "symbol": f"fn_{p1}",
                "explanation": f"expl {p2}",
                "code_snippet": f"snip {p1}",
            },
            {
                "step": 2,
                "role": "sink",
                "file_path": "sink.py",
                "line_start": 9,
                "symbol": f"sink_{p2}",
            },
        ],
        "finding_metadata": {
            "external_verification": {
                "source": "nornelle",
                "verifypack_id": f"VP-{p1}",
                "summary": f"summary {p2}",
            }
        },
        "verification_artifact": {
            "verification_mode": "browser_live_proof",
            "browser_live_proof": {
                "confirmed": True,
                "mode": f"dom_xss {p1}",
                "evidence_summary": f"browser {p2}",
            },
            "sanitizer_proof": {
                "verdict": "bypassable",
                "reasoning": f"reason {p1} {p2}",
                "surviving_payloads": [
                    {
                        "payload": f"{p1}{p2}",
                        "technique": f"tech {p1}",
                        "reason": f"why {p2}",
                    }
                ],
            },
        },
    }
    doc = generate_interactive_html_report(
        _sample_task(project_name=f"Proj {p1} {p2}"),
        [finding],
        locale="en-US",
    )

    assert p1 not in doc
    assert p2 not in doc
    assert "<img src=x onerror=alert(1)>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in doc

    # Inline JSON block must have zero raw angle brackets or ampersands
    json_match = re.search(
        r'<script id="shadowlens-data" type="application/json">(.*?)</script>',
        doc,
        re.DOTALL,
    )
    assert json_match is not None
    raw_json = json_match.group(1)
    assert "<" not in raw_json and ">" not in raw_json and "&" not in raw_json

    # Direct side-by-side diff helper check
    diff_html = render_side_by_side_diff(
        f"--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,1 @@\n-{p1}\n-{p2}\n+safe()\n"
    )
    assert p1 not in diff_html and p2 not in diff_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in diff_html
    assert 'class="diff-code diff-empty"' in diff_html


def test_empty_findings_report_roadmap_zero_division_safe() -> None:
    doc = generate_interactive_html_report(_sample_task(), [], locale="zh")
    assert "0.0%" in doc
    assert "(0/0)" in doc
    assert 'option value="nornelle_verified"' in doc
    assert 'option value="browser_live_proof"' in doc
    assert f'<meta http-equiv="Content-Security-Policy" content="{EXPECTED_CSP}">' in doc
