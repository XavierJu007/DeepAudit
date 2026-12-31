"""
Tests for ReportGenerator._escape_html and _process_issues
"""

import html
from html.parser import HTMLParser
from unittest.mock import patch

import pytest

from app.services.report_generator import ReportGenerator


def test_task_pdf_renders_untrusted_values_as_text_and_only_fetches_its_logo():
    from weasyprint import HTML

    class ReportText(HTMLParser):
        def __init__(self):
            super().__init__()
            self.text = []

        def handle_data(self, data):
            self.text.append(data)

    project, branch, issue = "R&D <project>", "feature/<branch>", "A < B & C"
    with patch("weasyprint.HTML", wraps=HTML) as render:
        pdf = ReportGenerator.generate_task_report(
            {"branch_name": branch}, [{"title": issue}], project
        )
    assert pdf.startswith(b"%PDF-")
    args = render.call_args.kwargs
    parser = ReportText()
    parser.feed(args["string"])
    assert f"项目: {project} | 分支: {branch}" in parser.text
    assert f"1. {issue}" in parser.text
    for url in ("file:///example.png", "https://example.invalid/logo.png"):
        with pytest.raises(ValueError):
            args["url_fetcher"](url)


class TestEscapeHtml:
    """Tests for ReportGenerator._escape_html"""

    def test_escape_html_with_none_returns_none(self):
        assert ReportGenerator._escape_html(None) is None

    def test_escape_html_escapes_special_characters(self):
        result = ReportGenerator._escape_html("<script>alert('xss')</script> & \"quoted\"")
        assert result == html.escape("<script>alert('xss')</script> & \"quoted\"")
        # Verify key characters are escaped
        assert "&lt;" in result
        assert "&gt;" in result
        assert "&amp;" in result

    def test_escape_html_with_normal_text(self):
        text = "Hello world, no special chars here."
        assert ReportGenerator._escape_html(text) == text


class TestProcessIssues:
    """Tests for ReportGenerator._process_issues"""

    def test_sorts_by_severity_critical_first(self):
        issues = [
            {"title": "Low issue", "severity": "low"},
            {"title": "Critical issue", "severity": "critical"},
            {"title": "High issue", "severity": "high"},
            {"title": "Medium issue", "severity": "medium"},
        ]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["severity"] == "critical"
        assert result[1]["severity"] == "high"
        assert result[2]["severity"] == "medium"
        assert result[3]["severity"] == "low"

    def test_maps_severity_labels(self):
        issues = [
            {"title": "A", "severity": "critical"},
            {"title": "B", "severity": "high"},
            {"title": "C", "severity": "medium"},
            {"title": "D", "severity": "low"},
        ]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["severity_label"] == "CRITICAL"
        assert result[1]["severity_label"] == "HIGH"
        assert result[2]["severity_label"] == "MEDIUM"
        assert result[3]["severity_label"] == "LOW"

    def test_normalizes_line_number_to_line(self):
        issues = [{"title": "T", "severity": "low", "line_number": 42}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["line"] == 42

    def test_normalizes_code_field_to_code_snippet(self):
        issues = [{"title": "T", "severity": "low", "code": "print('hello')"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["code_snippet"] == "print(&#x27;hello&#x27;)"

    def test_normalizes_context_field_to_code_snippet(self):
        issues = [{"title": "T", "severity": "low", "context": "eval(user_input)"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["code_snippet"] == "eval(user_input)"

    def test_handles_list_code(self):
        issues = [{"title": "T", "severity": "low", "code": ["line1", "line2", "line3"]}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["code_snippet"] == "line1\nline2\nline3"

    def test_escapes_html_in_description(self):
        issues = [{"title": "T", "severity": "low", "description": "<b>bold</b> & stuff"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["description"] == html.escape("<b>bold</b> & stuff")

    def test_handles_none_description_uses_title(self):
        issues = [{"title": "My Title", "severity": "low", "description": None}]
        result = ReportGenerator._process_issues(issues)
        # When description is None, it falls back to title
        # The title is also escaped, so description gets the title value
        assert result[0]["description"] == html.escape("My Title")

    def test_handles_none_string_description_uses_title(self):
        issues = [{"title": "Fallback Title", "severity": "low", "description": "None"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["description"] == html.escape("Fallback Title")

    def test_handles_none_and_none_string_suggestion(self):
        issues = [
            {"title": "T", "severity": "low", "suggestion": None},
            {"title": "T2", "severity": "low", "suggestion": "None"},
        ]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["suggestion"] is None
        assert result[1]["suggestion"] is None

    def test_escapes_html_in_title_and_file_path(self):
        issues = [
            {
                "title": "<script>alert(1)</script>",
                "severity": "low",
                "file_path": "/path/<to>/file.py",
            }
        ]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["title"] == html.escape("<script>alert(1)</script>")
        assert result[0]["file_path"] == html.escape("/path/<to>/file.py")

    def test_with_empty_list(self):
        result = ReportGenerator._process_issues([])
        assert result == []

    def test_default_severity_is_low_when_missing(self):
        issues = [{"title": "No severity field"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["severity"] == "low"
        assert result[0]["severity_label"] == "LOW"

    def test_unknown_severity_gets_unknown_label(self):
        issues = [{"title": "T", "severity": "extreme"}]
        result = ReportGenerator._process_issues(issues)
        assert result[0]["severity_label"] == "UNKNOWN"


@pytest.mark.parametrize(
    ("generate", "args", "title", "detail"),
    [
        (
            ReportGenerator.generate_instant_report,
            ({}, "python", 0.1),
            "Code Audit Report",
            "Language: Python",
        ),
        (
            ReportGenerator.generate_task_report,
            ({}, []),
            "Project Code Audit Report",
            "No Code Issues Found",
        ),
        (
            ReportGenerator.generate_agent_report,
            ({}, [{"title": "Example", "evidence_chain": [{"step": 1}], "suggestion": "Fix"}]),
            "Agent White-Box Security Audit Report",
            "Cross-File Evidence Chain",
        ),
    ],
)
def test_english_pdf(generate, args, title, detail):
    from weasyprint import HTML

    with patch("weasyprint.HTML", wraps=HTML) as render:
        pdf = generate(*args, locale="en-US")
    assert pdf.startswith(b"%PDF-")
    source = render.call_args.kwargs["string"]
    assert '<html lang="en">' in source
    assert f"<title>{title}</title>" in source and f'<h1 class="title">{title}</h1>' in source
    assert detail in source and "Report ID" in source
    assert "This report was generated by AI." in source and "本报告" not in source


class TestReportSecretRedaction:
    """Verify report processing and PDF rendering redact embedded secrets across all fields."""

    def test_process_issues_redacts_secrets_across_all_fields(self):
        openai_key = "sk-proj-ReportSecretKey1234567890"
        alicloud_key = "LTAI5tReportAlibabaKey1234"
        feishu_hook = "https://open.feishu.cn/open-apis/bot/v2/hook/report-hook-abc123"
        password_val = "ReportSuperPass123!"
        issues = [
            {
                "title": f"Leak of {openai_key}",
                "severity": "critical",
                "description": f"Alibaba key {alicloud_key} leaked",
                "code_snippet": f'password = "{password_val}"\nWEBHOOK = "{feishu_hook}"',
                "suggestion": f"Rotate {openai_key} and update {feishu_hook}",
                "critic_reasoning": f"Confirmed {alicloud_key} and password={password_val}",
                "fix_code": f'# removed {openai_key}\npassword = os.environ["DB_PASS"]',
                "evidence_chain": [
                    {
                        "step": 1,
                        "role": "source",
                        "file_path": "config.py",
                        "line_start": 3,
                        "explanation": f"Loaded {feishu_hook} with password={password_val}",
                        "code_snippet": f'KEY = "{alicloud_key}"',
                    }
                ],
            }
        ]
        processed = ReportGenerator._process_issues(issues)
        item = processed[0]
        for secret in (openai_key, alicloud_key, feishu_hook, password_val):
            assert secret not in str(item["title"])
            assert secret not in str(item["description"])
            assert secret not in str(item["code_snippet"])
            assert secret not in str(item["suggestion"])
            assert secret not in str(item["critic_reasoning"])
            assert secret not in str(item["fix_code"])
            assert secret not in str(item["evidence_chain"][0]["explanation"])
            assert secret not in str(item["evidence_chain"][0]["code_snippet"])
        assert "[REDACTED]" in str(item["title"])
        assert "[REDACTED]" in str(item["description"])
        assert "[REDACTED]" in str(item["code_snippet"])
        assert "[REDACTED]" in str(item["suggestion"])
        assert "[REDACTED]" in str(item["critic_reasoning"])
        assert "[REDACTED]" in str(item["fix_code"])
        assert "[REDACTED]" in str(item["evidence_chain"][0]["explanation"])
        assert "[REDACTED]" in str(item["evidence_chain"][0]["code_snippet"])

    def test_agent_pdf_html_contains_no_embedded_secrets(self):
        from weasyprint import HTML

        openai_key = "sk-proj-PdfSecretKey1234567890"
        alicloud_key = "LTAI5tPdfAlibabaKey1234"
        feishu_hook = "https://open.feishu.cn/open-apis/bot/v2/hook/pdf-hook-abc123"
        password_val = "PdfSuperPass123!"
        findings = [
            {
                "title": f"Hardcoded {openai_key}",
                "severity": "critical",
                "description": f"Uses {alicloud_key}",
                "code_snippet": f'password="{password_val}"',
                "suggestion": f"Disable {feishu_hook}",
                "critic_reasoning": f"Verified {openai_key}",
                "fix_code": f"# replace {alicloud_key}",
                "evidence_chain": [
                    {
                        "step": 1,
                        "role": "sink",
                        "file_path": "notify.py",
                        "line_start": 10,
                        "explanation": f"Posts to {feishu_hook}",
                        "code_snippet": f'password = "{password_val}"',
                    }
                ],
            }
        ]
        with patch("weasyprint.HTML", wraps=HTML) as render:
            pdf = ReportGenerator.generate_agent_report({}, findings, "Demo", locale="en-US")
        assert pdf.startswith(b"%PDF-")
        rendered_html = render.call_args.kwargs["string"]
        for secret in (openai_key, alicloud_key, feishu_hook, password_val):
            assert secret not in rendered_html
        assert "[REDACTED]" in rendered_html
