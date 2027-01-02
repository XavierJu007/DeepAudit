"""Wave 20b Shard 13 regression tests for redaction, report/slide rendering, and PoC replay fixes."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from app.models.agent_task import AgentFinding
from app.services.audit_engine.poc_replay_service import build_unified_fix_diff
from app.services.executive_slide_generator import _format_loc, generate_executive_slides
from app.services.patch_verification_service import _parse_unified_diff
from app.services.task_markdown_report import build_task_markdown_report
from app.utils.redaction import redact_log_value, redact_secrets

_REDOS_BUDGET_MS = 50.0


def _make_finding(
    *,
    file_path: str = "app/handler.py",
    line_start: int = 2,
    line_end: int | None = 2,
    fix_code: str | None = None,
) -> AgentFinding:
    return AgentFinding(
        id="find-w20b-13",
        task_id="task-w20b-13",
        vulnerability_type="sql_injection",
        severity="high",
        title="SQL Injection in handler",
        description="Untrusted input reaches SQL query.",
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        fix_code=fix_code,
    )


# ---------------------------------------------------------------------------
# 1. redaction.py: empty-user URLs, '@' in URL password, unclosed quotes, glued tokens, < 50ms
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("redis://:Pass@host", "redis://[REDACTED]@host"),
        ("rediss://:S3cr3tPass@cache.internal:6379/0", "rediss://[REDACTED]@cache.internal:6379/0"),
        ("redis://:p@ss:word@host:6379/0", "redis://[REDACTED]@host:6379/0"),
        ("amqp://:MqSecret@broker.local:5672/vhost", "amqp://[REDACTED]@broker.local:5672/vhost"),
        ("postgres://user:p@ss:word@host", "postgres://[REDACTED]@host"),
        (
            "postgres://user:p@ss@word@db.internal:5432/app?sslmode=require",
            "postgres://[REDACTED]@db.internal:5432/app?sslmode=require",
        ),
        (
            "https://oauth2:p@ss:word@gitlab.example.com/org/repo",
            "https://[REDACTED]@gitlab.example.com/org/repo",
        ),
        (
            "https://ghp_secret123:p@ss@github.com/org/repo",
            "https://[REDACTED]@github.com/org/repo",
        ),
        (
            '{"url": "postgres://u:p@ss@db.local", "email": "alice@example.com"}',
            '{"url": "postgres://[REDACTED]@db.local", "email": "alice@example.com"}',
        ),
        (
            "postgres://u:p@ss@db.local?email=alice@example.com",
            "postgres://[REDACTED]@db.local?email=alice@example.com",
        ),
        (
            "postgres://u:p@ss@db.local#frag@tail",
            "postgres://[REDACTED]@db.local#frag@tail",
        ),
    ],
)
def test_redact_secrets_url_empty_user_and_at_in_password(raw: str, expected: str) -> None:
    redacted = redact_secrets(raw)
    assert redacted == expected
    assert redact_secrets(redacted) == redacted

    log_redacted = redact_log_value({"dsn": raw})
    assert log_redacted == {"dsn": expected}


@pytest.mark.parametrize(
    "safe_url",
    [
        r"https://evil.com\@app.pulsedocs.example/",
        "https://evil.com@target.com/",
        r"https://evil.com:443\@app.pulsedocs.example/login",
        "https://oauth2.evil.com@target.com/",
        "https://user@example.com/profile",
    ],
)
def test_redact_secrets_preserves_url_parser_differential_negative_controls(safe_url: str) -> None:
    assert redact_secrets(safe_url) == safe_url


@pytest.mark.parametrize(
    ("raw", "expected", "leaked"),
    [
        ("password = 'aaaSecretValue123", "password = [REDACTED]", "aaaSecretValue123"),
        ('password = "aaaSecretValue123', "password = [REDACTED]", "aaaSecretValue123"),
        ("password = `aaaSecretValue123", "password = [REDACTED]", "aaaSecretValue123"),
        ("password = 'abc\\'defSecret", "password = [REDACTED]", "defSecret"),
        ("password = 'trailingSlash\\", "password = [REDACTED]", "trailingSlash"),
        (
            "password = 'truncatedSecret\nnext_field = 'safe'",
            "password = [REDACTED]\nnext_field = 'safe'",
            "truncatedSecret",
        ),
        ('api_key = "foo\\"barSecret" ok = 1', "api_key = [REDACTED] ok = 1", "barSecret"),
    ],
)
def test_redact_secrets_unclosed_quoted_assignments(raw: str, expected: str, leaked: str) -> None:
    redacted = redact_secrets(raw)
    assert redacted == expected
    assert leaked not in redacted
    assert redact_secrets(redacted) == redacted


@pytest.mark.parametrize(
    ("prefix", "token"),
    [
        ("D" * 63900, "sk-proj-W20bDummySecretKey0123456789abcdef"),
        ("D" * 63900, "SK-PROJ-W20bDummySecretKey0123456789ABCDEF"),
        ("D" * 63900, "sk-ant-api03-W20bDummySecretKey0123456789ab"),
        ("D" * 63900, "sk-or-v1-0123456789abcdef0123456789abcdef"),
        ("D" * 63900, "sk_" + "live_0123456789abcdef0123456789"),
        ("D" * 63900, "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        ("D" * 63900, "github_pat_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"),
        ("D" * 63900, "glpat" + "-AbCdEf1234567890abcd"),
        ("D" * 63900, "gsk_AbCdEf1234567890abcdef12"),
        ("D" * 63900, "xai-AbCdEf1234567890abcdef12"),
        ("D" * 63900, "AIzaSyDummyKeyForW20bTesting0123456789ab"),
        ("D" * 63900, "AKIAIOSFODNN7EXAMPLE"),
        ("D" * 63900, "LTAI5tAbCdEf1234567890ab"),
        (
            "D" * 63900,
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        ("prefix_", "sk-proj-W20bDummySecretKey0123456789abcdef"),
        ("prefix_", "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
    ],
)
def test_redact_secrets_glued_tokens_skipping_word_boundary(prefix: str, token: str) -> None:
    raw = prefix + token
    t0 = time.perf_counter()
    redacted = redact_secrets(raw)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert token not in redacted
    assert redacted == f"{prefix}[REDACTED]"
    assert redact_secrets(redacted) == redacted
    assert elapsed_ms < _REDOS_BUDGET_MS, f"Glued token redaction took {elapsed_ms:.2f}ms"


@pytest.mark.parametrize(
    "safe_text",
    [
        "task_id = 123",
        "disk_usage_bytes = 1024",
        "risk-score-high",
        "mask_text(input)",
        "task-proj-123",
        "highs_per_second = 5",
        "aiza_helper = 1",
        "JVBERi0xLjQK+aiza" + "AAAA" * 100,
        "keyJson.user.id",
        "EASTASIA_REGION_1234567890123456",
    ],
)
def test_redact_secrets_preserves_non_secret_word_identifiers(safe_text: str) -> None:
    assert redact_secrets(safe_text) == safe_text


def test_redact_secrets_64kb_adversarial_inputs_stay_linear_under_50ms() -> None:
    payloads: list[tuple[str, str]] = [
        ("D64k_sk_proj", "D" * 63900 + "sk-proj-W20bDummySecretKey0123456789abcdef"),
        ("D64k_plain", "D" * 65536),
        ("a_dash_64k_url", "a-" * 32000 + " https://example.com/@ :"),
        ("pg_colons_64k", "postgres://" + "a:" * 32000 + " @"),
        ("pg_at_64k", "postgres://u:" + "p@" * 32000 + "host"),
        ("redis_empty_64k", "redis://:" + "p@" * 32000 + "host"),
        ("unclosed_sq_64k", "password = '" + "a" * 65000),
        ("unclosed_dq_64k", 'password = "' + "a" * 65000),
        ("unclosed_esc_64k", "password = '" + "\\'" * 32500),
        ("unclosed_bs_64k", "password = '" + "\\" * 65001),
        ("many_unclosed_lines", "password = '\n" * 5000),
        ("sk_proj_rep_64k", "sk-proj-" * 8000),
        ("aiza_rep_64k", "AIza" * 16000),
        ("akia_rep_64k", "AKIA" * 16000),
        ("eyj_rep_64k", "eyJ" * 21000 + ".eyJ"),
        ("dot_eyj_rep_64k", ".eyJ" * 16000),
        ("https_rep_at_64k", "https://" * 8000 + "@"),
    ]
    for label, payload in payloads:
        t0 = time.perf_counter()
        result = redact_secrets(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert isinstance(result, str)
        assert elapsed_ms < _REDOS_BUDGET_MS, f"{label} took {elapsed_ms:.2f}ms (budget 50ms)"

    assert redact_secrets("postgres://u:" + "p@" * 100 + "host") == "postgres://[REDACTED]@host"
    assert redact_secrets("redis://:" + "p@" * 100 + "host") == "redis://[REDACTED]@host"
    assert redact_secrets("password = '" + "a" * 1000) == "password = [REDACTED]"


# ---------------------------------------------------------------------------
# 2. executive_slide_generator.py: _format_loc redacts string line_start / line_end
# ---------------------------------------------------------------------------


def test_executive_slides_format_loc_redacts_string_line_fields() -> None:
    sk_tok = "sk-proj-SlideLocSecretKey0123456789abcdef"
    ghp_tok = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    aws_tok = "AKIAIOSFODNN7EXAMPLE"

    loc_range = _format_loc(
        {
            "file_path": "app/api.py",
            "line_start": f"10 {sk_tok}",
            "line_end": f"20 {ghp_tok}",
        }
    )
    assert sk_tok not in loc_range
    assert ghp_tok not in loc_range
    assert loc_range == "app/api.py:10 [REDACTED]-20 [REDACTED]"

    loc_fallback = _format_loc({"file_path": "app/api.py", "line_number": f"5 {aws_tok}"})
    assert aws_tok not in loc_fallback
    assert loc_fallback == "app/api.py:5 [REDACTED]"

    # Standard numeric and empty cases remain clean.
    assert _format_loc({"file_path": "app/api.py", "line_start": 10, "line_end": 20}) == (
        "app/api.py:10-20"
    )
    assert _format_loc({"file_path": "app/api.py", "line_start": 10, "line_end": 10}) == (
        "app/api.py:10"
    )
    assert _format_loc({"file_path": "app/api.py", "line_start": "", "line_end": ""}) == (
        "app/api.py"
    )
    assert _format_loc({"file_path": ""}) == "—"

    deck_html = generate_executive_slides(
        {"project_name": "SlideRedactionCheck", "security_score": 82.0},
        [
            {
                "title": "High finding with tainted string lines",
                "severity": "critical",
                "file_path": "app/auth.py",
                "line_start": f"12 redis://:SlideRedisPass@cache.local {sk_tok}",
                "line_end": f"18 postgres://svc:p@ss:word@db.local {ghp_tok}",
            }
        ],
        locale="en",
    )
    for secret in (sk_tok, ghp_tok, "SlideRedisPass", "p@ss:word"):
        assert secret not in deck_html
    assert "[REDACTED]" in deck_html


# ---------------------------------------------------------------------------
# 3. task_markdown_report.py: non-finite / invalid quality_score safe fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_score",
    [float("nan"), float("inf"), float("-inf"), True, False, "nan", "invalid", None],
)
@pytest.mark.parametrize("locale", ["zh", "en"])
def test_task_markdown_report_non_finite_quality_score_renders_safe_fallback(
    bad_score: Any, locale: str
) -> None:
    md = build_task_markdown_report(
        {"id": "task-nan-1", "status": "completed", "quality_score": bad_score},
        [],
        project="ScoreGuard",
        locale=locale,
    )
    assert "nan/100" not in md.lower()
    assert "inf/100" not in md.lower()
    assert "1.0/100" not in md
    expected_label = "**质量评分**: —" if locale == "zh" else "**Quality Score**: —"
    assert expected_label in md


def test_task_markdown_report_valid_quality_scores_still_render() -> None:
    for score, expected in [(0, "0.0/100"), (88.0, "88.0/100"), (100, "100.0/100")]:
        md = build_task_markdown_report(
            {"id": "task-ok", "status": "completed", "quality_score": score},
            [],
            project="ScoreGuard",
            locale="en",
        )
        assert f"**Quality Score**: {expected}" in md


# ---------------------------------------------------------------------------
# 4. poc_replay_service.py: symlink guard before resolve() & preserved indentation
# ---------------------------------------------------------------------------


def test_build_unified_fix_diff_rejects_internal_and_dir_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_dir = repo / "app"
    app_dir.mkdir(parents=True)
    real_file = app_dir / "handler.py"
    real_file.write_text("def handle(q):\n    return run_sql(q)\n", encoding="utf-8")

    # Internal file symlink (absolute target inside workspace_root)
    internal_abs_link = app_dir / "internal_abs.py"
    internal_abs_link.symlink_to(real_file)
    assert (
        build_unified_fix_diff(
            _make_finding(file_path="app/internal_abs.py", fix_code="    return safe(q)"),
            repo,
        )
        == ""
    )

    # Internal file symlink (relative target inside workspace_root)
    internal_rel_link = app_dir / "internal_rel.py"
    internal_rel_link.symlink_to("handler.py")
    assert (
        build_unified_fix_diff(
            _make_finding(file_path="app/internal_rel.py", fix_code="    return safe(q)"),
            repo,
        )
        == ""
    )

    # Internal directory symlink pointing inside workspace_root
    linked_dir = repo / "linked_app"
    linked_dir.symlink_to(app_dir)
    assert (
        build_unified_fix_diff(
            _make_finding(file_path="linked_app/handler.py", fix_code="    return safe(q)"),
            repo,
        )
        == ""
    )

    # Dangling symlink inside workspace_root
    dangling = app_dir / "dangling.py"
    dangling.symlink_to(app_dir / "missing.py")
    assert (
        build_unified_fix_diff(
            _make_finding(file_path="app/dangling.py", fix_code="    return safe(q)"),
            repo,
        )
        == ""
    )

    # Legitimate non-symlink file inside workspace_root still synthesizes cleanly.
    valid_diff = build_unified_fix_diff(
        _make_finding(file_path="app/handler.py", fix_code="    return run_sql_safe(q)"),
        repo,
    )
    assert "-    return run_sql(q)" in valid_diff
    assert "+    return run_sql_safe(q)" in valid_diff


def test_build_unified_fix_diff_preserves_leading_indentation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_dir = repo / "app"
    app_dir.mkdir(parents=True)
    handler = app_dir / "handler.py"
    handler.write_text(
        "def handle(q):\n    return run_sql(q)\n    # trailing\n",
        encoding="utf-8",
    )

    # Single-line spaces indentation (with and without surrounding newlines)
    for fix_code in (
        "    return run_sql_safe(q)",
        "    return run_sql_safe(q)\n",
        "\n    return run_sql_safe(q)\n",
    ):
        diff = build_unified_fix_diff(_make_finding(fix_code=fix_code), repo)
        assert "-    return run_sql(q)" in diff
        assert "+    return run_sql_safe(q)" in diff
        assert _parse_unified_diff(diff)

    # Single-line tab indentation
    tab_file = app_dir / "tabbed.py"
    tab_file.write_text("def f(q):\n\treturn bad(q)\n", encoding="utf-8")
    tab_diff = build_unified_fix_diff(
        _make_finding(file_path="app/tabbed.py", fix_code="\treturn good(q)\n"),
        repo,
    )
    assert "-\treturn bad(q)" in tab_diff
    assert "+\treturn good(q)" in tab_diff
    assert _parse_unified_diff(tab_diff)

    # Multi-line indented replacement preserves line-1 indentation too
    multi_diff = build_unified_fix_diff(
        _make_finding(fix_code="    clean = sanitize(q)\n    return run_sql_safe(clean)\n"),
        repo,
    )
    assert "+    clean = sanitize(q)" in multi_diff
    assert "+    return run_sql_safe(clean)" in multi_diff
    assert _parse_unified_diff(multi_diff)

    # Identical indented replacement produces no diff (empty string)
    assert build_unified_fix_diff(_make_finding(fix_code="    return run_sql(q)"), repo) == ""

    # Whitespace-only fix_code returns empty string
    assert build_unified_fix_diff(_make_finding(fix_code="   \n\t  "), repo) == ""


@pytest.mark.parametrize(
    ("raw", "expected", "leaked"),
    [
        ('password = """DbPass42Example"""', "password = [REDACTED]", "DbPass42Example"),
        ("password = '''DbPass42Example'''", "password = [REDACTED]", "DbPass42Example"),
        ('secret = """\nline1Secret\nline2Secret\n"""', "secret = [REDACTED]", "line1Secret"),
        ("secret = '''\nline1Secret\nline2Secret\n'''", "secret = [REDACTED]", "line2Secret"),
        ('api_key = """TruncSecret', "api_key = [REDACTED]", "TruncSecret"),
        ("api_key = '''TruncSingle", "api_key = [REDACTED]", "TruncSingle"),
        ('password = """esc\\"""stillSecret"""', "password = [REDACTED]", "stillSecret"),
        ('password = """a""bSecret""" ok = 1', "password = [REDACTED] ok = 1", "bSecret"),
        ('password = """""" ok = 1', "password = [REDACTED] ok = 1", '"""'),
        ('password = "" ok = 1', "password = [REDACTED] ok = 1", '""'),
        (
            'password = """firstSecret""" + """second"""',
            'password = [REDACTED] + """second"""',
            "firstSecret",
        ),
        ('token = """trail\\', "token = [REDACTED]", "trail"),
    ],
)
def test_redact_secrets_triple_quoted_assignments(raw: str, expected: str, leaked: str) -> None:
    redacted = redact_secrets(raw)
    assert redacted == expected
    assert leaked not in redacted
    assert redact_secrets(redacted) == redacted


def test_triple_quoted_secret_redacted_in_log_value_and_markdown_report() -> None:
    snippet = "password = \"\"\"DbPass42Example\"\"\"\nsecret = '''\nMultiLine99\n'''"
    log_clean = redact_log_value({"code_snippet": snippet})
    assert "DbPass42Example" not in log_clean["code_snippet"]
    assert "MultiLine99" not in log_clean["code_snippet"]

    md = build_task_markdown_report(
        task={"id": "t-pi-triple", "status": "completed", "quality_score": 80},
        issues=[
            {
                "title": "Hardcoded password",
                "severity": "high",
                "file_path": "app/cfg.py",
                "line_start": 1,
                "code_snippet": snippet,
            }
        ],
        project="triple-quote-repro",
        locale="en",
    )
    assert "DbPass42Example" not in md
    assert "MultiLine99" not in md
    assert "password = [REDACTED]" in md


@pytest.mark.parametrize(
    "payload",
    [
        'password = """' + '"' * 65536,
        "password = '''" + "'" * 65536,
        'password = """' + '""a' * 22000,
        'password = """' + '\\"' * 33000,
        'password = """' * 5000,
    ],
)
def test_redact_secrets_triple_quoted_64kb_linear_time(payload: str) -> None:
    t0 = time.perf_counter()
    redacted = redact_secrets(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert redacted.startswith("password = [REDACTED]")
    assert elapsed_ms < _REDOS_BUDGET_MS, f"Triple-quoted redaction took {elapsed_ms:.2f}ms"
