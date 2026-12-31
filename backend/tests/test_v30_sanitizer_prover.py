"""Unit tests for ShadowLens v30.0 sanitizer_bypass_prover."""

from __future__ import annotations

import os
from pathlib import Path

from app.services.audit_engine.sanitizer_bypass_prover import (
    SanitizerProof,
    prove_sanitizer_strength,
)


def test_concrete_bypassable_path_replace() -> None:
    proof = prove_sanitizer_strength(
        'def clean_path(s: str) -> str:\n    return s.replace("../", "")\n',
        sink_kind="path_traversal",
        lang="python",
        file_path="app/files.py",
        line=12,
    )
    assert isinstance(proof, SanitizerProof)
    assert proof.verdict == "bypassable"
    assert proof.sink_kind == "path_traversal"
    assert proof.function_name == "clean_path"
    assert proof.static_assessment["execution_mode"] == "concrete_sandbox"
    assert proof.tested_payloads_count >= 8
    techniques = {item["technique"] for item in proof.surviving_payloads}
    assert "nested_dotdot" in techniques
    nested = next(item for item in proof.surviving_payloads if item["technique"] == "nested_dotdot")
    assert "../" in nested["output"]
    d = proof.to_dict()
    assert d["verdict"] == "bypassable"
    assert isinstance(d["surviving_payloads"], list)
    assert set(d["surviving_payloads"][0].keys()) == {"payload", "output", "technique", "reason"}


def test_concrete_bypassable_unanchored_regex_match() -> None:
    # Trailing newline bypasses Python re.match(r"^[a-z]+$", s).
    proof = prove_sanitizer_strength(
        'import re\ndef validate(s: str) -> bool:\n    return bool(re.match(r"^[a-z]+$", s))\n',
        sink_kind="regex_validation",
        lang="python",
    )
    assert proof.verdict == "bypassable"
    assert proof.static_assessment["execution_mode"] == "concrete_sandbox"
    techniques = {item["technique"] for item in proof.surviving_payloads}
    assert "trailing_newline_dollar_bypass" in techniques

    # Multiline flag also lets "abc\n;id" pass.
    ml_proof = prove_sanitizer_strength(
        'import re\ndef validate_ml(s: str) -> bool:\n    return bool(re.match(r"^[a-z]+$", s, re.MULTILINE))\n',
        sink_kind="regex_validation",
        lang="python",
    )
    assert ml_proof.verdict == "bypassable"
    ml_techniques = {item["technique"] for item in ml_proof.surviving_payloads}
    assert "multiline_payload_bypass" in ml_techniques
    assert "newline_unanchored_bypass" in ml_techniques


def test_concrete_bypassable_prefix_checks_path_and_url() -> None:
    path_proof = prove_sanitizer_strength(
        'def allowed_path(path: str) -> bool:\n    return path.startswith("/var/data")\n',
        sink_kind="path",
        lang="python",
    )
    assert path_proof.verdict == "bypassable"
    assert path_proof.sink_kind == "path_traversal"
    assert "prefix_no_separator" in {item["technique"] for item in path_proof.surviving_payloads}

    url_proof = prove_sanitizer_strength(
        'def allowed_url(url: str) -> bool:\n    return url.startswith("https://example.com")\n',
        sink_kind="ssrf",
        lang="python",
    )
    assert url_proof.verdict == "bypassable"
    assert "host_prefix_confusion" in {item["technique"] for item in url_proof.surviving_payloads}


def test_concrete_bypassable_ssrf_denylist_and_open_redirect() -> None:
    ssrf_proof = prove_sanitizer_strength(
        'def safe_url(url: str) -> bool:\n    return "127.0.0.1" not in url and "localhost" not in url\n',
        sink_kind="ssrf",
        lang="python",
    )
    assert ssrf_proof.verdict == "bypassable"
    techs = {item["technique"] for item in ssrf_proof.surviving_payloads}
    assert {"short_loopback_ipv4", "decimal_ipv4", "ipv6_mapped_loopback"} & techs

    redir_proof = prove_sanitizer_strength(
        'def safe_next(url: str) -> bool:\n    return url.startswith("/")\n',
        sink_kind="open_redirect",
        lang="python",
    )
    assert redir_proof.verdict == "bypassable"
    redir_techs = {item["technique"] for item in redir_proof.surviving_payloads}
    assert "protocol_relative" in redir_techs
    assert "mixed_slash_backslash" in redir_techs


def test_concrete_bypassable_sql_xss_cmd_ssti() -> None:
    sql_proof = prove_sanitizer_strength(
        """def clean_sql(s: str) -> str:\n    return s.replace("SELECT", "").replace("'", "")\n""",
        sink_kind="sql_injection",
    )
    assert sql_proof.verdict == "bypassable"
    assert "nested_keyword" in {item["technique"] for item in sql_proof.surviving_payloads}

    xss_proof = prove_sanitizer_strength(
        "import html\ndef esc(s: str) -> str:\n    return html.escape(s, quote=False)\n",
        sink_kind="xss",
    )
    assert xss_proof.verdict == "bypassable"
    assert "dquote_attribute_breakout" in {item["technique"] for item in xss_proof.surviving_payloads}

    cmd_proof = prove_sanitizer_strength(
        """def clean_cmd(s: str) -> str:\n    return s.replace(";", "")\n""",
        sink_kind="command_injection",
    )
    assert cmd_proof.verdict == "bypassable"
    assert "command_substitution" in {item["technique"] for item in cmd_proof.surviving_payloads}

    ssti_proof = prove_sanitizer_strength(
        """def clean_tpl(s: str) -> str:\n    return s.replace("{{", "", 1)\n""",
        sink_kind="ssti",
    )
    assert ssti_proof.verdict == "bypassable"
    ssti_techs = {item["technique"] for item in ssti_proof.surviving_payloads}
    assert "nested_brace_strip" in ssti_techs
    assert "jinja2_class_introspection" in ssti_techs

    ssti_block_proof = prove_sanitizer_strength(
        """def clean_blk(s: str) -> str:\n    return s.replace("{%", "")\n""",
        sink_kind="ssti",
    )
    assert ssti_block_proof.verdict == "bypassable"
    assert "nested_block_strip" in {item["technique"] for item in ssti_block_proof.surviving_payloads}


def test_sound_python_sanitizers() -> None:
    shlex_proof = prove_sanitizer_strength(
        "import shlex\ndef q(s: str) -> str:\n    return shlex.quote(s)\n",
        sink_kind="command_injection",
        lang="python",
    )
    assert shlex_proof.verdict == "sound"
    assert shlex_proof.surviving_payloads == []
    assert shlex_proof.confidence >= 0.85

    html_proof = prove_sanitizer_strength(
        "import html\ndef esc(s: str) -> str:\n    return html.escape(s, quote=True)\n",
        sink_kind="xss",
        lang="python",
    )
    assert html_proof.verdict == "sound"
    assert html_proof.surviving_payloads == []

    regex_proof = prove_sanitizer_strength(
        'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}", s, re.ASCII))\n',
        sink_kind="regex_validation",
        lang="python",
    )
    assert regex_proof.verdict == "sound"
    assert regex_proof.surviving_payloads == []

    url_proof = prove_sanitizer_strength(
        (
            "from urllib.parse import urlparse\n"
            "ALLOWED = frozenset({'example.com'})\n"
            "def ok_url(url: str) -> bool:\n"
            "    p = urlparse(url)\n"
            "    return p.scheme == 'https' and p.netloc in ALLOWED\n"
        ),
        sink_kind="ssrf",
        lang="python",
    )
    assert url_proof.verdict == "sound"
    assert url_proof.surviving_payloads == []

    # Bare expression mode works without def boilerplate.
    bare_proof = prove_sanitizer_strength(
        "shlex.quote(s)",
        sink_kind="command_injection",
    )
    assert bare_proof.verdict == "sound"
    assert bare_proof.static_assessment["execution_mode"] == "concrete_sandbox"

    # Parameterized SQL with %s placeholder falls back cleanly to static strong verdict.
    param_sql = prove_sanitizer_strength(
        'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))',
        sink_kind="sql_injection",
        lang="python",
    )
    assert param_sql.verdict == "sound"
    assert param_sql.static_assessment["execution_mode"] == "ast_rejected"

    # Strict open_redirect and ssti allowlists are sound.
    redir_ok = prove_sanitizer_strength(
        (
            "from urllib.parse import urlparse\n"
            "def ok_next(url: str) -> bool:\n"
            "    p = urlparse(url)\n"
            "    return p.scheme == 'https' and p.netloc == 'example.com'\n"
        ),
        sink_kind="open_redirect",
        lang="python",
    )
    assert redir_ok.verdict == "sound"

    ssti_ok = prove_sanitizer_strength(
        'import re\ndef ok_name(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}", s, re.ASCII))\n',
        sink_kind="ssti",
        lang="python",
    )
    assert ssti_ok.verdict == "sound"


def test_ast_sandbox_rejections_and_timeout(tmp_path: Path) -> None:
    sentinel = tmp_path / "must_not_exist"
    os_proof = prove_sanitizer_strength(
        f'import os\ndef evil(s: str) -> str:\n    os.system("touch {sentinel}")\n    return s\n',
        sink_kind="command_injection",
        lang="python",
    )
    assert not sentinel.exists()
    assert os_proof.static_assessment["execution_mode"] == "ast_rejected"
    assert os_proof.tested_payloads_count == 0
    assert "os" not in os_proof.reasoning or "disallowed import" in os_proof.reasoning
    assert str(tmp_path) not in os_proof.reasoning

    open_proof = prove_sanitizer_strength(
        'def read_pw(s: str) -> str:\n    return open("/etc/passwd").read()\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert open_proof.static_assessment["execution_mode"] == "ast_rejected"
    assert open_proof.tested_payloads_count == 0

    dunder_proof = prove_sanitizer_strength(
        "def escape(s: str):\n    return ().__class__.__bases__\n",
        sink_kind="xss",
        lang="python",
    )
    assert dunder_proof.static_assessment["execution_mode"] == "ast_rejected"
    assert dunder_proof.tested_payloads_count == 0

    os_path_realpath_proof = prove_sanitizer_strength(
        "import os.path\ndef p(s: str) -> str:\n    return os.path.realpath(s)\n",
        sink_kind="path_traversal",
        lang="python",
    )
    assert os_path_realpath_proof.static_assessment["execution_mode"] == "ast_rejected"
    assert os_path_realpath_proof.tested_payloads_count == 0

    for bad_snippet in (
        'import os.path\ndef p(s: str) -> str:\n    return os.system("id")\n',
        'from pathlib import Path\ndef p(s: str) -> str:\n    return Path(s).read_text()\n',
        'import urllib.request\ndef p(s: str) -> str:\n    return urllib.request.urlopen(s)\n',
        'def p(s: str) -> str:\n    return f"{s.__class__}"\n',
        'def p(s: str) -> str:\n    return "{0.__class__}".format(s)\n',
        'def p(s: str):\n    return getattr(s, "__class__")\n',
        'def p(s: str):\n    return __import__("os").popen("id")\n',
        "@open\ndef p(s: str) -> str:\n    return s\n",
    ):
        rejected = prove_sanitizer_strength(bad_snippet, sink_kind="xss", lang="python")
        assert rejected.static_assessment["execution_mode"] == "ast_rejected", bad_snippet
        assert rejected.tested_payloads_count == 0, bad_snippet

    loop_proof = prove_sanitizer_strength(
        "def hang(s: str) -> str:\n    while True:\n        pass\n",
        sink_kind="xss",
        lang="python",
    )
    assert loop_proof.verdict == "inconclusive"
    assert loop_proof.static_assessment["execution_mode"] == "timeout"
    assert loop_proof.tested_payloads_count == 0


def test_non_python_structural_analysis() -> None:
    js_path = prove_sanitizer_strength(
        'function clean(s) { return s.replace("../", ""); }',
        sink_kind="path_traversal",
        lang="javascript",
    )
    assert js_path.verdict == "bypassable"
    assert js_path.static_assessment["execution_mode"] == "static_only"

    js_regex = prove_sanitizer_strength(
        "const ok = (s) => /^[a-z]+$/m.test(s);",
        sink_kind="regex_validation",
        lang="typescript",
    )
    assert js_regex.verdict == "bypassable"

    js_redirect = prove_sanitizer_strength(
        'function go(next) { if (next.startsWith("/")) return next; }',
        sink_kind="open_redirect",
        lang="javascript",
    )
    assert js_redirect.verdict == "bypassable"

    java_sql = prove_sanitizer_strength(
        'String q = "SELECT * FROM users WHERE name = \'" + user + "\'";',
        sink_kind="sql_injection",
        lang="java",
    )
    assert java_sql.verdict == "bypassable"

    java_regex = prove_sanitizer_strength(
        'boolean ok = Pattern.compile("[a-z]+").matcher(s).find();',
        sink_kind="regex_validation",
        lang="java",
    )
    assert java_regex.verdict == "bypassable"

    go_path = prove_sanitizer_strength(
        'if strings.HasPrefix(target, "/var/data") { return target }',
        sink_kind="path_traversal",
        lang="go",
    )
    assert go_path.verdict == "bypassable"

    go_sql = prove_sanitizer_strength(
        'rows, err := db.Query("SELECT * FROM users WHERE id = " + id)',
        sink_kind="sql_injection",
        lang="go",
    )
    assert go_sql.verdict == "bypassable"

    php_path = prove_sanitizer_strength(
        'if (str_starts_with($p, "/var/data")) { return $p; }',
        sink_kind="path_traversal",
        lang="php",
    )
    assert php_path.verdict == "bypassable"

    php_regex = prove_sanitizer_strength(
        'return preg_match("/^[a-z]+$/", $input) === 1;',
        sink_kind="regex_validation",
        lang="php",
    )
    assert php_regex.verdict == "bypassable"


def test_secret_and_host_path_redaction_and_static_only_mode() -> None:
    home = str(Path.home())
    token = "sk-proj-1234567890abcdefghijklmnop"
    proof = prove_sanitizer_strength(
        f'def leak(s: str) -> str:\n    return "{home}/secret/{token}:" + s\n',
        sink_kind="xss",
        lang="python",
    )
    assert proof.verdict == "bypassable"
    serialized = str(proof.to_dict())
    assert token not in serialized
    assert home not in serialized
    assert os.getcwd() not in serialized

    static_only = prove_sanitizer_strength(
        "import html\ndef esc(s: str) -> str:\n    return html.escape(s, quote=True)\n",
        sink_kind="xss",
        lang="python",
        allow_concrete_exec=False,
    )
    assert static_only.verdict == "sound"
    assert static_only.static_assessment["execution_mode"] == "static_only"
    assert static_only.tested_payloads_count == 0
