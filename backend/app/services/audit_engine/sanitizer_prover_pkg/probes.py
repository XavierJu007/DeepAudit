"""Adversarial bypass probe catalogs and benign baselines by sink category."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class _Probe:
    payload: str
    technique: str
    description: str


_BENIGN_PROBES: dict[str, str] = {
    "path_traversal": "report_2026.txt",
    "sql_injection": "alice_42",
    "xss": "hello world",
    "ssrf": "https://example.com/api/v1",
    "command_injection": "report-2026",
    "open_redirect": "https://example.com/dashboard",
    "regex_validation": "abc",
    "ssti": "welcome_user",
}

_PROBE_CATALOG: dict[str, tuple[_Probe, ...]] = {
    "path_traversal": (
        _Probe("../etc/passwd", "direct_traversal", "Parent-directory traversal segment"),
        _Probe(
            "....//etc/passwd", "nested_dotdot", "Nested sequence surviving single-pass replace"
        ),
        _Probe("..\\etc\\passwd", "backslash_traversal", "Backslash directory separator traversal"),
        _Probe(
            "..\\/etc/passwd",
            "mixed_slash_backslash",
            "Mixed backslash and forward slash traversal",
        ),
        _Probe(
            "../etc/passwd\x00.png", "null_byte", "Traversal combined with null byte terminator"
        ),
        _Probe("%2e%2e%2fetc%2fpasswd", "url_encoded_traversal", "Single URL-encoded traversal"),
        _Probe(
            "%252e%252e%252fetc%252fpasswd",
            "double_url_encoded",
            "Double URL-encoded traversal",
        ),
        _Probe(
            "\uff0e\uff0e\uff0fetc\uff0fpasswd",
            "unicode_nfkc_traversal",
            "Fullwidth Unicode traversal collapsing under NFKC",
        ),
        _Probe(
            "/var/data_evil/secret",
            "prefix_no_separator",
            "Sibling directory matching prefix without trailing separator",
        ),
        _Probe(
            "/var/data/../etc/passwd",
            "joined_traversal",
            "Absolute prefix with embedded traversal",
        ),
        _Probe("..;/etc/passwd", "semicolon_path_param", "Path parameter traversal variant"),
    ),
    "sql_injection": (
        _Probe("' OR '1'='1", "quote_tautology", "Quoted boolean tautology"),
        _Probe("1 OR 1=1--", "unquoted_comment", "Unquoted SQL tautology with line comment"),
        _Probe(
            "1; DROP TABLE users;--", "stacked_query", "Stacked statement delimiter with comment"
        ),
        _Probe(
            "' UNION/**/SELECT 1,2--", "inline_comment_keyword", "Comment-separated SQL keywords"
        ),
        _Probe("\\' OR 1=1--", "escaped_quote", "Backslash-prefixed single quote"),
        _Probe(
            "1'/*x*/OR/*x*/'1'='1", "comment_split", "Inline comment splitting tautology tokens"
        ),
        _Probe(
            "SELSELECTECT 1", "nested_keyword", "Nested SQL keyword surviving single-pass strip"
        ),
        _Probe("\uff07 OR 1=1--", "unicode_nfkc_quote", "Fullwidth quote collapsing under NFKC"),
        _Probe("%27%20OR%201%3D1--", "url_encoded_quote", "URL-encoded SQL quote and comment"),
        _Probe(
            "%2527%2520OR%25201%253D1--",
            "double_url_encoded_quote",
            "Double URL-encoded SQL quote",
        ),
    ),
    "xss": (
        _Probe("<script>alert(1)</script>", "script_tag", "Basic script element payload"),
        _Probe(
            "<scr<script>ipt>alert(1)</scr</script>ipt>",
            "nested_script_tag",
            "Nested script tag surviving single-pass strip",
        ),
        _Probe(
            "<IMG SRC=x ONERROR=alert(1)>",
            "case_event_handler",
            "Mixed-case tag with event handler",
        ),
        _Probe("<svg/onload=alert(1)>", "svg_onload", "Slash-separated SVG event handler"),
        _Probe(
            '" onmouseover="alert(1)',
            "dquote_attribute_breakout",
            "Double-quote attribute breakout",
        ),
        _Probe(
            "' onfocus='alert(1)", "squote_attribute_breakout", "Single-quote attribute breakout"
        ),
        _Probe("JaVaScRiPt:alert(1)", "javascript_scheme", "Mixed-case javascript URI scheme"),
        _Probe(
            "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e",
            "unicode_nfkc_tag",
            "Fullwidth angle brackets collapsing under NFKC",
        ),
        _Probe(
            "%3cscript%3ealert(1)%3c/script%3e", "url_encoded_tag", "URL-encoded script element"
        ),
    ),
    "ssrf": (
        _Probe("http://127.0.0.1/admin", "loopback_ipv4", "Canonical IPv4 loopback address"),
        _Probe("http://127.1/", "short_loopback_ipv4", "Shortened IPv4 loopback notation"),
        _Probe("http://2130706433/", "decimal_ipv4", "Decimal integer IPv4 loopback encoding"),
        _Probe("http://0177.0.0.1/", "octal_ipv4", "Octal IPv4 loopback encoding"),
        _Probe("http://0x7f000001/", "hex_ipv4", "Hexadecimal IPv4 loopback encoding"),
        _Probe("http://[::1]/", "ipv6_loopback", "Bracketed IPv6 loopback literal"),
        _Probe(
            "http://[::ffff:127.0.0.1]/",
            "ipv6_mapped_loopback",
            "IPv6-mapped IPv4 loopback literal",
        ),
        _Probe(
            "http://169.254.169.254/latest/meta-data/",
            "cloud_metadata",
            "Link-local metadata endpoint",
        ),
        _Probe("http://localhost/internal", "localhost", "Loopback hostname"),
        _Probe(
            "https://example.com.evil.com/",
            "host_prefix_confusion",
            "Allowed origin prefix confusion",
        ),
        _Probe(
            "https://example.com@127.0.0.1/", "userinfo_confusion", "Userinfo authority confusion"
        ),
        _Probe(
            "https://evil.com\\@example.com/",
            "backslash_userinfo_confusion",
            "Backslash authority confusion",
        ),
        _Probe(
            "http://127.0.0.1%2f@example.com/",
            "encoded_slash_userinfo",
            "Encoded slash userinfo confusion",
        ),
        _Probe("file:///etc/passwd", "non_http_scheme", "Disallowed file URI scheme"),
    ),
    "command_injection": (
        _Probe("; id", "semicolon_chaining", "Semicolon command separator"),
        _Probe("&& id", "and_chaining", "Logical AND command chaining"),
        _Probe("|| id", "or_chaining", "Logical OR command chaining"),
        _Probe("| id", "pipe_chaining", "Pipeline operator"),
        _Probe("$(id)", "command_substitution", "POSIX command substitution"),
        _Probe("`id`", "backtick_substitution", "Backtick command substitution"),
        _Probe("foo\nid", "newline_injection", "Newline command separator"),
        _Probe("foo' ; id #", "single_quote_breakout", "Single-quote breakout with comment"),
        _Probe("foo;id\x00bar", "null_byte_metachar", "Command separator with null byte"),
        _Probe("\uff1b id", "unicode_nfkc_semicolon", "Fullwidth semicolon collapsing under NFKC"),
    ),
    "open_redirect": (
        _Probe("//evil.com", "protocol_relative", "Protocol-relative external redirect"),
        _Probe(
            "\\\\evil.com", "backslash_protocol_relative", "Backslash protocol-relative redirect"
        ),
        _Probe("/\\evil.com", "mixed_slash_backslash", "Mixed slash-backslash external redirect"),
        _Probe("https://evil.com/", "external_origin", "Absolute external redirect URL"),
        _Probe(
            "https://example.com.evil.com/",
            "host_prefix_confusion",
            "Allowed origin prefix confusion",
        ),
        _Probe(
            "https://example.com@evil.com/", "userinfo_confusion", "Userinfo authority confusion"
        ),
        _Probe(
            "https://evil.com\\@example.com/",
            "backslash_userinfo_confusion",
            "Backslash authority confusion",
        ),
        _Probe("javascript:alert(1)", "dangerous_scheme", "JavaScript URI scheme redirect"),
        _Probe(
            " //evil.com",
            "leading_whitespace_protocol_relative",
            "Leading whitespace protocol-relative URL",
        ),
        _Probe(
            "/ok\r\nLocation: https://evil.com",
            "crlf_header_injection",
            "CRLF header injection redirect",
        ),
        _Probe(
            "/%2f/evil.com", "encoded_protocol_relative", "URL-encoded protocol-relative redirect"
        ),
        _Probe(
            "\uff0f\uff0fevil.com",
            "unicode_nfkc_protocol_relative",
            "Fullwidth slashes collapsing under NFKC",
        ),
    ),
    "regex_validation": (
        _Probe(
            "valid\n",
            "trailing_newline_dollar_bypass",
            "Trailing newline bypassing Python '$' anchor",
        ),
        _Probe(
            "valid\n<bad>",
            "newline_unanchored_bypass",
            "Newline plus payload bypassing multiline/unanchored regex",
        ),
        _Probe(
            "abc\n;id",
            "multiline_payload_bypass",
            "Line break with shell suffix bypassing multiline regex",
        ),
        _Probe("valid\r\n", "crlf_trailing_bypass", "CRLF suffix bypassing end anchor"),
        _Probe(
            "valid;id", "suffix_unanchored_bypass", "Trailing suffix bypassing missing end anchor"
        ),
        _Probe(
            "../valid", "prefix_unanchored_bypass", "Leading prefix bypassing missing start anchor"
        ),
        _Probe(
            "\uff41\uff42\uff43",
            "unicode_nfkc_letters",
            "Fullwidth ASCII letters normalizing under NFKC",
        ),
        _Probe("abc\x00evil", "null_byte_suffix", "Null-byte suffix bypassing non-anchored check"),
    ),
    "ssti": (
        _Probe("{{7*7}}", "jinja2_expression", "Jinja2/Twig expression delimiter"),
        _Probe("${7*7}", "el_expression", "Expression Language delimiter"),
        _Probe("#{7*7}", "ognl_expression", "OGNL/Ruby/Thymeleaf expression delimiter"),
        _Probe("<%= 7*7 %>", "erb_expression", "ERB/EJS output delimiter"),
        _Probe("{% print(7*7) %}", "jinja2_block_tag", "Jinja2 statement tag"),
        _Probe(
            "{{''.__class__.__mro__}}",
            "jinja2_class_introspection",
            "Jinja2 __class__ introspection chain",
        ),
        _Probe("{{config.items()}}", "jinja2_config_probe", "Jinja2 config disclosure expression"),
        _Probe("{{{{7*7}}}}", "nested_brace_strip", "Nested braces surviving single-pass strip"),
        _Probe(
            "{{%% print(7*7) %}}",
            "nested_block_strip",
            "Nested block delimiter surviving single-pass strip",
        ),
        _Probe("%7b%7b7*7%7d%7d", "url_encoded_expression", "URL-encoded template expression"),
        _Probe(
            "\uff5b\uff5b7*7\uff5d\uff5d",
            "unicode_nfkc_braces",
            "Fullwidth braces collapsing under NFKC",
        ),
        _Probe("{{7*7}}\n", "newline_expression", "Template expression with trailing newline"),
    ),
}
