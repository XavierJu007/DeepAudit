"""Structural multi-language bypass pattern checks supplementing sanitizer_semantics."""

from __future__ import annotations

import re
from typing import Any

from . import _sbp_attr
from .models import _MAX_FIELD_CHARS, _redact_and_cap

_STRUCT_SINGLE_REPLACE_RE = re.compile(
    r"""(?:\.replace(?:All|_all)?|str_replace|str_ireplace|strings\.Replace(?:All)?|re\.sub|preg_replace)\s*\("""
)
_STRUCT_PREFIX_NO_SEP_RE = re.compile(
    r"""(?:\bstr_starts_with\s*\([^,]+,\s*["'][^"']*(?<!/|\\)["']\s*\)|"""
    r"""\.(?:starts_with|startsWith|startswith)\s*\(\s*["'][^"']*(?<!/|\\)["']\s*\)|"""
    r"""\bstrings\.HasPrefix\s*\([^,]+,\s*["'][^"']*(?<!/|\\)["']\s*\))"""
)
_STRUCT_OPEN_REDIRECT_SLASH_RE = re.compile(
    r"""\b(?:startsWith|startswith|str_starts_with|starts_with|HasPrefix)\s*\([^)]*["']/["']\s*\)"""
)
_STRUCT_JS_MULTILINE_REGEX_RE = re.compile(
    r"""(?:/\^[^/\n]+\$/[a-z]*m[a-z]*\b|new\s+RegExp\s*\([^)]*,\s*["'][^"']*m[^"']*["']\s*\))"""
)
_STRUCT_JS_UNANCHORED_TEST_RE = re.compile(r"""(?:/(?!\^)[^/\n]+(?<!\$)/[a-z]*\.test\s*\()""")
_STRUCT_PHP_PREG_DOLLAR_RE = re.compile(
    r"""\bpreg_match\s*\(\s*["']/\^[^/"']+\$/(?!.*D)[^"']*["']"""
)
_STRUCT_JAVA_FIND_RE = re.compile(r"""\.matcher\s*\([^)]*\)\s*\.find\s*\(""")
_STRUCT_GO_UNANCHORED_RE = re.compile(
    r"""\bregexp\.MatchString\s*\(\s*[`"'](?!\^|\\A)[^`"']+[`"']"""
)
_STRUCT_SQL_CONCAT_RE = re.compile(
    r"""(?is)(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+\s*[A-Za-z_$]|\.\s*\$|\$\{|\{[A-Za-z_0-9]*\}|["']\s*%\s*[A-Za-z_(])"""
)
_STRUCT_CMD_CONCAT_RE = re.compile(
    r"""(?:\b(?:exec|execSync|system|popen|Runtime\.getRuntime\(\)\.exec|shell_exec|passthru)\s*\([^)]*(?:\+|\.\s*\$|\$\{|f["']))"""
)
_STRUCT_SSRF_NO_IP_DNS_RE = re.compile(
    r"""(?i)(?:\b(?:fetch|axios|http\.get|https\.get|requests\.get|httpx\.get|urlparse|new\s+URL)\b)"""
)
_STRUCT_SSRF_HARDENING_RE = re.compile(
    r"""(?i)(?:is_private|is_loopback|is_link_local|getaddrinfo|net\.ParseIP|IsPrivate|IsLoopback|"""
    r"""ALLOWED_HOSTS|ALLOWLIST_HOSTS|ALLOWED_DOMAINS|allow_redirects\s*=\s*False|redirect\s*:\s*["'](?:error|manual)["']|"""
    r"""\.(?:netloc|hostname)\s*(?:===?|(?<!not\s)\bin)\s*(?:(?-i:[A-Z_][A-Z0-9_]*)|["'{[(]|frozenset\s*\())"""
)
_STRUCT_BLACKLIST_RE = re.compile(
    r"""(?i)(?:\b(?:blacklist|denylist|blocked|forbidden)_(?:chars|words|hosts|ips|domains|cmds|tags|patterns)\b|"""
    r"""!\s*\w+\.(?:includes|contains)\s*\(|\bnot\s+in\s+(?:\[|\(|\{)|\.indexOf\s*\([^)]*\)\s*===\s*-1)"""
)
_STRUCT_SSTI_DANGEROUS_RE = re.compile(
    r"""(?:\b(?:Template|render_template_string|ejs\.render|Handlebars\.compile|eval|new\s+Function)\s*\()"""
)


def _structural_findings(snippet: str, sink_kind: str, lang: str | None) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    lang_norm = (lang or "").strip().lower()

    def _add(pattern: str, reason: str, fix: str) -> None:
        if all(item["pattern"] != pattern for item in findings):
            findings.append({"pattern": pattern, "reason": reason, "fix": fix})

    if sink_kind in {"path_traversal", "sql_injection", "xss", "command_injection", "ssti"}:
        if _sbp_attr("_STRUCT_SINGLE_REPLACE_RE", _STRUCT_SINGLE_REPLACE_RE).search(snippet):
            _add(
                "single_pass_replace",
                "Single-pass string/regex replacement can be bypassed via nested sequences, alternate encodings, or missing metacharacters.",
                "Use canonicalization + allowlist containment, parameterized queries, context-aware escaping, or shell-free argument arrays.",
            )

    if sink_kind == "path_traversal":
        if _sbp_attr("_STRUCT_PREFIX_NO_SEP_RE", _STRUCT_PREFIX_NO_SEP_RE).search(snippet):
            _add(
                "prefix_without_separator",
                "Prefix check without a trailing path separator allows sibling-directory confusion (e.g. /var/data_evil).",
                "Canonicalize paths and enforce containment with commonpath / is_relative_to or a trailing separator.",
            )

    if sink_kind in {"ssrf", "open_redirect"}:
        if (
            _sbp_attr("_STRUCT_PREFIX_NO_SEP_RE", _STRUCT_PREFIX_NO_SEP_RE).search(snippet)
            and "http" in snippet.lower()
        ):
            _add(
                "url_prefix_without_boundary",
                "URL prefix comparison without host parsing or trailing slash allows host-confusion bypass (e.g. https://example.com.evil.com).",
                "Parse the URL and compare exact scheme and netloc/hostname against an allowlist.",
            )
        if sink_kind == "open_redirect" and _sbp_attr(
            "_STRUCT_OPEN_REDIRECT_SLASH_RE", _STRUCT_OPEN_REDIRECT_SLASH_RE
        ).search(snippet):
            if "//" not in snippet and "\\\\" not in snippet:
                _add(
                    "redirect_slash_only_check",
                    "Checking only leading '/' allows protocol-relative ('//evil.com') and backslash ('/\\evil.com') redirects.",
                    "Reject '//', '\\', control characters, and schemes/netlocs when allowing relative redirects.",
                )
        if (
            sink_kind == "ssrf"
            and _sbp_attr("_STRUCT_SSRF_NO_IP_DNS_RE", _STRUCT_SSRF_NO_IP_DNS_RE).search(snippet)
            and not _sbp_attr("_STRUCT_SSRF_HARDENING_RE", _STRUCT_SSRF_HARDENING_RE).search(
                snippet
            )
        ):
            _add(
                "ssrf_missing_dns_or_redirect_check",
                "SSRF guard lacks DNS resolution/IP-range validation and redirect policy enforcement.",
                "Resolve DNS once, block private/loopback/link-local IPs, enforce a host allowlist, and disable or re-validate redirects.",
            )

    if sink_kind in {
        "regex_validation",
        "path_traversal",
        "xss",
        "command_injection",
        "sql_injection",
        "ssti",
    }:
        if _sbp_attr("_STRUCT_JS_MULTILINE_REGEX_RE", _STRUCT_JS_MULTILINE_REGEX_RE).search(
            snippet
        ):
            _add(
                "js_multiline_regex_bypass",
                "JavaScript multiline regex (/m) lets ^/$ match individual lines inside multi-line input.",
                "Remove the multiline flag and validate the entire string strictly.",
            )
        if _sbp_attr("_STRUCT_JS_UNANCHORED_TEST_RE", _STRUCT_JS_UNANCHORED_TEST_RE).search(
            snippet
        ):
            _add(
                "js_unanchored_regex_test",
                "Unanchored JavaScript regex .test() allows arbitrary attacker-controlled prefix/suffix content.",
                "Anchor the regex with ^...$ and avoid multiline flags.",
            )
        if _sbp_attr("_STRUCT_PHP_PREG_DOLLAR_RE", _STRUCT_PHP_PREG_DOLLAR_RE).search(snippet):
            _add(
                "php_pcre_dollar_newline_bypass",
                "PHP preg_match with '$' allows a trailing newline unless /D or \\z is used.",
                "Use \\A...\\z or add the D modifier to preg_match.",
            )
        if _sbp_attr("_STRUCT_JAVA_FIND_RE", _STRUCT_JAVA_FIND_RE).search(snippet):
            _add(
                "java_matcher_find_unanchored",
                "Java Matcher.find() performs substring matching rather than full-input validation.",
                "Use Matcher.matches() with a strict allowlist pattern.",
            )
        if _sbp_attr("_STRUCT_GO_UNANCHORED_RE", _STRUCT_GO_UNANCHORED_RE).search(
            snippet
        ) and lang_norm in {"go", "golang", ""}:
            _add(
                "go_unanchored_matchstring",
                "Go regexp.MatchString without ^...$ / \\A...\\z anchors matches substrings.",
                "Anchor the full expression with ^...$ or \\A...\\z.",
            )

    if sink_kind == "sql_injection" and _sbp_attr(
        "_STRUCT_SQL_CONCAT_RE", _STRUCT_SQL_CONCAT_RE
    ).search(snippet):
        _add(
            "sql_raw_concat_or_interpolation",
            "SQL query appears to concatenate or interpolate input directly instead of using bound parameters.",
            "Use prepared statements / parameterized queries with bound placeholders.",
        )

    if sink_kind == "command_injection" and _sbp_attr(
        "_STRUCT_CMD_CONCAT_RE", _STRUCT_CMD_CONCAT_RE
    ).search(snippet):
        _add(
            "cmd_raw_concat_or_missing_quote",
            "Command execution appears to concatenate or interpolate input without quoting or argument arrays.",
            "Pass argument arrays without a shell (shell=False / execFile) or quote arguments with shlex.quote.",
        )

    if sink_kind == "ssti" and _sbp_attr(
        "_STRUCT_SSTI_DANGEROUS_RE", _STRUCT_SSTI_DANGEROUS_RE
    ).search(snippet):
        _add(
            "ssti_dynamic_template_eval",
            "Dynamic template/code evaluation of user-controlled text exposes server-side expression execution.",
            "Pass user input only as template context data, never as template source.",
        )

    if _sbp_attr("_STRUCT_BLACKLIST_RE", _STRUCT_BLACKLIST_RE).search(snippet):
        _add(
            "blacklist_instead_of_allowlist",
            "Blacklist/denylist checks are routinely bypassed via encoding, casing, alternate syntax, or omitted tokens.",
            "Enforce a strict positive allowlist or context-appropriate escaping/parameterization.",
        )

    return findings


def _safe_static_dict(
    base: dict[str, Any],
    *,
    norm_sink: str,
    execution_mode: str,
    structural: list[dict[str, str]],
    concrete_outcome: str,
    rejection_reason: str | None = None,
) -> dict[str, Any]:
    out = dict(base)
    out["normalized_sink_kind"] = norm_sink
    out["execution_mode"] = execution_mode
    out["concrete_outcome"] = concrete_outcome
    out["structural_findings"] = structural
    if rejection_reason:
        max_field = _sbp_attr("_MAX_FIELD_CHARS", _MAX_FIELD_CHARS)
        out["ast_rejection_reason"] = _sbp_attr("_redact_and_cap", _redact_and_cap)(
            rejection_reason, max_field
        )
    return out
