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
    r"""(?is)(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,256}(?:\+\s*[A-Za-z_$]|\.\s*\$|\$\{|\{[A-Za-z_0-9]*\}|["']\s*%\s*[A-Za-z_(])"""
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
_STRUCT_SSTI_ENGINE_RE = re.compile(
    r"""(?:\b(?:Template\.from_string|Velocity\.evaluate|freemarker\.template\.Template|"""
    r"""ejs\.compile|nunjucks\.renderString|pug\.render|mustache\.render)\s*\(|"""
    r"""\bEnvironment\s*\([^)\n]{0,80}\)\s*\.from_string\s*\()"""
)
_STRUCT_SSTI_PARTIAL_FILTER_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\([^)\n]{0,60}"""
    r"""(?:\{\{|\{%|\$\{|#\{|<%|__class__|__mro__|__globals__)|"""
    r"""["'](?:\{\{|\{%|\$\{|#\{|<%|__class__|__mro__|__globals__)["']\s*(?:not\s+)?in\s+\w)"""
)
_STRUCT_XXE_EXPLICIT_UNSAFE_RE = re.compile(
    r"""(?i)(?:resolve_entities\s*=\s*true|load_dtd\s*=\s*true|no_network\s*=\s*false|"""
    r"""\bLIBXML_NOENT\b|\bLIBXML_DTDLOAD\b|libxml_disable_entity_loader\s*\(\s*false\s*\)|"""
    r"""DtdProcessing\.Parse\b|noent\s*:\s*true|dtdload\s*:\s*true|(?-i:\b(?:NOENT|DTDLOAD)\b))"""
)
_STRUCT_XXE_UNSAFE_PARSER_RE = re.compile(
    r"""(?:\b(?:ET\.(?:fromstring|parse)|ElementTree\.(?:fromstring|parse)|"""
    r"""minidom\.(?:parse|parseString)|pulldom\.(?:parse|parseString)|"""
    r"""xml\.sax\.(?:parse|parseString|make_parser)|lxml\.etree\.XMLParser|"""
    r"""DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|"""
    r"""XMLInputFactory\.newInstance|TransformerFactory\.newInstance|SchemaFactory\.newInstance|"""
    r"""libxmljs\.parseXml|Nokogiri::XML)\s*\(|\bnew\s+(?:XmlDocument|XmlTextReader)\b)"""
)
_STRUCT_XXE_HARDENING_RE = re.compile(
    r"""(?i)(?:\bdefusedxml\b|disallow-doctype-decl["']\s*,\s*true|"""
    r"""external-general-entities["']\s*,\s*false|SUPPORT_DTD["']?\s*,\s*(?:Boolean\.)?false|"""
    r"""ACCESS_EXTERNAL_DTD\s*,\s*["']{2}|resolve_entities\s*=\s*false|no_network\s*=\s*true|"""
    r"""DtdProcessing\.Prohibit|XmlResolver\s*=\s*null|"""
    r"""libxml_disable_entity_loader\s*\(\s*true\s*\)|noent\s*:\s*false|dtdload\s*:\s*false)"""
)
_STRUCT_XXE_NAIVE_FILTER_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\([^)\n]{0,60}"""
    r"""(?:<!DOCTYPE|<!ENTITY|\bENTITY\b|\bDOCTYPE\b|xi:include|\bSYSTEM\b)|"""
    r"""["'](?:<!DOCTYPE|<!ENTITY|xi:include)["']\s*(?:not\s+)?in\s+\w)"""
)
_STRUCT_DESER_UNSAFE_RE = re.compile(
    r"""(?:\b(?:c?|_)?pickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\bshelve\.open\s*\(|"""
    r"""\byaml\.load\s*\(|\bjsonpickle\.decode\s*\(|\bObjectInputStream\b|\bXMLDecoder\b|"""
    r"""\bnew\s+XStream\s*\(|\benableDefaultTyping\s*\(|\bactivateDefaultTyping\s*\(|"""
    r"""setAutoTypeSupport\s*\(\s*true|\bunserialize\s*\(|\bMarshal\.load\s*\(|"""
    r"""\bYAML\.load\s*\(|\bBinaryFormatter\b|\bNetDataContractSerializer\b|"""
    r"""\bLosFormatter\b|\bObjectStateFormatter\b|"""
    r"""TypeNameHandling\.(?:All|Objects|Auto|Arrays)\b|\bnode-serialize\b|"""
    r"""\bfuncster\.deserialize\b|\bserialize\.unserialize\s*\()"""
)
_STRUCT_DESER_HARDENING_RE = re.compile(
    r"""(?:\byaml\.safe_load\s*\(|\bYAML\.safe_load\s*\(|\b(?:C?SafeLoader|BaseLoader|SafeConstructor)\b|"""
    r"""allowed_classes["']?\s*=>\s*(?:false|\[\s*\])|TypeNameHandling\.None\b|"""
    r"""\b(?:SerializationBinder|ObjectInputFilter|setObjectInputFilter|"""
    r"""RestrictedUnpickler|resolveClass|find_class)\b)"""
)
_STRUCT_NOSQLI_WHERE_RE = re.compile(r"""["']\$where["']\s*:|\$where\b\s*:""")
_STRUCT_NOSQLI_PARTIAL_FILTER_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\([^)\n]{0,60}"""
    r"""(?:\$ne|\$gt|\$gte|\$lt|\$lte|\$where|\$regex|\$or|\$expr|__proto__|constructor)|"""
    r"""["'](?:\$ne|\$gt|\$where|\$regex|\$or|__proto__|constructor)["']\s*(?:not\s+)?in\s+\w|"""
    r"""\.(?:includes|contains)\s*\(\s*["'](?:\$ne|\$gt|\$where|\$regex|__proto__|constructor)["'])"""
)
_STRUCT_NOSQLI_RAW_QUERY_RE = re.compile(
    r"""\.(?:find|findOne|find_one|updateOne|update_one|deleteOne|delete_one|aggregate)\s*\("""
    r"""[^)\n]{0,80}\b(?:req\.(?:body|query|params)|request\.(?:json|args|form|get_json))"""
)
_STRUCT_NOSQLI_HARDENING_RE = re.compile(
    r"""(?:\bisinstance\s*\([^,\n]{1,40},\s*str\s*\)|typeof\s+\w+\s*===?\s*["']string["']|"""
    r"""\bmongo-?sanitize\b|\bmongoSanitize\b|\bre\.fullmatch\s*\(|"""
    r"""\b(?:ALLOWED_KEYS|ALLOWLIST_KEYS|ALLOWED_FIELDS)\b|\bJoi\.string\b|\bzod\b)"""
)
_STRUCT_LDAPI_CONCAT_RE = re.compile(
    r"""(?:\(\s*[A-Za-z0-9_-]{1,32}\s*=[^)\n]{0,24}(?:["']\s*\+|\$\{|\{[A-Za-z_0-9]*\}|%\s*s)|"""
    r"""\b(?:search_s|ldap_search)\s*\([^)\n]{0,80}(?:\+|\.\s*\$|\$\{|f["']))"""
)
_STRUCT_LDAPI_PARTIAL_FILTER_RE = re.compile(
    r"""(?i)(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\([^)\n]{0,60}"""
    r"""["'](?:\*|\)\(|\(|\)|\\x00|\\0|,)["']|"""
    r"""["'](?:\*|\)\()["']\s*(?:not\s+)?in\s+\w)"""
)
_STRUCT_LDAPI_HARDENING_RE = re.compile(
    r"""(?:\b(?:escape_filter_chars|escape_dn_chars|ldap_escape|EscapeFilter|"""
    r"""LdapEncoder|escapeLDAPSearchFilter|escapeDN|LDAP_ESCAPE_FILTER|LDAP_ESCAPE_DN)\b|"""
    r"""\bre\.fullmatch\s*\()"""
)
_STRUCT_CRLF_PAIR_ONLY_RE = re.compile(
    r"""(?:(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\(\s*["']\\r\\n["']|"""
    r"""["']\\r\\n["']\s*(?:not\s+)?in\s+\w)"""
)
_STRUCT_CRLF_SINGLE_CHAR_RE = re.compile(
    r"""(?:\.replace(?:All|_all)?|re\.sub|str_replace|preg_replace)\s*\(\s*["'](?:\\r|\\n)["']"""
)
_STRUCT_CRLF_RAW_HEADER_RE = re.compile(
    r"""(?i)(?:\b(?:setHeader|addHeader|send_header|putheader)\s*\([^)\n]{0,80}"""
    r"""(?:\+|\.\s*\$|\$\{|f["'])|["'](?:Location|Set-Cookie|X-[A-Za-z0-9-]+):[^"'\n]{0,40}["']\s*\+)"""
)
_STRUCT_CRLF_HARDENING_RE = re.compile(
    r"""(?:\bre\.fullmatch\s*\(|\burllib\.parse\.quote\b|\bencodeURIComponent\b)"""
)
_STRUCT_CRLF_LINE_TOKEN_RE = re.compile(r"""(?:\\r|\r|\\n|\n)""")
_STRUCT_CRLF_ENCODED_RE = re.compile(r"""(?i)(?:%0d|%0a|\bunquote\b|\bdecodeURIComponent\b)""")
_STRUCT_SSRF_ALT_IP_DENY_RE = re.compile(
    r"""(?i)(?:["'](?:127\.0\.0\.1|localhost|169\.254\.169\.254|0\.0\.0\.0|::1)["']\s*(?:not\s+)?in\s+\w|"""
    r"""\bin\s*[\(\[\{][^)\]\}\n]{0,80}(?:127\.0\.0\.1|localhost|169\.254\.169\.254)|"""
    r"""\.(?:includes|contains)\s*\(\s*["'](?:127\.0\.0\.1|localhost|169\.254\.169\.254)["']\))"""
)
_STRUCT_SSRF_USERINFO_SPLIT_RE = re.compile(
    r"""(?:\.split\s*\(\s*["'](?:@|://)["']\s*\)|"""
    r"""re\.(?:search|match|findall)\s*\(\s*r?["']\^?https?://\([^/\n"']+\))"""
)
_STRUCT_SSRF_REDIRECT_FOLLOW_RE = re.compile(
    r"""(?i)(?:allow_redirects\s*=\s*true|follow_redirects\s*=\s*true|redirect\s*:\s*["']follow["'])"""
)
_STRUCT_SSRF_SCHEME_PREFIX_RE = re.compile(
    r"""(?i)\b(?:startswith|startsWith|str_starts_with|HasPrefix)\s*\([^)\n]{0,40}["']https?(?::/{0,2})?["']\s*\)"""
)
_STRUCT_PATH_CANON_STRONG_RE = re.compile(
    r"""(?:\bos\.path\.realpath\s*\(|\bPath\s*\([^)\n]{0,60}\)\s*\.resolve\s*\(|"""
    r"""\bcommonpath\s*\(|\.is_relative_to\s*\(|\bos\.OpenRoot\b|\bfilepath\.Clean\s*\(|"""
    r"""\btoRealPath\s*\(|\bgetCanonicalPath\s*\(|\bos\.path\.basename\s*\(|\bre\.fullmatch\s*\()"""
)
_STRUCT_PATH_FORWARD_ONLY_RE = re.compile(
    r"""(?:["']\.\./["']\s*(?:not\s+)?in\s+\w|\.(?:includes|contains)\s*\(\s*["']\.\./["']\)|"""
    r"""(?:\.replace(?:All|_all)?|str_replace)\s*\(\s*["']\.\./["'])"""
)
_STRUCT_PATH_NULL_ONLY_RE = re.compile(
    r"""(?:["']\\x00["']\s*(?:not\s+)?in\s+\w|(?:\.replace(?:All|_all)?|str_replace)\s*\(\s*["']\\x00["'])"""
)
_STRUCT_PATH_ENCODED_LITERAL_RE = re.compile(
    r"""(?i)(?:["']%(?:2e|2f|5c)["']\s*(?:not\s+)?in\s+\w|"""
    r"""(?:\.includes|contains)\s*\(\s*["']%(?:2e|2f|5c)["']\))"""
)
_STRUCT_PATH_UNDECODED_NORM_RE = re.compile(r"""\bos\.path\.(?:abspath|normpath)\s*\(""")
_STRUCT_PATH_TRAILING_CONTAINMENT_RE = re.compile(
    r"""(?:\.(?:startswith|startsWith|starts_with)\s*\(\s*"""
    r"""(?:[^)\n,]{0,40}\+\s*(?:os\.sep|os\.path\.sep|path\.sep|filepath\.Separator|File\.separator|["'][\\/]["'])"""
    r"""|(?!["'](?:\.\.)?[/\\]+["'])(?:"[^"\n]{1,120}(?:/|\\\\)"|'[^'\n]{1,120}(?:/|\\\\)'))\s*\)|"""
    r"""\bstrings\.HasPrefix\s*\([^,\n]{1,64},\s*"""
    r"""(?:[^)\n]{0,40}\+\s*(?:filepath\.Separator|os\.PathSeparator|["'][\\/]["'])"""
    r"""|(?!["'](?:\.\.)?[/\\]+["'])(?:"[^"\n]{1,120}(?:/|\\\\)"|'[^'\n]{1,120}(?:/|\\\\)'))\s*\))"""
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
        has_path_canon = bool(
            _sbp_attr("_STRUCT_PATH_CANON_STRONG_RE", _STRUCT_PATH_CANON_STRONG_RE).search(snippet)
        ) or (
            bool(
                _sbp_attr("_STRUCT_PATH_UNDECODED_NORM_RE", _STRUCT_PATH_UNDECODED_NORM_RE).search(
                    snippet
                )
            )
            and bool(
                _sbp_attr(
                    "_STRUCT_PATH_TRAILING_CONTAINMENT_RE",
                    _STRUCT_PATH_TRAILING_CONTAINMENT_RE,
                ).search(snippet)
            )
        )
        if not has_path_canon:
            if (
                _sbp_attr("_STRUCT_PATH_FORWARD_ONLY_RE", _STRUCT_PATH_FORWARD_ONLY_RE).search(
                    snippet
                )
                and "\\" not in snippet.replace("../", "")
                and "\\\\" not in snippet
            ):
                _add(
                    "path_missing_backslash_or_canon",
                    "Checking or stripping only '../' misses Windows backslashes, UNC/drive paths, encoded traversal, and trailing dots/spaces.",
                    "Canonicalize with realpath/resolve and enforce base containment with commonpath / is_relative_to (or a strict basename allowlist).",
                )
            if _sbp_attr("_STRUCT_PATH_NULL_ONLY_RE", _STRUCT_PATH_NULL_ONLY_RE).search(snippet):
                _add(
                    "path_null_byte_without_containment",
                    "Null-byte filtering alone does not prevent traversal, encoded dotdot, UNC, or drive-letter escapes.",
                    "Reject null bytes AND canonicalize paths with containment verification (commonpath / is_relative_to).",
                )
            if _sbp_attr("_STRUCT_PATH_ENCODED_LITERAL_RE", _STRUCT_PATH_ENCODED_LITERAL_RE).search(
                snippet
            ):
                _add(
                    "path_literal_encoding_denylist",
                    "Literal %2e/%2f/%5c denylist checks are bypassed by double/triple encoding (%252e), uppercase hex, or fullwidth Unicode.",
                    "Decode iteratively until stable (or reject '%'), normalize, and enforce canonical base-directory containment.",
                )
            if _sbp_attr("_STRUCT_PATH_UNDECODED_NORM_RE", _STRUCT_PATH_UNDECODED_NORM_RE).search(
                snippet
            ):
                _add(
                    "path_non_canonical_norm_or_abspath",
                    "abspath/normpath do not resolve symlinks or enforce directory containment across POSIX and Windows path variants.",
                    "Use os.path.realpath / Path.resolve with os.path.commonpath or is_relative_to.",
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
        if sink_kind == "ssrf":
            has_ssrf_hardening = bool(
                _sbp_attr("_STRUCT_SSRF_HARDENING_RE", _STRUCT_SSRF_HARDENING_RE).search(snippet)
            )
            if (
                _sbp_attr("_STRUCT_SSRF_NO_IP_DNS_RE", _STRUCT_SSRF_NO_IP_DNS_RE).search(snippet)
                and not has_ssrf_hardening
            ):
                _add(
                    "ssrf_missing_dns_or_redirect_check",
                    "SSRF guard lacks DNS resolution/IP-range validation and redirect policy enforcement.",
                    "Resolve DNS once, block private/loopback/link-local IPs, enforce a host allowlist, and disable or re-validate redirects.",
                )
            if (
                _sbp_attr("_STRUCT_SSRF_ALT_IP_DENY_RE", _STRUCT_SSRF_ALT_IP_DENY_RE).search(
                    snippet
                )
                and not has_ssrf_hardening
            ):
                _add(
                    "ssrf_literal_host_denylist",
                    "Literal loopback/metadata denylists are bypassed by octal, hex, decimal, shorthand (127.1), IPv6-mapped IPv4, or nip.io DNS rebinding.",
                    "Parse URL and resolved IPs with ipaddress/net.ParseIP, block non-global ranges, and enforce an explicit hostname allowlist.",
                )
            if _sbp_attr("_STRUCT_SSRF_USERINFO_SPLIT_RE", _STRUCT_SSRF_USERINFO_SPLIT_RE).search(
                snippet
            ):
                _add(
                    "ssrf_naive_url_split_or_regex",
                    "Splitting URLs on '@'/'://' or extracting hosts via regex allows userinfo, backslash, and scheme confusion bypasses.",
                    "Use a standard URL parser (urlparse/urlsplit/new URL) and validate exact scheme and parsed hostname.",
                )
            if _sbp_attr("_STRUCT_SSRF_REDIRECT_FOLLOW_RE", _STRUCT_SSRF_REDIRECT_FOLLOW_RE).search(
                snippet
            ):
                _add(
                    "ssrf_follows_redirects_unvalidated",
                    "Following HTTP redirects without re-validating each hop lets an allowed host redirect to internal metadata or loopback services.",
                    "Disable automatic redirects (allow_redirects=False / redirect:'manual') or validate every redirect target and resolved IP.",
                )
            if (
                _sbp_attr("_STRUCT_SSRF_SCHEME_PREFIX_RE", _STRUCT_SSRF_SCHEME_PREFIX_RE).search(
                    snippet
                )
                and not has_ssrf_hardening
            ):
                _add(
                    "ssrf_scheme_prefix_only",
                    "Checking only an http/https prefix misses userinfo confusion, non-canonical IPs, private hosts, and redirect tricks.",
                    "Parse scheme and hostname explicitly, restrict schemes to http/https, and validate against an allowlist and resolved IP policy.",
                )

    if sink_kind in {
        "regex_validation",
        "path_traversal",
        "xss",
        "command_injection",
        "sql_injection",
        "ssti",
        "xxe",
        "deserialization",
        "nosqli",
        "ldapi",
        "crlf",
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

    if sink_kind == "ssti":
        if _sbp_attr("_STRUCT_SSTI_DANGEROUS_RE", _STRUCT_SSTI_DANGEROUS_RE).search(snippet):
            _add(
                "ssti_dynamic_template_eval",
                "Dynamic template/code evaluation of user-controlled text exposes server-side expression execution.",
                "Pass user input only as template context data, never as template source.",
            )
        if _sbp_attr("_STRUCT_SSTI_ENGINE_RE", _STRUCT_SSTI_ENGINE_RE).search(snippet):
            _add(
                "ssti_dynamic_template_engine_compile",
                "Compiling untrusted strings via Jinja2/FreeMarker/Velocity/EJS/Nunjucks/Pug APIs enables expression evaluation.",
                "Render static templates and pass user values strictly as escaped context variables.",
            )
        if _sbp_attr("_STRUCT_SSTI_PARTIAL_FILTER_RE", _STRUCT_SSTI_PARTIAL_FILTER_RE).search(
            snippet
        ):
            _add(
                "ssti_partial_token_filter",
                "Filtering individual template delimiters or '__class__' is bypassed via attr/subscript access, Unicode/hex escapes, or alternate engine syntax.",
                "Never evaluate user text as templates; validate plain inputs against a strict allowlist (e.g. re.fullmatch).",
            )

    if sink_kind == "xxe":
        has_xxe_hardening = bool(
            _sbp_attr("_STRUCT_XXE_HARDENING_RE", _STRUCT_XXE_HARDENING_RE).search(snippet)
        )
        if _sbp_attr("_STRUCT_XXE_EXPLICIT_UNSAFE_RE", _STRUCT_XXE_EXPLICIT_UNSAFE_RE).search(
            snippet
        ):
            _add(
                "xxe_external_entities_enabled",
                "XML parser explicitly enables DTD loading, external entity resolution, or network access.",
                "Disable DTDs and external entities (defusedxml, disallow-doctype-decl=true, resolve_entities=False, DtdProcessing.Prohibit).",
            )
        elif (
            _sbp_attr("_STRUCT_XXE_UNSAFE_PARSER_RE", _STRUCT_XXE_UNSAFE_PARSER_RE).search(snippet)
            and not has_xxe_hardening
        ):
            _add(
                "xxe_missing_dtd_hardening",
                "XML parser lacks explicit hardening against DOCTYPE, parameter entities, external DTDs, and XInclude.",
                "Use defusedxml or explicitly disable DOCTYPE, external general/parameter entities, and XInclude.",
            )
        if _sbp_attr("_STRUCT_XXE_NAIVE_FILTER_RE", _STRUCT_XXE_NAIVE_FILTER_RE).search(snippet):
            _add(
                "xxe_naive_string_filter",
                "String filtering for DOCTYPE/ENTITY/xi:include is bypassed by casing, UTF-16 encoding, nested tokens, or whitespace variations.",
                "Parse XML with a hardened parser (defusedxml / DTD disabled) instead of text filtering.",
            )

    if sink_kind == "deserialization":
        has_deser_hardening = bool(
            _sbp_attr("_STRUCT_DESER_HARDENING_RE", _STRUCT_DESER_HARDENING_RE).search(snippet)
        )
        if (
            _sbp_attr("_STRUCT_DESER_UNSAFE_RE", _STRUCT_DESER_UNSAFE_RE).search(snippet)
            and not has_deser_hardening
        ):
            _add(
                "deserialization_unsafe_loader",
                "Unsafe deserializer (pickle, yaml.load, ObjectInputStream, unserialize, Marshal.load, BinaryFormatter) allows arbitrary type instantiation.",
                "Use safe data formats (JSON) or strictly typed/allowlisted loaders (yaml.safe_load, allowed_classes=>false, ObjectInputFilter, TypeNameHandling.None).",
            )

    if sink_kind == "nosqli":
        has_nosqli_hardening = bool(
            _sbp_attr("_STRUCT_NOSQLI_HARDENING_RE", _STRUCT_NOSQLI_HARDENING_RE).search(snippet)
        )
        if _sbp_attr("_STRUCT_NOSQLI_WHERE_RE", _STRUCT_NOSQLI_WHERE_RE).search(snippet):
            _add(
                "nosqli_where_js_evaluation",
                "MongoDB $where evaluates JavaScript expressions and should never receive untrusted input.",
                "Replace $where with typed equality/range queries on explicitly allowed scalar fields.",
            )
        if (
            _sbp_attr("_STRUCT_NOSQLI_PARTIAL_FILTER_RE", _STRUCT_NOSQLI_PARTIAL_FILTER_RE).search(
                snippet
            )
            and not has_nosqli_hardening
        ):
            _add(
                "nosqli_partial_operator_denylist",
                "Filtering individual NoSQL operators ($ne/$gt/$where/$regex) or __proto__ misses alternate operators and nested objects.",
                "Enforce strict schema/type validation (require scalar strings/numbers) and an explicit field allowlist.",
            )
        if (
            _sbp_attr("_STRUCT_NOSQLI_RAW_QUERY_RE", _STRUCT_NOSQLI_RAW_QUERY_RE).search(snippet)
            and not has_nosqli_hardening
        ):
            _add(
                "nosqli_raw_request_query",
                "Passing raw request body/query objects directly to a NoSQL query allows operator injection ($ne, $gt, $regex, $or).",
                "Construct query predicates from schema-validated scalar values and explicit allowlisted keys.",
            )

    if sink_kind == "ldapi":
        has_ldapi_hardening = bool(
            _sbp_attr("_STRUCT_LDAPI_HARDENING_RE", _STRUCT_LDAPI_HARDENING_RE).search(snippet)
        )
        if (
            _sbp_attr("_STRUCT_LDAPI_CONCAT_RE", _STRUCT_LDAPI_CONCAT_RE).search(snippet)
            and not has_ldapi_hardening
        ):
            _add(
                "ldapi_unescaped_filter_concat",
                "Building LDAP search filters via concatenation or interpolation allows wildcard, parenthesis breakout, null-byte, and DN injection.",
                "Escape filter values with escape_filter_chars / ldap_escape(LDAP_ESCAPE_FILTER) and DNs with escape_dn_chars.",
            )
        if (
            _sbp_attr("_STRUCT_LDAPI_PARTIAL_FILTER_RE", _STRUCT_LDAPI_PARTIAL_FILTER_RE).search(
                snippet
            )
            and not has_ldapi_hardening
        ):
            _add(
                "ldapi_partial_char_filter",
                "Ad-hoc filtering of individual LDAP characters misses wildcards (*), parens, backslashes, null bytes, or DN separators.",
                "Use standard RFC 4515/4514 escaping helpers (escape_filter_chars / escape_dn_chars) or a strict alphanumeric allowlist.",
            )

    if sink_kind == "crlf":
        has_u2028 = "\\u2028" in snippet or "\u2028" in snippet
        has_u2029 = "\\u2029" in snippet or "\u2029" in snippet
        has_crlf_encoded = bool(
            _sbp_attr("_STRUCT_CRLF_ENCODED_RE", _STRUCT_CRLF_ENCODED_RE).search(snippet)
        )
        has_crlf_hardening = bool(
            _sbp_attr("_STRUCT_CRLF_HARDENING_RE", _STRUCT_CRLF_HARDENING_RE).search(snippet)
        ) or (has_u2028 and has_u2029 and has_crlf_encoded)
        if not has_crlf_hardening:
            has_r = "\\r" in snippet or "\r" in snippet
            has_n = "\\n" in snippet or "\n" in snippet
            if _sbp_attr("_STRUCT_CRLF_PAIR_ONLY_RE", _STRUCT_CRLF_PAIR_ONLY_RE).search(
                snippet
            ) and not (has_r and has_n and "\\r\\n" not in snippet):
                _add(
                    "crlf_partial_newline_strip",
                    "Filtering only the literal '\\r\\n' pair misses bare CR/LF, URL-encoded %0d%0a, and Unicode line separators (U+2028/U+2029).",
                    "Reject or strip \\r, \\n, \\u2028, and \\u2029 after decoding, or validate against a strict allowlist.",
                )
            elif _sbp_attr("_STRUCT_CRLF_SINGLE_CHAR_RE", _STRUCT_CRLF_SINGLE_CHAR_RE).search(
                snippet
            ) and not (has_r and has_n):
                _add(
                    "crlf_partial_newline_strip",
                    "Stripping only '\\r' or only '\\n' leaves the other line terminator and encoded/Unicode separators active.",
                    "Strip or reject \\r, \\n, \\u2028, and \\u2029 after decoding, or validate against a strict allowlist.",
                )
            elif _sbp_attr("_STRUCT_CRLF_LINE_TOKEN_RE", _STRUCT_CRLF_LINE_TOKEN_RE).search(
                snippet
            ) and (not has_crlf_encoded or not has_u2028 or not has_u2029):
                _add(
                    "crlf_missing_encoded_or_unicode_filter",
                    "CRLF check covering only literal \\r and \\n misses URL-encoded %0d%0a and Unicode line separators (U+2028/U+2029).",
                    "Canonicalize/decode before validation, then reject \\r, \\n, \\u2028, \\u2029 (or use a strict allowlist).",
                )
            if _sbp_attr("_STRUCT_CRLF_RAW_HEADER_RE", _STRUCT_CRLF_RAW_HEADER_RE).search(snippet):
                _add(
                    "crlf_raw_header_concat",
                    "Header value concatenation without CRLF/Unicode-separator rejection enables HTTP response splitting.",
                    "Validate header values against a strict allowlist or reject \\r, \\n, \\u2028, \\u2029 and %0d%0a.",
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
