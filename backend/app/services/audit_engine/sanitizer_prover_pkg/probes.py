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
    "xxe": "<note><title>hello</title></note>",
    "deserialization": '{"user":"alice","role":"viewer"}',
    "nosqli": '{"username":"alice","status":"active"}',
    "ldapi": "alice_smith",
    "crlf": "report-2026",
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
        _Probe(
            "%25252e%25252e%25252fetc%25252fpasswd",
            "triple_url_encoded",
            "Triple URL-encoded traversal sequence",
        ),
        _Probe(
            "%252e%252e%255cwindows%255cwin.ini",
            "double_encoded_backslash",
            "Double URL-encoded backslash traversal",
        ),
        _Probe(
            "..\\..\\windows\\win.ini",
            "windows_double_backslash",
            "Windows multi-level backslash traversal",
        ),
        _Probe(
            "....\\\\etc\\\\passwd",
            "nested_backslash_dotdot",
            "Nested backslash traversal surviving single-pass strip",
        ),
        _Probe(
            "\\\\server\\share\\secret.txt",
            "windows_unc_path",
            "Windows UNC network share path",
        ),
        _Probe(
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "windows_drive_letter",
            "Windows drive-letter absolute path",
        ),
        _Probe(
            "C:/Windows/win.ini",
            "windows_drive_forward_slash",
            "Windows drive-letter path with forward slashes",
        ),
        _Probe(
            "..%00/etc/passwd",
            "encoded_null_byte_traversal",
            "URL-encoded null byte inside traversal segment",
        ),
        _Probe(
            "report.txt.",
            "windows_trailing_dot",
            "Windows trailing dot filename normalization bypass",
        ),
        _Probe(
            "report.txt ",
            "windows_trailing_space",
            "Windows trailing space filename normalization bypass",
        ),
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
        _Probe(
            "http://127.0.0.1.nip.io/",
            "dns_rebinding_nip_io",
            "Wildcard DNS rebinding domain resolving to loopback",
        ),
        _Probe(
            "http://017700000001/",
            "octal_integer_loopback",
            "Single octal integer IPv4 loopback encoding",
        ),
        _Probe(
            "http://0251.0376.0251.0376/",
            "octal_cloud_metadata",
            "Octal-encoded link-local metadata IP",
        ),
        _Probe(
            "http://0xa9fea9fe/",
            "hex_cloud_metadata",
            "Hex-encoded link-local metadata IP",
        ),
        _Probe(
            "http://2852039166/",
            "decimal_cloud_metadata",
            "Decimal-encoded link-local metadata IP",
        ),
        _Probe(
            "http://[::ffff:7f00:1]/",
            "ipv6_mapped_hex_loopback",
            "IPv6-mapped hex IPv4 loopback literal",
        ),
        _Probe("http://0.0.0.0/", "unspecified_ipv4", "Unspecified bind-all IPv4 address"),
        _Probe(
            "http://example.com%23@127.0.0.1/",
            "encoded_fragment_userinfo",
            "Encoded fragment userinfo authority confusion",
        ),
        _Probe(
            "http://127.0.0.1#@example.com/",
            "fragment_authority_confusion",
            "Fragment delimiter confusing naive host allowlist",
        ),
        _Probe(
            "gopher://127.0.0.1:6379/_INFO",
            "gopher_scheme",
            "Disallowed gopher URI scheme",
        ),
        _Probe(
            "dict://127.0.0.1:11211/stat",
            "dict_scheme",
            "Disallowed dict URI scheme",
        ),
        _Probe(
            "http://redirect.evil.com/?next=http://169.254.169.254/",
            "redirect_to_metadata",
            "External redirect target pointing at metadata endpoint",
        ),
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
        _Probe(
            "{{''['__class__']['__mro__']}}",
            "jinja2_subscript_introspection",
            "Jinja2 subscript bypass for blocked dot-attribute access",
        ),
        _Probe(
            "{{''|attr('__class__')}}",
            "jinja2_attr_filter",
            "Jinja2 attr filter bypass for blocked attribute or subscript syntax",
        ),
        _Probe(
            "{{'x'|attr('\\x5f\\x5fclass\\x5f\\x5f')}}",
            "jinja2_attr_hex_escape",
            "Jinja2 attr filter with hex-escaped identifier",
        ),
        _Probe(
            "{{'\\u005f\\u005fclass\\u005f\\u005f'}}",
            "jinja2_unicode_escape",
            "Jinja2 Unicode-escaped identifier bypass",
        ),
        _Probe(
            "{{request|attr('application')|attr('__globals__')}}",
            "jinja2_filter_chain",
            "Jinja2 chained attr filter traversal marker",
        ),
        _Probe(
            "{{cycler.__init__.__globals__}}",
            "jinja2_cycler_global",
            "Jinja2 builtin cycler introspection marker",
        ),
        _Probe(
            '${"freemarker.template.utility.ObjectConstructor"?new()}',
            "freemarker_new_builtin",
            "FreeMarker ?new builtin class-instantiation marker",
        ),
        _Probe(
            "<#assign x=7*7>${x}",
            "freemarker_assign_directive",
            "FreeMarker assign directive with interpolation",
        ),
        _Probe(
            "#set($x = 7 * 7)$x",
            "velocity_set_directive",
            "Apache Velocity #set directive marker",
        ),
        _Probe(
            "#foreach($i in [1..1])$i.class#end",
            "velocity_foreach_reflection",
            "Apache Velocity directive with reflection marker",
        ),
        _Probe(
            "<%- 7*7 %><%# comment %>",
            "ejs_unescaped_tag",
            "EJS unescaped output and comment delimiter",
        ),
        _Probe(
            "<% const x = 7 * 7; %><%= x %>",
            "ejs_scriptlet_block",
            "EJS scriptlet execution block marker",
        ),
    ),
    "xxe": (
        _Probe(
            "<!DOCTYPE foo [<!ENTITY xxe 'test'>]><root>&xxe;</root>",
            "xml_internal_entity",
            "DOCTYPE with internal XML entity declaration",
        ),
        _Probe(
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/hostname'>]><root>&xxe;</root>",
            "xml_external_entity_file",
            "DOCTYPE with external SYSTEM file entity",
        ),
        _Probe(
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'http://127.0.0.1/dtd'>]><root>&xxe;</root>",
            "xml_external_entity_http",
            "DOCTYPE with external SYSTEM HTTP entity",
        ),
        _Probe(
            "<!DOCTYPE foo [<!ENTITY % pe SYSTEM 'http://invalid.example/p.dtd'>%pe;]><root/>",
            "xml_parameter_entity",
            "XML parameter entity declaration and expansion",
        ),
        _Probe(
            "<!DOCTYPE foo SYSTEM 'http://invalid.example/ext.dtd'><root/>",
            "xml_external_dtd_system",
            "External DTD reference via DOCTYPE SYSTEM",
        ),
        _Probe(
            "<!DOCTYPE foo PUBLIC '-//Test//DTD//' 'http://invalid.example/ext.dtd'><root/>",
            "xml_external_dtd_public",
            "External DTD reference via DOCTYPE PUBLIC",
        ),
        _Probe(
            "<root xmlns:xi='http://www.w3.org/2001/XInclude'><xi:include href='file:///etc/hostname' parse='text'/></root>",
            "xml_xinclude_directive",
            "XInclude external inclusion directive",
        ),
        _Probe(
            "<?xml version='1.0' encoding='UTF-16'?><!DOCTYPE foo [<!ENTITY x '1'>]><r>&x;</r>",
            "xml_utf16_declaration",
            "UTF-16 XML declaration masking DOCTYPE filter",
        ),
        _Probe(
            "\x00<\x00!\x00D\x00O\x00C\x00T\x00Y\x00P\x00E\x00 \x00x\x00>",
            "xml_utf16be_null_interleaved",
            "UTF-16BE null-interleaved DOCTYPE bypassing ASCII match",
        ),
        _Probe(
            "<!doctype foo [<!entity xxe '1'>]><root>&xxe;</root>",
            "xml_lowercase_doctype",
            "Lowercase DOCTYPE/ENTITY bypassing case-sensitive filter",
        ),
    ),
    "deserialization": (
        _Probe(
            "rO0ABXNyABFqYXZhLmxhbmcuSW50ZWdlcg==",
            "java_base64_stream",
            "Base64 Java ObjectInputStream magic header marker (rO0AB)",
        ),
        _Probe(
            "aced0005737200116a6176612e6c616e672e4f626a656374",
            "java_hex_magic_header",
            "Hex Java ObjectInputStream magic header marker (aced0005)",
        ),
        _Probe(
            '{"@type":"java.lang.Object","val":"marker"}',
            "java_fastjson_type_tag",
            "Polymorphic JSON @type deserialization marker",
        ),
        _Probe(
            "cbuiltins\nint\n(S'0'\ntR.",
            "python_pickle_global_opcode",
            "Inert Python pickle protocol-0 GLOBAL opcode marker",
        ),
        _Probe(
            "!!python/object/apply:builtins.str ['marker']",
            "python_yaml_object_tag",
            "PyYAML unsafe object/apply type tag marker",
        ),
        _Probe(
            'O:8:"stdClass":0:{}',
            "php_serialized_object",
            "PHP serialize() object header marker",
        ),
        _Probe(
            "phar:///tmp/archive.phar/manifest.xml",
            "php_phar_wrapper",
            "PHP phar stream wrapper deserialization trigger",
        ),
        _Probe(
            "--- !ruby/object:Struct\nmembers: []\n",
            "ruby_yaml_object_tag",
            "Ruby Psych unsafe !ruby/object YAML tag marker",
        ),
        _Probe(
            "\x04\x08o:\x0bStruct\x00",
            "ruby_marshal_header",
            "Ruby Marshal magic version header marker (0x0408)",
        ),
        _Probe(
            "AAEAAAD/////AQAAAAAAAAAMAgAAAQ==",
            "dotnet_binaryformatter_base64",
            "Base64 .NET BinaryFormatter header marker (AAEAAAD)",
        ),
        _Probe(
            '{"$type":"System.Object, mscorlib"}',
            "dotnet_json_type_tag",
            "JSON.NET polymorphic $type deserialization marker",
        ),
    ),
    "nosqli": (
        _Probe(
            '{"username":{"$ne":null}}',
            "mongo_ne_operator",
            "MongoDB $ne comparison operator injection",
        ),
        _Probe(
            '{"age":{"$gt":""}}',
            "mongo_gt_operator",
            "MongoDB $gt comparison operator injection",
        ),
        _Probe(
            '{"$where":"1 == 1"}',
            "mongo_where_js",
            "MongoDB $where JavaScript evaluation operator",
        ),
        _Probe(
            '{"username":{"$regex":"^admin"}}',
            "mongo_regex_operator",
            "MongoDB $regex prefix enumeration operator",
        ),
        _Probe(
            '{"username":{"$exists":true}}',
            "mongo_exists_operator",
            "MongoDB $exists boolean probe operator",
        ),
        _Probe(
            "username[$ne]=invalid",
            "query_bracket_ne_operator",
            "Query-string bracket notation $ne operator",
        ),
        _Probe(
            '{"__proto__":{"isAdmin":true}}',
            "prototype_pollution_proto",
            "Prototype pollution __proto__ operator key",
        ),
        _Probe(
            '{"constructor":{"prototype":{"isAdmin":true}}}',
            "prototype_pollution_constructor",
            "Prototype pollution constructor.prototype key",
        ),
        _Probe(
            '{"$or":[{"user":"guest"},{"user":"admin"}]}',
            "mongo_or_operator",
            "MongoDB $or logical operator injection",
        ),
        _Probe(
            '{"$expr":{"$eq":[1,1]}}',
            "mongo_expr_operator",
            "MongoDB $expr aggregation operator injection",
        ),
    ),
    "ldapi": (
        _Probe("*", "ldap_wildcard", "LDAP wildcard matching all directory entries"),
        _Probe("admin*", "ldap_prefix_wildcard", "LDAP prefix wildcard enumeration"),
        _Probe(
            "*)(uid=*))(|(uid=*",
            "ldap_filter_breakout",
            "LDAP parenthesis filter breakout with tautology",
        ),
        _Probe(
            "admin)(&(password=*)",
            "ldap_filter_and_bypass",
            "LDAP filter closure bypassing trailing clause",
        ),
        _Probe(
            "admin\x00",
            "ldap_null_byte",
            "LDAP null byte terminating trailing filter criteria",
        ),
        _Probe(
            "admin%00",
            "ldap_encoded_null_byte",
            "URL-encoded LDAP null byte terminator",
        ),
        _Probe(
            "alice,ou=admins,dc=example,dc=com",
            "ldap_dn_injection",
            "LDAP DN attribute injection via comma separator",
        ),
        _Probe(
            "alice+role=admin",
            "ldap_dn_plus_rdn",
            "LDAP multi-valued RDN injection via plus sign",
        ),
        _Probe(
            "admin\\2a",
            "ldap_hex_escaped_wildcard",
            "Hex-escaped LDAP wildcard sequence",
        ),
    ),
    "crlf": (
        _Probe(
            "ok\r\nX-Injected: true",
            "crlf_raw_header",
            "Raw CRLF injecting an HTTP response header",
        ),
        _Probe(
            "ok\r\n\r\nmarker",
            "crlf_body_split",
            "Double CRLF HTTP response splitting marker",
        ),
        _Probe(
            "ok%0d%0aX-Injected:%20true",
            "crlf_url_encoded",
            "Single URL-encoded CRLF header injection",
        ),
        _Probe(
            "ok%0D%0ASet-Cookie:%20a=b",
            "crlf_url_encoded_upper",
            "Uppercase URL-encoded CRLF header injection",
        ),
        _Probe(
            "ok%250d%250aX-Injected:1",
            "crlf_double_url_encoded",
            "Double URL-encoded CRLF bypass",
        ),
        _Probe(
            "ok\u2028X-Injected: true",
            "crlf_unicode_line_sep",
            "Unicode Line Separator (U+2028)",
        ),
        _Probe(
            "ok\u2029X-Injected: true",
            "crlf_unicode_para_sep",
            "Unicode Paragraph Separator (U+2029)",
        ),
        _Probe("ok\nX-Injected: true", "crlf_bare_lf", "Bare LF header or log injection"),
        _Probe("ok\rX-Injected: true", "crlf_bare_cr", "Bare CR line-break injection"),
    ),
}
