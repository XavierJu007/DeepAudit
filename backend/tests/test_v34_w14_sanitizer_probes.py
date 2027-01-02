"""Wave 14 tests for expanded sanitizer probe catalog and structural bypass detectors."""

from __future__ import annotations

import re
import time

import pytest

from app.services.audit_engine.sanitizer_prover_pkg import structural
from app.services.audit_engine.sanitizer_prover_pkg.probes import _BENIGN_PROBES, _PROBE_CATALOG
from app.services.audit_engine.sanitizer_prover_pkg.prover import prove_sanitizer_strength
from app.services.audit_engine.sanitizer_prover_pkg.structural import _structural_findings

_EXPECTED_SINK_KINDS = frozenset(
    {
        "path_traversal",
        "sql_injection",
        "xss",
        "ssrf",
        "command_injection",
        "open_redirect",
        "regex_validation",
        "ssti",
        "xxe",
        "deserialization",
        "nosqli",
        "ldapi",
        "crlf",
    }
)


def _patterns(snippet: str, sink_kind: str, lang: str | None = None) -> set[str]:
    return {item["pattern"] for item in _structural_findings(snippet, sink_kind, lang)}


def test_catalog_and_benign_parity_and_technique_coverage() -> None:
    assert set(_BENIGN_PROBES) == _EXPECTED_SINK_KINDS
    assert set(_PROBE_CATALOG) == _EXPECTED_SINK_KINDS

    for sink_kind, probes in _PROBE_CATALOG.items():
        assert probes, f"empty probe catalog for {sink_kind}"
        assert _BENIGN_PROBES[sink_kind], f"empty benign probe for {sink_kind}"
        techniques = [p.technique for p in probes]
        assert len(techniques) == len(set(techniques)), f"duplicate technique in {sink_kind}"
        for probe in probes:
            assert probe.payload, f"empty payload in {sink_kind}/{probe.technique}"
            assert probe.description, f"empty description in {sink_kind}/{probe.technique}"

    expected_techniques: dict[str, set[str]] = {
        "ssti": {
            "jinja2_subscript_introspection",
            "jinja2_attr_filter",
            "jinja2_attr_hex_escape",
            "jinja2_unicode_escape",
            "jinja2_filter_chain",
            "freemarker_new_builtin",
            "freemarker_assign_directive",
            "velocity_set_directive",
            "ejs_unescaped_tag",
            "ejs_scriptlet_block",
        },
        "xxe": {
            "xml_internal_entity",
            "xml_external_entity_file",
            "xml_parameter_entity",
            "xml_external_dtd_system",
            "xml_xinclude_directive",
            "xml_utf16_declaration",
            "xml_utf16be_null_interleaved",
            "xml_lowercase_doctype",
        },
        "deserialization": {
            "java_base64_stream",
            "java_hex_magic_header",
            "java_fastjson_type_tag",
            "python_pickle_global_opcode",
            "python_yaml_object_tag",
            "php_serialized_object",
            "php_phar_wrapper",
            "ruby_yaml_object_tag",
            "ruby_marshal_header",
            "dotnet_binaryformatter_base64",
            "dotnet_json_type_tag",
        },
        "nosqli": {
            "mongo_ne_operator",
            "mongo_gt_operator",
            "mongo_where_js",
            "mongo_regex_operator",
            "query_bracket_ne_operator",
            "prototype_pollution_proto",
            "prototype_pollution_constructor",
        },
        "ldapi": {
            "ldap_wildcard",
            "ldap_filter_breakout",
            "ldap_null_byte",
            "ldap_encoded_null_byte",
            "ldap_dn_injection",
            "ldap_dn_plus_rdn",
            "ldap_hex_escaped_wildcard",
        },
        "crlf": {
            "crlf_raw_header",
            "crlf_url_encoded",
            "crlf_double_url_encoded",
            "crlf_unicode_line_sep",
            "crlf_unicode_para_sep",
            "crlf_bare_lf",
            "crlf_bare_cr",
        },
        "ssrf": {
            "dns_rebinding_nip_io",
            "octal_ipv4",
            "octal_integer_loopback",
            "hex_ipv4",
            "decimal_ipv4",
            "ipv6_mapped_loopback",
            "ipv6_mapped_hex_loopback",
            "short_loopback_ipv4",
            "userinfo_confusion",
            "gopher_scheme",
            "dict_scheme",
            "redirect_to_metadata",
        },
        "path_traversal": {
            "double_url_encoded",
            "triple_url_encoded",
            "double_encoded_backslash",
            "windows_double_backslash",
            "windows_unc_path",
            "windows_drive_letter",
            "encoded_null_byte_traversal",
            "windows_trailing_dot",
            "windows_trailing_space",
        },
    }
    for sink_kind, required in expected_techniques.items():
        present = {p.technique for p in _PROBE_CATALOG[sink_kind]}
        missing = required - present
        assert not missing, f"{sink_kind} missing techniques: {sorted(missing)}"


def test_all_structural_regexes_linear_time_on_64kb_adversarial_inputs() -> None:
    compiled = [
        (name, obj)
        for name, obj in vars(structural).items()
        if name.startswith("_STRUCT_") and isinstance(obj, re.Pattern)
    ]
    assert len(compiled) >= 25

    target_bytes = 65_536
    adversarial_inputs = (
        ("a" * target_bytes),
        ("../" * (target_bytes // 3))[:target_bytes],
        (("'\"()[]{},;:=+$\r\n\\" * (target_bytes // 17)) + "!")[:target_bytes],
        (("replace(" + "x" * 60 + " ") * (target_bytes // 70))[:target_bytes],
        (("SELECT " + "a" * 30 + " ") * (target_bytes // 38))[:target_bytes],
        (("\u2028" * (target_bytes // 2)) + "x")[:target_bytes],
        (("https://a" * (target_bytes // 9)) + "z")[:target_bytes],
        (("/a" * (target_bytes // 2)) + "b")[:target_bytes],
        (("DocumentBuilderFactory.newInstance(" + " " * 20) * (target_bytes // 56))[:target_bytes],
        ((".find(" + "$ne " * 10) * (target_bytes // 46))[:target_bytes],
    )

    for name, regex in compiled:
        for idx, text in enumerate(adversarial_inputs):
            start = time.perf_counter()
            regex.search(text)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            assert elapsed_ms < 50.0, f"{name} took {elapsed_ms:.2f}ms on input #{idx}"


@pytest.mark.parametrize(
    ("sink_kind", "snippet", "lang", "expected_pattern"),
    [
        (
            "ssti",
            "Template.from_string(user_tpl)",
            "python",
            "ssti_dynamic_template_engine_compile",
        ),
        (
            "ssti",
            "Velocity.evaluate(ctx, out, tag, user_tpl)",
            "java",
            "ssti_dynamic_template_engine_compile",
        ),
        (
            "ssti",
            "ejs.compile(user_tpl)(data)",
            "javascript",
            "ssti_dynamic_template_engine_compile",
        ),
        ("ssti", "return s.replace('__class__', '')", "python", "ssti_partial_token_filter"),
        ("xxe", "root = ET.fromstring(xml_data)", "python", "xxe_missing_dtd_hardening"),
        (
            "xxe",
            "p = lxml.etree.XMLParser(resolve_entities=True)",
            "python",
            "xxe_external_entities_enabled",
        ),
        (
            "xxe",
            "dbf = DocumentBuilderFactory.newInstance(); dbf.newDocumentBuilder().parse(s);",
            "java",
            "xxe_missing_dtd_hardening",
        ),
        (
            "xxe",
            "libxmljs.parseXml(body, { noent: true });",
            "javascript",
            "xxe_external_entities_enabled",
        ),
        ("xxe", "return xml.replace('<!ENTITY', '')", "python", "xxe_naive_string_filter"),
        ("deserialization", "return pickle.loads(data)", "python", "deserialization_unsafe_loader"),
        ("deserialization", "return yaml.load(data)", "python", "deserialization_unsafe_loader"),
        (
            "deserialization",
            "new ObjectInputStream(stream).readObject()",
            "java",
            "deserialization_unsafe_loader",
        ),
        (
            "deserialization",
            "return unserialize($payload);",
            "php",
            "deserialization_unsafe_loader",
        ),
        ("deserialization", "Marshal.load(raw)", "ruby", "deserialization_unsafe_loader"),
        (
            "deserialization",
            "new BinaryFormatter().Deserialize(ms);",
            "csharp",
            "deserialization_unsafe_loader",
        ),
        (
            "deserialization",
            "new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }",
            "csharp",
            "deserialization_unsafe_loader",
        ),
        ("nosqli", 'db.users.find({"$where": expr})', "python", "nosqli_where_js_evaluation"),
        ("nosqli", 'return raw.replace("$ne", "")', "python", "nosqli_partial_operator_denylist"),
        (
            "nosqli",
            'if "__proto__" in raw: raise ValueError()',
            "python",
            "nosqli_partial_operator_denylist",
        ),
        ("nosqli", "db.users.findOne(req.body)", "javascript", "nosqli_raw_request_query"),
        ("ldapi", 'f"(uid={user})"', "python", "ldapi_unescaped_filter_concat"),
        ("ldapi", '"(uid=" + user + ")"', "java", "ldapi_unescaped_filter_concat"),
        ("ldapi", 'return user.replace("*", "")', "python", "ldapi_partial_char_filter"),
        ("crlf", r'return s.replace("\r\n", "")', "python", "crlf_partial_newline_strip"),
        ("crlf", r'return s.replace("\n", "")', "python", "crlf_partial_newline_strip"),
        (
            "crlf",
            r'return "\r" not in s and "\n" not in s',
            "python",
            "crlf_missing_encoded_or_unicode_filter",
        ),
        (
            "crlf",
            'res.setHeader("Location", "/next?u=" + u)',
            "javascript",
            "crlf_raw_header_concat",
        ),
        (
            "ssrf",
            'if host in ("127.0.0.1", "localhost"): raise ValueError()',
            "python",
            "ssrf_literal_host_denylist",
        ),
        ("ssrf", 'host = url.split("@")[-1]', "python", "ssrf_naive_url_split_or_regex"),
        (
            "ssrf",
            "requests.get(url, allow_redirects=True)",
            "python",
            "ssrf_follows_redirects_unvalidated",
        ),
        ("ssrf", 'return url.startswith("http")', "python", "ssrf_scheme_prefix_only"),
        (
            "path_traversal",
            'return p.replace("../", "")',
            "python",
            "path_missing_backslash_or_canon",
        ),
        (
            "path_traversal",
            r'return "\x00" not in p',
            "python",
            "path_null_byte_without_containment",
        ),
        (
            "path_traversal",
            'return "%2e" not in p.lower()',
            "python",
            "path_literal_encoding_denylist",
        ),
        (
            "path_traversal",
            "return os.path.abspath(p)",
            "python",
            "path_non_canonical_norm_or_abspath",
        ),
        (
            "xxe",
            "const ok = (s) => /^[a-z]+$/m.test(s);",
            "javascript",
            "js_multiline_regex_bypass",
        ),
        (
            "crlf",
            'return preg_match("/^[a-z]+$/", $s) === 1;',
            "php",
            "php_pcre_dollar_newline_bypass",
        ),
        (
            "ldapi",
            'Pattern.compile("[a-z]+").matcher(s).find()',
            "java",
            "java_matcher_find_unanchored",
        ),
        ("nosqli", 'regexp.MatchString("[a-z]+", s)', "go", "go_unanchored_matchstring"),
    ],
)
def test_structural_bypass_detection_positive(
    sink_kind: str,
    snippet: str,
    lang: str,
    expected_pattern: str,
) -> None:
    found = _patterns(snippet, sink_kind, lang)
    assert expected_pattern in found, (sink_kind, snippet, found)


@pytest.mark.parametrize(
    ("sink_kind", "snippet", "lang"),
    [
        (
            "ssti",
            'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}", s, re.ASCII))\n',
            "python",
        ),
        (
            "xxe",
            "from defusedxml.ElementTree import fromstring\nroot = fromstring(xml_data)",
            "python",
        ),
        (
            "xxe",
            "p = lxml.etree.XMLParser(resolve_entities=False, no_network=True)",
            "python",
        ),
        (
            "xxe",
            'dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
            "java",
        ),
        (
            "xxe",
            "libxmljs.parseXml(body, { noent: false, dtdload: false });",
            "javascript",
        ),
        ("deserialization", "return json.loads(data)", "python"),
        ("deserialization", "return yaml.safe_load(data)", "python"),
        ("deserialization", "return yaml.load(data, Loader=yaml.SafeLoader)", "python"),
        ("deserialization", "return unserialize($payload, ['allowed_classes' => false]);", "php"),
        (
            "deserialization",
            "new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }",
            "csharp",
        ),
        (
            "nosqli",
            "if not isinstance(username, str):\n    raise ValueError('bad')\ndb.users.find_one({'username': username})",
            "python",
        ),
        ("nosqli", "const clean = mongoSanitize(req.body); db.users.findOne(clean);", "javascript"),
        ("ldapi", 'f"(uid={escape_filter_chars(user)})"', "python"),
        ("ldapi", 'ldap_escape($user, "", LDAP_ESCAPE_FILTER)', "php"),
        (
            "ldapi",
            'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", s, re.ASCII))\n',
            "python",
        ),
        (
            "crlf",
            'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", s, re.ASCII))\n',
            "python",
        ),
        (
            "crlf",
            r"from urllib.parse import unquote"
            "\n"
            r"def ok(s: str) -> bool:"
            "\n"
            r"    d = unquote(s)"
            "\n"
            r'    return all(ch not in d for ch in ("\r", "\n", "\u2028", "\u2029"))'
            "\n",
            "python",
        ),
        (
            "ssrf",
            "from urllib.parse import urlparse\n"
            "ALLOWED = frozenset({'example.com'})\n"
            "def ok(url: str) -> bool:\n"
            "    p = urlparse(url)\n"
            "    return p.scheme == 'https' and p.netloc in ALLOWED\n",
            "python",
        ),
        (
            "ssrf",
            "ip = ipaddress.ip_address(addr)\n"
            "if ip.is_private or ip.is_loopback or ip.is_link_local:\n"
            "    raise ValueError('blocked')\n"
            "requests.get(url, allow_redirects=False)",
            "python",
        ),
        (
            "path_traversal",
            "base = os.path.realpath('/srv/data')\n"
            "target = os.path.realpath(os.path.join(base, name))\n"
            "if os.path.commonpath([base, target]) != base:\n"
            "    raise ValueError('blocked')",
            "python",
        ),
        (
            "path_traversal",
            "base = Path('/srv/data').resolve()\n"
            "target = (base / name).resolve()\n"
            "if not target.is_relative_to(base):\n"
            "    raise ValueError('blocked')",
            "python",
        ),
        (
            "path_traversal",
            'import re\ndef ok(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}\\.txt", s, re.ASCII))\n',
            "python",
        ),
    ],
)
def test_structural_negative_controls_clean_pass(
    sink_kind: str,
    snippet: str,
    lang: str,
) -> None:
    assert _structural_findings(snippet, sink_kind, lang) == [], (sink_kind, snippet)


def test_concrete_sandbox_bypasses_and_sound_validators_all_new_and_expanded_categories() -> None:
    # SSTI: weak filter blocking only '{{' is bypassed by FreeMarker/Velocity/EJS/attr probes.
    ssti_weak = prove_sanitizer_strength(
        'def ok_tpl(s: str) -> bool:\n    return "{{" not in s\n',
        sink_kind="ssti",
        lang="python",
    )
    assert ssti_weak.verdict == "bypassable"
    assert ssti_weak.static_assessment["execution_mode"] == "concrete_sandbox"
    assert ssti_weak.surviving_payloads

    # XXE: case-sensitive DOCTYPE check is bypassed by lowercase, XInclude, and UTF-16 probes.
    xxe_weak = prove_sanitizer_strength(
        'def ok_xml(s: str) -> bool:\n    return "<!DOCTYPE" not in s\n',
        sink_kind="xxe",
        lang="python",
    )
    assert xxe_weak.verdict == "bypassable"
    assert xxe_weak.static_assessment["execution_mode"] == "concrete_sandbox"
    xxe_techs = {item["technique"] for item in xxe_weak.surviving_payloads}
    assert {
        "xml_lowercase_doctype",
        "xml_xinclude_directive",
        "xml_utf16be_null_interleaved",
    } & xxe_techs

    xxe_sound = prove_sanitizer_strength(
        "def ok_xml(s: str) -> bool:\n"
        "    low = s.lower()\n"
        "    return ('\\x00' not in s and 'utf-16' not in low and 'doctype' not in low "
        "and 'entity' not in low and 'include' not in low)\n",
        sink_kind="xxe",
        lang="python",
    )
    assert xxe_sound.verdict == "sound"
    assert xxe_sound.surviving_payloads == []

    # Deserialization: blocking only 'rO0AB' misses hex/pickle/yaml/php/ruby/dotnet markers.
    deser_weak = prove_sanitizer_strength(
        'def ok_blob(s: str) -> bool:\n    return not s.startswith("rO0AB")\n',
        sink_kind="deserialization",
        lang="python",
    )
    assert deser_weak.verdict == "bypassable"
    deser_techs = {item["technique"] for item in deser_weak.surviving_payloads}
    assert {
        "java_hex_magic_header",
        "php_serialized_object",
        "python_yaml_object_tag",
    } & deser_techs

    deser_sound = prove_sanitizer_strength(
        "import re\n"
        "def ok_blob(s: str) -> bool:\n"
        '    return bool(re.fullmatch(r\'\\{"user":"[a-z]+","role":"[a-z]+"\\}\', s, re.ASCII))\n',
        sink_kind="deserialization",
        lang="python",
    )
    assert deser_sound.verdict == "sound"
    assert deser_sound.surviving_payloads == []

    # NoSQLi: blocking only '$ne' misses $gt, $where, $regex, __proto__, constructor.
    nosqli_weak = prove_sanitizer_strength(
        'def ok_q(s: str) -> bool:\n    return "$ne" not in s\n',
        sink_kind="nosqli",
        lang="python",
    )
    assert nosqli_weak.verdict == "bypassable"
    nosqli_techs = {item["technique"] for item in nosqli_weak.surviving_payloads}
    assert {"mongo_gt_operator", "mongo_where_js", "prototype_pollution_proto"} & nosqli_techs

    nosqli_sound = prove_sanitizer_strength(
        'import re\ndef ok_q(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-zA-Z0-9_.:,\\"{} ]{1,64}", s, re.ASCII)) and "proto" not in s and "constructor" not in s\n',
        sink_kind="nosqli",
        lang="python",
    )
    assert nosqli_sound.verdict == "sound"
    assert nosqli_sound.surviving_payloads == []

    # LDAPi: blocking only '*' misses )(\, null byte, DN comma/plus, hex escape.
    ldapi_weak = prove_sanitizer_strength(
        'def ok_user(s: str) -> bool:\n    return "*" not in s\n',
        sink_kind="ldapi",
        lang="python",
    )
    assert ldapi_weak.verdict == "bypassable"
    ldapi_techs = {item["technique"] for item in ldapi_weak.surviving_payloads}
    assert {"ldap_null_byte", "ldap_dn_injection", "ldap_hex_escaped_wildcard"} & ldapi_techs

    ldapi_sound = prove_sanitizer_strength(
        'import re\ndef ok_user(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", s, re.ASCII))\n',
        sink_kind="ldapi",
        lang="python",
    )
    assert ldapi_sound.verdict == "sound"
    assert ldapi_sound.surviving_payloads == []

    # CRLF: blocking only literal \r and \n misses %0d%0a and \u2028/\u2029.
    crlf_weak = prove_sanitizer_strength(
        'def ok_hdr(s: str) -> bool:\n    return "\\r" not in s and "\\n" not in s\n',
        sink_kind="crlf",
        lang="python",
    )
    assert crlf_weak.verdict == "bypassable"
    crlf_techs = {item["technique"] for item in crlf_weak.surviving_payloads}
    assert {"crlf_url_encoded", "crlf_unicode_line_sep", "crlf_unicode_para_sep"} & crlf_techs

    crlf_sound = prove_sanitizer_strength(
        'import re\ndef ok_hdr(s: str) -> bool:\n    return bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", s, re.ASCII))\n',
        sink_kind="crlf",
        lang="python",
    )
    assert crlf_sound.verdict == "sound"
    assert crlf_sound.surviving_payloads == []

    # SSRF: naive literal check misses alternate IP encodings, nip.io, and non-HTTP schemes.
    ssrf_weak = prove_sanitizer_strength(
        'def ok_url(u: str) -> bool:\n    return "127.0.0.1" not in u and "localhost" not in u\n',
        sink_kind="ssrf",
        lang="python",
    )
    assert ssrf_weak.verdict == "bypassable"
    assert ssrf_weak.surviving_payloads

    # Path traversal: checking only '../' misses backslash, UNC, drive letter, triple encoding.
    path_weak = prove_sanitizer_strength(
        'def ok_path(p: str) -> bool:\n    return "../" not in p\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert path_weak.verdict == "bypassable"
    path_techs = {item["technique"] for item in path_weak.surviving_payloads}
    assert {"backslash_traversal", "url_encoded_traversal", "null_byte"} & path_techs

    path_sound = prove_sanitizer_strength(
        'import re\ndef ok_path(p: str) -> bool:\n    return bool(re.fullmatch(r"[a-z0-9_-]{1,32}\\.txt", p, re.ASCII))\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert path_sound.verdict == "sound"
    assert path_sound.surviving_payloads == []
