"""Wave 20a adversarial fuzzing, ReDoS latency gates, and root-cause bugfix regressions for vuln_db packs."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from typing import Any

import pytest

from app.services.audit_engine.vuln_db import semantic_rules
from app.services.audit_engine.vuln_db.rules_packs import (
    _JWT_SECRET_ASSIGN_RE,
    _MAX_SNIPPET_CHARS,
    _SEMANTIC_LANGS,
    _blank_comments,
    _extract_balanced_parens,
    _find_enclosing_window,
    _is_static_literal_expr,
    _split_top_level_args,
    cloud_cicd_and_supply_chain,
    dotnet_ruby_rust_native,
    memory_and_crypto,
    modern_frameworks_rce_auth,
)

_REQUIRED_FINDING_KEYS: frozenset[str] = frozenset(
    {
        "pattern_id",
        "rule_id",
        "title",
        "title_zh",
        "description",
        "cwe_id",
        "cwe",
        "severity",
        "category",
        "language",
        "confidence",
        "file_path",
        "line",
        "snippet",
        "evidence",
        "remediation",
        "engine",
    }
)


def _best_ms(fn: Callable[[], Any], rounds: int = 3) -> float:
    best = float("inf")
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        best = min(best, (time.perf_counter() - start) * 1000.0)
    return best


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


# ---------------------------------------------------------------------------
# 1. C/C++ _C_FUNC_BOUNDARY_RE & _c_func_pre_context regressions
# ---------------------------------------------------------------------------


def test_c_func_pre_context_does_not_stop_at_indented_closing_braces() -> None:
    # Unchecked memcpy AFTER indented `}` must still see `char buf[64]` above the `if`.
    c_vuln_copy = """
#include <string.h>
void vuln_after_if(const char *src, size_t n, int flag) {
    char buf[64];
    if (flag) {
        log_event();
    }
    memcpy(buf, src, n);
}
"""
    hits_copy = semantic_rules.scan_semantic_rules("native/copy.c", c_vuln_copy, "c")
    assert "v34-mem-c-unchecked-copy" in _rule_ids(hits_copy)

    # Guarded memcpy AFTER multiline `if (...) {\n    return;\n}` must NOT false-positive.
    c_safe_copy = """
#include <string.h>
void safe_after_if(const char *src, size_t n) {
    char buf[64];
    if (n > sizeof(buf)) {
        return;
    }
    memcpy(buf, src, n);
}
"""
    assert semantic_rules.scan_semantic_rules("native/safe_copy.c", c_safe_copy, "c") == []

    # Guarded malloc AFTER multiline `if (count > SIZE_MAX / elem_sz) { ... }` must NOT false-positive.
    c_safe_alloc = """
#include <stdint.h>
#include <stdlib.h>
void *safe_alloc_after_if(size_t count, size_t elem_sz) {
    if (count > SIZE_MAX / elem_sz) {
        return NULL;
    }
    return malloc(count * elem_sz);
}
"""
    assert semantic_rules.scan_semantic_rules("native/safe_alloc.c", c_safe_alloc, "c") == []

    # Unchecked arithmetic variable BEFORE indented `}`, allocated AFTER, must still fire.
    c_vuln_alloc = """
#include <stdlib.h>
void *vuln_alloc_after_if(size_t count, size_t elem_sz, int flag) {
    size_t total = count * elem_sz;
    if (flag) {
        setup();
    }
    return malloc(total);
}
"""
    hits_alloc = semantic_rules.scan_semantic_rules("native/vuln_alloc.c", c_vuln_alloc, "c")
    assert "v34-mem-c-alloc-int-overflow" in _rule_ids(hits_alloc)


def test_c_cpp_sibling_function_and_method_boundaries_remain_isolated() -> None:
    # Top-level C sibling functions separated by column-0 `}` must NOT share guards.
    c_siblings = """
#include <string.h>
void safe_sibling(const char *src, size_t n) {
    char buf[64];
    if (n > sizeof(buf)) {
        return;
    }
    memcpy(buf, src, n);
}

void vuln_sibling(const char *src, size_t n) {
    char buf[64];
    memcpy(buf, src, n);
}
"""
    hits_c = semantic_rules.scan_semantic_rules("native/siblings.c", c_siblings, "c")
    assert len([h for h in hits_c if h["rule_id"] == "v34-mem-c-unchecked-copy"]) == 1

    # Indented C++ class sibling methods must ALSO isolate guards from each other.
    cpp_methods = """
#include <cstring>
class PacketHandler {
public:
    void safe_copy(const char *src, size_t n) {
        char buf[64];
        if (n > sizeof(buf)) {
            return;
        }
        memcpy(buf, src, n);
    }

    void vuln_copy(const char *src, size_t n, int flag) {
        char buf[64];
        if (flag) {
            audit();
        }
        memcpy(buf, src, n);
    }
};
"""
    hits_cpp = semantic_rules.scan_semantic_rules("native/handler.cpp", cpp_methods, "cpp")
    copy_hits = [h for h in hits_cpp if h["rule_id"] == "v34-mem-c-unchecked-copy"]
    assert len(copy_hits) == 1
    assert copy_hits[0]["line"] > 12

    # Indented braces and control-flow headers must NOT match _C_FUNC_BOUNDARY_RE.
    for non_boundary in (
        "    }",
        "\t}",
        "    if (flag) {",
        "if (flag) {",
        "    while (cond) {",
        "    switch (kind) {",
        "    catch (const std::exception& e) {",
        "    log_event()",
    ):
        assert memory_and_crypto._C_FUNC_BOUNDARY_RE.match(non_boundary) is None
    for boundary in (
        "}",
        "}   ",
        "void vuln_sibling(const char *src, size_t n) {",
        "    void vuln_copy(const char *src, size_t n) {",
    ):
        assert memory_and_crypto._C_FUNC_BOUNDARY_RE.match(boundary) is not None


# ---------------------------------------------------------------------------
# 2. Root-cause correctness, security redaction, and crash regressions
# ---------------------------------------------------------------------------


def test_blank_comments_python_surrogates_null_bytes_and_deep_ast_no_crash() -> None:
    cases = [
        '"""doc"""\nx = "\ud800"\n',
        'x = "\ud800"\n"""doc"""\ny = 1\n',
        "x = 1\x00\n# comment\ny = 2\n",
        "x = " + "not " * 3000 + "True\n",
        "x = 1" + " + 1" * 3000 + "\n",
    ]
    for src in cases:
        out = _blank_comments(src, "python")
        assert len(out) == len(src)
        assert out.count("\n") == src.count("\n")


def test_blank_comments_js_escaped_backtick_does_not_eat_following_comment() -> None:
    js_src = "const msg = `hello \\` world`; // jwt.decode(tok)\n// jwt.decode(tok)\n"
    blanked = _blank_comments(js_src, "javascript")
    assert "jwt.decode" not in blanked
    assert semantic_rules.scan_semantic_rules("src/tpl.js", js_src, "javascript") == []


def test_helper_edge_cases_single_backtick_negative_index_and_empty_lines() -> None:
    assert _is_static_literal_expr("`", "javascript") is False
    assert _is_static_literal_expr("`", "ruby") is False
    assert _is_static_literal_expr("``", "javascript") is True
    assert _extract_balanced_parens("abc(", -1) == ("", -1)
    assert _find_enclosing_window([], 1, "python") == (0, 0)
    assert _find_enclosing_window([], 1, "csharp") == (0, 0)


def test_modern_frameworks_shiro_redaction_yaml_escapes_and_long_server_action() -> None:
    # 1. Shiro hardcoded default and custom keys must be redacted in snippet & evidence.
    default_key = "kPH+bIxk5D2deZiIxcaaaA=="
    custom_key = "MySyntheticShiroAesKey987654=="
    cfg_key = "ConfigSyntheticCipherKey12345=="

    java_default = (
        f'class S {{ void f() {{ mgr.setCipherKey(Base64.decode("{default_key}")); }} }}\n'
    )
    hits_def = modern_frameworks_rce_auth.scan_modern_frameworks_rules(
        "Shiro.java", "java", java_default, java_default.splitlines(), ""
    )
    assert "v34-fw-shiro-hardcoded-cipherkey" in _rule_ids(hits_def)
    assert default_key not in json.dumps(hits_def)

    java_custom = f'class S {{ void f() {{ mgr.setCipherKey(Base64.decode("{custom_key}")); }} }}\n'
    hits_cust = modern_frameworks_rce_auth.scan_modern_frameworks_rules(
        "ShiroCustom.java", "java", java_custom, java_custom.splitlines(), ""
    )
    assert "v34-fw-shiro-hardcoded-cipherkey" in _rule_ids(hits_cust)
    assert custom_key not in json.dumps(hits_cust)

    prop_src = f"shiro.rememberMe.cipherKey={cfg_key}\n"
    hits_cfg = modern_frameworks_rce_auth.scan_modern_frameworks_rules(
        "application.properties", "properties", prop_src, prop_src.splitlines(), ""
    )
    assert "v34-fw-shiro-hardcoded-cipherkey" in _rule_ids(hits_cfg)
    assert cfg_key not in json.dumps(hits_cfg)

    # 2. YAML escaped trailing backslash before `#` comment must strip the comment cleanly.
    yml_safe = (
        "management:\n"
        "  endpoints:\n"
        "    web:\n"
        "      exposure:\n"
        '        label: "safe\\\\" # include: *\n'
        "        include: health\n"
    )
    assert (
        modern_frameworks_rce_auth.scan_modern_frameworks_rules(
            "application.yml", "yaml", yml_safe, yml_safe.splitlines(), ""
        )
        == []
    )

    # 3. Long Next.js Server Action body (> 2400 chars with no inner `}`) must still be scanned.
    padding = "  const x = 1;\n" * 180
    long_action = (
        '"use server";\n'
        "export async function deleteAllRecords(id: string) {\n"
        "  await prisma.record.deleteMany();\n"
        f"{padding}"
        "}\n"
    )
    hits_long = modern_frameworks_rce_auth.scan_modern_frameworks_rules(
        "app/actions.ts", "typescript", long_action, long_action.splitlines(), ""
    )
    assert "v34-fw-nextjs-action-missing-auth" in _rule_ids(hits_long)


def test_cloud_cicd_k8s_root_slash_aliases_and_dockerfile_secret_redaction() -> None:
    for root_alias in ("/", "//", "///"):
        k8s_yaml = (
            "apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n"
            f'    - name: r\n      hostPath:\n        path: "{root_alias}"\n'
        )
        hits = cloud_cicd_and_supply_chain.scan_cloud_cicd_rules("k8s/pod.yaml", k8s_yaml)
        assert "v34-cicd-k8s-sensitive-hostpath" in _rule_ids(hits), root_alias

    # Overlapping secret values on one ENV line must redact longest first without leaking suffix.
    dockerfile = "FROM alpine:3.20\nENV API_KEY=tok123 SECRET_KEY=tok123456789\nUSER app\n"
    df_hits = cloud_cicd_and_supply_chain.scan_cloud_cicd_rules("Dockerfile", dockerfile)
    assert "v34-cicd-docker-secret-env-arg" in _rule_ids(df_hits)
    serialized = json.dumps(df_hits)
    assert "tok123" not in serialized
    assert "456789" not in serialized


def test_ruby_single_quoted_string_no_fp_and_bare_cr_line_alignment() -> None:
    rb_safe_docs = """
doc1 = 'example: `ls #{user_dir}`'
doc2 = 'ERB.new(user_tpl).result'
doc3 = 'User.where("id = #{params[:id]}")'
"""
    assert (
        dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
            "app/docs.rb", "ruby", rb_safe_docs, rb_safe_docs.splitlines(), ""
        )
        == []
    )

    rb_cr = "x = 1\ry = 2\reval(params[:code])\n"
    hits_cr = dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
        "app/cr.rb", "ruby", rb_cr, rb_cr.splitlines(), ""
    )
    assert "v34-ruby-dynamic-code-exec" in _rule_ids(hits_cr)


# ---------------------------------------------------------------------------
# 3. 64KB ReDoS & quadratic latency gates (< 50ms)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "fn"),
    [
        ("jwt_secret_assign_re_64kb", lambda: _JWT_SECRET_ASSIGN_RE.search("jwt" * 21845 + "!")),
        (
            "kid_assign_re_64kb",
            lambda: memory_and_crypto._KID_ASSIGN_RE.search("jwt" * 21845 + "!"),
        ),
        (
            "go_math_rand_import_re_64kb",
            lambda: memory_and_crypto._GO_MATH_RAND_IMPORT_RE.search("a" * 65536),
        ),
        (
            "c_func_boundary_re_64kb",
            lambda: memory_and_crypto._C_FUNC_BOUNDARY_RE.match("a " * 32768 + "(x)"),
        ),
        (
            "blank_js_unclosed_backtick_64kb",
            lambda: _blank_comments("`" + "a" * 65535, "javascript"),
        ),
        (
            "blank_js_escaped_backticks_64kb",
            lambda: _blank_comments("`" + "\\`" * 32767, "javascript"),
        ),
        ("blank_go_unclosed_backtick_64kb", lambda: _blank_comments("`" + "a" * 65535, "go")),
        ("blank_py_unclosed_triple_64kb", lambda: _blank_comments('"""' + "a" * 65533, "python")),
        ("blank_py_hash_lines_64kb", lambda: _blank_comments("#\n" * 32768, "python")),
        ("blank_ts_slash_lines_64kb", lambda: _blank_comments("//\n" * 21845, "typescript")),
        ("blank_rb_unclosed_interp_64kb", lambda: _blank_comments('"' + "#{" * 32767, "ruby")),
        ("blank_cs_unclosed_verbatim_64kb", lambda: _blank_comments('@"' + '""' * 32767, "csharp")),
        (
            "extract_parens_unclosed_bt_64kb",
            lambda: _extract_balanced_parens("(" + "`" + "a" * 65534, 0),
        ),
        (
            "split_args_unclosed_quote_64kb",
            lambda: _split_top_level_args('"' + "a," * 32767),
        ),
        (
            "static_lit_unclosed_bt_64kb",
            lambda: _is_static_literal_expr("`" + "+a" * 32767, "javascript"),
        ),
    ],
)
def test_64kb_helper_and_regex_redos_under_50ms(label: str, fn: Callable[[], Any]) -> None:
    elapsed = _best_ms(fn)
    assert elapsed < 50.0, f"{label} took {elapsed:.2f}ms (>= 50ms)"


@pytest.mark.parametrize(
    ("label", "file_path", "lang", "payload"),
    [
        ("js_unclosed_backtick", "src/a.js", "javascript", "`" + "a" * 65535),
        ("js_many_backticks", "src/a.js", "javascript", "`a`" * 21845),
        (
            "js_unclosed_jwt_decode",
            "src/a.js",
            "javascript",
            "jwt.decode(" * 2000 + "`" + "a" * 40000,
        ),
        ("js_many_jwt_encode", "src/a.js", "javascript", "jwt.encode(" * 2000 + "x"),
        ("js_many_jwt_encode_commas", "src/a.js", "javascript", "jwt.encode(a," * 2000),
        ("js_many_spawn_unclosed", "src/a.js", "javascript", "spawn(" * 2000 + "`" + "a" * 40000),
        (
            "js_many_vm_unclosed",
            "src/a.js",
            "javascript",
            "vm.runInNewContext(" * 1500 + "`" + "a" * 30000,
        ),
        (
            "ts_many_json_single_line",
            "src/a.ts",
            "typescript",
            "<script>\n" + "JSON.stringify(" * 2000,
        ),
        ("ts_many_sl_comments", "src/a.ts", "typescript", "//\n" * 21845),
        ("py_many_hash_comments", "src/a.py", "python", "#\n" * 32768),
        ("py_many_torch_load", "src/a.py", "python", "torch.load(" * 2000 + "'" + "a" * 30000),
        ("py_jwt_var_redos", "src/a.py", "python", "jwt" * 21845 + " = 'x'"),
        ("go_many_template_html", "src/a.go", "go", "template.HTML(" * 2000 + "`" + "a" * 30000),
        ("go_many_filepath_join", "src/a.go", "go", "filepath.Join(" * 2000 + "`" + "a" * 30000),
        ("go_many_jwt_parse", "src/a.go", "go", "jwt.Parse(" * 2000 + "`" + "a" * 30000),
        ("rs_many_unsafe_open", "src/lib.rs", "rust", "unsafe {" * 3000 + "a" * 30000),
        ("cs_many_fromsqlraw", "src/A.cs", "csharp", "db.FromSqlRaw(" * 2000 + '"' + "a" * 30000),
        ("cs_many_htmlraw", "src/A.cs", "csharp", "@Html.Raw(" * 2000 + '"' + "a" * 30000),
        ("c_many_malloc", "src/a.c", "c", "malloc(a*b);\n" * 3000),
    ],
)
def test_64kb_semantic_rules_adversarial_under_50ms(
    label: str, file_path: str, lang: str, payload: str
) -> None:
    elapsed = _best_ms(lambda: semantic_rules.scan_semantic_rules(file_path, payload, lang))
    assert elapsed < 50.0, f"{label} took {elapsed:.2f}ms (>= 50ms)"


@pytest.mark.parametrize(
    ("label", "fn"),
    [
        (
            "cicd_dockerfile_env_64kb",
            lambda: cloud_cicd_and_supply_chain.scan_cloud_cicd_rules(
                "Dockerfile", "FROM alpine\nENV " + "SECRET_KEY=val123 " * 3500
            ),
        ),
        (
            "cicd_gha_unclosed_quote_64kb",
            lambda: cloud_cicd_and_supply_chain.scan_cloud_cicd_rules(
                ".github/workflows/ci.yml", 'on: push\nrun: "' + '\\"' * 32760
            ),
        ),
        (
            "cicd_k8s_rbac_64kb",
            lambda: cloud_cicd_and_supply_chain.scan_cloud_cicd_rules(
                "k8s/role.yaml",
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n- verbs: ["
                + "'get'," * 10500
                + "]\n",
            ),
        ),
        (
            "cicd_tf_nested_stmt_64kb",
            lambda: cloud_cicd_and_supply_chain.scan_cloud_cicd_rules(
                "infra/main.tf",
                'resource "aws_iam_policy" "p" {\n  Statement = [' + "{" * 32000 + "}\n",
            ),
        ),
        (
            "modfw_py_redirect_64kb",
            lambda: modern_frameworks_rce_auth.scan_modern_frameworks_rules(
                "app/views.py",
                "python",
                "from fastapi import FastAPI\n" + "redirect(request.args.get('u'))\n" * 2000,
                [],
                "",
            ),
        ),
        (
            "modfw_java_spel_64kb",
            lambda: modern_frameworks_rce_auth.scan_modern_frameworks_rules(
                "App.java",
                "java",
                "class A {\n  void f(String x) {\n    new SpelExpressionParser().parseExpression(x);\n"
                * 1000
                + "  }\n}",
                [],
                "",
            ),
        ),
        (
            "modfw_blade_unclosed_64kb",
            lambda: modern_frameworks_rce_auth.scan_modern_frameworks_rules(
                "resources/views/a.blade.php", "blade", "{{-- " + "a" * 65530, [], ""
            ),
        ),
        (
            "drr_cs_xmldoc_64kb",
            lambda: dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                "Services/A.cs", "csharp", "new XmlDocument();\n" * 3000, [], ""
            ),
        ),
        (
            "drr_cs_psi_64kb",
            lambda: dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                "Services/B.cs", "csharp", "new ProcessStartInfo {\n" * 2500, [], ""
            ),
        ),
        (
            "drr_cs_ldap_64kb",
            lambda: dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                "Services/C.cs",
                "csharp",
                "new DirectorySearcher();\n" + 'Filter = $"({x})";\n' * 3000,
                [],
                "",
            ),
        ),
        (
            "drr_rb_backtick_64kb",
            lambda: dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                "app/cmd.rb", "ruby", "`" + "#{" * 32760, [], ""
            ),
        ),
        (
            "drr_rs_transmute_64kb",
            lambda: dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                "src/lib.rs",
                "rust",
                "unsafe {\n" + "  std::mem::transmute::<u32, f32>(x);\n" * 1500 + "}",
                [],
                "",
            ),
        ),
    ],
)
def test_64kb_wave13_packs_under_50ms(label: str, fn: Callable[[], Any]) -> None:
    elapsed = _best_ms(fn)
    assert elapsed < 50.0, f"{label} took {elapsed:.2f}ms (>= 50ms)"


# ---------------------------------------------------------------------------
# 4. Deterministic adversarial corpus fuzzing across all owned packs
# ---------------------------------------------------------------------------


def _assert_valid_findings(hits: list[dict[str, Any]], max_line: int) -> None:
    assert isinstance(hits, list)
    for hit in hits:
        assert _REQUIRED_FINDING_KEYS.issubset(hit.keys())
        assert hit["pattern_id"] == hit["rule_id"]
        assert hit["cwe"] == hit["cwe_id"]
        assert hit["evidence"] == hit["snippet"]
        assert hit["engine"] == "semantic"
        assert 1 <= int(hit["line"]) <= max(1, max_line)
        assert len(str(hit["snippet"])) <= _MAX_SNIPPET_CHARS


def test_deterministic_adversarial_corpus_fuzz_all_owned_packs() -> None:
    rng = random.Random(20260402)
    tokens = [
        "`",
        "'",
        '"',
        '"""',
        "'''",
        "/*",
        "*/",
        "//",
        "#",
        "<!--",
        "-->",
        "{{--",
        "--}}",
        "@*",
        "*@",
        "\\'",
        '\\"',
        "\\`",
        "\\\\",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "#{",
        "${",
        "${{",
        "}}",
        "{!!",
        "!!}",
        "\n",
        "\r\n",
        "\r",
        "\x00",
        "\x0c",
        "\u2028",
        "中文🚀",
        "\ud800",
        "jwt.decode(",
        "jwt.encode(",
        "unsafe {",
        "memcpy(buf, s, n);",
        "char buf[16];",
        "malloc(a * b);",
        "free(p);",
        "p->x;",
        "eval(params[:x])",
        "User.where(",
        "ERB.new(",
        "Html.Raw(",
        "new BinaryFormatter()",
        "new XmlDocument()",
        'Command::new("sh").arg("-c")',
        "sqlx::query(format!(",
        "JSON.stringify(",
        "<script>",
        '"use server";',
        "SpelExpressionParser",
        ".parseExpression(",
        "unserialize($x)",
        "Db::query($x)",
        "redirect(request.args.get('u'))",
        "mark_safe(x)",
        "permissions: write-all",
        "privileged: true",
        "hostPath:",
        "path: //",
        "FROM alpine",
        "ENV SECRET_KEY=abc123",
        'resource "aws_iam_policy" "p" {',
        '"Statement": [{"Effect":"Allow","Action":"*","Resource":"*"}]',
        "    }",
        "}",
        "if (x) {",
    ]

    def _gen(n_toks: int) -> str:
        return "".join(rng.choice(tokens) for _ in range(n_toks))

    # Fuzz scan_semantic_rules across all 12 canonical languages.
    for lang in sorted(_SEMANTIC_LANGS):
        for idx in range(5):
            sample = _gen(140)
            fp = f"src/fuzz_{idx}.{lang}"
            hits1 = semantic_rules.scan_semantic_rules(fp, sample, lang)
            hits2 = semantic_rules.scan_semantic_rules(fp, sample, lang)
            assert hits1 == hits2
            _assert_valid_findings(hits1, max(len(sample.splitlines()), sample.count("\n") + 1))

    # Fuzz modern_frameworks_rce_auth across all supported languages/configs.
    fw_targets = [
        ("app/a.ts", "typescript"),
        ("app/a.py", "python"),
        ("app/A.java", "java"),
        ("app/m.xml", "xml"),
        ("app/application.yml", "yaml"),
        ("app/application.properties", "properties"),
        ("app/v.blade.php", "blade"),
        ("app/index.php", "php"),
    ]
    for fp, lang in fw_targets:
        sample = _gen(140)
        hits = modern_frameworks_rce_auth.scan_modern_frameworks_rules(
            fp, lang, sample, sample.splitlines(), ""
        )
        _assert_valid_findings(hits, max(len(sample.splitlines()), sample.count("\n") + 1))

    # Fuzz cloud_cicd_and_supply_chain across all 4 file kinds.
    cicd_targets = [
        (".github/workflows/fuzz.yml", "on: pull_request_target\n"),
        ("Dockerfile", "FROM alpine\n"),
        ("k8s/fuzz.yaml", "apiVersion: v1\nkind: Pod\n"),
        ("infra/fuzz.tf", 'resource "aws_iam_policy" "f" {\n'),
    ]
    for fp, header in cicd_targets:
        for _ in range(5):
            sample = header + _gen(120)
            hits = cloud_cicd_and_supply_chain.scan_cloud_cicd_rules(fp, sample)
            _assert_valid_findings(hits, max(len(sample.splitlines()), sample.count("\n") + 1))

    # Fuzz dotnet_ruby_rust_native across all native languages & templates.
    native_targets = [
        ("src/Fuzz.cs", "csharp"),
        ("views/Fuzz.cshtml", "csharp"),
        ("app/fuzz.rb", "ruby"),
        ("views/fuzz.html.erb", "ruby"),
        ("src/fuzz.rs", "rust"),
    ]
    for fp, lang in native_targets:
        for _ in range(4):
            sample = _gen(140)
            hits = dotnet_ruby_rust_native.scan_dotnet_ruby_rust_rules(
                fp, lang, sample, sample.splitlines(), ""
            )
            _assert_valid_findings(hits, max(len(sample.splitlines()), sample.count("\n") + 1))
