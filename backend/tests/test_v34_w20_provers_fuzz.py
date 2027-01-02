"""Wave 20a Shard 3 adversarial 64KB fuzzing & bugfix regressions across Wave 14 deepened provers."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

from app.services.audit_engine import second_order_bridge
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.framework_truth_pkg import modern_parsers as ft_modern
from app.services.audit_engine.framework_truth_pkg.models import FrameworkTruthTable
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.interproc import models as ip_models
from app.services.audit_engine.interproc.extractors import guards_and_records as ip_guards
from app.services.audit_engine.interproc.extractors import walker as ip_walker
from app.services.audit_engine.interproc_taint import build_interprocedural_taint_report
from app.services.audit_engine.route_matrix_pkg import modern_langs_extractor as rm_modern
from app.services.audit_engine.sanitizer_prover_pkg import concrete_sandbox as sbp_sandbox
from app.services.audit_engine.sanitizer_prover_pkg import models as sbp_models
from app.services.audit_engine.sanitizer_prover_pkg import prover as sbp_prover
from app.services.audit_engine.sanitizer_prover_pkg import structural as sbp_structural
from app.services.audit_engine.second_order import ast_detectors as so_ast
from app.services.audit_engine.second_order import bridge_matcher as so_bridge
from app.services.audit_engine.second_order import models as so_models
from app.services.audit_engine.second_order import storage_and_mq as so_storage
from app.services.audit_engine.symbolic_constraint_prover import prove_code_path_constraints
from app.services.audit_engine.symbolic_prover import multilang_extractor as sym_ml
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint
from app.services.audit_engine.taint_multilang import ast_helpers as tm_helpers
from app.services.audit_engine.taint_multilang import models as tm_models
from app.services.audit_engine.taint_multilang import sink_tables as tm_tables
from app.services.audit_engine.taint_multilang import state_and_guards as tm_guards


def _build_interproc(root: Path, files: dict[str, str]) -> dict[str, Any]:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8", errors="surrogatepass"))
    idx = CodeIndex(root, db_path=root / ".code_index.db")
    idx.build()
    try:
        graph = CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    return build_interprocedural_taint_report(root, graph, max_hops=8, max_chains=80)


def test_owned_modules_regex_redos_64kb_under_50ms() -> None:
    adv_inputs: dict[str, str] = {
        "a": "a" * 65_536,
        "spaces": " " * 65_536 + "!",
        "slashes": "/" * 65_536,
        "dquotes": '""' * 32_768,
        "csharp_raw": '@"' + '""' * 32_760 + "x",
        "triple_quotes": '"""' + '"' * 65_500,
        "rust_raw": 'r#"' + '"' * 65_500,
        "public_rep": "public " * 9_000 + "void",
        "public_spaces": "public " + " " * 65_000 + "void",
        "parens": "(" * 16_384 + "x" + ")" * 16_384,
        "commas": "a," * 32_768,
        "dotdot": "../" * 21_845,
        "dotted": "x" + ".a" * 32_760,
        "ismatch": "Regex.IsMatch(" * 4_600,
        "include": "<include refid='a'>   " * 3_000,
        "sql_frag": "<sql id='a'>" * 3_000,
        "stmt_frag": "<insert id='a'>" * 3_000,
        "select": "SELECT " + "a, " * 20_000 + "b",
        "crlf": "\r\n" * 32_768,
    }
    modules: tuple[ModuleType, ...] = (
        tm_models,
        tm_tables,
        tm_guards,
        ip_models,
        ip_guards,
        sym_ml,
        sbp_models,
        sbp_structural,
        sbp_sandbox,
        rm_modern,
        ft_modern,
        so_models,
        so_ast,
        so_storage,
        so_bridge,
    )
    for mod in modules:
        for attr, obj in vars(mod).items():
            if not isinstance(obj, re.Pattern):
                continue
            for kind, text in adv_inputs.items():
                t0 = time.perf_counter()
                obj.search(text)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                assert elapsed_ms < 50.0, f"{mod.__name__}.{attr} took {elapsed_ms:.1f}ms on {kind}"


def test_taint_multilang_deep_ast_unicode_null_cyclic_and_polarity() -> None:
    deep_cases: list[tuple[str, str, list[str], float]] = [
        (
            "python",
            "def f(x):\n    v = " + "(" * 1500 + "x" + ")" * 1500 + "\n    eval(v)\n",
            ["x"],
            100.0,
        ),
        ("python", "def f(x):\n    v = x" + "[0]" * 600 + "\n    eval(v)\n", ["x"], 100.0),
        ("c", "void f(char " + "*" * 1200 + "x) { strcpy(buf, x); }", ["x"], 100.0),
        (
            "python",
            "def f(x):\n    cursor.execute(" + "(" * 1500 + "'SELECT 1'" + ")" * 1500 + ", x)\n",
            ["x"],
            100.0,
        ),
        (
            "go",
            "func f(x string) {\n    ch1 := make(chan string, 1)\n    ch2 := ch1\n"
            "    ch1 = ch2\n    ch1 <- x\n    y := <-ch2\n    exec.Command(y).Run()\n}\n",
            ["x"],
            100.0,
        ),
        (
            "python",
            'def f(x):\n    z = x + "\\x00\ud800"\n    eval(z)\n',
            ["x"],
            50.0,
        ),
    ]
    for lang, code, params, budget_ms in deep_cases:
        t0 = time.perf_counter()
        res = analyze_function_taint(lang, code, params)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < budget_ms, f"{lang} took {elapsed_ms:.1f}ms"
        assert res is not None

    # Polarity checks: == False / is False / != True must NOT sanitize.
    for bad_guard in (
        "import os, re\ndef f(x):\n    if re.fullmatch(r'^[a-z]+$', x) == False:\n        os.system(x)\n",
        "import os\ndef f(p):\n    if os.path.realpath(p).startswith('/safe/') is False:\n        open(p)\n",
        "import os, re\ndef f(x):\n    if re.fullmatch(r'^[a-z]+$', x) != True:\n        os.system(x)\n",
    ):
        res = analyze_function_taint("python", bad_guard, ["x"] if "(x)" in bad_guard else ["p"])
        assert res.tainted_params_to_sink, f"expected unsanitized sink for {bad_guard}"

    # Literal != inside regex must NOT flip guard polarity.
    regex_gt = analyze_function_taint(
        "python",
        "import os, re\ndef f(x):\n    if re.fullmatch(r'^[^<>!=]+$', x):\n        os.system(x)\n",
        ["x"],
    )
    assert regex_gt.tainted_params_to_sink == {}

    # C sizeof(buf) on LHS vs RHS polarity.
    c_safe_lhs = analyze_function_taint(
        "c",
        "void f(char *src, int len) { char buf[64]; if (sizeof(buf) > len) { memcpy(buf, src, len); } }",
        ["src", "len"],
    )
    assert "len" not in c_safe_lhs.tainted_params_to_sink
    assert "bounds_check" in c_safe_lhs.sanitizers

    c_unsafe_lhs = analyze_function_taint(
        "c",
        "void f(char *src, int len) { char buf[64]; if (sizeof(buf) < len) { memcpy(buf, src, len); } }",
        ["src", "len"],
    )
    assert "len" in c_unsafe_lhs.tainted_params_to_sink

    c_early_ret = analyze_function_taint(
        "c",
        "void f(char *src, int len) { char buf[64]; if (sizeof(buf) <= len) { return; } memcpy(buf, src, len); }",
        ["src", "len"],
    )
    assert "len" not in c_early_ret.tainted_params_to_sink


def test_interproc_deep_walker_cyclic_chain_unicode_and_polarity(tmp_path: Path) -> None:
    # Direct walker recursion caps must handle 1500+ nested AST nodes without RecursionError.
    for lang, code, pname in (
        ("python", "def f(x):\n    v = " + "(" * 1500 + "x" + ")" * 1500 + "\n    eval(v)\n", "x"),
        (
            "javascript",
            "function f(x) { const v = " + "(" * 1500 + "x" + ")" * 1500 + "; eval(v); }\n",
            "x",
        ),
        ("python", "def f(x):\n    v = " + "x + " * 1500 + "x\n    eval(v)\n", "x"),
    ):
        root, offset, wrapped = tm_helpers._parse_fragment(lang, code)
        body = tm_helpers._find_body_node(root, wrapped)
        assert body is not None
        walker = ip_walker._FunctionFlowWalker(
            sym_id="fn",
            sym_name="f",
            rel_path="a.py" if lang == "python" else "a.js",
            lang=lang,
            param_names=[pname],
            line_start=1,
            line_offset=offset,
            file_lines=code.splitlines(),
            repo_root=tmp_path,
            out_targets=[],
            all_metas={},
            symbols={},
        )
        t0 = time.perf_counter()
        walker.walk(body)
        assert (time.perf_counter() - t0) * 1000.0 < 100.0

    # 64KB variable propagation + deep nested if + surrogate/null tolerance + 20-node cyclic graph.
    chain_lines = ["import os\ndef chain(x):\n"]
    for i in range(3_000):
        chain_lines.append(f"    v{i} = v{i - 1}\n" if i else "    v0 = x\n")
    chain_lines.append("    os.system(v2999)\n")
    rep_64k = _build_interproc(tmp_path / "chain64", {"chain.py": "".join(chain_lines)})
    assert len(rep_64k["chains"]) == 1

    deep_if = (
        "import os\ndef deep(x):\n"
        + "".join("    " * (i + 1) + "if x:\n" for i in range(60))
        + "    " * 61
        + "os.system(x)\n"
    )
    rep_if = _build_interproc(tmp_path / "deepif", {"deep.py": deep_if})
    assert isinstance(rep_if["chains"], list)

    cyc_files: dict[str, str] = {
        "entry.py": "from m17 import f17\ndef handle_req(user_input):\n    return f17(user_input)\n"
    }
    for i in range(20):
        nxt = (i + 1) % 20
        sink = "    os.system(p)\n" if i == 19 else ""
        cyc_files[f"m{i}.py"] = (
            f"import os\nfrom m{nxt} import f{nxt}\n"
            f"def f{i}(p):\n{sink}    return f{nxt}(p + '\\x00\ud800')\n"
        )
    t0 = time.perf_counter()
    rep_cyc = _build_interproc(tmp_path / "cyc", cyc_files)
    assert (time.perf_counter() - t0) * 1000.0 < 500.0
    assert len(rep_cyc["chains"]) >= 1

    # Guard polarity + multi-label san_fields retention.
    polarity_cases: list[tuple[str, str, bool]] = [
        (
            "py",
            "import os, re\ndef f(x: str):\n    if re.fullmatch(r'^[^<>]+$', x):\n        os.system(x)\n",
            True,
        ),
        (
            "py",
            "import os, re\ndef f(x: str):\n    if re.fullmatch(r'^[a-z]+$', x) != None:\n        os.system(x)\n",
            True,
        ),
        (
            "py",
            "import os, re\ndef f(x: str, a: str):\n    if a != 'ok' and re.fullmatch(r'^[a-z]+$', x):\n        return\n    os.system(x)\n",
            False,
        ),
        (
            "py",
            "import os, re\ndef f(x: str, ok: bool):\n    if ok or re.fullmatch(r'^[a-z]+$', x):\n        os.system(x)\n",
            False,
        ),
        (
            "py",
            "import os, re\ndef f(x: str):\n    if re.fullmatch(r'^[a-z]+$', x) == False:\n        os.system(x)\n",
            False,
        ),
        (
            "py",
            "import os\ndef f(p: str):\n    if os.path.realpath(p).startswith('/safe/') == False:\n        open(p)\n",
            False,
        ),
    ]
    for idx_case, (ext, code, expect_guarded) in enumerate(polarity_cases):
        rep = _build_interproc(tmp_path / f"pol_{idx_case}", {f"p.{ext}": code})
        assert (len(rep["chains"]) == 0) is expect_guarded, f"case {idx_case}: {code}"

    rep_c_safe = _build_interproc(
        tmp_path / "c_safe",
        {
            "p.c": 'void f(int len) { char buf[64]; if (sizeof(buf) > len) { memcpy(buf, "abc", len); } }'
        },
    )
    san_params = {h["param_name"] for c in rep_c_safe["sanitized_paths"] for h in c["hops"]}
    assert "len" in san_params and rep_c_safe["chains"] == []

    rep_c_bad = _build_interproc(
        tmp_path / "c_bad",
        {
            "p.c": 'void f(int len) { char buf[64]; if (sizeof(buf) < len) { memcpy(buf, "abc", len); } }'
        },
    )
    assert "len" in {h["param_name"] for c in rep_c_bad["chains"] for h in c["hops"]}

    rep_multi = _build_interproc(
        tmp_path / "multi_lbl",
        {
            "m.py": "import os, re\ndef f(x: str):\n    if isinstance(x, int) and re.fullmatch(r'^[a-z]+$', x):\n        os.system(x)\n"
        },
    )
    assert rep_multi["chains"] == []
    multi_notes = {
        n for c in rep_multi["sanitized_paths"] for h in c["hops"] for n in h["sanitizer_notes"]
    }
    assert len(multi_notes) >= 2


def test_symbolic_multilang_64kb_polarity_unicode_and_null() -> None:
    perf_cases: list[tuple[str, str, float]] = [
        (
            "csharp",
            "".join(
                f'if (!Regex.IsMatch(u{i}, @"^[a-z]+$")) {{ throw new Exception(); }}\n'
                for i in range(2_500)
            ),
            100.0,
        ),
        (
            "csharp",
            'static readonly Regex R = new Regex(@"^[a-z]+$", RegexOptions.Compiled);\n'
            + "".join(f"if (!R.IsMatch(u{i})) return;\n" for i in range(4_000)),
            100.0,
        ),
        (
            "python",
            "".join(f"x = int(y{i})\ny{i + 1} = x + 1\n" for i in range(3_250))
            + "if x < 10:\n    pass\n",
            100.0,
        ),
        ("javascript", "".join("if (!/^[a-z]+$/.test(u)) return;\n" for _ in range(2_200)), 100.0),
        ("ruby", "".join("return unless u =~ /^[a-z]+$/\n" for _ in range(2_500)), 100.0),
    ]
    for lang, code, budget_ms in perf_cases:
        t0 = time.perf_counter()
        cs = sym_ml._extract_multilang_constraints(code, language=lang, var_name="u0")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < budget_ms, f"sym {lang} took {elapsed_ms:.1f}ms"
        assert cs is not None

    # Polarity checks on == false / === false / != false.
    pol = [
        ("csharp", 'if (Regex.IsMatch(x, @"^[a-z]+$") == false) return;', True),
        ("javascript", "if (/^[a-z]+$/.test(x) === false) return;", True),
        ("csharp", 'if (Regex.IsMatch(x, @"^[a-z]+$") != false) return;', False),
        ("java", 'if (Pattern.matches("^[a-z]+$", x) == false) return;', True),
        ("java", 'if (Pattern.matches("^[a-z]+$", x) != false) return;', False),
    ]
    for lang, snippet, expected_neg in pol:
        cs = sym_ml._extract_multilang_constraints(snippet, language=lang, var_name="x")
        assert len(cs.predicates) == 1
        assert cs.predicates[0].negated is expected_neg

    # Lone surrogate & null bytes in prove_code_path_constraints must not crash.
    proof = prove_code_path_constraints(
        'if (!Regex.IsMatch(x, "^[a-z]+$")) { return; }\n// \ud800 \x00',
        "sql_injection",
        language="csharp",
        timeout_ms=250,
    )
    assert isinstance(proof.status, str) and proof.status


def test_sanitizer_prover_wave14_bypasses_normpath_unicode_and_null() -> None:
    noop = "def clean(s: str) -> str:\n    return s\n"
    for sink_kind in ("crlf", "ldapi", "nosqli", "xxe", "deserialization"):
        res = sbp_prover.prove_sanitizer_strength(noop, sink_kind=sink_kind, lang="python")
        assert res.verdict == "bypassable", f"noop missed for {sink_kind}"
        assert res.surviving_payloads

    unc_leak = sbp_prover.prove_sanitizer_strength(
        'def clean_p(s: str) -> str:\n    return s.replace("../", "")\n',
        sink_kind="path_traversal",
        lang="python",
    )
    assert unc_leak.verdict == "bypassable"

    # lang=None + surrogates, null bytes, deep AST, 64KB snippets must not raise UnicodeEncodeError/RecursionError.
    for adv in (
        "return " + "(" * 1_500 + "s" + ")" * 1_500,
        "def f(s): return " + "s + " * 1_500 + "s",
        'if s == "\ud800\\x00": return s',
        "def f(s): return s.replace('\\r\\n', '') + '" + "a" * 65_000 + "'",
    ):
        t0 = time.perf_counter()
        res = sbp_prover.prove_sanitizer_strength(adv, sink_kind="crlf", lang=None)
        assert (time.perf_counter() - t0) * 1000.0 < 150.0
        assert res.verdict in {"sound", "bypassable", "inconclusive"}

    # Sound normpath + trailing separator containment stays sound; bare abspath stays bypassable.
    sound_norm = (
        "import os.path\n"
        "def safe_path(s: str) -> str:\n"
        '    if ".." in s or "\\\\" in s or "%" in s or "\\x00" in s or ";" in s or "\\uff0e" in s:\n'
        '        raise ValueError("bad")\n'
        '    joined = os.path.normpath(os.path.join("/var/data", s))\n'
        '    if joined != "/var/data" and not joined.startswith("/var/data/"):\n'
        '        raise ValueError("escape")\n'
        "    return joined\n"
    )
    assert (
        sbp_prover.prove_sanitizer_strength(
            sound_norm, sink_kind="path_traversal", lang="python"
        ).verdict
        == "sound"
    )
    assert (
        sbp_prover.prove_sanitizer_strength(
            "import os.path\ndef bad(p: str) -> str:\n    return os.path.abspath(p)\n",
            sink_kind="path_traversal",
            lang="python",
        ).verdict
        == "bypassable"
    )


def test_route_matrix_modern_langs_64kb_nesting_and_unicode() -> None:
    cs_attrs = '[Authorize]\n[HttpGet("/x")] ' * 2_000 + "public class A { public void X() {} }"
    rb_ns = (
        "".join(f"  module M{i}\n" for i in range(400))
        + "    get '/x', to: 'a#b'\n"
        + "  end\n" * 400
    )
    rs_64k = "Router::new()\n" + '    .route("/item", get(handler)).layer(AuthLayer)\n' * 1_200
    gql_64k = "type Query {\n" + "    secret: String @auth(requires: ADMIN)\n" * 1_600 + "}\n"

    for rel, code, ext in (
        ("Ctrl.cs", cs_attrs, ".cs"),
        ("config/routes.rb", rb_ns, ".rb"),
        ("src/main.rs", rs_64k, ".rs"),
        ("schema.graphql", gql_64k, ".graphql"),
    ):
        t0 = time.perf_counter()
        routes, _ = rm_modern._extract_modern_lang_routes(rel, code, ext)
        assert (time.perf_counter() - t0) * 1000.0 < 100.0
        assert isinstance(routes, list)

    # Edge cases: Ruby one-liner action, nested Rust ServiceBuilder layer, GraphQL invalid directive, surrogates/null.
    _, ctrls = rm_modern._extract_modern_lang_routes(
        "app/controllers/users_controller.rb",
        "class UsersController < ApplicationController\n  before_action :authenticate_user!, only: [:secret]\n  def secret; render json: {}; end\nend\n",
        ".rb",
    )
    assert ctrls["users"].before

    rs_routes, _ = rm_modern._extract_modern_lang_routes(
        "main.rs",
        'Router::new().route("/api/secret", get(secret)).layer(ServiceBuilder::new().layer(TimeoutLayer::new(d)).layer(AuthLayer))',
        ".rs",
    )
    assert any("AuthLayer" in r.inherited_guards for r in rs_routes)

    gql_routes, _ = rm_modern._extract_modern_lang_routes(
        "schema.graphql",
        "type Query { secret: String @1 @auth(requires: ADMIN)\n plain: Int }",
        ".graphql",
    )
    assert len(gql_routes) == 2
    assert any(r.handler == "Query.secret" and r.direct_guards for r in gql_routes)

    rm_modern._extract_modern_lang_routes(
        "bad.rs", 'Router::new().route("/\x00\ud800", get(f))', ".rs"
    )


def test_framework_truth_modern_parsers_64kb_redaction_and_polarity() -> None:
    parsers: list[tuple[Callable[[FrameworkTruthTable, set[str]], None], float]] = [
        (
            lambda t, f: ft_modern._parse_appsettings_json(
                '{"A":{\n' + ",\n".join(f'"k{i}":"v{i}"' for i in range(4_000)) + "\n}}",
                "appsettings.json",
                t,
                f,
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_appsettings_json(
                '{"a":' * 1_500 + "1" + "}" * 1_500, "appsettings.json", t, f
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_csharp_file(
                "FromSqlRaw\n" + 'x.FromSqlRaw("SELECT 1");\n' * 2_500, "P.cs", t, f
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_ruby_file(
                "Rails\n" + 'User.where("a = ?", x)\n' * 2_500, "a.rb", t, f
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_rust_file(
                'sqlx::query("SELECT 1");\n' * 2_500, "a.rs", t, f
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_nextjs_graphql_file(
                "ApolloServer\n" + "introspection: true,\n" * 3_000, "a.ts", t, f
            ),
            100.0,
        ),
        (
            lambda t, f: ft_modern._parse_gemfile(
                "gem 'rails'\n" + "gem 'devise'\n" * 4_000, "Gemfile", t, f
            ),
            100.0,
        ),
    ]
    for fn, budget_ms in parsers:
        t = FrameworkTruthTable()
        fws: set[str] = set()
        t0 = time.perf_counter()
        fn(t, fws)
        assert (time.perf_counter() - t0) * 1000.0 < budget_ms

    # Empty-username URI credential redaction + safe flag polarity + null/surrogate tolerance.
    t_sec = FrameworkTruthTable()
    fws_sec: set[str] = set()
    ft_modern._parse_csharp_file(
        "db.FromSqlRaw($\"SELECT * FROM U WHERE uri = 'redis://:TopSecret@10.0.0.1:6379'\"); // \x00\ud800",
        "Db.cs",
        t_sec,
        fws_sec,
    )
    assert t_sec.sql_binding_sites
    assert "TopSecret" not in t_sec.sql_binding_sites[0].snippet
    assert "[REDACTED]" in t_sec.sql_binding_sites[0].snippet

    t_pol = FrameworkTruthTable()
    fws_pol: set[str] = set()
    ft_modern._parse_rust_file(
        "reqwest::Client::builder().danger_accept_invalid_certs(false)", "c.rs", t_pol, fws_pol
    )
    ft_modern._parse_nextjs_graphql_file(
        "ApolloServer({ introspection: false, csrfPrevention: true })", "g.ts", t_pol, fws_pol
    )
    assert t_pol.feature_flags["rust.tls.danger_accept_invalid_certs"]["enabled"] is False
    assert t_pol.feature_flags["graphql.introspection"]["enabled"] is False
    assert t_pol.feature_flags["graphql.csrf_prevention"]["enabled"] is True


def test_second_order_64kb_deep_ast_cyclic_and_unicode(tmp_path: Path) -> None:
    rb_4k = "".join(f"def m{i}\n  x = {i}\n" for i in range(4_000))
    java_2k = "public class C {\n" + "".join(f"  public void f{i}() {{\n" for i in range(2_000))
    cs_2k = "public class C {\n" + "".join(f"  public void F{i}() {{\n" for i in range(2_000))

    for fn, text, budget_ms in (
        (so_storage._extract_ruby_spans, rb_4k, 150.0),
        (lambda tx: so_ast._extract_symbol_spans("C.java", tx), java_2k, 100.0),
        (so_storage._extract_csharp_spans, cs_2k, 100.0),
    ):
        t0 = time.perf_counter()
        spans = fn(text)
        assert (time.perf_counter() - t0) * 1000.0 < budget_ms
        assert len(spans) >= 2_000

    # 1000 calls in a 1000-line Java method must not exhibit O(calls * lines) slowdown.
    big_method = (
        ["public class Svc {", "  public void run(Long id) {"]
        + [f"    var r{i} = repo.findById(id);" for i in range(500)]
        + [f"    repo.save(r{i});" for i in range(500)]
        + ["  }", "}"]
    )
    big_java = "\n".join(big_method)
    t0 = time.perf_counter()
    so_bridge._build_lightweight_callers([("Svc.java", big_java)])
    assert (time.perf_counter() - t0) * 1000.0 < 150.0

    # Deep Python expression AST (1500+ binops), cyclic MyBatis <include>, and surrogates/nulls.
    (tmp_path / "deep.py").write_text(
        "def f():\n    x = " + "a + " * 1_500 + "a\n", encoding="utf-8"
    )
    (tmp_path / "bad.py").write_bytes(b"def g():\n    s = '\xed\xa0\x80\\x00'\n")
    (tmp_path / "Mapper.xml").write_text(
        '<mapper namespace="UserMapper">'
        '<sql id="a"><include refid="b"/></sql>'
        '<sql id="b"><include refid="a"/></sql>'
        '<insert id="ins"><include refid="a"/> INSERT INTO users (name) VALUES (#{name})</insert>'
        "</mapper>",
        encoding="utf-8",
    )
    rep = second_order_bridge.build_second_order_bridges(tmp_path)
    assert rep is not None
