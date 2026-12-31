"""Architecture, facade parity, monkeypatch propagation, and rule-ID invariants for v32 Wave 2C."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

from app.services.audit_engine import second_order_bridge
from app.services.audit_engine.second_order import _so_attr
from app.services.audit_engine.vuln_db import semantic_rules
from app.services.audit_engine.vuln_db.rules_packs import _sr_attr

_BACKEND_APP = Path(__file__).resolve().parents[1] / "app"
_AUDIT_ENGINE_ROOT = _BACKEND_APP / "services" / "audit_engine"

_EXPECTED_SECOND_ORDER_ALL = (
    "SecondOrderChain",
    "SecondOrderReport",
    "ServerOnlyStorageFact",
    "StorageReadSink",
    "StorageWriteSite",
    "build_second_order_bridges",
)

# Complete pre-split top-level symbol snapshot of second_order_bridge.py at commit 00a457a.
_EXPECTED_SECOND_ORDER_SYMBOLS = (
    "SecondOrderChain",
    "SecondOrderReport",
    "ServerOnlyStorageFact",
    "StorageReadSink",
    "StorageWriteSite",
    "build_second_order_bridges",
    "_so_attr",
    "_MAX_FILE_BYTES",
    "_MAX_SCAN_FILES",
    "_MAX_SNIPPET_CHARS",
    "_MAX_CHAINS",
    "_MAX_CALL_HOPS",
    "_SKIP_DIRS",
    "_TEST_FILE_RE",
    "_SOURCE_SUFFIXES",
    "_SQL_NOISE_TABLES",
    "_TABLE_NAME_RE",
    "_SENSITIVE_COL_RE",
    "_SENSITIVE_KEY_RE",
    "_DANGEROUS_SINKS",
    "_INTERNAL_WRITER_RE",
    "_INTERNAL_ANNOT_RE",
    "_CONTROLLER_FILE_RE",
    "_ROUTE_ANNOT_RE",
    "_GENERIC_CALLER_NAMES",
    "_CONFIDENCE_RANK",
    "_GO_CTX_ARG_RE",
    "_SymbolSpan",
    "_RawWrite",
    "_MyBatisStmt",
    "_RepoModelIndex",
    "_RouteIndex",
    "_camel_to_snake",
    "_short_symbol",
    "_clip_snippet",
    "_normalize_rel_path",
    "_normalize_table_name",
    "_normalize_column",
    "_split_top_level_args",
    "_redis_key_and_field_args",
    "_normalize_redis_key",
    "_normalize_file_target",
    "_extract_static_prefix",
    "_split_first_arg",
    "_iter_safe_files",
    "_count_braces_outside_strings",
    "_extract_symbol_spans",
    "_extract_python_spans",
    "_extract_go_spans",
    "_extract_brace_spans",
    "_symbol_at_line",
    "_extract_string_constants",
    "_build_model_index",
    "_expand_mybatis_includes",
    "_index_mybatis_xml",
    "_index_java_entity",
    "_index_python_models",
    "_index_go_models",
    "_index_prisma_models",
    "_index_node_models",
    "_extract_sql_write_table_and_cols",
    "_extract_select_columns",
    "_resolve_model_table",
    "_resolve_cols_for_target",
    "_pick_matching_mybatis_stmt",
    "_extract_writes_and_reads",
    "_write_meta",
    "_extract_mybatis_xml_sites",
    "_extract_raw_sql_writes",
    "_extract_java_writes",
    "_extract_python_writes",
    "_extract_go_writes",
    "_extract_go_gorm_cols",
    "_extract_node_writes",
    "_extract_node_data_cols",
    "_extract_redis_writes",
    "_extract_file_writes",
    "_find_dangerous_sink_in_window",
    "_extract_read_sinks",
    "_build_route_index",
    "_match_routes_direct",
    "_strip_comments_and_strings",
    "_extract_param_names",
    "_is_constant_expr",
    "_is_db_lookup_rhs",
    "_call_args_from_paren",
    "_is_constant_only_entity_save_call",
    "_is_constant_only_caller_edge",
    "_is_constant_only_direct_write",
    "_bfs_supergraph_routes",
    "_trace_supergraph_routes",
    "_trace_supergraph_mapper_routes",
    "_build_lightweight_callers",
    "_classify_writes",
    "_chain_id",
    "_link_chains_and_facts",
)

# Complete pre-split function/constant snapshot of vuln_db/semantic_rules.py at commit 00a457a.
_EXPECTED_SEMANTIC_RULE_SYMBOLS = (
    "scan_semantic_rules",
    "redact_secret_text",
    "_sr_attr",
    "_MAX_SNIPPET_CHARS",
    "_TEST_DIR_PARTS",
    "_TEST_FILE_RE",
    "_SEMANTIC_LANGS",
    "_LANG_ALIASES",
    "_TENANT_CONTEXT_RE",
    "_PATH_ALLOWLIST_GUARD_RE",
    "_SQL_PARAM_MARKER_RE",
    "_SQL_VERB_RE",
    "_FUNC_DECL_RE",
    "_JWT_SECRET_ASSIGN_RE",
    "_JWT_CALL_SECRET_RE",
    "_is_test_path",
    "_blank_span",
    "_blank_comments",
    "_extract_balanced_parens",
    "_split_top_level_args",
    "_is_static_literal_expr",
    "_line_of_offset",
    "_find_enclosing_window",
    "_redact_literal_secret",
    "_emit",
    "_scan_oauth",
    "_scan_saml",
    "_scan_multi_tenant",
    "_scan_mass_assignment",
    "_scan_jwt",
    "_scan_weak_random_tokens",
    "_scan_deep_lang_sinks",
    "_scan_deser_and_templates",
    "_scan_mcp_and_llm",
    "_scan_csharp",
    "_scan_graphql",
    "_CSHARP_SQL_PARAM_RE",
    "_JAVA_DESER_RULES",
    "_WEAK_RANDOM_PATTERNS",
)

# Exact 64 sem-* rule IDs present in vuln_db/semantic_rules.py at commit 00a457a.
_EXPECTED_SEMANTIC_RULE_IDS = (
    "sem-agent-fetch-ssrf",
    "sem-csharp-allow-anonymous-sensitive",
    "sem-csharp-binary-formatter",
    "sem-csharp-ef-fromsqlraw-injection",
    "sem-csharp-html-raw-xss",
    "sem-csharp-legacy-deserializer",
    "sem-csharp-newtonsoft-typename-handling",
    "sem-csharp-process-shell-injection",
    "sem-csharp-sql-command-injection",
    "sem-csharp-tls-cert-bypass",
    "sem-csharp-xxe-xml-parser",
    "sem-freemarker-resolver-missing",
    "sem-freemarker-ssti",
    "sem-go-filepath-join-traversal",
    "sem-go-template-html-xss",
    "sem-go-tls-insecure-skip-verify",
    "sem-graphql-introspection-enabled",
    "sem-graphql-missing-depth-limit",
    "sem-graphql-playground-prod",
    "sem-graphql-resolver-sqli",
    "sem-graphql-unauthenticated-mutation",
    "sem-java-fastjson-autotype",
    "sem-java-fastjson-autotype-enabled",
    "sem-java-jackson-default-typing",
    "sem-java-jackson-json-type-info-class",
    "sem-java-mvel-injection",
    "sem-java-ognl-injection",
    "sem-java-spel-injection",
    "sem-jinja2-autoescape-false",
    "sem-jinja2-ssti",
    "sem-js-child-process-shell-true",
    "sem-js-prototype-pollution-merge",
    "sem-js-template-autoescape-false",
    "sem-js-template-ssti",
    "sem-js-vm-sandbox-escape",
    "sem-jwt-alg-confusion",
    "sem-jwt-alg-none",
    "sem-jwt-hardcoded-secret",
    "sem-jwt-kid-path-traversal",
    "sem-jwt-kid-sqli",
    "sem-jwt-verify-disabled",
    "sem-llm-output-code-exec",
    "sem-llm-output-html-xss",
    "sem-llm-output-shell-injection",
    "sem-llm-output-sqli",
    "sem-llm-prompt-injection-system",
    "sem-mass-assignment-drf",
    "sem-mass-assignment-js",
    "sem-mass-assignment-spring",
    "sem-mcp-resource-path-traversal",
    "sem-mcp-tool-code-exec",
    "sem-mcp-tool-command-injection",
    "sem-missing-tenant-scope",
    "sem-oauth-redirect-uri-unsafe",
    "sem-oauth-state-missing",
    "sem-python-marshal-shelve-deserialize",
    "sem-python-pickle-deserialize",
    "sem-python-torch-load-unsafe",
    "sem-rag-cross-tenant-retrieval",
    "sem-rust-command-shell-injection",
    "sem-rust-unsafe-raw-ptr-deref",
    "sem-saml-signature-disabled",
    "sem-saml-xxe-parser",
    "sem-weak-auth-token-random",
)


def _module_name_for(path: Path) -> str:
    rel = path.relative_to(_BACKEND_APP).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(["app", *parts])


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _iter_module_level_imports(stmts: list[ast.stmt]):
    for node in stmts:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif isinstance(node, ast.If) and not _is_type_checking_guard(node):
            yield from _iter_module_level_imports(node.body)
            yield from _iter_module_level_imports(node.orelse)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            yield from _iter_module_level_imports(node.body)
            for handler in node.handlers:
                yield from _iter_module_level_imports(handler.body)
            yield from _iter_module_level_imports(node.orelse)
            yield from _iter_module_level_imports(node.finalbody)


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    sys.setrecursionlimit(max(10000, len(graph) * 10 + 1000))
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index
        indices[node] = lowlink[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)

        for dep in sorted(graph[node]):
            if dep not in indices:
                strongconnect(dep)
                lowlink[node] = min(lowlink[node], lowlink[dep])
            elif dep in on_stack:
                lowlink[node] = min(lowlink[node], indices[dep])

        if lowlink[node] == indices[node]:
            scc: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                scc.append(member)
                if member == node:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for mod in sorted(graph):
        if mod not in indices:
            strongconnect(mod)
    return cycles


def test_v32_facade_loc_ceilings_and_submodule_isolation() -> None:
    specs = [
        (
            _AUDIT_ENGINE_ROOT / "second_order_bridge.py",
            500,
            _AUDIT_ENGINE_ROOT / "second_order",
            (
                "__init__.py",
                "models.py",
                "ast_detectors.py",
                "storage_and_mq.py",
                "bridge_matcher.py",
            ),
            "second_order_bridge",
        ),
        (
            _AUDIT_ENGINE_ROOT / "vuln_db" / "semantic_rules.py",
            400,
            _AUDIT_ENGINE_ROOT / "vuln_db" / "rules_packs",
            (
                "__init__.py",
                "web_injection.py",
                "auth_and_logic.py",
                "deser_and_rce.py",
                "memory_and_crypto.py",
            ),
            "semantic_rules",
        ),
    ]

    for facade_path, max_loc, pkg_dir, expected_files, facade_name in specs:
        loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert loc < max_loc, f"{facade_path.name} exceeded {max_loc} LOC ceiling: {loc}"

        for filename in expected_files:
            sub = pkg_dir / filename
            assert sub.is_file(), f"Missing submodule: {sub}"
            tree = ast.parse(sub.read_text(encoding="utf-8"), filename=str(sub))
            for node in _iter_module_level_imports(tree.body):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.endswith(f".{facade_name}"), (
                            f"{sub} imports facade {facade_name}"
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert mod != facade_name and not mod.endswith(f".{facade_name}"), (
                        f"{sub} imports facade {facade_name}"
                    )


def test_v32_reexport_and_all_parity() -> None:
    assert tuple(getattr(second_order_bridge, "__all__", ())) == _EXPECTED_SECOND_ORDER_ALL
    for sym in _EXPECTED_SECOND_ORDER_SYMBOLS:
        assert hasattr(second_order_bridge, sym), f"second_order_bridge missing {sym}"

    assert not hasattr(semantic_rules, "__all__")
    for sym in _EXPECTED_SEMANTIC_RULE_SYMBOLS:
        assert hasattr(semantic_rules, sym), f"semantic_rules missing {sym}"


def test_v32_semantic_rule_count_and_id_parity() -> None:
    sources = [(_AUDIT_ENGINE_ROOT / "vuln_db" / "semantic_rules.py").read_text(encoding="utf-8")]
    packs_dir = _AUDIT_ENGINE_ROOT / "vuln_db" / "rules_packs"
    for py_file in sorted(packs_dir.glob("*.py")):
        sources.append(py_file.read_text(encoding="utf-8"))
    found = tuple(sorted(set(re.findall(r"sem-[a-z0-9-]+", "\n".join(sources)))))
    assert len(found) == 64
    assert found == _EXPECTED_SEMANTIC_RULE_IDS


def test_v32_attr_monkeypatch_propagation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # 1. second_order_bridge -> second_order submodules via _so_attr
    monkeypatch.setattr(second_order_bridge, "_MAX_SNIPPET_CHARS", 12)
    assert _so_attr("_MAX_SNIPPET_CHARS", 220) == 12
    assert second_order_bridge._clip_snippet("a" * 50) == "a" * 9 + "..."

    seen_roots: list[Path] = []

    def _fake_iter_safe_files(root: Path):
        seen_roots.append(root)
        return [], ["sentinel_note"]

    monkeypatch.setattr(second_order_bridge, "_iter_safe_files", _fake_iter_safe_files)
    report = second_order_bridge.build_second_order_bridges(tmp_path)
    assert seen_roots == [tmp_path]
    assert report.notes == ["sentinel_note"]

    # 2. semantic_rules -> rules_packs via _sr_attr
    monkeypatch.setattr(semantic_rules, "_MAX_SNIPPET_CHARS", 9)
    assert _sr_attr("_MAX_SNIPPET_CHARS", 240) == 9

    calls: list[str] = []

    def _fake_scan_jwt(file_path, clean, clean_lines, orig_lines, lang, out, seen):
        calls.append(f"jwt:{file_path}:{lang}")
        out.append({"rule_id": "sem-sentinel"})

    monkeypatch.setattr(semantic_rules, "_scan_jwt", _fake_scan_jwt)
    hits = semantic_rules.scan_semantic_rules("app/auth.py", "x = 1\n", "python")
    assert calls == ["jwt:app/auth.py:python"]
    assert any(h.get("rule_id") == "sem-sentinel" for h in hits)

    emitted: list[dict] = []

    def _fake_emit(out, seen, **kwargs):
        emitted.append(kwargs)

    monkeypatch.setattr(semantic_rules, "_emit", _fake_emit)
    from app.services.audit_engine.vuln_db.rules_packs import memory_and_crypto

    sample = 'token = jwt.decode(t, key, options={"verify_signature": False})\n'
    memory_and_crypto._scan_jwt(
        "app/a.py", sample, sample.splitlines(), sample.splitlines(), "python", [], set()
    )
    assert any(item.get("rule_id") == "sem-jwt-verify-disabled" for item in emitted)


def test_audit_engine_has_zero_import_cycles_v32() -> None:
    files = sorted(_AUDIT_ENGINE_ROOT.rglob("*.py"))
    modules = {_module_name_for(f): f for f in files}
    graph: dict[str, set[str]] = {mod: set() for mod in modules}

    for mod, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        is_pkg = path.name == "__init__.py"
        pkg_parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
        for node in _iter_module_level_imports(tree.body):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in modules and alias.name != mod:
                        graph[mod].add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base_parts = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                    target = ".".join(
                        base_parts + (node.module.split(".") if node.module else [])
                    )
                else:
                    target = node.module or ""
                needs_target = False
                for alias in node.names:
                    if alias.name == "*":
                        needs_target = True
                        continue
                    sub = f"{target}.{alias.name}" if target else alias.name
                    if sub in modules:
                        if sub != mod:
                            graph[mod].add(sub)
                    else:
                        needs_target = True
                if needs_target and target in modules and target != mod:
                    graph[mod].add(target)

    cycles = _tarjan_sccs(graph)
    assert cycles == [], f"Unexpected non-trivial import cycles: {cycles}"
