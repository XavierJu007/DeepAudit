"""End-to-end fixture validation tests for Wave 15 shard w15-bench-9 (golden_v2)."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.second_order_bridge import build_second_order_bridges
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db

GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"

EXPECTED_CASE_KEYS = frozenset(
    {
        "case_id",
        "kind",
        "language",
        "framework",
        "category",
        "expected_cwes",
        "expected_rule_prefixes",
        "requires_call_chain",
        "min_chain_hops",
        "entrypoint_hint",
        "sink_hint",
        "description",
    }
)

CASES = (
    "gql_apollo_unauth_mutation_sqli",
    "ws_socketio_eval_rce_chain",
    "xs_py_redis_node_second_order_xss",
    "gql_apollo_safe_auth_control",
)


def _list_source_files(case_dir: Path) -> list[str]:
    return sorted(
        p.relative_to(case_dir).as_posix()
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json"
    )


def _load_case(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    return case_dir, meta


def _max_reachable_hops(sg: CallSupergraph, start_names: set[str]) -> int:
    starts = [sid for sid, sym in sg.symbols.items() if sym.name in start_names]
    best = 0
    for start in starts:
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        seen = {start}
        while queue:
            cur, depth = queue.popleft()
            if depth > best:
                best = depth
            for edge in sg.out_edges.get(cur, ()):
                if edge.dst_id not in seen:
                    seen.add(edge.dst_id)
                    queue.append((edge.dst_id, depth + 1))
    return best


def _run_all_analyzers(
    case_dir: Path,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    CallSupergraph,
    dict[str, Any],
    Any,
    Any,
]:
    rel_files = _list_source_files(case_dir)
    code_findings = scan_code_with_offline_db(case_dir)
    iac_findings, secret_findings = scan_iac_and_secrets(case_dir, rel_files)
    idx = CodeIndex(case_dir)
    idx.build()
    sg = CallSupergraph.from_code_index(idx)
    route_matrix = extract_route_matrix(case_dir)
    framework_truth = extract_framework_truth(case_dir)
    second_order = build_second_order_bridges(
        case_dir, route_matrix=route_matrix, call_supergraph=sg
    )
    return (
        code_findings,
        iac_findings,
        secret_findings,
        sg,
        route_matrix,
        framework_truth,
        second_order,
    )


def _rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or finding.get("pattern_id") or "")


@pytest.mark.parametrize("case_id", CASES)
def test_fixture_layout_and_case_json_schema(case_id: str) -> None:
    case_dir, meta = _load_case(case_id)
    assert set(meta.keys()) == EXPECTED_CASE_KEYS
    assert meta["case_id"] == case_id
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert meta["language"] in {"graphql", "typescript", "polyglot"}
    assert isinstance(meta["expected_cwes"], list)
    assert isinstance(meta["expected_rule_prefixes"], list)
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int)

    rel_files = _list_source_files(case_dir)
    assert 3 <= len(rel_files) <= 6, rel_files
    for rel in rel_files:
        parts = Path(rel).parts
        assert parts[0] in {"src", "app"}, rel
        assert "tests" not in parts and "test" not in parts, rel
        assert not Path(rel).name.startswith("test_"), rel
        assert not (case_dir / rel).is_symlink(), rel


def test_gql_apollo_unauth_mutation_sqli() -> None:
    case_dir, meta = _load_case("gql_apollo_unauth_mutation_sqli")
    code_hits, iac_hits, secret_hits, sg, route_matrix, truth, so = _run_all_analyzers(case_dir)

    assert not iac_hits
    assert not secret_hits
    assert code_hits, "expected GraphQL SQLi/auth findings"
    matching = [
        f
        for f in code_hits
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, code_hits
    fired_cwes = {f.get("cwe_id") for f in matching}
    assert "CWE-89" in fired_cwes, code_hits
    assert "CWE-306" in fired_cwes, code_hits

    assert sg.symbols and sg.out_edges
    hops = _max_reachable_hops(sg, {"deleteAccount", "searchOrderNotes", "createGraphQLServer"})
    assert hops >= meta["min_chain_hops"], (hops, sg.out_edges)
    assert route_matrix["files_scanned"] >= 1
    assert truth is not None
    assert so is not None


def test_ws_socketio_eval_rce_chain() -> None:
    case_dir, meta = _load_case("ws_socketio_eval_rce_chain")
    code_hits, iac_hits, secret_hits, sg, route_matrix, truth, so = _run_all_analyzers(case_dir)

    assert not iac_hits
    assert not secret_hits
    matching = [
        f
        for f in code_hits
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, code_hits
    fired_rules = {_rule_id(f) for f in matching}
    assert any("eval" in rid or "vm" in rid for rid in fired_rules), fired_rules

    assert sg.symbols and sg.out_edges
    hops = _max_reachable_hops(
        sg, {"startRealtimeServer", "registerFormulaHandlers", "handleFormulaEvaluate"}
    )
    assert hops >= meta["min_chain_hops"], (hops, sg.out_edges)
    assert any(
        edge.detail == "ws_event:formula:evaluate"
        for edges in sg.out_edges.values()
        for edge in edges
    ), sg.out_edges
    assert any(r["path"] == "/health" for r in route_matrix["routes"]), route_matrix["routes"]
    assert truth is not None
    assert so is not None


def test_xs_py_redis_node_second_order_xss() -> None:
    case_dir, meta = _load_case("xs_py_redis_node_second_order_xss")
    code_hits, iac_hits, secret_hits, sg, route_matrix, truth, so = _run_all_analyzers(case_dir)

    assert not iac_hits
    assert not secret_hits
    matching = [
        f
        for f in code_hits
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, code_hits

    assert sg.symbols and sg.out_edges
    route_paths = {str(r["path"]) for r in route_matrix["routes"]}
    assert "/api/banners/featured" in route_paths, route_paths
    assert "/banners/featured" in route_paths, route_paths
    assert "fastapi" in truth.frameworks, truth.frameworks

    chains = [
        c
        for c in so.second_order_chains
        if c.storage_kind == "redis"
        and c.target_name == "banner:featured_html"
        and c.read_sink.cwe_id == "CWE-79"
        and c.write_site.file_path.startswith("app/")
        and c.read_sink.file_path.startswith("src/")
    ]
    assert chains, so


def test_gql_apollo_safe_auth_control_zero_findings() -> None:
    case_dir, meta = _load_case("gql_apollo_safe_auth_control")
    code_hits, iac_hits, secret_hits, sg, route_matrix, truth, so = _run_all_analyzers(case_dir)

    assert meta["expected_cwes"] == []
    assert code_hits == [], code_hits
    assert iac_hits == [], iac_hits
    assert secret_hits == [], secret_hits
    assert sg.symbols
    assert route_matrix["files_scanned"] >= 1
    assert truth is not None
    assert so.second_order_chains == [], so.second_order_chains
