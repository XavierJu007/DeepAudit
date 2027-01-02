"""End-to-end verification tests for Wave 15 Rust Golden v2 benchmark fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

_GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"
_OWNED_CASES = (
    "rs_axum_tokio_sqlx_sqli",
    "rs_actix_trait_cmdi_chain",
    "rs_axum_safe_bind_control",
)
_EXACT_CASE_KEYS = {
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
_FORBIDDEN_NAME_PARTS = {"test", "tests", "spec", "specs"}
_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
_CWE_RE = re.compile(r"^CWE-\d+$")


def _load_case(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    return case_dir, meta


def _rel_files(case_dir: Path) -> list[str]:
    return [p.relative_to(case_dir).as_posix() for p in sorted(case_dir.rglob("*")) if p.is_file()]


def _build_supergraph(case_dir: Path, tmp_path: Path, case_id: str) -> CallSupergraph:
    idx = CodeIndex(case_dir, db_path=tmp_path / f"{case_id}.code_index.sqlite")
    idx.build()
    try:
        return CallSupergraph.from_code_index(idx)
    finally:
        idx.close()


def _edge_triples(sg: CallSupergraph) -> set[tuple[str, str, str]]:
    return {
        (sg.symbols[e.src_id].qualified_name, sg.symbols[e.dst_id].qualified_name, e.edge_kind)
        for edges in sg.out_edges.values()
        for e in edges
    }


def _finding_matches_case(hit: dict[str, Any], meta: dict[str, Any]) -> bool:
    cwe = str(hit.get("cwe_id") or hit.get("cwe") or "")
    rule = str(hit.get("rule_id") or hit.get("pattern_id") or "")
    prefixes = tuple(str(p) for p in meta["expected_rule_prefixes"])
    return cwe in set(meta["expected_cwes"]) and (not prefixes or rule.startswith(prefixes))


@pytest.mark.parametrize("case_id", _OWNED_CASES)
def test_golden_v2_rust_fixture_layout_and_case_json_schema(case_id: str) -> None:
    case_dir, meta = _load_case(case_id)
    assert case_dir.is_dir()
    assert set(meta.keys()) == _EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.match(meta["case_id"])
    assert meta["language"] == "rust"
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0

    if meta["kind"] == "true_positive":
        assert meta["expected_cwes"]
        assert all(_CWE_RE.match(cwe) for cwe in meta["expected_cwes"])
        assert meta["expected_rule_prefixes"]
    else:
        assert meta["expected_cwes"] == []

    assert (case_dir / "Cargo.toml").is_file()
    rs_files = sorted((case_dir / "src").rglob("*.rs"))
    assert 3 <= len(rs_files) <= 6

    project_files = [p for p in _rel_files(case_dir) if p != "case.json"]
    assert 3 <= len(project_files) <= 6
    for rel in project_files:
        parts = Path(rel).parts
        assert not (_FORBIDDEN_NAME_PARTS & {part.lower() for part in parts}), rel
        assert not rel.startswith("test_") and not rel.endswith("_test.rs"), rel


def test_rs_axum_tokio_sqlx_sqli_real_scanners_and_call_chain(tmp_path: Path) -> None:
    case_dir, meta = _load_case("rs_axum_tokio_sqlx_sqli")
    store = OfflineVulnDbStore()

    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    assert iac_hits == []
    assert secret_hits == []

    matched = [h for h in code_hits if _finding_matches_case(h, meta)]
    assert matched, (
        f"Expected CWE-89 finding with prefix {meta['expected_rule_prefixes']}: {code_hits}"
    )
    assert any(h.get("file_path") == "src/repo.rs" for h in matched)

    sg = _build_supergraph(case_dir, tmp_path, "rs_axum_tokio_sqlx_sqli")
    ep_names = {sg.symbols[sid].name for sid in sg.entrypoints}
    assert "search_reports" in ep_names

    triples = _edge_triples(sg)
    assert ("build_router", "search_reports", "direct") in triples
    assert ("search_reports", "process_report_search", "async_task") in triples
    assert ("process_report_search", "fetch_matching_reports", "direct") in triples

    chains = sg.trace_multi_hop_chains(sinks=code_hits)
    assert any(
        ch.entrypoint_label == "search_reports"
        and len(ch.hops) - 1 >= meta["min_chain_hops"]
        and "async_task" in ch.edge_kinds
        and any(h["symbol"] == "fetch_matching_reports" for h in ch.hops)
        for ch in chains
    ), chains

    matrix = extract_route_matrix(case_dir)
    assert any(
        r["method"] == "GET" and r["path"] == "/api/reports/search" and r["framework"] == "axum"
        for r in matrix["routes"]
    )

    truth = extract_framework_truth(case_dir)
    assert {"axum", "sqlx"} <= set(truth.frameworks)
    assert any(
        s.kind == "interpolated" and s.file_path == "src/repo.rs" for s in truth.sql_binding_sites
    )


def test_rs_actix_trait_cmdi_chain_real_scanners_and_call_chain(tmp_path: Path) -> None:
    case_dir, meta = _load_case("rs_actix_trait_cmdi_chain")
    store = OfflineVulnDbStore()

    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    assert iac_hits == []
    assert secret_hits == []

    matched = [h for h in code_hits if _finding_matches_case(h, meta)]
    assert matched, (
        f"Expected CWE-78 finding with prefix {meta['expected_rule_prefixes']}: {code_hits}"
    )
    assert any(h.get("file_path") == "src/executors.rs" for h in matched)

    sg = _build_supergraph(case_dir, tmp_path, "rs_actix_trait_cmdi_chain")
    ep_names = {sg.symbols[sid].name for sid in sg.entrypoints}
    assert "run_diagnostic" in ep_names

    triples = _edge_triples(sg)
    assert ("build_app", "run_diagnostic", "direct") in triples
    assert ("run_diagnostic", "dispatch_diagnostic", "direct") in triples
    assert ("dispatch_diagnostic", "ShellProbeRunner.run_probe", "polymorphic_impl") in triples
    assert ("ProbeRunner.run_probe", "ShellProbeRunner.run_probe", "polymorphic_impl") in triples
    assert ("ShellProbeRunner.run_probe", "exec_shell_command", "direct") in triples

    chains = sg.trace_multi_hop_chains(sinks=code_hits)
    assert any(
        ch.entrypoint_label == "run_diagnostic"
        and len(ch.hops) - 1 >= meta["min_chain_hops"]
        and any(h["symbol"] == "ShellProbeRunner.run_probe" for h in ch.hops)
        and any(h["symbol"] == "exec_shell_command" for h in ch.hops)
        for ch in chains
    ), chains

    matrix = extract_route_matrix(case_dir)
    assert any(
        r["method"] == "POST" and r["path"] == "/api/diagnostics/run" and r["framework"] == "actix"
        for r in matrix["routes"]
    )

    truth = extract_framework_truth(case_dir)
    assert "actix-web" in truth.frameworks


def test_rs_axum_safe_bind_control_zero_findings(tmp_path: Path) -> None:
    case_dir, _ = _load_case("rs_axum_safe_bind_control")
    store = OfflineVulnDbStore()

    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    assert code_hits == []
    assert iac_hits == []
    assert secret_hits == []

    sg = _build_supergraph(case_dir, tmp_path, "rs_axum_safe_bind_control")
    assert sg.symbols
    ep_names = {sg.symbols[sid].name for sid in sg.entrypoints}
    assert {"lookup_catalog_item", "runtime_info"} <= ep_names

    triples = _edge_triples(sg)
    assert ("lookup_catalog_item", "require_auth", "middleware") in triples
    assert ("lookup_catalog_item", "find_catalog_item", "direct") in triples
    assert sg.discover_builtin_sinks() == []
    assert sg.trace_multi_hop_chains(sinks=code_hits) == []

    matrix = extract_route_matrix(case_dir)
    routes = {(r["method"], r["path"]): r for r in matrix["routes"] if r["framework"] == "axum"}
    assert routes[("GET", "/api/catalog/item")]["guard_status"] == "router_inherited"
    assert routes[("GET", "/api/catalog/version")]["guard_status"] == "router_inherited"
    assert "require_auth" in routes[("GET", "/api/catalog/item")]["guards"]

    truth = extract_framework_truth(case_dir)
    assert {"axum", "sqlx"} <= set(truth.frameworks)
    assert [s.kind for s in truth.sql_binding_sites] == ["parameterized"]
