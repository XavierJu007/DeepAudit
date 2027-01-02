"""Real-engine verification tests for Wave 15 shard 1 Java golden_v2 fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.second_order_bridge import build_second_order_bridges
from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_GOLDEN_V2_DIR = _BACKEND_DIR / "eval" / "fixtures" / "golden_v2"

_OWNED_CASES: tuple[str, ...] = (
    "java_spring_di_spel_rce",
    "java_mybatis_second_order_sqli",
    "java_spring_safe_parameterized_control",
)

_REQUIRED_CASE_KEYS: frozenset[str] = frozenset(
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
_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_VALID_RULE_PREFIXES: tuple[str, ...] = ("v34-", "sem-", "ast-", "iac-")


def _load_case_meta(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta_path = case_dir / "case.json"
    assert meta_path.is_file(), f"Missing case.json for {case_id}"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert isinstance(meta, dict)
    return case_dir, meta


def _app_rel_files(case_dir: Path) -> list[str]:
    return sorted(
        p.relative_to(case_dir).as_posix()
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json"
    )


def _build_supergraph(case_dir: Path) -> CallSupergraph:
    code_idx = CodeIndex(case_dir)
    code_idx.build()
    return CallSupergraph.from_code_index(code_idx)


@pytest.fixture(scope="module")
def offline_store() -> OfflineVulnDbStore:
    return OfflineVulnDbStore()


@pytest.mark.parametrize("case_id", _OWNED_CASES)
def test_fixture_layout_and_case_json_schema(case_id: str) -> None:
    case_dir, meta = _load_case_meta(case_id)

    assert set(meta.keys()) == _REQUIRED_CASE_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.match(meta["case_id"])
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert meta["language"] == "java"
    assert isinstance(meta["framework"], str) and meta["framework"]
    assert isinstance(meta["category"], str) and meta["category"]
    assert isinstance(meta["description"], str) and meta["description"]
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0

    expected_cwes = meta["expected_cwes"]
    assert isinstance(expected_cwes, list)
    for cwe in expected_cwes:
        assert isinstance(cwe, str) and _CWE_RE.match(cwe), cwe

    if meta["kind"] == "true_positive":
        assert expected_cwes, "true_positive case must declare expected_cwes"
        assert isinstance(meta["expected_rule_prefixes"], list) and meta["expected_rule_prefixes"]
    else:
        assert expected_cwes == []
        assert meta["requires_call_chain"] is False
        assert meta["min_chain_hops"] == 0

    rel_files = _app_rel_files(case_dir)
    assert 3 <= len(rel_files) <= 6, f"Expected 3-6 app files, got {len(rel_files)}: {rel_files}"
    for rel in rel_files:
        parts = Path(rel).parts
        assert parts[:2] == ("src", "main"), f"App file must reside under src/main/: {rel}"
        assert "tests" not in parts and "test" not in parts, f"Forbidden test dir in {rel}"
        assert not Path(rel).name.startswith("test_"), f"Forbidden test_ filename: {rel}"

    for hint_key in ("entrypoint_hint", "sink_hint"):
        hint = meta[hint_key]
        assert isinstance(hint, str) and ":" in hint, hint
        hint_rel = hint.split(":", 1)[0]
        assert (case_dir / hint_rel).is_file(), f"{hint_key} target missing: {hint_rel}"


def test_java_spring_di_spel_rce_real_engines(offline_store: OfflineVulnDbStore) -> None:
    case_dir, meta = _load_case_meta("java_spring_di_spel_rce")
    rel_files = _app_rel_files(case_dir)

    assert meta["kind"] == "true_positive"
    assert meta["requires_call_chain"] is True
    assert meta["min_chain_hops"] == 3

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, sec_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert iac_hits == []
    assert sec_hits == []

    expected_cwes = set(meta["expected_cwes"])
    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matching = [
        h
        for h in code_hits
        if str(h.get("cwe_id") or "") in expected_cwes
        and str(h.get("pattern_id") or "").startswith(_VALID_RULE_PREFIXES)
        and str(h.get("pattern_id") or "").startswith(expected_prefixes)
    ]
    assert matching, f"Expected matching SpEL finding, got: {code_hits}"
    assert any(str(h.get("file_path") or "").endswith("SpelRuleEvaluator.java") for h in matching)

    sg = _build_supergraph(case_dir)
    assert sg.symbols
    assert sum(len(edges) for edges in sg.out_edges.values()) >= 3

    trace = sg.trace_symbol("previewRule", direction="outgoing", max_hops=8)
    assert trace["found"] is True
    assert "di_binding" in trace["edge_kinds"]
    assert "polymorphic_impl" in trace["edge_kinds"]
    sink_paths = [
        path for path in trace["paths"] if path and "SpelRuleEvaluator.evaluate" in path[-1]
    ]
    assert sink_paths, f"Expected DI chain to SpelRuleEvaluator.evaluate, got: {trace['paths']}"
    assert max(len(path) - 1 for path in sink_paths) >= meta["min_chain_hops"]

    matrix = extract_route_matrix(case_dir)
    route_pairs = {(str(r["method"]), str(r["path"])) for r in matrix["routes"]}
    assert ("POST", "/api/pricing/preview") in route_pairs

    truth = extract_framework_truth(case_dir)
    assert "spring_security" in truth.frameworks
    assert len(truth.filter_rules) >= 1


def test_java_mybatis_second_order_sqli_real_engines(offline_store: OfflineVulnDbStore) -> None:
    case_dir, meta = _load_case_meta("java_mybatis_second_order_sqli")
    rel_files = _app_rel_files(case_dir)

    assert meta["kind"] == "true_positive"
    assert meta["requires_call_chain"] is True
    assert meta["min_chain_hops"] == 2

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, sec_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert iac_hits == []
    assert sec_hits == []

    expected_cwes = set(meta["expected_cwes"])
    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matching = [
        h
        for h in code_hits
        if str(h.get("cwe_id") or "") in expected_cwes
        and str(h.get("pattern_id") or "").startswith(_VALID_RULE_PREFIXES)
        and str(h.get("pattern_id") or "").startswith(expected_prefixes)
    ]
    assert matching, f"Expected matching MyBatis SQLi finding, got: {code_hits}"

    sg = _build_supergraph(case_dir)
    assert sg.symbols
    assert sum(len(edges) for edges in sg.out_edges.values()) >= 2

    write_trace = sg.trace_symbol("savePreference", direction="outgoing", max_hops=6)
    read_trace = sg.trace_symbol("exportSorted", direction="outgoing", max_hops=6)
    write_paths = [
        p for p in write_trace["paths"] if p and "AuditReportMapper.insertPreference" in p[-1]
    ]
    read_paths = [
        p for p in read_trace["paths"] if p and "AuditReportMapper.listPreferencesOrdered" in p[-1]
    ]
    assert write_paths and max(len(p) - 1 for p in write_paths) >= meta["min_chain_hops"]
    assert read_paths and max(len(p) - 1 for p in read_paths) >= meta["min_chain_hops"]

    matrix = extract_route_matrix(case_dir)
    route_pairs = {(str(r["method"]), str(r["path"])) for r in matrix["routes"]}
    assert ("POST", "/api/preferences/save") in route_pairs
    assert ("GET", "/api/preferences/export") in route_pairs

    truth = extract_framework_truth(case_dir)
    assert "mybatis" in truth.frameworks
    binding_kinds = {site.kind for site in truth.sql_binding_sites}
    assert {"parameterized", "interpolated"} <= binding_kinds

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert so_report.second_order_chains, "Expected second-order MyBatis SQLi chain"
    assert any(
        c.storage_kind == "sql"
        and c.target_name == "report_preferences"
        and c.read_sink.cwe_id == "CWE-89"
        and c.write_site.external_writable
        and "POST /api/preferences/save" in c.write_site.writer_routes
        for c in so_report.second_order_chains
    ), [c.to_dict() for c in so_report.second_order_chains]

    standalone_report = build_second_order_bridges(case_dir)
    assert any(
        c.target_name == "report_preferences" and c.read_sink.cwe_id == "CWE-89"
        for c in standalone_report.second_order_chains
    )


def test_java_spring_safe_parameterized_control_zero_findings(
    offline_store: OfflineVulnDbStore,
) -> None:
    case_dir, meta = _load_case_meta("java_spring_safe_parameterized_control")
    rel_files = _app_rel_files(case_dir)

    assert meta["kind"] == "negative_control"
    assert meta["expected_cwes"] == []
    assert meta["requires_call_chain"] is False
    assert meta["min_chain_hops"] == 0

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, sec_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert code_hits == [], f"Negative control must emit 0 code findings, got: {code_hits}"
    assert iac_hits == [], f"Negative control must emit 0 IaC findings, got: {iac_hits}"
    assert sec_hits == [], f"Negative control must emit 0 secret findings, got: {sec_hits}"

    sg = _build_supergraph(case_dir)
    assert sg.symbols
    assert len(sg.out_edges) > 0

    matrix = extract_route_matrix(case_dir)
    route_pairs = {(str(r["method"]), str(r["path"])) for r in matrix["routes"]}
    assert ("GET", "/api/ledger/entries") in route_pairs
    assert ("POST", "/api/ledger/entries") in route_pairs
    assert all(r.get("guard_status") == "explicit_authz" for r in matrix["routes"])
    assert all(r.get("anomaly") is False for r in matrix["routes"])

    truth = extract_framework_truth(case_dir)
    assert {"mybatis", "spring_security"} <= set(truth.frameworks)
    assert truth.sql_binding_sites
    assert all(site.kind == "parameterized" for site in truth.sql_binding_sites)
    assert not any(
        f.key == "spring_security.csrf.enabled" and f.raw_bool is False for f in truth.config_facts
    )

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert so_report.read_sinks == []
    assert so_report.second_order_chains == []
