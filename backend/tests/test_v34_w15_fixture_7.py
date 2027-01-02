"""Integration tests for Wave 15 Ruby/Rails golden_v2 benchmark fixtures (shard w15-bench-7)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

_GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"
_OWNED_CASE_IDS = (
    "rb_rails_sidekiq_marshal_rce",
    "rb_rails_concern_sqli_chain",
    "rb_rails_safe_activerecord_control",
)
_EXACT_CASE_KEYS = frozenset(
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


def _load_case(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    return case_dir, meta


def _rel_files(case_dir: Path) -> list[str]:
    return sorted(
        p.relative_to(case_dir).as_posix()
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json"
    )


def _finding_rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or finding.get("pattern_id") or "")


@pytest.mark.parametrize("case_id", _OWNED_CASE_IDS)
def test_owned_ruby_case_layout_and_schema(case_id: str) -> None:
    case_dir, meta = _load_case(case_id)
    assert set(meta.keys()) == _EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert meta["language"] == "ruby"
    assert meta["framework"] == "rails"
    assert meta["kind"] in {"true_positive", "negative_control"}

    rels = _rel_files(case_dir)
    assert 3 <= len(rels) <= 6, f"Expected 3-6 source files, got {rels}"
    for rel in rels:
        parts = Path(rel).parts
        assert rel == "config/routes.rb" or parts[0] == "app", f"Unexpected layout: {rel}"
        assert rel.endswith(".rb"), f"Expected Ruby source file: {rel}"
        assert not any(
            part in {"test", "tests", "spec", "specs"} or part.startswith("test_") for part in parts
        ), f"Disallowed test/spec path: {rel}"

    if meta["kind"] == "true_positive":
        assert meta["expected_cwes"]
        assert meta["expected_rule_prefixes"]
        assert meta["requires_call_chain"] is True
        assert meta["min_chain_hops"] >= 2
    else:
        assert meta["expected_cwes"] == []
        assert meta["expected_rule_prefixes"] == []
        assert meta["requires_call_chain"] is False
        assert meta["min_chain_hops"] == 0


def test_rb_rails_sidekiq_marshal_rce_e2e() -> None:
    case_dir, meta = _load_case("rb_rails_sidekiq_marshal_rce")
    store = OfflineVulnDbStore()
    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))

    assert iac_hits == []
    assert secret_hits == []
    matching = [
        h
        for h in code_hits
        if h.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(h).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, (
        f"Expected CWE-502 with prefix {meta['expected_rule_prefixes']}, got {code_hits}"
    )
    assert any(h.get("file_path") == "app/workers/snapshot_replay_worker.rb" for h in matching), (
        matching
    )

    code_idx = CodeIndex(case_dir)
    code_idx.build()
    sg = CallSupergraph.from_code_index(code_idx)

    assert any(
        sg.symbols[sid].qualified_name == "ImportsController.create" for sid in sg.entrypoints
    )
    async_edges = [
        e
        for edges in sg.out_edges.values()
        for e in edges
        if e.edge_kind == "async_task" and "SnapshotReplayWorker.perform_async->perform" in e.detail
    ]
    assert async_edges, "Expected Sidekiq perform_async -> perform async_task edge"

    chains = sg.trace_multi_hop_chains(sinks=matching)
    assert chains, "Expected multi-hop call chain from controller/route to worker Marshal.load"
    assert any(
        c.hop_count >= meta["min_chain_hops"]
        and "async_task" in c.edge_kinds
        and "app/workers/snapshot_replay_worker.rb" in c.files
        for c in chains
    ), [(c.entrypoint_label, c.hop_count, c.edge_kinds, c.files) for c in chains]

    matrix = extract_route_matrix(case_dir)
    route_map = {(r["method"], r["path"]): r for r in matrix["routes"]}
    assert ("POST", "/imports/replay") in route_map
    assert route_map[("POST", "/imports/replay")]["handler"] == "imports#create"
    assert route_map[("POST", "/imports/replay")]["guard_status"] == "router_inherited"

    truth = extract_framework_truth(case_dir)
    assert "rails" in truth.frameworks
    assert any(
        fr.expression == "before_action :authenticate_user!" and fr.auth_required
        for fr in truth.filter_rules
    )
    _assert_no_host_paths(matrix, truth.to_public_dict())


def test_rb_rails_concern_sqli_chain_e2e() -> None:
    case_dir, meta = _load_case("rb_rails_concern_sqli_chain")
    store = OfflineVulnDbStore()
    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))

    assert iac_hits == []
    assert secret_hits == []
    matching = [
        h
        for h in code_hits
        if h.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(h).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, (
        f"Expected CWE-89 with prefix {meta['expected_rule_prefixes']}, got {code_hits}"
    )
    rule_ids = {_finding_rule_id(h) for h in matching}
    assert any(rid.startswith("ast-") for rid in rule_ids), rule_ids
    assert any(rid.startswith("v34-") for rid in rule_ids), rule_ids

    code_idx = CodeIndex(case_dir)
    code_idx.build()
    sg = CallSupergraph.from_code_index(code_idx)

    assert any(
        sg.symbols[sid].qualified_name == "AuditReportsController.search" for sid in sg.entrypoints
    )
    concern_edges = [
        e
        for edges in sg.out_edges.values()
        for e in edges
        if e.edge_kind == "polymorphic_impl" and "ReportFilterable" in e.detail
    ]
    assert any("rails_concern_include:ReportFilterable" in e.detail for e in concern_edges)
    assert any(
        "rails_concern_method:ReportFilterable#load_department_reports" in e.detail
        for e in concern_edges
    )

    chains = sg.trace_multi_hop_chains(sinks=matching)
    assert chains, "Expected multi-hop call chain from controller -> concern -> SQLi sink"
    assert any(
        c.hop_count >= meta["min_chain_hops"]
        and "app/controllers/concerns/report_filterable.rb" in c.files
        for c in chains
    ), [(c.entrypoint_label, c.hop_count, c.edge_kinds, c.files) for c in chains]

    matrix = extract_route_matrix(case_dir)
    route_map = {(r["method"], r["path"]): r for r in matrix["routes"]}
    assert ("GET", "/reports/audit") in route_map
    assert route_map[("GET", "/reports/audit")]["handler"] == "audit_reports#search"
    assert route_map[("GET", "/reports/audit")]["guard_status"] == "router_inherited"

    truth = extract_framework_truth(case_dir)
    assert "rails" in truth.frameworks
    assert any(s.kind == "interpolated" for s in truth.sql_binding_sites)
    assert any(
        fr.expression == "before_action :authenticate_user!" and fr.auth_required
        for fr in truth.filter_rules
    )
    _assert_no_host_paths(matrix, truth.to_public_dict())


def test_rb_rails_safe_activerecord_control_zero_findings() -> None:
    case_dir, meta = _load_case("rb_rails_safe_activerecord_control")
    assert meta["kind"] == "negative_control"

    store = OfflineVulnDbStore()
    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))

    assert code_hits == [], f"Negative control emitted code findings: {code_hits}"
    assert iac_hits == [], f"Negative control emitted IaC findings: {iac_hits}"
    assert secret_hits == [], f"Negative control emitted secret findings: {secret_hits}"

    code_idx = CodeIndex(case_dir)
    code_idx.build()
    sg = CallSupergraph.from_code_index(code_idx)
    assert any(sg.symbols[sid].qualified_name == "RecordsController.show" for sid in sg.entrypoints)

    matrix = extract_route_matrix(case_dir)
    route_map = {(r["method"], r["path"]): r for r in matrix["routes"]}
    assert {("GET", "/records"), ("GET", "/records/:id"), ("POST", "/records")} <= set(route_map)
    assert route_map[("GET", "/records/:id")]["guard_status"] == "router_inherited"
    assert route_map[("POST", "/records")]["has_input_validation"] is True

    truth = extract_framework_truth(case_dir)
    assert "rails" in truth.frameworks
    assert any(
        fr.expression == "before_action :authenticate_user!" and fr.auth_required
        for fr in truth.filter_rules
    )
    assert truth.sql_binding_sites
    assert all(s.kind == "parameterized" for s in truth.sql_binding_sites)
    _assert_no_host_paths(matrix, truth.to_public_dict())


def _assert_no_host_paths(*payloads: Any) -> None:
    serialized = json.dumps(payloads)
    for prefix in ("/Users/", "/home/", "/var/folders/"):
        assert prefix not in serialized
