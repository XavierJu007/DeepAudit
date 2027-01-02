"""End-to-end verification tests for Wave 15 shard w15-bench-6 C#/ASP.NET Core golden_v2 fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth import (
    emit_truth_sast_signals,
    extract_framework_truth,
)
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.second_order_bridge import build_second_order_bridges
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db

GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"

OWNED_CASES = (
    "cs_aspnet_di_fromsqlraw_chain",
    "cs_mediatr_binaryformatter_rce",
    "cs_razor_second_order_xss",
    "cs_aspnet_safe_parameterized_control",
)

EXACT_CASE_JSON_KEYS = {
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

_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_FORBIDDEN_TEST_NAMES_RE = re.compile(r"(?:^test_|_test\.|^tests?$)", re.IGNORECASE)


def _load_case_meta(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    return case_dir, meta


def _collect_source_files(case_dir: Path) -> list[Path]:
    return sorted(
        p
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json" and not p.is_symlink()
    )


def _build_supergraph(case_dir: Path, tmp_path: Path) -> CallSupergraph:
    idx = CodeIndex(case_dir, db_path=tmp_path / f"{case_dir.name}.sqlite")
    idx.build()
    try:
        return CallSupergraph.from_code_index(idx)
    finally:
        idx.close()


def _finding_rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or finding.get("pattern_id") or "")


def _assert_no_host_paths(payload: Any) -> None:
    serialized = json.dumps(payload, default=str)
    for prefix in ("/Users/", "/home/", "/var/folders/"):
        assert prefix not in serialized, f"Host path leak ({prefix}) detected"


@pytest.mark.parametrize("case_id", OWNED_CASES)
def test_owned_case_schema_and_file_hygiene(case_id: str) -> None:
    case_dir, meta = _load_case_meta(case_id)
    assert case_dir.is_dir()
    assert set(meta.keys()) == EXACT_CASE_JSON_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.match(meta["case_id"])
    assert ".." not in meta["case_id"] and "/" not in meta["case_id"]
    assert meta["language"] == "csharp"
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert isinstance(meta["framework"], str) and meta["framework"]
    assert isinstance(meta["category"], str) and meta["category"]
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0
    assert isinstance(meta["entrypoint_hint"], str) and meta["entrypoint_hint"]
    assert isinstance(meta["sink_hint"], str) and meta["sink_hint"]
    assert isinstance(meta["description"], str) and meta["description"]

    cwes = meta["expected_cwes"]
    prefixes = meta["expected_rule_prefixes"]
    assert isinstance(cwes, list) and all(_CWE_RE.match(c) for c in cwes)
    assert isinstance(prefixes, list) and all(isinstance(p, str) and p for p in prefixes)
    if meta["kind"] == "true_positive":
        assert len(cwes) >= 1
        assert len(prefixes) >= 1
    else:
        assert cwes == []
        assert meta["requires_call_chain"] is False
        assert meta["min_chain_hops"] == 0

    src_files = _collect_source_files(case_dir)
    assert 3 <= len(src_files) <= 6
    for path in src_files:
        rel = path.relative_to(case_dir).as_posix()
        assert all(
            not _FORBIDDEN_TEST_NAMES_RE.search(part) for part in path.relative_to(case_dir).parts
        )
        assert path.suffix in {".cs", ".cshtml"}
        assert rel == "Program.cs" or rel.startswith(("Controllers/", "Services/", "Views/"))

    rel_paths = [p.relative_to(case_dir).as_posix() for p in case_dir.rglob("*") if p.is_file()]
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []


def test_cs_aspnet_di_fromsqlraw_chain_e2e(tmp_path: Path) -> None:
    case_dir, meta = _load_case_meta("cs_aspnet_di_fromsqlraw_chain")

    findings = scan_code_with_offline_db(case_dir)
    matching = [
        f
        for f in findings
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, (
        f"Expected CWE-89 with prefix in {meta['expected_rule_prefixes']}, got {findings}"
    )
    assert any(f.get("file_path") == "Services/SqlQueryExecutor.cs" for f in matching)

    rel_paths = [p.relative_to(case_dir).as_posix() for p in _collect_source_files(case_dir)]
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    sg = _build_supergraph(case_dir, tmp_path)
    sinks = sg.discover_builtin_sinks()
    assert any(
        s["cwe_id"] == "CWE-89" and s["file_path"] == "Services/SqlQueryExecutor.cs" for s in sinks
    )

    chains = sg.trace_multi_hop_chains(sinks=sinks)
    deep_chains = [
        c
        for c in chains
        if c.cwe_id == "CWE-89"
        and len(c.edge_kinds) >= meta["min_chain_hops"]
        and c.entrypoint_file == "Controllers/OrdersController.cs"
        and c.sink_file == "Services/SqlQueryExecutor.cs"
    ]
    assert deep_chains, f"Expected >= {meta['min_chain_hops']}-hop DI chain, got {chains}"
    hop_symbols = [h["symbol"] for h in deep_chains[0].hops]
    assert len(hop_symbols) == 4
    assert any("OrdersController.SearchByCustomer" in s for s in hop_symbols)
    assert any("OrderSearchService.FindByCustomerEmailAsync" in s for s in hop_symbols)
    assert any("OrderRepository.QueryCustomerOrdersAsync" in s for s in hop_symbols)
    assert any("SqlQueryExecutor.ExecuteCustomerOrderSearchAsync" in s for s in hop_symbols)
    assert all(k == "di_binding" for k in deep_chains[0].edge_kinds)

    matrix = extract_route_matrix(case_dir)
    assert any(r["method"] == "GET" and r["path"] == "/api/orders/search" for r in matrix["routes"])
    truth = extract_framework_truth(case_dir)
    assert "aspnet_core" in truth.frameworks
    assert any(s.kind == "interpolated" for s in truth.sql_binding_sites)

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert so_report.notes == []
    _assert_no_host_paths({"findings": findings, "matrix": matrix, "truth": truth.to_public_dict()})


def test_cs_mediatr_binaryformatter_rce_e2e(tmp_path: Path) -> None:
    case_dir, meta = _load_case_meta("cs_mediatr_binaryformatter_rce")

    findings = scan_code_with_offline_db(case_dir)
    matching = [
        f
        for f in findings
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, (
        f"Expected CWE-502 with prefix in {meta['expected_rule_prefixes']}, got {findings}"
    )
    assert any(f.get("file_path") == "Services/LegacyStateDecoder.cs" for f in matching)

    rel_paths = [p.relative_to(case_dir).as_posix() for p in _collect_source_files(case_dir)]
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    sg = _build_supergraph(case_dir, tmp_path)
    sinks = sg.discover_builtin_sinks()
    assert any(
        s["cwe_id"] == "CWE-502" and s["file_path"] == "Services/LegacyStateDecoder.cs"
        for s in sinks
    )

    chains = sg.trace_multi_hop_chains(sinks=sinks)
    mediatr_chains = [
        c
        for c in chains
        if c.cwe_id == "CWE-502"
        and len(c.edge_kinds) >= meta["min_chain_hops"]
        and c.entrypoint_file == "Controllers/ImportController.cs"
        and c.sink_file == "Services/LegacyStateDecoder.cs"
    ]
    assert mediatr_chains, f"Expected >= {meta['min_chain_hops']}-hop MediatR chain, got {chains}"
    hop_symbols = [h["symbol"] for h in mediatr_chains[0].hops]
    assert any("ImportController.RestoreArchive" in s for s in hop_symbols)
    assert any("ImportArchiveHandler.Handle" in s for s in hop_symbols)
    assert any("LegacyStateDecoder.DecodePayload" in s for s in hop_symbols)
    assert any("mediatr_send" in edge.detail for es in sg.out_edges.values() for edge in es)

    matrix = extract_route_matrix(case_dir)
    assert any(
        r["method"] == "POST" and r["path"] == "/api/import/restore" for r in matrix["routes"]
    )
    truth = extract_framework_truth(case_dir)
    assert "aspnet_core" in truth.frameworks

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert so_report.notes == []
    _assert_no_host_paths({"findings": findings, "matrix": matrix, "truth": truth.to_public_dict()})


def test_cs_razor_second_order_xss_e2e(tmp_path: Path) -> None:
    case_dir, meta = _load_case_meta("cs_razor_second_order_xss")

    findings = scan_code_with_offline_db(case_dir)
    matching = [
        f
        for f in findings
        if f.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(f).startswith(p) for p in meta["expected_rule_prefixes"])
    ]
    assert matching, (
        f"Expected CWE-79 with prefix in {meta['expected_rule_prefixes']}, got {findings}"
    )
    assert any(f.get("file_path") == "Views/Feedback/Index.cshtml" for f in matching)

    rel_paths = [p.relative_to(case_dir).as_posix() for p in _collect_source_files(case_dir)]
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    sg = _build_supergraph(case_dir, tmp_path)
    assert sum(len(edges) for edges in sg.out_edges.values()) >= meta["min_chain_hops"]
    edge_pairs = {
        (sg.symbols[e.src_id].qualified_name, sg.symbols[e.dst_id].qualified_name, e.edge_kind)
        for es in sg.out_edges.values()
        for e in es
    }
    assert (
        "CommunityPortal.Controllers.FeedbackController.Submit",
        "CommunityPortal.Services.FeedbackService.SaveFeedbackAsync",
        "di_binding",
    ) in edge_pairs
    assert (
        "CommunityPortal.Services.FeedbackService.SaveFeedbackAsync",
        "CommunityPortal.Services.FeedbackDbContext",
        "di_binding",
    ) in edge_pairs

    matrix = extract_route_matrix(case_dir)
    route_keys = {(r["method"], r["path"]) for r in matrix["routes"]}
    assert ("POST", "/feedback/submit") in route_keys
    assert ("GET", "/feedback") in route_keys

    truth = extract_framework_truth(case_dir)
    assert "aspnet_core" in truth.frameworks

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert any(
        c.storage_kind == "sql"
        and c.target_name == "feedback_entries"
        and c.write_site.external_writable is True
        and c.write_site.file_path == "Services/FeedbackService.cs"
        and c.read_sink.file_path == "Views/Feedback/Index.cshtml"
        and c.read_sink.sink_kind == "stored_xss"
        and c.read_sink.cwe_id == "CWE-79"
        for c in so_report.second_order_chains
    ), f"Expected 2nd-order Razor XSS chain, got {so_report.second_order_chains}"

    so_standalone = build_second_order_bridges(case_dir)
    assert any(
        c.target_name == "feedback_entries" and c.read_sink.cwe_id == "CWE-79"
        for c in so_standalone.second_order_chains
    )
    _assert_no_host_paths({"findings": findings, "matrix": matrix, "truth": truth.to_public_dict()})


def test_cs_aspnet_safe_parameterized_control_zero_findings(tmp_path: Path) -> None:
    case_dir, _meta = _load_case_meta("cs_aspnet_safe_parameterized_control")

    findings = scan_code_with_offline_db(case_dir)
    assert findings == [], f"Negative control must produce 0 code findings, got {findings}"

    rel_paths = [p.relative_to(case_dir).as_posix() for p in _collect_source_files(case_dir)]
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == [], f"Negative control must produce 0 IaC findings, got {iac_hits}"
    assert secret_hits == [], f"Negative control must produce 0 secret findings, got {secret_hits}"

    sg = _build_supergraph(case_dir, tmp_path)
    assert sg.symbols
    assert sg.discover_builtin_sinks() == []

    matrix = extract_route_matrix(case_dir)
    assert matrix["routes"]
    assert all(
        r["guard_status"] in {"router_inherited", "authenticated_only", "explicit_authz"}
        and not r.get("anomaly")
        for r in matrix["routes"]
    )

    truth = extract_framework_truth(case_dir)
    assert "aspnet_core" in truth.frameworks
    assert truth.notes == []
    assert [s.kind for s in truth.sql_binding_sites] == ["parameterized"]
    assert emit_truth_sast_signals(truth) == []

    so_report = build_second_order_bridges(case_dir, route_matrix=matrix, call_supergraph=sg)
    assert so_report.second_order_chains == []
    assert so_report.read_sinks == []
    _assert_no_host_paths({"matrix": matrix, "truth": truth.to_public_dict()})
