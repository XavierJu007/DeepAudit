"""End-to-end verification tests for Wave 15 shard 3 TypeScript golden_v2 fixtures."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets

_GOLDEN_V2_DIR = Path(__file__).resolve().parent.parent / "eval" / "fixtures" / "golden_v2"
_OWNED_CASES: tuple[str, ...] = (
    "ts_nextjs_server_action_sqli",
    "ts_express_promise_ssrf_chain",
    "ts_trpc_prototype_pollution_cmdi",
    "ts_nextjs_safe_guarded_control",
)
_EXACT_CASE_KEYS: frozenset[str] = frozenset(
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
_FORBIDDEN_PATH_PARTS = frozenset({"test", "tests", "__tests__", "spec", "specs", "fixtures"})


@pytest.fixture(scope="module")
def offline_store() -> OfflineVulnDbStore:
    return OfflineVulnDbStore()


def _source_rel_paths(case_dir: Path) -> list[str]:
    return sorted(
        p.relative_to(case_dir).as_posix()
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json"
    )


def _load_case_meta(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta_path = case_dir / "case.json"
    assert meta_path.is_file(), f"Missing case.json for {case_id}"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert isinstance(meta, dict)
    return case_dir, meta


def _build_supergraph(case_dir: Path, db_path: Path) -> CallSupergraph:
    index = CodeIndex(case_dir, db_path=db_path)
    index.build()
    try:
        return CallSupergraph.from_code_index(index)
    finally:
        index.close()


def _shortest_hop_count(graph: CallSupergraph, src_name: str, dst_name: str) -> int | None:
    starts = graph.by_name.get(src_name, [])
    targets = set(graph.by_name.get(dst_name, []))
    if not starts or not targets:
        return None
    queue: deque[tuple[str, int]] = deque((sid, 0) for sid in starts)
    visited = set(starts)
    while queue:
        cur, hops = queue.popleft()
        if cur in targets:
            return hops
        for edge in graph.out_edges.get(cur, ()):
            if edge.dst_id not in visited:
                visited.add(edge.dst_id)
                queue.append((edge.dst_id, hops + 1))
    return None


def _all_edges(graph: CallSupergraph) -> set[tuple[str, str, str]]:
    return {
        (graph.symbols[src_id].name, graph.symbols[edge.dst_id].name, edge.edge_kind)
        for src_id, edges in graph.out_edges.items()
        for edge in edges
    }


def _matching_hits(
    hits: list[dict[str, Any]],
    expected_cwes: list[str],
    expected_prefixes: list[str],
) -> list[dict[str, Any]]:
    cwe_set = set(expected_cwes)
    matched: list[dict[str, Any]] = []
    for hit in hits:
        cwe = str(hit.get("cwe_id") or hit.get("cwe") or "")
        rule_id = str(hit.get("pattern_id") or hit.get("rule_id") or "")
        if cwe not in cwe_set:
            continue
        if expected_prefixes and not any(rule_id.startswith(pfx) for pfx in expected_prefixes):
            continue
        matched.append(hit)
    return matched


@pytest.mark.parametrize("case_id", _OWNED_CASES)
def test_case_layout_schema_and_zero_secrets(case_id: str) -> None:
    case_dir, meta = _load_case_meta(case_id)
    assert set(meta.keys()) == _EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.fullmatch(case_id)
    assert meta["language"] == "typescript"
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert isinstance(meta["framework"], str) and meta["framework"].strip()
    assert isinstance(meta["category"], str) and meta["category"].strip()
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and not isinstance(meta["min_chain_hops"], bool)
    assert meta["min_chain_hops"] >= 0
    assert isinstance(meta["entrypoint_hint"], str) and meta["entrypoint_hint"].strip()
    assert isinstance(meta["sink_hint"], str) and meta["sink_hint"].strip()
    assert isinstance(meta["description"], str) and meta["description"].strip()

    cwes = meta["expected_cwes"]
    prefixes = meta["expected_rule_prefixes"]
    assert isinstance(cwes, list) and isinstance(prefixes, list)
    for cwe in cwes:
        assert isinstance(cwe, str) and _CWE_RE.fullmatch(cwe)
    for pfx in prefixes:
        assert isinstance(pfx, str) and pfx.strip()

    if meta["kind"] == "true_positive":
        assert cwes, f"TP {case_id} must declare expected_cwes"
        assert prefixes, f"TP {case_id} must declare expected_rule_prefixes"
        assert meta["requires_call_chain"] is True
        assert meta["min_chain_hops"] >= 2
    else:
        assert cwes == []
        assert prefixes == []
        assert meta["requires_call_chain"] is False
        assert meta["min_chain_hops"] == 0

    rel_paths = _source_rel_paths(case_dir)
    assert 3 <= len(rel_paths) <= 6, f"{case_id} must have 3-6 source files, got {rel_paths}"
    for rel in rel_paths:
        parts = Path(rel).parts
        assert parts[0] in {"app", "src"}, f"{rel} must reside under app/ or src/"
        assert not any(part.lower() in _FORBIDDEN_PATH_PARTS for part in parts[:-1]), rel
        assert not parts[-1].lower().startswith("test_"), rel
        assert Path(rel).suffix in {".ts", ".tsx"}, rel

    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == [], iac_hits
    assert secret_hits == [], secret_hits


def test_ts_nextjs_server_action_sqli(offline_store: OfflineVulnDbStore, tmp_path: Path) -> None:
    case_dir, meta = _load_case_meta("ts_nextjs_server_action_sqli")
    rel_paths = _source_rel_paths(case_dir)

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    matched = _matching_hits(code_hits, meta["expected_cwes"], meta["expected_rule_prefixes"])
    assert matched, code_hits
    assert any(
        h["file_path"] == "src/repositories/order_repo.ts" and h["cwe_id"] == "CWE-89"
        for h in matched
    ), matched

    graph = _build_supergraph(case_dir, tmp_path / "nextjs_sqli.db")
    action_ids = graph.by_name.get("searchCustomerOrders", [])
    assert action_ids and graph.symbols[action_ids[0]].is_entrypoint is True
    edges = _all_edges(graph)
    assert ("OrdersSearchPage", "searchCustomerOrders", "async_task") in edges, edges
    hops = _shortest_hop_count(graph, "searchCustomerOrders", "queryOrdersByDepartment")
    assert hops is not None and hops >= meta["min_chain_hops"], edges

    matrix = extract_route_matrix(case_dir)
    assert any(
        r["framework"] == "nextjs" and r["path"] == "/api/orders" and r["method"] == "GET"
        for r in matrix["routes"]
    ), matrix["routes"]

    truth = extract_framework_truth(case_dir)
    assert "nextjs" in truth.frameworks, truth.frameworks
    assert "nextjs.server_actions" in truth.feature_flags, truth.feature_flags


def test_ts_express_promise_ssrf_chain(offline_store: OfflineVulnDbStore, tmp_path: Path) -> None:
    case_dir, meta = _load_case_meta("ts_express_promise_ssrf_chain")
    rel_paths = _source_rel_paths(case_dir)

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    matched = _matching_hits(code_hits, meta["expected_cwes"], meta["expected_rule_prefixes"])
    assert matched, code_hits
    assert any(
        h["file_path"] == "src/clients/outbound_client.ts" and h["cwe_id"] == "CWE-918"
        for h in matched
    ), matched

    graph = _build_supergraph(case_dir, tmp_path / "express_ssrf.db")
    handler_ids = graph.by_name.get("handlePreviewRequest", [])
    assert handler_ids and graph.symbols[handler_ids[0]].is_entrypoint is True
    edges = _all_edges(graph)
    assert ("schedulePreviewFetch", "normalizePreviewTarget", "callback") in edges, edges
    assert ("normalizePreviewTarget", "dispatchPreviewFetch", "callback") in edges, edges
    hops = _shortest_hop_count(graph, "handlePreviewRequest", "dispatchPreviewFetch")
    assert hops is not None and hops >= meta["min_chain_hops"], edges

    matrix = extract_route_matrix(case_dir)
    assert any(
        r["framework"] == "express" and r["method"] == "POST" and r["path"] == "/fetch"
        for r in matrix["routes"]
    ), matrix["routes"]

    truth = extract_framework_truth(case_dir)
    assert "express" in truth.frameworks, truth.frameworks


def test_ts_trpc_prototype_pollution_cmdi(
    offline_store: OfflineVulnDbStore, tmp_path: Path
) -> None:
    case_dir, meta = _load_case_meta("ts_trpc_prototype_pollution_cmdi")
    rel_paths = _source_rel_paths(case_dir)

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert iac_hits == []
    assert secret_hits == []

    matched = _matching_hits(code_hits, meta["expected_cwes"], meta["expected_rule_prefixes"])
    matched_cwes = {str(h.get("cwe_id") or "") for h in matched}
    assert {"CWE-1321", "CWE-78"}.issubset(matched_cwes), matched
    assert any(
        h["file_path"] == "src/lib/deep_merge.ts" and h["cwe_id"] == "CWE-1321" for h in matched
    ), matched
    assert any(
        h["file_path"] == "src/lib/command_runner.ts" and h["cwe_id"] == "CWE-78" for h in matched
    ), matched

    graph = _build_supergraph(case_dir, tmp_path / "trpc_pp_cmdi.db")
    entry_ids = graph.by_name.get("runExportJob", [])
    assert entry_ids and graph.symbols[entry_ids[0]].is_entrypoint is True
    edges = _all_edges(graph)
    assert ("buildAppRouter", "runExportJob", "rpc_call") in edges, edges
    assert ("runExportJob", "isAuthed", "middleware") in edges, edges

    pp_hops = _shortest_hop_count(graph, "runExportJob", "mergeRuntimeOptions")
    cmdi_hops = _shortest_hop_count(graph, "runExportJob", "executeExportCommand")
    assert pp_hops is not None and pp_hops >= meta["min_chain_hops"], edges
    assert cmdi_hops is not None and cmdi_hops >= meta["min_chain_hops"], edges

    matrix = extract_route_matrix(case_dir)
    assert any(r["framework"] == "express" and r["path"] == "/api/health" for r in matrix["routes"])

    truth = extract_framework_truth(case_dir)
    assert "express" in truth.frameworks, truth.frameworks


def test_ts_nextjs_safe_guarded_control_zero_findings(
    offline_store: OfflineVulnDbStore, tmp_path: Path
) -> None:
    case_dir, meta = _load_case_meta("ts_nextjs_safe_guarded_control")
    assert meta["kind"] == "negative_control"
    rel_paths = _source_rel_paths(case_dir)

    code_hits = scan_code_with_offline_db(case_dir, store=offline_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_paths)
    assert code_hits == [], f"Negative control must produce 0 code findings, got: {code_hits}"
    assert iac_hits == [], f"Negative control must produce 0 IaC findings, got: {iac_hits}"
    assert secret_hits == [], f"Negative control must produce 0 secret findings, got: {secret_hits}"

    graph = _build_supergraph(case_dir, tmp_path / "nextjs_safe.db")
    edges = _all_edges(graph)
    assert ("createReportSyncHandler", "withAuth", "middleware") in edges, edges
    assert _shortest_hop_count(graph, "createReportSyncHandler", "listTenantReports") == 2
    assert _shortest_hop_count(graph, "createReportSyncHandler", "fetchPartnerMetadata") == 2

    matrix = extract_route_matrix(case_dir)
    routes = {(r["method"], r["path"], r["framework"]) for r in matrix["routes"]}
    assert ("GET", "/api/reports", "nextjs") in routes, matrix["routes"]
    assert ("POST", "/api/reports", "nextjs") in routes, matrix["routes"]
    assert all(r.get("guards") for r in matrix["routes"]), matrix["routes"]

    truth = extract_framework_truth(case_dir)
    assert "nextjs" in truth.frameworks, truth.frameworks
