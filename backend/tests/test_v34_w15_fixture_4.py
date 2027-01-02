"""End-to-end tests for Wave 15 shard 4 Go golden_v2 benchmark fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.ast_context import _get_ts_parser, _walk_ts
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets

_GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"
_OWNED_CASES = (
    "go_gin_goroutine_cmdi_chain",
    "go_echo_jwt_kid_traversal",
    "go_gin_safe_canonical_control",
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
_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_FORBIDDEN_DIR_PARTS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "testdata"}
)


def _load_case_meta(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    assert isinstance(meta, dict)
    return case_dir, meta


def _rel_files(case_dir: Path) -> list[str]:
    return sorted(p.relative_to(case_dir).as_posix() for p in case_dir.rglob("*") if p.is_file())


def _shortest_path_hops(traced: dict[str, Any], target_suffix: str) -> int | None:
    best: int | None = None
    for path in traced.get("paths", []):
        if path and str(path[-1]).endswith(target_suffix):
            hops = len(path) - 1
            if best is None or hops < best:
                best = hops
    return best


@pytest.fixture(scope="module")
def vuln_store() -> OfflineVulnDbStore:
    return OfflineVulnDbStore()


@pytest.mark.parametrize("case_id", _OWNED_CASES)
def test_go_fixture_layout_schema_and_syntax(case_id: str) -> None:
    case_dir, meta = _load_case_meta(case_id)
    assert case_dir.is_dir()
    assert set(meta.keys()) == _EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.fullmatch(meta["case_id"])
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert meta["language"] == "go"
    assert isinstance(meta["framework"], str) and meta["framework"]
    assert isinstance(meta["category"], str) and meta["category"]
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and not isinstance(meta["min_chain_hops"], bool)
    assert meta["min_chain_hops"] >= 0
    assert isinstance(meta["entrypoint_hint"], str) and meta["entrypoint_hint"]
    assert isinstance(meta["sink_hint"], str) and meta["sink_hint"]
    assert isinstance(meta["description"], str) and meta["description"]

    cwes = meta["expected_cwes"]
    prefixes = meta["expected_rule_prefixes"]
    assert isinstance(cwes, list) and isinstance(prefixes, list)
    if meta["kind"] == "true_positive":
        assert cwes, f"TP case {case_id} must declare expected_cwes"
        assert all(isinstance(c, str) and _CWE_RE.fullmatch(c) for c in cwes)
        assert prefixes and all(isinstance(p, str) and p.strip() for p in prefixes)
    else:
        assert cwes == []
        assert prefixes == []

    go_files = sorted(case_dir.rglob("*.go"))
    assert 3 <= len(go_files) <= 6, f"Expected 3-6 Go files in {case_id}, got {len(go_files)}"
    parser = _get_ts_parser("go")
    assert parser is not None

    for go_file in go_files:
        rel = go_file.relative_to(case_dir)
        assert rel.parts[0] in {"cmd", "internal"}, f"Unexpected Go root dir: {rel}"
        assert not go_file.name.endswith("_test.go")
        assert not go_file.name.startswith("test_")
        assert not (_FORBIDDEN_DIR_PARTS & {part.lower() for part in rel.parts[:-1]})
        tree = parser.parse(go_file.read_bytes())
        syntax_errors = [n for n in _walk_ts(tree.root_node) if n.type == "ERROR" or n.is_missing]
        assert not syntax_errors, f"Tree-sitter Go parse error in {rel}: {syntax_errors}"


def test_go_gin_goroutine_cmdi_chain_end_to_end(vuln_store: OfflineVulnDbStore) -> None:
    case_dir, meta = _load_case_meta("go_gin_goroutine_cmdi_chain")
    rel_files = _rel_files(case_dir)

    hits = scan_code_with_offline_db(case_dir, store=vuln_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert iac_hits == [], iac_hits
    assert secret_hits == [], secret_hits

    expected_cwes = set(meta["expected_cwes"])
    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matched = [
        h
        for h in hits
        if h.get("cwe_id") in expected_cwes
        and str(h.get("pattern_id") or "").startswith(expected_prefixes)
    ]
    assert matched, f"Expected CWE-78 matching {expected_prefixes}, got {hits}"
    assert any(h.get("file_path") == "internal/runner/shell_runner.go" for h in matched), matched

    idx = CodeIndex(case_dir)
    idx.build()
    sg = CallSupergraph.from_code_index(idx)
    assert sg.symbols
    assert sg.out_edges

    async_edges = [
        (sg.symbols[e.src_id].qualified_name, sg.symbols[e.dst_id].qualified_name, e.detail)
        for edges in sg.out_edges.values()
        for e in edges
        if e.edge_kind == "async_task"
    ]
    assert any(
        src.endswith("DiagnosticHandler.TriggerProbe")
        and dst.endswith("DiagnosticService.DispatchProbe")
        for src, dst, _ in async_edges
    ), f"Expected goroutine async_task edge, got {async_edges}"

    traced = sg.trace_symbol("TriggerProbe", direction="outgoing", max_hops=6)
    assert traced["found"] is True
    hops = _shortest_path_hops(traced, "ShellRunner.invokeShell")
    assert hops is not None and hops >= meta["min_chain_hops"], traced["paths"]

    matrix = extract_route_matrix(case_dir)
    routes = {(r.get("framework"), r.get("method"), r.get("path")) for r in matrix["routes"]}
    assert ("gin", "POST", "/api/v1/diagnostics/probe") in routes, routes

    truth = extract_framework_truth(case_dir)
    assert "gin" in truth.frameworks, truth.frameworks


def test_go_echo_jwt_kid_traversal_end_to_end(vuln_store: OfflineVulnDbStore) -> None:
    case_dir, meta = _load_case_meta("go_echo_jwt_kid_traversal")
    rel_files = _rel_files(case_dir)

    hits = scan_code_with_offline_db(case_dir, store=vuln_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert iac_hits == [], iac_hits
    assert secret_hits == [], secret_hits

    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matched_by_cwe: dict[str, list[dict[str, Any]]] = {}
    for h in hits:
        cwe = str(h.get("cwe_id") or "")
        pid = str(h.get("pattern_id") or "")
        if cwe in meta["expected_cwes"] and pid.startswith(expected_prefixes):
            matched_by_cwe.setdefault(cwe, []).append(h)

    assert "CWE-22" in matched_by_cwe, f"Expected CWE-22 kid traversal finding, got {hits}"
    assert "CWE-347" in matched_by_cwe, f"Expected CWE-347 JWT keyfunc finding, got {hits}"
    assert any(
        h.get("file_path") == "internal/keystore/key_store.go" for h in matched_by_cwe["CWE-22"]
    ), matched_by_cwe["CWE-22"]
    assert any(
        h.get("file_path") == "internal/auth/token_service.go" for h in matched_by_cwe["CWE-347"]
    ), matched_by_cwe["CWE-347"]

    idx = CodeIndex(case_dir)
    idx.build()
    sg = CallSupergraph.from_code_index(idx)
    assert sg.symbols
    assert sg.out_edges

    traced = sg.trace_symbol("GetDocument", direction="outgoing", max_hops=6)
    assert traced["found"] is True
    verify_hops = _shortest_path_hops(traced, "TokenService.verifyToken")
    key_hops = _shortest_path_hops(traced, "KeyStore.LoadKeyForToken")
    assert verify_hops is not None and verify_hops >= meta["min_chain_hops"], traced["paths"]
    assert key_hops is not None and key_hops >= meta["min_chain_hops"], traced["paths"]

    matrix = extract_route_matrix(case_dir)
    routes = {(r.get("framework"), r.get("method"), r.get("path")) for r in matrix["routes"]}
    assert ("echo", "GET", "/api/v1/documents/:id") in routes, routes

    truth = extract_framework_truth(case_dir)
    assert "echo" in truth.frameworks, truth.frameworks


def test_go_gin_safe_canonical_control_zero_findings(vuln_store: OfflineVulnDbStore) -> None:
    case_dir, meta = _load_case_meta("go_gin_safe_canonical_control")
    rel_files = _rel_files(case_dir)
    assert meta["kind"] == "negative_control"

    hits = scan_code_with_offline_db(case_dir, store=vuln_store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)
    assert hits == [], f"Negative control produced unexpected code findings: {hits}"
    assert iac_hits == [], f"Negative control produced unexpected IaC findings: {iac_hits}"
    assert secret_hits == [], f"Negative control produced unexpected secret findings: {secret_hits}"

    idx = CodeIndex(case_dir)
    idx.build()
    sg = CallSupergraph.from_code_index(idx)
    assert sg.symbols
    assert sg.out_edges
    qnames = {s.qualified_name for s in sg.symbols.values()}
    assert "storage.SafeFileStore.ReadExport" in qnames
    assert "repo.ReportRepo.FindByTenantAndCategory" in qnames
    assert "security.TokenGenerator.GenerateNonce" in qnames

    mw_edges = [
        (sg.symbols[e.src_id].qualified_name, sg.symbols[e.dst_id].qualified_name)
        for edges in sg.out_edges.values()
        for e in edges
        if e.edge_kind == "middleware"
    ]
    assert any(
        src.endswith("ExportHandler.DownloadExport")
        and dst.endswith("SessionVerifier.RequireAuthenticatedSession")
        for src, dst in mw_edges
    ), mw_edges

    matrix = extract_route_matrix(case_dir)
    routes = {(r.get("framework"), r.get("method"), r.get("path")) for r in matrix["routes"]}
    assert ("gin", "GET", "/api/v1/exports/:name") in routes, routes
    assert ("gin", "GET", "/api/v1/reports") in routes, routes
    assert ("gin", "POST", "/api/v1/sessions/nonce") in routes, routes

    truth = extract_framework_truth(case_dir)
    assert "gin" in truth.frameworks, truth.frameworks
    fact_keys = {f.key for f in truth.config_facts}
    assert "go.http.server.tls_configured" in fact_keys, fact_keys
