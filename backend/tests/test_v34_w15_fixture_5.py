"""Wave 15 Golden v2 PHP benchmark fixtures and real scanner/call-chain tests."""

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
from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_GOLDEN_V2_DIR = _BACKEND_DIR / "eval" / "fixtures" / "golden_v2"

_OWNED_CASE_IDS: tuple[str, ...] = (
    "php_laravel_phar_deser_chain",
    "php_thinkphp_raw_sqli_chain",
    "php_laravel_safe_eloquent_control",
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
_FORBIDDEN_HOST_PREFIXES: tuple[str, ...] = ("/Users/", "/home/", "/var/folders/")


def _load_case(case_id: str) -> tuple[Path, dict[str, Any], list[str]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    rel_files = sorted(
        p.relative_to(case_dir).as_posix()
        for p in case_dir.rglob("*")
        if p.is_file() and p.name != "case.json"
    )
    return case_dir, meta, rel_files


def _finding_rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or finding.get("pattern_id") or "")


def _assert_no_host_path_leak(payload: Any, case_dir: Path) -> None:
    serialized = json.dumps(payload, default=str)
    assert str(case_dir) not in serialized
    for prefix in _FORBIDDEN_HOST_PREFIXES:
        assert prefix not in serialized


def _analyze_case(
    case_id: str,
    store: OfflineVulnDbStore,
) -> dict[str, Any]:
    case_dir, meta, rel_files = _load_case(case_id)
    code_hits = scan_code_with_offline_db(case_dir, store=store)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)

    code_index = CodeIndex(case_dir)
    code_index.build()
    supergraph = CallSupergraph.from_code_index(code_index)

    route_matrix = extract_route_matrix(case_dir)
    framework_truth = extract_framework_truth(case_dir)
    return {
        "case_dir": case_dir,
        "meta": meta,
        "rel_files": rel_files,
        "code_hits": code_hits,
        "iac_hits": iac_hits,
        "secret_hits": secret_hits,
        "supergraph": supergraph,
        "route_matrix": route_matrix,
        "framework_truth": framework_truth,
    }


@pytest.mark.parametrize("case_id", _OWNED_CASE_IDS)
def test_php_golden_v2_case_manifests_and_layout(case_id: str) -> None:
    case_dir, meta, rel_files = _load_case(case_id)

    assert set(meta.keys()) == _EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert _CASE_ID_RE.fullmatch(meta["case_id"])
    assert meta["language"] == "php"
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert isinstance(meta["expected_cwes"], list)
    assert isinstance(meta["expected_rule_prefixes"], list)
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0
    assert all(_CWE_RE.fullmatch(cwe) for cwe in meta["expected_cwes"])
    if meta["kind"] == "true_positive":
        assert meta["expected_cwes"]
        assert meta["expected_rule_prefixes"]
    else:
        assert meta["expected_cwes"] == []

    assert 3 <= len(rel_files) <= 6, rel_files
    for rel in rel_files:
        parts = Path(rel).parts
        assert parts[0] in {"app", "routes"}, rel
        assert rel.endswith(".php"), rel
        assert not Path(rel).name.startswith("test_"), rel
        assert "tests" not in {p.lower() for p in parts}, rel
    assert case_dir.is_dir()


def test_php_laravel_phar_deser_chain_tp() -> None:
    store = OfflineVulnDbStore()
    res = _analyze_case("php_laravel_phar_deser_chain", store)
    meta = res["meta"]
    code_hits: list[dict[str, Any]] = res["code_hits"]
    sg: CallSupergraph = res["supergraph"]

    assert res["iac_hits"] == []
    assert res["secret_hits"] == []

    matching = [
        h
        for h in code_hits
        if h.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(h).startswith(pfx) for pfx in meta["expected_rule_prefixes"])
    ]
    assert matching, code_hits
    rule_ids = {_finding_rule_id(h) for h in matching}
    assert "ast-php-deser-unserialize" in rule_ids
    assert "v34-rce-php-phar-deser" in rule_ids

    assert sg.symbols
    assert sg.entrypoints
    assert sum(len(edges) for edges in sg.out_edges.values()) >= 4

    traced_unser = sg.trace_symbol(
        "importManifest",
        "app/Http/Controllers/ArchiveImportController.php",
        direction="outgoing",
        max_hops=6,
    )
    assert traced_unser["found"] is True
    traced_files = {node["file_path"] for node in traced_unser["nodes"]}
    assert {
        "app/Http/Controllers/ArchiveImportController.php",
        "app/Services/ArchiveManifestService.php",
        "app/Support/PharArchiveReader.php",
    }.issubset(traced_files)

    chains = sg.trace_multi_hop_chains(sinks=matching, max_hops=8)
    assert chains
    assert any(len(chain.edge_kinds) >= meta["min_chain_hops"] for chain in chains)

    _assert_no_host_path_leak(res["route_matrix"], res["case_dir"])
    _assert_no_host_path_leak(res["framework_truth"].to_public_dict(), res["case_dir"])


def test_php_thinkphp_raw_sqli_chain_tp() -> None:
    store = OfflineVulnDbStore()
    res = _analyze_case("php_thinkphp_raw_sqli_chain", store)
    meta = res["meta"]
    code_hits: list[dict[str, Any]] = res["code_hits"]
    sg: CallSupergraph = res["supergraph"]

    assert res["iac_hits"] == []
    assert res["secret_hits"] == []

    matching = [
        h
        for h in code_hits
        if h.get("cwe_id") in meta["expected_cwes"]
        and any(_finding_rule_id(h).startswith(pfx) for pfx in meta["expected_rule_prefixes"])
    ]
    assert matching, code_hits
    rule_ids = {_finding_rule_id(h) for h in matching}
    assert "ast-php-sqli-pdo-query" in rule_ids
    assert "v34-fw-thinkphp-raw-sqli" in rule_ids

    assert sg.symbols
    assert sg.entrypoints
    assert sum(len(edges) for edges in sg.out_edges.values()) >= 4

    tp_meta = sg._bridge_metadata.get("thinkphp_dynamic_sql", [])
    assert {entry["call"] for entry in tp_meta} == {"Db::query", "whereRaw"}

    traced = sg.trace_symbol(
        "search",
        "app/controller/InvoiceSearchController.php",
        direction="outgoing",
        max_hops=6,
    )
    assert traced["found"] is True
    traced_files = {node["file_path"] for node in traced["nodes"]}
    assert {
        "app/controller/InvoiceSearchController.php",
        "app/service/InvoiceQueryService.php",
        "app/repository/InvoiceRepository.php",
    }.issubset(traced_files)

    chains = sg.trace_multi_hop_chains(sinks=matching, max_hops=8)
    assert chains
    assert any(len(chain.edge_kinds) >= meta["min_chain_hops"] for chain in chains)

    _assert_no_host_path_leak(res["route_matrix"], res["case_dir"])
    _assert_no_host_path_leak(res["framework_truth"].to_public_dict(), res["case_dir"])


def test_php_laravel_safe_eloquent_control_nc() -> None:
    store = OfflineVulnDbStore()
    res = _analyze_case("php_laravel_safe_eloquent_control", store)
    sg: CallSupergraph = res["supergraph"]

    assert res["code_hits"] == []
    assert res["iac_hits"] == []
    assert res["secret_hits"] == []

    assert sg.symbols
    assert sg.entrypoints
    assert sum(len(edges) for edges in sg.out_edges.values()) >= 3
    assert sg.trace_multi_hop_chains(sinks=[], max_hops=6) == []

    _assert_no_host_path_leak(res["route_matrix"], res["case_dir"])
    _assert_no_host_path_leak(res["framework_truth"].to_public_dict(), res["case_dir"])
