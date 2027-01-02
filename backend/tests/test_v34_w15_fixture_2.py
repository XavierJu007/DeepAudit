"""Wave 15 Golden v2 Python fixture verification (shard w15-bench-2)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.framework_truth_pkg.extractor import extract_framework_truth
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.route_matrix_pkg.matrix_builder import extract_route_matrix
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db

GOLDEN_V2_DIR = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "golden_v2"

OWNED_CASES = (
    "py_fastapi_di_ssti_chain",
    "py_celery_pickle_deser_chain",
    "py_fastapi_safe_allowlist_control",
)

EXACT_CASE_KEYS = frozenset(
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

CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,95}$")
CWE_RE = re.compile(r"^CWE-\d+$")


def _load_case_meta(case_id: str) -> tuple[Path, dict[str, Any]]:
    case_dir = GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    return case_dir, meta


def _rel_files(case_dir: Path) -> list[str]:
    return [p.relative_to(case_dir).as_posix() for p in sorted(case_dir.rglob("*")) if p.is_file()]


def _rule_id(hit: dict[str, Any]) -> str:
    return str(hit.get("pattern_id") or hit.get("rule_id") or "")


def _edge_triples(graph: CallSupergraph) -> set[tuple[str, str, str]]:
    return {
        (
            graph.symbols[edge.src_id].qualified_name,
            edge.edge_kind,
            graph.symbols[edge.dst_id].qualified_name,
        )
        for edges in graph.out_edges.values()
        for edge in edges
    }


def _trace_chains(graph: CallSupergraph, code_hits: list[dict[str, Any]]) -> list[Any]:
    entrypoints = [
        {
            "file_path": sym.file_path,
            "line": sym.line_start,
            "symbol": sym.qualified_name,
        }
        for sym in graph.symbols.values()
        if sym.is_entrypoint
    ]
    sinks = [
        {
            "file_path": hit["file_path"],
            "line": hit["line"],
            "pattern_id": _rule_id(hit),
            "cwe_id": str(hit.get("cwe_id") or ""),
            "severity": str(hit.get("severity") or "high"),
        }
        for hit in code_hits
    ]
    if not entrypoints or not sinks:
        return []
    return graph.trace_multi_hop_chains(entrypoints, sinks, max_hops=10)


@pytest.mark.parametrize("case_id", OWNED_CASES)
def test_case_layout_and_schema(case_id: str) -> None:
    case_dir, meta = _load_case_meta(case_id)
    assert set(meta.keys()) == EXACT_CASE_KEYS
    assert meta["case_id"] == case_id
    assert CASE_ID_RE.match(meta["case_id"])
    assert meta["language"] == "python"
    assert meta["kind"] in {"true_positive", "negative_control"}
    assert isinstance(meta["requires_call_chain"], bool)
    assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0
    assert isinstance(meta["description"], str) and meta["description"].strip()

    for cwe in meta["expected_cwes"]:
        assert CWE_RE.match(cwe)
    if meta["kind"] == "true_positive":
        assert len(meta["expected_cwes"]) >= 1
        assert len(meta["expected_rule_prefixes"]) >= 1
    else:
        assert meta["expected_cwes"] == []
        assert meta["requires_call_chain"] is False
        assert meta["min_chain_hops"] == 0

    app_py_files = sorted((case_dir / "app").rglob("*.py"))
    assert 3 <= len(app_py_files) <= 6
    for py_file in app_py_files:
        rel_parts = py_file.relative_to(case_dir).parts
        assert "tests" not in rel_parts
        assert not py_file.name.startswith("test_")
        ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))


def test_py_fastapi_di_ssti_chain_real_engines() -> None:
    case_dir, meta = _load_case_meta("py_fastapi_di_ssti_chain")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    route_matrix = extract_route_matrix(case_dir)
    framework_truth = extract_framework_truth(case_dir)

    assert iac_hits == []
    assert secret_hits == []

    expected_cwes = set(meta["expected_cwes"])
    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matching_hits = [
        hit
        for hit in code_hits
        if hit.get("cwe_id") in expected_cwes and _rule_id(hit).startswith(expected_prefixes)
    ]
    assert matching_hits, f"Expected SSTI hit matching {expected_cwes}/{expected_prefixes}"
    assert any(
        hit.get("cwe_id") == "CWE-1336" and _rule_id(hit).startswith("ast-py-ssti-")
        for hit in matching_hits
    )

    routes = {(r["method"], r["path"], r["handler"]) for r in route_matrix["routes"]}
    assert ("POST", "/api/v1/campaigns/preview", "preview_campaign_banner") in routes
    assert "fastapi" in route_matrix["frameworks"]
    assert {"fastapi", "jinja2"}.issubset(set(framework_truth.frameworks))
    assert framework_truth.feature_flags["jinja2.autoescape"]["enabled"] is False

    with CodeIndex(case_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)
        edges = _edge_triples(graph)
        assert ("preview_campaign_banner", "middleware", "get_render_service") in edges
        assert (
            "preview_campaign_banner",
            "di_binding",
            "CampaignRenderService.render_preview",
        ) in edges
        assert (
            "CampaignRenderService.render_preview",
            "di_binding",
            "LayoutComposer.compose_banner",
        ) in edges
        assert (
            "LayoutComposer.compose_banner",
            "di_binding",
            "JinjaTemplateEngine.render_raw_template",
        ) in edges

        chains = _trace_chains(graph, code_hits)
        ssti_chains = [c for c in chains if c.cwe_id == "CWE-1336"]
        assert ssti_chains
        assert ssti_chains[0].hop_count >= meta["min_chain_hops"]
        assert [h["symbol"] for h in ssti_chains[0].hops] == [
            "preview_campaign_banner",
            "CampaignRenderService.render_preview",
            "LayoutComposer.compose_banner",
            "JinjaTemplateEngine.render_raw_template",
        ]


def test_py_celery_pickle_deser_chain_real_engines() -> None:
    case_dir, meta = _load_case_meta("py_celery_pickle_deser_chain")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    route_matrix = extract_route_matrix(case_dir)
    framework_truth = extract_framework_truth(case_dir)

    assert iac_hits == []
    assert secret_hits == []

    expected_cwes = set(meta["expected_cwes"])
    expected_prefixes = tuple(meta["expected_rule_prefixes"])
    matching_hits = [
        hit
        for hit in code_hits
        if hit.get("cwe_id") in expected_cwes and _rule_id(hit).startswith(expected_prefixes)
    ]
    matched_rules = {_rule_id(hit) for hit in matching_hits}
    assert "ast-py-deser-pickle" in matched_rules
    assert "ast-py-deser-yaml-unsafe" in matched_rules
    assert "v34-fw-celery-pickle-serializer" in matched_rules

    routes = {(r["method"], r["path"], r["handler"]) for r in route_matrix["routes"]}
    assert ("POST", "/api/v1/imports/enqueue", "enqueue_import_job") in routes
    assert "fastapi" in route_matrix["frameworks"]
    assert "fastapi" in framework_truth.frameworks

    with CodeIndex(case_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)
        edges = _edge_triples(graph)
        assert ("enqueue_import_job", "async_task", "process_import_bundle") in edges
        assert ("process_import_bundle", "direct", "decode_legacy_snapshot") in edges
        assert ("process_import_bundle", "direct", "parse_job_manifest") in edges

        chains = _trace_chains(graph, code_hits)
        deser_chains = [c for c in chains if c.cwe_id == "CWE-502"]
        assert len(deser_chains) >= 2
        for chain in deser_chains:
            assert chain.hop_count >= meta["min_chain_hops"]
            assert "async_task" in chain.edge_kinds
        chain_sinks = {chain.hops[-1]["symbol"] for chain in deser_chains}
        assert {"decode_legacy_snapshot", "parse_job_manifest"}.issubset(chain_sinks)


def test_py_fastapi_safe_allowlist_control_zero_findings() -> None:
    case_dir, _meta = _load_case_meta("py_fastapi_safe_allowlist_control")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, _rel_files(case_dir))
    route_matrix = extract_route_matrix(case_dir)
    framework_truth = extract_framework_truth(case_dir)

    assert code_hits == [], f"Negative control must produce 0 code findings, got: {code_hits}"
    assert iac_hits == [], f"Negative control must produce 0 IaC findings, got: {iac_hits}"
    assert secret_hits == [], f"Negative control must produce 0 secret findings, got: {secret_hits}"

    routes = {
        (r["method"], r["path"], r["handler"], r["guard_status"]) for r in route_matrix["routes"]
    }
    assert ("POST", "/api/v1/notices/render", "render_safe_notice", "explicit_authz") in routes
    assert "fastapi" in route_matrix["frameworks"]
    assert "fastapi" in framework_truth.frameworks
    assert any(rule.auth_required for rule in framework_truth.filter_rules)
    assert framework_truth.feature_flags["fastapi.cors"]["enabled"] is True

    with CodeIndex(case_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)
        edges = _edge_triples(graph)
        assert ("render_safe_notice", "middleware", "require_role_notice_editor") in edges
        assert ("render_safe_notice", "direct", "parse_notice_payload") in edges
        assert ("render_safe_notice", "direct", "assert_tenant_access") in edges
        assert ("render_safe_notice", "direct", "render_allowlisted_notice") in edges
        assert _trace_chains(graph, code_hits) == []
