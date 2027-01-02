"""Wave 15 golden_v2 fixture validation for CI/CD, IaC, and native C cases."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db

_GOLDEN_V2_DIR = Path(__file__).resolve().parent.parent / "eval" / "fixtures" / "golden_v2"
_OWNED_CASES = (
    "cicd_gha_k8s_tf_supply_chain",
    "c_native_memcpy_overflow_chain",
    "cicd_c_safe_hardened_control",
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
_FORBIDDEN_PARTS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "mocks", "mock"}
)


def _load_case(case_id: str) -> tuple[Path, dict[str, Any], list[str]]:
    case_dir = _GOLDEN_V2_DIR / case_id
    meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    rel_files = sorted(
        path.relative_to(case_dir).as_posix()
        for path in case_dir.rglob("*")
        if path.is_file() and path.name != "case.json"
    )
    return case_dir, meta, rel_files


def _rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or finding.get("pattern_id") or "")


def _shortest_direct_hops(graph: CallSupergraph, start_name: str, end_name: str) -> int | None:
    starts = [sid for sid, sym in graph.symbols.items() if sym.name == start_name]
    targets = {sid for sid, sym in graph.symbols.items() if sym.name == end_name}
    if not starts or not targets:
        return None
    visited = set(starts)
    queue: deque[tuple[str, int]] = deque((sid, 0) for sid in starts)
    while queue:
        cur, depth = queue.popleft()
        if cur in targets and depth > 0:
            return depth
        for edge in graph.out_edges.get(cur, ()):
            if edge.edge_kind != "direct":
                continue
            if edge.dst_id in visited:
                continue
            visited.add(edge.dst_id)
            queue.append((edge.dst_id, depth + 1))
    return None


def test_owned_cases_schema_and_file_hygiene() -> None:
    for case_id in _OWNED_CASES:
        _, meta, rel_files = _load_case(case_id)
        assert set(meta.keys()) == _EXACT_CASE_KEYS
        assert meta["case_id"] == case_id
        assert _CASE_ID_RE.match(meta["case_id"])
        assert meta["kind"] in {"true_positive", "negative_control"}
        assert meta["language"] in {"iac", "c"}
        assert isinstance(meta["expected_cwes"], list)
        assert isinstance(meta["expected_rule_prefixes"], list)
        assert isinstance(meta["requires_call_chain"], bool)
        assert isinstance(meta["min_chain_hops"], int) and meta["min_chain_hops"] >= 0
        for cwe in meta["expected_cwes"]:
            assert _CWE_RE.match(cwe), cwe
        if meta["kind"] == "true_positive":
            assert meta["expected_cwes"]
            assert meta["expected_rule_prefixes"]
        else:
            assert meta["expected_cwes"] == []

        assert 3 <= len(rel_files) <= 6, (case_id, rel_files)
        for rel in rel_files:
            parts = Path(rel).parts
            assert not any(part.lower() in _FORBIDDEN_PARTS for part in parts), rel
            assert not Path(rel).name.lower().startswith("test_"), rel


def test_cicd_gha_k8s_tf_supply_chain_tp() -> None:
    case_dir, meta, rel_files = _load_case("cicd_gha_k8s_tf_supply_chain")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)
    all_hits = [*code_hits, *iac_hits]

    assert secret_hits == []
    assert all_hits
    found_cwes = {str(h.get("cwe_id") or "") for h in all_hits}
    assert set(meta["expected_cwes"]).issubset(found_cwes), found_cwes

    prefixes = tuple(meta["expected_rule_prefixes"])
    for prefix in prefixes:
        assert any(_rule_id(h).startswith(prefix) for h in all_hits), prefix

    matching_files = {str(h.get("file_path") or "") for h in all_hits}
    assert ".github/workflows/pr-review.yml" in matching_files
    assert "k8s/deployment.yaml" in matching_files
    assert "k8s/rbac.yaml" in matching_files
    assert "infra/network.tf" in matching_files


def test_c_native_memcpy_overflow_chain_tp() -> None:
    case_dir, meta, rel_files = _load_case("c_native_memcpy_overflow_chain")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)

    assert iac_hits == []
    assert secret_hits == []
    assert code_hits

    expected_cwes = set(meta["expected_cwes"])
    prefixes = tuple(meta["expected_rule_prefixes"])
    matched = [
        h
        for h in code_hits
        if str(h.get("cwe_id") or "") in expected_cwes and _rule_id(h).startswith(prefixes)
    ]
    assert matched, code_hits
    assert any(
        h.get("file_path") == "native/buffer_copy.c" and _rule_id(h) == "v34-mem-c-unchecked-copy"
        for h in matched
    ), matched

    idx = CodeIndex(case_dir)
    idx.build()
    graph = CallSupergraph.from_code_index(idx)
    hops = _shortest_direct_hops(graph, "handle_ingress_packet", "copy_frame_payload")
    assert hops is not None and hops >= meta["min_chain_hops"], hops


def test_cicd_c_safe_hardened_control_nc() -> None:
    case_dir, _, rel_files = _load_case("cicd_c_safe_hardened_control")
    code_hits = scan_code_with_offline_db(case_dir)
    iac_hits, secret_hits = scan_iac_and_secrets(case_dir, rel_files)

    assert code_hits == [], code_hits
    assert iac_hits == [], iac_hits
    assert secret_hits == [], secret_hits

    idx = CodeIndex(case_dir)
    idx.build()
    graph = CallSupergraph.from_code_index(idx)
    assert any(
        sym.file_path == "native/safe_copy.c" and sym.name == "copy_bounded_frame"
        for sym in graph.symbols.values()
    )
