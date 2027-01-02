"""Tests for the v34 Golden Complex-Chain Benchmark v2 runner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from eval import golden_v2_runner
from eval.golden_v2_runner import (
    DEFAULT_GOLDEN_V2_DIR,
    discover_golden_v2_cases,
    evaluate_golden_v2_case,
    run_golden_v2_benchmark,
)

_HOST_MARKERS = ("/Users/", "/home/", "/var/folders/", "/private/var/folders/")


def _make_meta(case_id: str, **overrides: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "case_id": case_id,
        "kind": "true_positive",
        "language": "python",
        "framework": "fastapi",
        "category": "sql_injection",
        "expected_cwes": ["CWE-89"],
        "expected_rule_prefixes": [],
        "requires_call_chain": True,
        "min_chain_hops": 2,
        "entrypoint_hint": "app/main.py:get_user",
        "sink_hint": "app/repo.py:query_user",
        "description": "Synthetic SQL injection chain",
    }
    meta.update(overrides)
    return meta


def _write_case(
    fixtures_dir: Path,
    case_id: str,
    files: dict[str, str],
    meta: dict[str, Any],
) -> Path:
    case_dir = fixtures_dir / case_id
    for rel, body in files.items():
        target = case_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    (case_dir / "case.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return case_dir


def _tp_files() -> dict[str, str]:
    return {
        "app/repo.py": (
            "import sqlite3\n"
            "\n"
            "def query_user(username: str) -> list[tuple[str]]:\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    cursor = conn.cursor()\n"
            "    cursor.execute(f\"SELECT id FROM users WHERE name = '{username}'\")\n"
            "    return cursor.fetchall()\n"
        ),
        "app/service.py": (
            "from app.repo import query_user\n"
            "\n"
            "def lookup(name: str) -> list[tuple[str]]:\n"
            "    return query_user(name)\n"
        ),
        "app/main.py": (
            "from fastapi import FastAPI\n"
            "from app.service import lookup\n"
            "\n"
            "app = FastAPI()\n"
            "\n"
            "@app.get('/users')\n"
            "def get_user(name: str) -> list[tuple[str]]:\n"
            "    return lookup(name)\n"
        ),
    }


def _nc_files() -> dict[str, str]:
    return {
        "app/repo.py": (
            "import sqlite3\n"
            "\n"
            "def query_user(username: str) -> list[tuple[str]]:\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    cursor = conn.cursor()\n"
            "    cursor.execute('SELECT id FROM users WHERE name = ?', (username,))\n"
            "    return cursor.fetchall()\n"
        ),
        "app/main.py": (
            "from fastapi import FastAPI\n"
            "from app.repo import query_user\n"
            "\n"
            "app = FastAPI()\n"
            "\n"
            "@app.get('/health')\n"
            "def health() -> dict[str, str]:\n"
            "    return {'status': 'ok'}\n"
            "\n"
            "@app.get('/users')\n"
            "def get_user(name: str) -> list[tuple[str]]:\n"
            "    return query_user(name)\n"
        ),
    }


def _assert_no_host_paths(payload: Any) -> None:
    serialized = json.dumps(payload)
    for marker in _HOST_MARKERS:
        assert marker not in serialized, f"Found leaked host path marker {marker!r}"


def test_default_golden_v2_dir() -> None:
    assert DEFAULT_GOLDEN_V2_DIR == Path(golden_v2_runner.__file__).resolve().parent / (
        "fixtures"
    ) / ("golden_v2")


def test_discover_missing_dir_returns_empty(tmp_path: Path) -> None:
    assert discover_golden_v2_cases(tmp_path / "does_not_exist") == []


def test_discover_missing_manifest_falls_back_to_sorted_case_json(tmp_path: Path) -> None:
    _write_case(
        tmp_path,
        "py_zeta_nc",
        _nc_files(),
        _make_meta(
            "py_zeta_nc",
            kind="negative_control",
            expected_cwes=[],
            requires_call_chain=False,
            min_chain_hops=0,
        ),
    )
    _write_case(tmp_path, "py_alpha_tp", _tp_files(), _make_meta("py_alpha_tp"))

    discovered = discover_golden_v2_cases(tmp_path)
    assert [c["case_id"] for c in discovered] == ["py_alpha_tp", "py_zeta_nc"]


def test_discover_prefers_manifest_and_validates_duplicates(tmp_path: Path) -> None:
    meta_a = _make_meta("py_alpha_tp")
    meta_b = _make_meta(
        "py_beta_nc",
        kind="negative_control",
        expected_cwes=[],
        requires_call_chain=False,
        min_chain_hops=0,
    )
    (tmp_path / "manifest.json").write_text(
        json.dumps({"version": "v34.0-golden-v2", "cases": [meta_b, meta_a]}),
        encoding="utf-8",
    )
    discovered = discover_golden_v2_cases(tmp_path)
    assert [c["case_id"] for c in discovered] == ["py_beta_nc", "py_alpha_tp"]

    (tmp_path / "manifest.json").write_text(
        json.dumps({"version": "v34.0-golden-v2", "cases": [meta_a, meta_a]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate case_id"):
        discover_golden_v2_cases(tmp_path)


@pytest.mark.parametrize(
    "bad_id",
    [
        "../escape",
        "foo/../bar",
        "/etc/passwd",
        "/Users/alice/case",
        "sub/case",
        "sub\\case",
        "C:\\Users\\alice\\case",
        "UPPER_CASE",
    ],
)
def test_discover_rejects_traversal_and_absolute_case_id(tmp_path: Path, bad_id: str) -> None:
    (tmp_path / "manifest.json").write_text(
        json.dumps({"version": "v34.0-golden-v2", "cases": [_make_meta(bad_id)]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="case_id"):
        discover_golden_v2_cases(tmp_path)


def test_discover_rejects_missing_required_fields_and_empty_tp_cwes(tmp_path: Path) -> None:
    bad_meta = _make_meta("py_bad_tp")
    bad_meta.pop("sink_hint")
    _write_case(tmp_path, "py_bad_tp", _tp_files(), bad_meta)
    with pytest.raises(ValueError, match="missing required field"):
        discover_golden_v2_cases(tmp_path)

    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "version": "v34.0-golden-v2",
                "cases": [_make_meta("py_empty_cwe", expected_cwes=[])],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="non-empty expected_cwes"):
        discover_golden_v2_cases(tmp_path)


def test_discover_fallback_rejects_dir_case_id_mismatch_and_traversal(tmp_path: Path) -> None:
    _write_case(tmp_path, "dir_a", _nc_files(), _make_meta("../escape"))
    with pytest.raises(ValueError, match="path traversal|absolute|Invalid case_id"):
        discover_golden_v2_cases(tmp_path)

    _write_case(tmp_path, "dir_a", _nc_files(), _make_meta("other_id"))
    with pytest.raises(ValueError, match="does not match directory"):
        discover_golden_v2_cases(tmp_path)


def test_evaluate_synthetic_tp_and_nc_and_prefix_filter(tmp_path: Path) -> None:
    tp_meta = _make_meta("py_sqli_tp")
    tp_dir = _write_case(tmp_path, "py_sqli_tp", _tp_files(), tp_meta)
    tp_res = evaluate_golden_v2_case(tp_dir, tp_meta)

    assert tp_res["outcome"] == "true_positive"
    assert tp_res["matched"] is True
    assert tp_res["call_chain_reachable"] is True
    assert tp_res["supergraph"]["edges"] > 0 or tp_res["route_matrix"]["route_count"] > 0
    assert tp_res["errors"] == []
    _assert_no_host_paths(tp_res)

    miss_prefix_meta = _make_meta("py_sqli_tp", expected_rule_prefixes=["no-such-prefix-"])
    miss_res = evaluate_golden_v2_case(tp_dir, miss_prefix_meta)
    assert miss_res["outcome"] == "false_negative"
    assert miss_res["matched"] is False
    assert miss_res["finding_count"] >= 1

    nc_meta = _make_meta(
        "py_safe_nc",
        kind="negative_control",
        expected_cwes=[],
        requires_call_chain=False,
        min_chain_hops=0,
    )
    nc_dir = _write_case(tmp_path, "py_safe_nc", _nc_files(), nc_meta)
    nc_res = evaluate_golden_v2_case(nc_dir, nc_meta)
    assert nc_res["outcome"] == "true_negative"
    assert nc_res["negative_control_fp"] is False
    assert nc_res["finding_count"] == 0
    assert nc_res["call_chain_reachable"] is True
    assert nc_res["errors"] == []
    _assert_no_host_paths(nc_res)


def test_evaluate_redacts_host_paths_in_findings_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_meta = _make_meta(
        "py_redact_tp",
        description="See /Users/alice/secret/app.py and /var/folders/ab/cd/T/tmp123",
    )
    case_dir = _write_case(tmp_path, "py_redact_tp", _tp_files(), case_meta)

    def _leaky_scanner(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        return [
            {
                "rule_id": "test-rule-sqli",
                "cwe_id": "CWE-89",
                "severity": "high",
                "category": "sqli",
                "file_path": "/Users/alice/project/app/repo.py",
                "line": 5,
                "snippet": "open('file:///Users/bob/s.txt') # /home/bob/secrets.txt /var/folders/xx/yy/T/z",
            }
        ]

    def _leaky_routes(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"boom at {case_dir}/app/main.py and /Users/charlie/x.py")

    monkeypatch.setattr(golden_v2_runner, "scan_code_with_offline_db", _leaky_scanner)
    monkeypatch.setattr(golden_v2_runner, "extract_route_matrix", _leaky_routes)

    res = evaluate_golden_v2_case(case_dir, case_meta)
    assert res["outcome"] == "true_positive"
    assert res["findings"][0]["file_path"] == "<redacted-path>"
    assert len(res["errors"]) == 1
    assert "<case_root>" in res["errors"][0] or "<redacted-path>" in res["errors"][0]
    assert str(case_dir) not in json.dumps(res)
    _assert_no_host_paths(res)


def test_run_golden_v2_benchmark_metrics_math(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = [
        _make_meta("py_tp_hit", language="python"),
        _make_meta("py_tp_miss", language="python"),
        _make_meta(
            "py_nc_fp",
            kind="negative_control",
            language="python",
            expected_cwes=[],
            requires_call_chain=False,
            min_chain_hops=0,
        ),
        _make_meta("go_tp_hit", language="go", framework="gin"),
        _make_meta(
            "go_nc_tn",
            kind="negative_control",
            language="go",
            framework="gin",
            expected_cwes=[],
            requires_call_chain=False,
            min_chain_hops=0,
        ),
    ]
    for meta in cases:
        _write_case(tmp_path, str(meta["case_id"]), {"app/main.py": "x = 1\n"}, meta)

    outcomes: dict[str, tuple[bool, int, bool]] = {
        "py_tp_hit": (True, 1, True),
        "py_tp_miss": (False, 0, False),
        "py_nc_fp": (False, 2, True),
        "go_tp_hit": (True, 1, True),
        "go_nc_tn": (False, 0, True),
    }

    def _fake_eval(
        case_dir: Path, case_meta: dict[str, Any], *, store: Any = None
    ) -> dict[str, Any]:
        cid = str(case_meta["case_id"])
        matched, finding_count, reachable = outcomes[cid]
        return {
            "case_id": cid,
            "kind": case_meta["kind"],
            "language": case_meta["language"],
            "requires_call_chain": case_meta["requires_call_chain"],
            "matched": matched,
            "finding_count": finding_count,
            "call_chain_reachable": reachable,
            "errors": [],
        }

    monkeypatch.setattr(golden_v2_runner, "evaluate_golden_v2_case", _fake_eval)

    report = run_golden_v2_benchmark(tmp_path)
    assert report["version"] == "v34.0-golden-v2"
    m = report["metrics"]
    assert m["total_cases"] == 5
    assert m["true_positive_cases"] == 3
    assert m["negative_control_cases"] == 2
    assert m["true_positives"] == 2
    assert m["false_negatives"] == 1
    assert m["false_positives"] == 1
    assert m["negative_control_fp"] == 1
    assert m["precision"] == round(2 / 3, 4)
    assert m["recall"] == round(2 / 3, 4)
    assert m["f1"] == round(4 / 6, 4)
    assert m["call_chain_reachability"] == round(2 / 3, 4)
    assert m["wall_ms"] >= 0.0

    by_lang = m["by_language"]
    assert set(by_lang) == {"go", "python"}
    assert by_lang["python"]["true_positives"] == 1
    assert by_lang["python"]["false_negatives"] == 1
    assert by_lang["python"]["false_positives"] == 1
    assert by_lang["python"]["precision"] == 0.5
    assert by_lang["python"]["recall"] == 0.5
    assert by_lang["python"]["f1"] == 0.5
    assert by_lang["python"]["call_chain_reachability"] == 0.5

    assert by_lang["go"]["true_positives"] == 1
    assert by_lang["go"]["false_negatives"] == 0
    assert by_lang["go"]["false_positives"] == 0
    assert by_lang["go"]["precision"] == 1.0
    assert by_lang["go"]["recall"] == 1.0
    assert by_lang["go"]["f1"] == 1.0
    assert by_lang["go"]["call_chain_reachability"] == 1.0
    _assert_no_host_paths(report)
