"""Tests for Wave 14D CVE benchmark corpus, scorecard metrics, and Benchmark Lab suite APIs."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.session import get_db
from app.services.audit_engine import benchmark_lab

_CORPUS_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "v14_cve_corpus"
_EXPECTED_STACKS = {
    "java_spring_shiro",
    "python_fastapi_sqla",
    "go_gin_gorm",
    "node_express_vue",
}


def _auth_headers(user_id: str) -> dict[str, str]:
    token = create_access_token(user_id, token_version=0)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def v14_api_client(rbac_sessions, mock_settings, tmp_path, monkeypatch):
    store_path = tmp_path / "benchmark_lab_runs.json"
    monkeypatch.setenv("SHADOWLENS_BENCHMARK_LAB_STORE", str(store_path))
    monkeypatch.setattr(deps, "settings", mock_settings)

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_get_db():
        async with rbac_sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client, store_path


def test_v14_ground_truth_manifest_references_existing_files():
    gt_path = _CORPUS_DIR / "ground_truth.json"
    assert gt_path.is_file()
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    assert set(gt["stacks"]) == _EXPECTED_STACKS
    assert len(gt["true_positives"]) == 20
    assert len(gt["negative_controls"]) == 14
    assert len(gt["truth_probes"]) == 5

    for entry in (*gt["true_positives"], *gt["negative_controls"]):
        stack_root = _CORPUS_DIR / entry["stack"]
        assert stack_root.is_dir()
        assert (stack_root / entry["file_path"]).is_file(), entry


def test_run_v14_cve_corpus_benchmark_scorecard_and_persistence(tmp_path):
    store_path = tmp_path / "benchmark_lab_runs.json"
    result = benchmark_lab.run_v14_cve_corpus_benchmark(store_path=store_path)

    assert result["suite"] == "v14_cve_corpus"
    assert result["status"] == "passed"
    assert result["summary"]["all_passed"] is True
    assert result["duration_ms"] < 5000

    assert result["total_true_positives"] == 20
    assert result["total_negative_controls"] == 14
    assert result["total_truth_probes"] == 5
    assert result["tp"] == 20
    assert result["fn"] == 0
    assert result["tn"] == 14
    assert result["fp"] == 0
    assert result["missed_tps"] == []
    assert result["false_positives"] == []
    assert len(result["matched_tps"]) == 20

    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["f1"] == 1.0
    assert result["high_crit_recall"] == 1.0
    assert result["negative_control_fp_rate"] == 0.0
    assert result["truth_conflict_catch_rate"] == 1.0
    assert result["second_order_recall"] == 1.0
    assert result["business_logic_recall"] == 1.0
    assert result["gadget_recall"] == 1.0
    assert result["fullstack_gap_recall"] == 1.0

    assert set(result["per_stack"]) == _EXPECTED_STACKS
    for stack_metrics in result["per_stack"].values():
        assert stack_metrics["fn"] == 0
        assert stack_metrics["fp"] == 0
        assert stack_metrics["precision"] == 1.0
        assert stack_metrics["recall"] == 1.0
        assert stack_metrics["f1"] == 1.0

    # Persisted cleanly with suite="v14_cve_corpus" and zero secret / host-path leakage
    assert store_path.is_file()
    raw_disk = store_path.read_text(encoding="utf-8")
    for text in (json.dumps(result), raw_disk):
        assert "/Users/" not in text
        assert "/home/" not in text
        assert "/var/folders/" not in text
        assert "demo_pass_2026" not in text
        assert "DEMO_SYNTH_CIPHER_2026" not in text

    v14_runs = benchmark_lab.list_offline_benchmark_runs(
        store_path=store_path, suite="v14_cve_corpus"
    )
    offline_runs = benchmark_lab.list_offline_benchmark_runs(store_path=store_path, suite="offline")
    assert len(v14_runs["runs"]) == 1
    assert v14_runs["runs"][0]["run_id"] == result["run_id"]
    assert offline_runs["runs"] == []


async def test_observability_lab_v14_suite_endpoints_and_filters(v14_api_client):
    client, store_path = v14_api_client

    # Unauthenticated remains rejected
    assert (
        await client.post("/api/v1/benchmark-lab/run-offline?suite=v14_cve_corpus")
    ).status_code == 401

    # Non-admin rejected with 403
    assert (
        await client.post(
            "/api/v1/benchmark-lab/run-offline?suite=v14_cve_corpus",
            headers=_auth_headers("member"),
        )
    ).status_code == 403

    # Trigger v14_cve_corpus suite as admin
    r_v14 = await client.post(
        "/api/v1/benchmark-lab/run-offline?suite=v14_cve_corpus",
        headers=_auth_headers("system_admin"),
    )
    assert r_v14.status_code == 200
    v14_body = r_v14.json()
    assert v14_body["suite"] == "v14_cve_corpus"
    assert v14_body["status"] == "passed"
    assert v14_body["v14_corpus"]["precision"] == 1.0
    assert v14_body["v14_corpus"]["recall"] == 1.0
    assert v14_body["v14_corpus"]["negative_control_fp_rate"] == 0.0
    assert v14_body["v14_corpus"]["truth_conflict_catch_rate"] == 1.0

    # Trigger default offline suite -> backward compatible shape, suite="offline"
    r_off = await client.post(
        "/api/v1/benchmark-lab/run-offline",
        headers=_auth_headers("system_admin"),
    )
    assert r_off.status_code == 200
    off_body = r_off.json()
    assert off_body["suite"] == "offline"
    assert off_body["status"] == "passed"
    assert off_body["call_chain"]["total_cases"] == 25
    assert off_body["v14_corpus"] is None

    # Suite filtering on GET /runs
    r_all = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_all.status_code == 200
    assert len(r_all.json()["runs"]) == 2

    r_only_v14 = await client.get(
        "/api/v1/benchmark-lab/runs?suite=v14_cve_corpus",
        headers=_auth_headers("member"),
    )
    assert r_only_v14.status_code == 200
    assert [r["run_id"] for r in r_only_v14.json()["runs"]] == [v14_body["run_id"]]

    r_only_off = await client.get(
        "/api/v1/benchmark-lab/runs?suite=offline",
        headers=_auth_headers("member"),
    )
    assert r_only_off.status_code == 200
    assert [r["run_id"] for r in r_only_off.json()["runs"]] == [off_body["run_id"]]

    # Trigger combined suite="all"
    r_combined = await client.post(
        "/api/v1/benchmark-lab/run-offline?suite=all",
        headers=_auth_headers("system_admin"),
    )
    assert r_combined.status_code == 200
    combined_body = r_combined.json()
    assert combined_body["suite"] == "all"
    assert combined_body["status"] == "passed"
    assert combined_body["call_chain"]["total_cases"] == 25
    assert combined_body["v14_corpus"]["tp"] == 20
    assert store_path.is_file()
