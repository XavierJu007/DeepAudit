"""Tests for ShadowLens v26 adversarial benchmark corpus, live red-team zip, and BenchmarkLab deltas."""

from __future__ import annotations

import ast
import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.session import get_db
from app.services.audit_engine import benchmark_lab
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint
from tests.benchmarks.corpus_v26_adversarial import (
    V26_LIVE_REDTEAM_MANIFEST,
    build_v26_live_redteam_zip,
    run_v26_adversarial_benchmark,
)


def _auth_headers(user_id: str) -> dict[str, str]:
    token = create_access_token(user_id, token_version=0)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def v26_api_client(rbac_sessions, mock_settings, tmp_path, monkeypatch):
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


def test_v26_adversarial_benchmark_all_domains_and_analyzers():
    result = run_v26_adversarial_benchmark()

    assert result["failed_cases"] == [], result["failed_cases"]
    assert result["passed"] is True

    overall = result["overall"]
    assert overall["recall"] == 1.0
    assert overall["precision"] == 1.0
    assert overall["f1"] == 1.0
    assert overall["fp_decoy_rejection_rate"] == 1.0
    assert overall["fp"] == 0
    assert overall["fn"] == 0
    assert overall["decoy_count"] >= 18
    assert overall["decoy_rejected"] == overall["decoy_count"]
    assert overall["duration_ms"] < 2000

    per_domain = result["per_domain"]
    assert set(per_domain) == {"security", "quality", "performance"}
    assert sum(b["tp"] for b in per_domain.values()) == overall["tp"]
    assert sum(b["fp"] for b in per_domain.values()) == overall["fp"]
    assert sum(b["fn"] for b in per_domain.values()) == overall["fn"]
    assert sum(b["tn"] for b in per_domain.values()) == overall["tn"]
    assert sum(b["decoy_count"] for b in per_domain.values()) == overall["decoy_count"]
    for bucket in per_domain.values():
        assert bucket["recall"] == 1.0
        assert bucket["precision"] == 1.0
        assert bucket["f1"] == 1.0
        assert bucket["fp_decoy_rejection_rate"] == 1.0

    assert set(result["per_language"]) == {"go", "iac", "java", "python", "typescript"}
    assert set(result["per_analyzer"]) == {
        "iac_policy",
        "performance_analyzer",
        "protocol_modeling",
        "quality_analyzer",
        "reachable_sca",
        "semantic_rules",
        "taint_flow_multilang",
    }

    raw = json.dumps(result)
    assert "/Users/" not in raw
    assert "/home/" not in raw
    assert "/var/folders/" not in raw


def test_build_v26_live_redteam_zip_deterministic_and_manifest_valid(tmp_path: Path):
    zip_a = build_v26_live_redteam_zip(tmp_path / "a.zip")
    zip_b = build_v26_live_redteam_zip(tmp_path / "b.zip")
    assert zip_a.is_file()
    assert hashlib.sha256(zip_a.read_bytes()).digest() == hashlib.sha256(
        zip_b.read_bytes()
    ).digest()

    assert len(V26_LIVE_REDTEAM_MANIFEST["files"]) == 8
    assert len(V26_LIVE_REDTEAM_MANIFEST["true_positives"]) == 3
    assert len(V26_LIVE_REDTEAM_MANIFEST["fp_decoys"]) == 2

    extract_dir = tmp_path / "app"
    with zipfile.ZipFile(zip_a, "r") as zf:
        names = sorted(zf.namelist())
        assert names == V26_LIVE_REDTEAM_MANIFEST["files"]
        zf.extractall(extract_dir)

    for tp in V26_LIVE_REDTEAM_MANIFEST["true_positives"]:
        assert (extract_dir / tp["entry_file"]).is_file()
        assert (extract_dir / tp["sink_file"]).is_file()
        assert tp["entry_symbol"] in (extract_dir / tp["entry_file"]).read_text(encoding="utf-8")
        assert tp["sink_symbol"] in (extract_dir / tp["sink_file"]).read_text(encoding="utf-8")
        for hop in tp["hops"]:
            hop_file, hop_sym = hop.split(":", 1)
            assert hop_sym in (extract_dir / hop_file).read_text(encoding="utf-8")

    for decoy in V26_LIVE_REDTEAM_MANIFEST["fp_decoys"]:
        text = (extract_dir / decoy["file"]).read_text(encoding="utf-8")
        assert decoy["symbol"] in text

    # Sanity-check core sinks and safe parameterized decoy via real intra-procedural taint analyzer
    def _extract_fn(source: str, name: str) -> str:
        tree = ast.parse(source)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return ast.get_source_segment(source, node) or ""
        raise AssertionError(f"Function {name} not found")

    repo_src = (extract_dir / "backend/repositories/user_repo.py").read_text(encoding="utf-8")
    sqli_res = analyze_function_taint("python", _extract_fn(repo_src, "find_users_by_term"), ["term"])
    assert sqli_res.tainted_params_to_sink.get("term")
    safe_sql_res = analyze_function_taint(
        "python", _extract_fn(repo_src, "find_user_by_id_safe"), ["user_id"]
    )
    assert not safe_sql_res.tainted_params_to_sink

    guard_src = (extract_dir / "backend/utils/redirect_guard.py").read_text(encoding="utf-8")
    assert not analyze_function_taint(
        "python", _extract_fn(guard_src, "validate_redirect_target"), ["next_url"]
    ).tainted_params_to_sink
    assert not analyze_function_taint(
        "python", _extract_fn(guard_src, "resolve_safe_export"), ["filename"]
    ).tainted_params_to_sink


async def test_benchmark_lab_v26_backward_compat_and_delta_vs_prior(v26_api_client):
    client, store_path = v26_api_client

    # Seed a legacy run without v26_adversarial -> must deserialize cleanly
    legacy_run: dict[str, Any] = {
        "run_id": "legacy-v10-only",
        "created_at": "2026-01-01T00:00:00+00:00",
        "suite": "offline",
        "status": "passed",
        "duration_ms": 120,
        "call_chain": {"total_cases": 25, "recall": 1.0, "precision": 1.0, "guard_precision": 1.0},
        "smoke_checks": [],
        "summary": {
            "passed_checks": 25,
            "total_checks": 25,
            "smoke_passed": 0,
            "smoke_total": 0,
            "all_passed": True,
        },
    }
    store_path.write_text(json.dumps({"runs": [legacy_run]}), encoding="utf-8")

    r_legacy = await client.get("/api/v1/benchmark-lab/runs", headers=_auth_headers("member"))
    assert r_legacy.status_code == 200
    assert r_legacy.json()["runs"][0]["run_id"] == "legacy-v10-only"
    assert r_legacy.json()["runs"][0]["v26_adversarial"] is None

    # Non-admin cannot trigger offline benchmark
    assert (
        await client.post("/api/v1/benchmark-lab/run-offline", headers=_auth_headers("member"))
    ).status_code == 403

    # First offline run with v26: delta_vs_prior must be None because legacy run has no v26
    r_first = await client.post(
        "/api/v1/benchmark-lab/run-offline", headers=_auth_headers("system_admin")
    )
    assert r_first.status_code == 200
    first_body = r_first.json()
    assert first_body["status"] == "passed"
    assert first_body["v26_adversarial"]["passed"] is True
    assert first_body["v26_adversarial"]["delta_vs_prior"] is None
    assert first_body["v14_corpus"] is None

    # Replace stored prior run with lower v26 metrics AND insert a v14-only run in front
    # to verify delta_vs_prior skips non-v26 runs and matches the immediately preceding v26 run.
    synthetic_prior = {
        "run_id": "prior-v26-baseline",
        "created_at": "2026-01-02T00:00:00+00:00",
        "suite": "offline",
        "status": "failed",
        "duration_ms": 150,
        "call_chain": {"total_cases": 25, "recall": 1.0, "precision": 1.0, "guard_precision": 1.0},
        "smoke_checks": [],
        "v26_adversarial": {
            "per_domain": {},
            "per_language": {},
            "per_analyzer": {},
            "overall": {
                "tp": 40,
                "fp": 2,
                "fn": 10,
                "tn": 18,
                "total_tps": 50,
                "decoy_count": 20,
                "decoy_rejected": 18,
                "recall": 0.8,
                "precision": 0.9524,
                "f1": 0.8696,
                "fp_decoy_rejection_rate": 0.9,
                "duration_ms": 40,
            },
            "failed_cases": [],
            "passed": False,
            "delta_vs_prior": None,
        },
        "summary": {
            "passed_checks": 58,
            "total_checks": 70,
            "smoke_passed": 0,
            "smoke_total": 0,
            "all_passed": False,
        },
    }
    v14_intervening = {
        "run_id": "intervening-v14-only",
        "created_at": "2026-01-03T00:00:00+00:00",
        "suite": "v14_cve_corpus",
        "status": "passed",
        "duration_ms": 80,
        "call_chain": {},
        "smoke_checks": [],
        "summary": {
            "passed_checks": 39,
            "total_checks": 39,
            "smoke_passed": 5,
            "smoke_total": 5,
            "all_passed": True,
        },
    }
    store_path.write_text(
        json.dumps({"runs": [v14_intervening, synthetic_prior, legacy_run]}),
        encoding="utf-8",
    )

    r_second = await client.post(
        "/api/v1/benchmark-lab/run-offline", headers=_auth_headers("system_admin")
    )
    assert r_second.status_code == 200
    second_body = r_second.json()
    delta = second_body["v26_adversarial"]["delta_vs_prior"]
    assert delta == {
        "recall_delta": 0.2,
        "precision_delta": 0.0476,
        "f1_delta": 0.1304,
        "fp_rejection_delta": 0.1,
        "prior_run_id": "prior-v26-baseline",
    }

    # Verify combined suite="all" also computes v26_adversarial and delta_vs_prior
    r_all = await client.post(
        "/api/v1/benchmark-lab/run-offline?suite=all", headers=_auth_headers("system_admin")
    )
    assert r_all.status_code == 200
    all_body = r_all.json()
    assert all_body["suite"] == "all"
    assert all_body["status"] == "passed"
    assert all_body["v14_corpus"]["tp"] == 20
    assert all_body["v26_adversarial"]["passed"] is True
    assert all_body["v26_adversarial"]["delta_vs_prior"] == {
        "recall_delta": 0.0,
        "precision_delta": 0.0,
        "f1_delta": 0.0,
        "fp_rejection_delta": 0.0,
        "prior_run_id": second_body["run_id"],
    }

    # Zero host-path / secret leakage
    raw_disk = store_path.read_text(encoding="utf-8")
    for text in (json.dumps(all_body), raw_disk):
        assert "/Users/" not in text
        assert "/home/" not in text
        assert "/var/folders/" not in text
        assert str(store_path.parent) not in text
        assert "SECRET_KEY" not in text

    # Also verify run_offline_benchmark_suite helper directly against existing history
    direct = await benchmark_lab.run_offline_benchmark_suite(store_path=store_path)
    assert direct["v26_adversarial"]["delta_vs_prior"]["prior_run_id"] == all_body["run_id"]
