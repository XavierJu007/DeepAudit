"""Tests for v30.0 Phase-0 snapshot/DAG scheduler, tiered hunter routing, and prompt cache guards."""

from __future__ import annotations

import asyncio
import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.blackboard import AuditSlice
from app.services.audit_engine.phase0_scheduler import Phase0BatchResult, run_phase0_dag
from app.services.audit_engine.repo_snapshot import (
    IncrementalSnapshotCache,
    build_repo_snapshot,
)
from app.services.llm.prompt_cache import (
    assert_prefix_stable,
    find_volatile_prefix_tokens,
    strip_volatile_prefix_tokens,
)
from app.services.llm.tiered_routing import KVCacheSavingsTracker, select_hunter_tier


def _write(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. RepoTextSnapshot & build_repo_snapshot
# ---------------------------------------------------------------------------


def test_build_repo_snapshot_guards_and_deterministic_tree_hash(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    outside = tmp_path / "outside"
    _write(
        repo,
        {
            "app/main.py": "def handler():\n    return 'ok'\n",
            "app/sub/util.ts": "export const x = 1;\n",
            ".git/config": "[core]\n",
            "node_modules/pkg/index.js": "module.exports = {};\n",
            "__pycache__/main.cpython-312.pyc": "fake",
            ".venv/lib/site.py": "x = 1\n",
            "venv/lib/site.py": "x = 1\n",
            "dist/bundle.js": "console.log(1);\n",
            "build/out.js": "console.log(2);\n",
            "target/classes/App.class": "bytecode",
            "assets/logo.bin": b"\x89PNG\x00\x00\x00\rIHDR",
        },
    )
    _write(outside, {"secret.py": "TOKEN = 'secret'\n", "nested/leak.py": "LEAK = 1\n"})
    os.symlink(outside / "secret.py", repo / "escape.py")
    os.symlink(outside / "nested", repo / "linked_dir")

    snap1 = build_repo_snapshot(repo)
    snap2 = build_repo_snapshot(repo)

    assert snap1.root_name == "sample_repo"
    assert str(repo) not in snap1.root_name
    assert "/" not in snap1.root_name
    assert sorted(snap1.file_texts) == ["app/main.py", "app/sub/util.ts"]
    assert snap1.file_count == 2
    assert snap1.skipped_files >= 2  # binary NUL file + symlink file
    assert snap1.tree_hash == snap2.tree_hash
    assert snap1.file_hashes == snap2.file_hashes
    assert snap1.total_bytes == sum(len(v.encode("utf-8")) for v in snap1.file_texts.values())

    # A 1-byte edit must deterministically change both the file hash and aggregate tree_hash.
    (repo / "app/main.py").write_text("def handler():\n    return 'no'\n", encoding="utf-8")
    snap3 = build_repo_snapshot(repo)
    assert snap3.file_hashes["app/main.py"] != snap1.file_hashes["app/main.py"]
    assert snap3.file_hashes["app/sub/util.ts"] == snap1.file_hashes["app/sub/util.ts"]
    assert snap3.tree_hash != snap1.tree_hash

    # scope_files narrows deterministically.
    scoped = build_repo_snapshot(repo, scope_files=["./app/sub/util.ts", "node_modules/pkg/index.js"])
    assert list(scoped.file_texts) == ["app/sub/util.ts"]
    assert scoped.file_count == 1

    # max_file_bytes guard skips oversized files cleanly.
    _write(repo, {"app/big.py": "a" * 1024})
    capped = build_repo_snapshot(repo, max_file_bytes=256)
    assert "app/big.py" not in capped.file_texts
    assert capped.skipped_files >= 1


# ---------------------------------------------------------------------------
# 2. IncrementalSnapshotCache
# ---------------------------------------------------------------------------


def test_incremental_snapshot_cache_hit_miss_ttl_lru_clear(tmp_path: Path) -> None:
    db_path = tmp_path / "cache" / "phase0.sqlite3"
    cache = IncrementalSnapshotCache(db_path=db_path, max_entries=2, ttl_seconds=60.0)

    assert cache.get("h1", "route_matrix") is None
    assert cache.put("h1", "route_matrix", {"routes": ["/a"]}) is True
    assert cache.get("h1", "route_matrix") == {"routes": ["/a"]}

    assert cache.put("h2", "route_matrix", {"routes": ["/b"]}) is True
    # Refresh h1 recency so h2 becomes least recently used and gets evicted on h3 insert.
    assert cache.get("h1", "route_matrix") == {"routes": ["/a"]}
    assert cache.put("h3", "route_matrix", {"routes": ["/c"]}) is True

    assert cache.get("h2", "route_matrix") is None
    assert cache.get("h1", "route_matrix") == {"routes": ["/a"]}
    assert cache.get("h3", "route_matrix") == {"routes": ["/c"]}
    assert cache.stats()["entries"] == 2
    assert cache.stats()["hits"] >= 3
    assert cache.stats()["misses"] >= 2

    cache.clear()
    assert cache.stats()["entries"] == 0
    assert cache.get("h1", "route_matrix") is None

    # TTL expiration test.
    short_cache = IncrementalSnapshotCache(
        db_path=tmp_path / "cache" / "ttl.sqlite3", max_entries=10, ttl_seconds=0.05
    )
    assert short_cache.put("h-ttl", "code_stats", {"files": 1}) is True
    assert short_cache.get("h-ttl", "code_stats") == {"files": 1}
    time.sleep(0.08)
    assert short_cache.get("h-ttl", "code_stats") is None


def test_incremental_snapshot_cache_degrades_cleanly_on_unwritable_path(tmp_path: Path) -> None:
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("file", encoding="utf-8")
    cache = IncrementalSnapshotCache(db_path=blocker / "cache.sqlite3")
    assert cache.put("h1", "route_matrix", {"routes": []}) is False
    assert cache.get("h1", "route_matrix") is None
    st = cache.stats()
    assert st["degraded"] is True
    assert st["errors"] >= 1
    cache.clear()


# ---------------------------------------------------------------------------
# 3. run_phase0_dag concurrency, single route scan, cache, and error isolation
# ---------------------------------------------------------------------------


def test_run_phase0_dag_runs_tiers_concurrently_and_extracts_routes_once(tmp_path: Path) -> None:
    _write(tmp_path, {"api/app.py": "def get_item():\n    return 1\n"})
    lock = threading.Lock()
    route_calls = 0
    bl_calls = 0
    sleep_s = 0.12

    def _sleep_and(value: Any) -> Any:
        time.sleep(sleep_s)
        return value

    def _route_matrix(root: Path) -> dict[str, Any]:
        nonlocal route_calls
        with lock:
            route_calls += 1
        return _sleep_and({"routes": [{"file_path": "api/app.py", "path": "/item", "method": "GET"}]})

    def _bl_stub(root: Path, routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        nonlocal bl_calls
        with lock:
            bl_calls += 1
        return _sleep_and([{"kind": "stub", "file_path": "api/app.py"}])

    def _so_stub(root: Path, *, route_matrix: Any = None, call_supergraph: Any = None) -> dict[str, Any]:
        assert route_matrix["routes"][0]["path"] == "/item"
        return _sleep_and({"second_order_chains": []})

    def _gadget_stub(root: Path, *, call_supergraph: Any = None, sast_signals: Any = ()) -> dict[str, Any]:
        return _sleep_and({"gadgets": []})

    def _fs_stub(root: Path, *, route_matrix: Any = None) -> dict[str, Any]:
        assert route_matrix["routes"][0]["path"] == "/item"
        return _sleep_and({"frontend_only_authz_gaps": []})

    analyzers = {
        "snapshot": lambda root, scope_files=None: _sleep_and(build_repo_snapshot(root, scope_files=scope_files)),
        "route_matrix": _route_matrix,
        "code_stats": lambda root: _sleep_and({"files": 1}),
        "framework_truth": lambda root: _sleep_and({"frameworks": ["fastapi"]}),
        "second_order_report": _so_stub,
        "business_logic_anomalies": _bl_stub,
        "gadget_report": _gadget_stub,
        "fullstack_report": _fs_stub,
    }

    res = asyncio.run(run_phase0_dag(tmp_path, analyzers=analyzers))
    assert isinstance(res, Phase0BatchResult)
    assert route_calls == 1
    assert bl_calls == 1
    assert res.errors == {}
    assert res.snapshot_file_count == 1
    sum_sleep_ms = 8 * sleep_s * 1000.0
    assert res.wall_ms < sum_sleep_ms * 0.75
    assert set(res.phase_timings_ms) == set(analyzers)

    # recon_model containing business_logic_anomalies must be reused without invoking analyzer.
    bl_calls = 0
    reused = asyncio.run(
        run_phase0_dag(
            tmp_path,
            recon_model={"business_logic_anomalies": [{"kind": "precomputed"}]},
            analyzers=analyzers,
        )
    )
    assert bl_calls == 0
    assert reused.business_logic_anomalies == [{"kind": "precomputed"}]
    assert route_calls == 2  # exactly once per DAG invocation


def test_run_phase0_dag_isolates_single_analyzer_error(tmp_path: Path) -> None:
    _write(tmp_path, {"api/app.py": "def index():\n    return 'hi'\n"})

    def _boom(root: Path, *, call_supergraph: Any = None, sast_signals: Any = ()) -> dict[str, Any]:
        raise RuntimeError(f"boom inside {root}")

    res = asyncio.run(
        run_phase0_dag(
            tmp_path,
            analyzers={
                "gadget_report": _boom,
                "route_matrix": lambda root: {"routes": []},
                "code_stats": lambda root: {"files": 1},
                "framework_truth": lambda root: None,
                "second_order_report": lambda root, route_matrix=None, call_supergraph=None: {"ok": True},
                "business_logic_anomalies": lambda root, routes: [],
                "fullstack_report": lambda root, route_matrix=None: {"ok": True},
            },
        )
    )
    assert "gadget_report" in res.errors
    assert str(tmp_path) not in res.errors["gadget_report"]
    assert "<repo>" in res.errors["gadget_report"]
    assert res.code_stats == {"files": 1}
    assert res.fullstack_report == {"ok": True}
    assert res.second_order_report == {"ok": True}
    assert set(res.errors) == {"gadget_report"}


def test_run_phase0_dag_populates_and_hits_snapshot_cache(tmp_path: Path) -> None:
    repo = tmp_path / "cached_repo"
    _write(
        repo,
        {
            "app/routes.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    return {'ok': True}\n"
            ),
            "web/app.ts": "export async function ping() { return fetch('/health'); }\n",
        },
    )
    cache = IncrementalSnapshotCache(db_path=tmp_path / "phase0_cache.sqlite3")

    first = asyncio.run(run_phase0_dag(repo, snapshot_cache=cache))
    assert first.errors == {}
    assert first.cache_hits == []
    assert first.snapshot_file_count == 2

    second = asyncio.run(run_phase0_dag(repo, snapshot_cache=cache))
    assert second.errors == {}
    assert set(second.cache_hits) == {
        "route_matrix",
        "code_stats",
        "second_order_report",
        "business_logic_anomalies",
        "gadget_report",
        "fullstack_report",
    }
    assert second.route_matrix == first.route_matrix
    assert second.code_stats == first.code_stats
    # framework_truth stays freshly computed (never cached without _salt).
    assert "framework_truth" not in second.cache_hits
    assert second.framework_truth is not None
    # Reconstructed SecondOrderReport keeps its public API methods.
    assert second.second_order_report.to_dict() == first.second_order_report.to_dict()
    assert second.second_order_report.to_slice_seeds() == first.second_order_report.to_slice_seeds()

    # 1-byte source change invalidates cache cleanly.
    (repo / "app/routes.py").write_text(
        (repo / "app/routes.py").read_text(encoding="utf-8") + "\n", encoding="utf-8"
    )
    third = asyncio.run(run_phase0_dag(repo, snapshot_cache=cache))
    assert third.cache_hits == []


# ---------------------------------------------------------------------------
# 4. Tiered hunter routing & KVCacheSavingsTracker
# ---------------------------------------------------------------------------


def test_select_hunter_tier_routes_low_risk_and_escalates_high_risk() -> None:
    deep_gw = object()
    fast_gw = object()

    low_slice = AuditSlice(
        slice_id="s-low",
        slice_type="entrypoint_module",
        title="Formatting helpers",
        priority="P2",
        target_files=["utils/fmt.py"],
        signal_ids=[],
    )
    assert select_hunter_tier(low_slice, default_gateway=deep_gw, fast_gateway=fast_gw) == (
        "fast",
        fast_gw,
    )
    # Without fast_gateway, always deep.
    assert select_hunter_tier(low_slice, default_gateway=deep_gw, fast_gateway=None) == (
        "deep",
        deep_gw,
    )
    # Explicit low/medium signals on a P2 slice remain eligible for fast.
    assert select_hunter_tier(
        {"priority": "P2", "slice_type": "sast_cluster", "signals": [{"severity": "low"}]},
        default_gateway=deep_gw,
        fast_gateway=fast_gw,
    ) == ("fast", fast_gw)

    escalations: list[Any] = [
        {"priority": "P0", "slice_type": "entrypoint_module"},
        {"priority": "P1", "slice_type": "entrypoint_module"},
        {"priority": "P2", "slice_type": "entrypoint_module", "signals": [{"severity": "high"}]},
        {"priority": "P2", "slice_type": "entrypoint_module", "signals": [{"severity": "critical"}]},
        {"priority": "P2", "slice_type": "entrypoint_module", "signal_ids": ["sig-unknown"]},
        {"priority": "P2", "slice_type": "entrypoint_module", "authz_anomalies": [{"id": "a1"}]},
        {"priority": "P2", "slice_type": "call_chain"},
        {"priority": "P2", "slice_type": "second_order"},
        {"priority": "P2", "slice_type": "business_logic"},
        {"priority": "P2", "slice_type": "fullstack"},
        {"priority": "P2", "slice_type": "entrypoint_module", "business_logic_seeds": ["bl-1"]},
        {"priority": "P2", "slice_type": "entrypoint_module", "second_order_seeds": ["so-1"]},
        {"priority": "P2", "slice_type": "entrypoint_module", "fullstack_seeds": ["fs-1"]},
        {"priority": "P2", "slice_type": "entrypoint_module", "call_chain_seeds": ["cc-1"]},
        {"priority": "P2", "slice_type": "entrypoint_module", "disputed": True},
        {"priority": "P2", "slice_type": "entrypoint_module", "escalated": True},
        {"priority": "P2", "slice_type": "entrypoint_module", "status": "disputed"},
    ]
    for case in escalations:
        assert select_hunter_tier(case, default_gateway=deep_gw, fast_gateway=fast_gw) == (
            "deep",
            deep_gw,
        ), f"Expected deep escalation for {case}"

    # Explicitly disabled hunter_fast in role_models escalates.
    assert select_hunter_tier(
        low_slice,
        role_models={"hunter_fast": None},
        default_gateway=deep_gw,
        fast_gateway=fast_gw,
    ) == ("deep", deep_gw)


def test_kv_cache_savings_tracker_math_and_thread_safety() -> None:
    tracker = KVCacheSavingsTracker()
    assert tracker.to_dict()["cache_hit_ratio"] == 0.0

    def _worker() -> None:
        for _ in range(50):
            tracker.record_call(prompt_tokens=100, cached_tokens=40, role="hunter", tier="fast")
            tracker.record_call(prompt_tokens=200, cached_tokens=100, role="critic", tier="deep")
            tracker.record_slice_tier("fast")
            tracker.record_slice_tier("deep")

    threads = [threading.Thread(target=_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    data = tracker.to_dict()
    assert data["prompt_tokens"] == 60_000
    assert data["cached_tokens"] == 28_000
    assert data["estimated_saved_tokens"] == 28_000
    assert data["cache_hit_ratio"] == pytest.approx(28_000 / 60_000, abs=1e-6)
    assert data["calls_count"] == 400
    assert data["tiered_fast_slices"] == 200
    assert data["tiered_deep_slices"] == 200
    assert data["by_role"]["hunter"]["fast_calls"] == 200
    assert data["by_role"]["critic"]["deep_calls"] == 200


# ---------------------------------------------------------------------------
# 5. prompt_cache volatile prefix token detection / stripping / assertion
# ---------------------------------------------------------------------------


def test_prompt_cache_volatile_prefix_detection_strip_and_assert() -> None:
    stable = "System policy: audit endpoints at slice-level. Repo version 2.4.1."
    assert find_volatile_prefix_tokens(stable) == []
    assert strip_volatile_prefix_tokens(stable) == stable
    assert_prefix_stable(stable)

    uuid_val = "550e8400-e29b-41d4-a716-446655440000"
    iso_val = "2026-12-31T10:15:20.123Z"
    epoch_val = "1735640120"
    slice_val = "slice-042"
    run_tok = "run_20261231"
    volatile_prefix = (
        f"Header id={uuid_val} at {iso_val} epoch={epoch_val} "
        f"target={slice_val} job={run_tok} "
        '{"run_id":"alpha-run"}'
    )
    found = find_volatile_prefix_tokens(volatile_prefix)
    for expected in (uuid_val, iso_val, epoch_val, slice_val, run_tok, "alpha-run"):
        assert expected in found

    cleaned = strip_volatile_prefix_tokens(volatile_prefix)
    assert find_volatile_prefix_tokens(cleaned) == []
    assert strip_volatile_prefix_tokens(cleaned) == cleaned
    assert_prefix_stable(cleaned)

    with pytest.raises(ValueError) as exc_info:
        assert_prefix_stable(volatile_prefix)
    msg = str(exc_info.value)
    assert "volatile" in msg.lower()
    assert "uuid" in msg
    assert "iso_timestamp" in msg
    assert "unix_timestamp" in msg
    assert "slice_id" in msg
    assert "run_id" in msg
    # Sanitized error message must not echo raw volatile identifiers back.
    assert uuid_val not in msg
    assert "alpha-run" not in msg
