"""Wave 11 concurrency stress suite for blackboard, caches, security memory, and suppressions.

Deterministic (``random.Random(20270102)``), ``tmp_path``-isolated, zero new dependencies,
zero network/Docker calls, exercising 50+ concurrent coroutines/threads/subprocesses across:
1. ``AuditBlackboard`` & ``ArtifactStore`` (findings, dedup fingerprints, checkpoint save/load)
2. Concurrent cache promotions into ``AuditBlackboard`` (``SliceSemanticCache`` + ``ProjectSecurityMemory``)
3. ``SliceSemanticCache`` (shared + multi-instance SQLite WAL, concurrent LRU promotions/evictions)
4. ``ProjectSecurityMemory`` (multi-instance WAL summaries, slice memory, triage feedback dedup)
5. ``suppression_store`` (``SuppressionService`` per-project ``threading.Lock`` + ``fcntl.flock``)
6. ``AnalysisCacheManager`` (per-key ``threading.Lock`` + ``fcntl.flock`` + ``_KEY_LOCKS`` cleanup)
"""

from __future__ import annotations

import asyncio
import gc
import hashlib
import json
import logging
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from app.services import suppression_store
from app.services.audit_engine.agents.stages import _add_reused_finding
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    DefensePrimitive,
    EvidenceStep,
    FunctionSummary,
    SastSignal,
)
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.sandbox import analysis_cache as analysis_cache_mod
from app.services.audit_engine.sandbox.analysis_cache import (
    AnalysisCacheManager,
    compute_source_tree_hash,
)
from app.services.audit_engine.slice_semantic_cache import (
    SliceSemanticCache,
    compute_slice_semantic_key,
)

SEED = 20270102


def _make_step(
    step: int,
    role: str,
    file_path: str,
    line: int,
    symbol: str | None,
    snippet: str,
) -> EvidenceStep:
    return EvidenceStep(
        step=step,
        role=role,  # type: ignore[arg-type]
        file_path=file_path,
        line_start=line,
        line_end=line,
        symbol=symbol,
        code_snippet=snippet,
        explanation=f"{role} at {file_path}:{line}",
    )


def _make_finding(
    finding_id: str,
    *,
    file_path: str = "app/routes.py",
    line_start: int = 20,
    line_end: int | None = None,
    symbol_name: str | None = "handle_query",
    vulnerability_type: str = "SQLi",
    cwe_id: str | None = "CWE-89",
    severity: str = "high",
    slice_id: str = "slice-0",
    chain_len: int = 2,
    verification_tier: str = "unverified",
    verification_status: str | None = None,
    poc_script: str | None = None,
    critic_verdict: str | None = None,
) -> CandidateFinding:
    steps_pool = [
        _make_step(
            1, "source", file_path, max(1, line_start - 4), symbol_name, "q = request.args['q']"
        ),
        _make_step(
            2, "propagator", file_path, max(1, line_start - 2), symbol_name, "sql = build(q)"
        ),
        _make_step(3, "sink", file_path, line_start, symbol_name, "cursor.execute(sql)"),
    ]
    chain = steps_pool[-max(1, min(chain_len, 3)) :]
    for idx, step in enumerate(chain, start=1):
        step.step = idx
    return CandidateFinding(
        finding_id=finding_id,
        slice_id=slice_id,
        signal_id=f"sig-{slice_id}",
        author_agent_id=f"hunter-{finding_id}",
        title=f"{vulnerability_type} in {file_path}",
        vulnerability_type=vulnerability_type,
        cwe_id=cwe_id,
        severity=severity,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end if line_end is not None else line_start,
        symbol_name=symbol_name,
        evidence_chain=chain,
        verification_tier=verification_tier,  # type: ignore[arg-type]
        verification_status=verification_status,
        poc_script=poc_script,
        critic_verdict=critic_verdict,  # type: ignore[arg-type]
    )


def _run_threads_with_barrier(
    count: int,
    fn: Any,
    *,
    timeout: float = 10.0,
) -> list[BaseException]:
    barrier = threading.Barrier(count)
    errors: list[BaseException] = []
    err_lock = threading.Lock()

    def _runner(idx: int) -> None:
        try:
            barrier.wait(timeout=timeout)
            fn(idx)
        except BaseException as exc:  # pragma: no cover - captured for assertion
            with err_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_runner, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=timeout)
        assert not thread.is_alive(), f"Thread {thread.name} deadlocked or exceeded timeout"
    return errors


# ---------------------------------------------------------------------------
# 1. AuditBlackboard: 64+ coroutines, dedup fingerprints, promotions, snapshots
# ---------------------------------------------------------------------------


async def test_blackboard_64_coroutines_dedup_tier_promotions_and_metadata(
    tmp_path: Path,
) -> None:
    rng = random.Random(SEED)
    board = AuditBlackboard("task-w11-bb", tmp_path)

    # Pre-seed a tier_a_live_verified finding with a short 1-step chain.
    verified_seed = _make_finding(
        "f-hot",
        file_path="db/repo.py",
        line_start=42,
        symbol_name="Repo.search",
        vulnerability_type="SQL injection",
        cwe_id="CWE-89",
        chain_len=1,
        verification_tier="tier_a_live_verified",
        verification_status="live_confirmed",
        poc_script="curl 'http://127.0.0.1:8000/?q=1'",
    )
    await board.add_finding(verified_seed)

    # Pre-seed a fuzzy-merge anchor without symbol_name.
    fuzzy_anchor = _make_finding(
        "f-fuzzy",
        file_path="api/users.py",
        line_start=18,
        line_end=21,
        symbol_name=None,
        vulnerability_type="SQL injection issue",
        cwe_id="CWE-89",
        chain_len=1,
    )
    await board.add_finding(fuzzy_anchor)

    vuln_aliases = ("SQLi", "sql_injection", "SQL injection", "second_order_sqli")
    path_variants = ("db/repo.py", "./db/repo.py", "/workspace/db/repo.py", r"db\repo.py")
    distinct_count = 24
    start_gate = asyncio.Event()

    async def worker(idx: int) -> None:
        await start_gate.wait()
        if idx < distinct_count:
            cand = _make_finding(
                f"f-distinct-{idx}",
                file_path=f"modules/mod_{idx}.py",
                line_start=10 + (idx % 5) * 15,
                symbol_name=f"handler_{idx}",
                vulnerability_type=rng.choice(["xss", "ssrf", "idor", "path_traversal"]),
                cwe_id=rng.choice(["CWE-79", "CWE-918", "CWE-639", "CWE-22"]),
                slice_id=f"slice-{idx}",
                chain_len=rng.randint(1, 3),
            )
            saved = await board.add_finding(cand)
            assert saved.finding_id == f"f-distinct-{idx}"
        elif idx < 48:
            # Compete on verified_seed's fingerprint with unverified richer 3-step chains.
            dup = _make_finding(
                f"f-dup-hot-{idx}",
                file_path=rng.choice(path_variants),
                line_start=42,
                symbol_name="Repo::search()",
                vulnerability_type=rng.choice(vuln_aliases),
                cwe_id="CWE-89",
                chain_len=3 if idx == 40 else rng.randint(1, 3),
                verification_tier="unverified",
                verification_status=None,
            )
            saved = await board.add_finding(dup)
            assert saved.finding_id == "f-hot"
            assert saved.verification_tier == "tier_a_live_verified"
            assert saved.verification_status == "live_confirmed"
        elif idx < 56:
            # Compete on fuzzy_anchor with different free-text label & overlapping line window.
            fuzzy_dup = _make_finding(
                f"f-fuzzy-dup-{idx}",
                file_path="api/users.py",
                line_start=20,
                line_end=21,
                symbol_name=None,
                vulnerability_type="Database query flaw",
                cwe_id="CWE-89",
                chain_len=2 if idx % 2 == 0 else 1,
            )
            saved = await board.add_finding(fuzzy_dup)
            assert saved.finding_id == "f-fuzzy"
        else:
            # Concurrent non-finding board writes & reads.
            await board.put_function_summary(
                FunctionSummary(
                    symbol_key=f"mod_{idx}.fn",
                    file_path=f"modules/mod_{idx}.py",
                    signature=f"fn_{idx}(x)",
                    taint_propagation="x->sink",
                    sanitizes=[],
                    sinks_reached=["exec"],
                    auth_checks=["require_user"],
                    author_agent_id=f"agent-{idx}",
                )
            )
            await board.add_defense_primitive(
                DefensePrimitive(
                    id=f"def-{idx}",
                    name=f"AuthGuard{idx}",
                    category="authz",
                    file_path="auth.py",
                    line_start=idx,
                    scope="/api",
                    description="Enforces ownership",
                    confidence=0.95,
                )
            )
            await board.add_slice(
                AuditSlice(
                    slice_id=f"slice-{idx}",
                    slice_type="entrypoint_module",
                    title=f"Slice {idx}",
                    priority="P1",
                    target_files=[f"modules/mod_{idx}.py"],
                )
            )
            await board.add_signal(
                SastSignal(
                    signal_id=f"sig-{idx}",
                    tool_name="semgrep",
                    rule_id="rule-sql",
                    cwe_id="CWE-89",
                    severity="high",
                    file_path=f"modules/mod_{idx}.py",
                    line_start=12,
                    line_end=12,
                    message="Potential sink",
                    cluster_key="sqli",
                )
            )
            await board.add_entry_point(f"GET /v1/item/{idx % 4}")
            await board.add_custom_rule({"id": f"note-{idx}", "rule": "check"})
            _ = await board.possible_duplicate_of(verified_seed)
            digest = await board.render_prompt_digest(max_chars=1200)
            assert len(digest) <= 1200

    await board.set_taint_spec(
        CustomTaintSpec(
            sources=[{"symbol": "request.args"}],
            sinks=[{"symbol": "cursor.execute"}],
            sanitizers=[{"symbol": "escape_sql"}],
            notes="w11 concurrency spec",
        )
    )

    tasks = [asyncio.create_task(worker(i)) for i in range(64)]
    start_gate.set()
    await asyncio.gather(*tasks)

    snap = await board.to_snapshot()
    assert len(snap["findings"]) == distinct_count + 2
    hot = await board.get_finding("f-hot")
    assert hot is not None
    assert len(hot.evidence_chain) == 3
    assert hot.verification_tier == "tier_a_live_verified"
    assert hot.verification_status == "live_confirmed"
    assert hot.poc_script == "curl 'http://127.0.0.1:8000/?q=1'"

    # Verify fuzzy-merged finding kept richer chain and remains updatable by stable_id.
    fuzzy_stored = await board.get_finding("f-fuzzy")
    assert fuzzy_stored is not None
    assert len(fuzzy_stored.evidence_chain) == 2
    fuzzy_stored.critic_verdict = "accepted"
    updated_fuzzy = await board.add_finding(fuzzy_stored)
    assert updated_fuzzy.critic_verdict == "accepted"

    # Verify zero lost updates on summaries, defenses, slices, signals, entry_points, custom_rules.
    assert len(snap["function_summaries"]) == 8
    assert len(snap["defense_primitives"]) == 8
    assert len(snap["slices"]) == 8
    assert len(snap["signals"]) == 8
    assert len(snap["entry_points"]) == 4
    assert len(snap["custom_rules"]) == 8


async def test_blackboard_concurrent_checkpoint_save_load_and_artifact_spills(
    tmp_path: Path,
) -> None:
    rng = random.Random(SEED + 1)
    board = AuditBlackboard("task-w11-ckpt", tmp_path / "board")
    ckpt_path = tmp_path / "checkpoints" / "board_snapshot.json"
    await board.add_finding(_make_finding("f-seed", file_path="seed.py", line_start=10))
    await board.to_snapshot(ckpt_path)

    artifact_records: list[tuple[str, str | None]] = []
    start_gate = asyncio.Event()

    async def actor(idx: int) -> None:
        await start_gate.wait()
        if idx % 3 == 0:
            await board.add_finding(
                _make_finding(
                    f"f-ckpt-{idx}",
                    file_path=f"ckpt_{idx}.py",
                    line_start=20 + idx,
                    symbol_name=f"fn_{idx}",
                    vulnerability_type="xss",
                    cwe_id="CWE-79",
                )
            )
            await board.to_snapshot(ckpt_path)
        elif idx % 3 == 1:
            # Mix inline outputs and spill-to-disk artifacts (>240 lines or >12000 chars).
            spills = idx % 2 == 1
            payload = (
                "".join(f"line-{idx}-{ln} token={rng.randint(1000, 9999)}\n" for ln in range(250))
                if spills
                else f"inline-{idx}-{rng.randint(100, 999)}"
            )
            res = await board.artifacts.store_output(payload)
            artifact_records.append((payload, res.artifact_id))
            if res.artifact_id is not None:
                loaded = await board.artifacts.read_artifact(res.artifact_id, 0, 500)
                assert loaded == payload
                partial = await board.artifacts.read_artifact_chars(
                    res.artifact_id, 0, 64, max_lines=2
                )
                assert partial == "".join(payload.splitlines(keepends=True)[:2])[:64]
            else:
                assert res.preview == payload
        else:
            restored = await AuditBlackboard.from_snapshot(ckpt_path, tmp_path / "board")
            restored_snap = await restored.to_snapshot()
            assert restored_snap["task_id"] == "task-w11-ckpt"
            assert "f-seed" in restored_snap["findings"]

    tasks = [asyncio.create_task(actor(i)) for i in range(60)]
    start_gate.set()
    await asyncio.gather(*tasks)

    # Final snapshot and reload must contain all 20 findings from idx % 3 == 0 plus f-seed.
    final_snap = await board.to_snapshot(ckpt_path)
    assert len(final_snap["findings"]) == 21
    reloaded = await AuditBlackboard.from_snapshot(ckpt_path, tmp_path / "board")
    assert await reloaded.to_snapshot() == final_snap
    # Dedup index reconstructed on reload must reject conflicting root cause on existing ID.
    with pytest.raises(ValueError, match="another root cause"):
        await reloaded.add_finding(
            _make_finding(
                "f-seed", file_path="completely_other.py", line_start=999, cwe_id="CWE-22"
            )
        )
    assert len(artifact_records) == 20
    for text, aid in artifact_records:
        if aid is not None:
            assert await reloaded.artifacts.read_artifact(aid, 0, 500) == text


async def test_concurrent_cache_promotions_into_blackboard(tmp_path: Path) -> None:
    """56 concurrent coroutines promote cached findings from SliceSemanticCache & PSM into Blackboard."""
    cache_db = tmp_path / "sem_promote.sqlite3"
    psm_db = tmp_path / "psm_promote.sqlite"
    board = AuditBlackboard("task-w11-promote", tmp_path / "board")

    # Seed 28 distinct slice cache entries and 28 distinct PSM slice entries, all using colliding "F1".
    with SliceSemanticCache(db_path=cache_db, max_entries=128) as cache:
        psm = ProjectSecurityMemory(psm_db)
        for i in range(28):
            sem_finding = _make_finding(
                "F1",
                file_path=f"sem/file_{i}.py",
                line_start=10 + i,
                symbol_name=f"sem_fn_{i}",
                vulnerability_type="xss",
                cwe_id="CWE-79",
                slice_id=f"sem-src-{i}",
            ).model_dump()
            cache.put(f"sem-key-{i}", [sem_finding], metadata={"idx": i})

            psm_finding = _make_finding(
                "F1",
                file_path=f"psm/file_{i}.py",
                line_start=30 + i,
                symbol_name=f"psm_fn_{i}",
                vulnerability_type="path_traversal",
                cwe_id="CWE-22",
                slice_id=f"psm-src-{i}",
            ).model_dump()
            psm.record_verified_slice(
                "proj-promote",
                f"psmsl-{i:02d}",
                f"fp-{i:02d}",
                target_files=[f"psm/file_{i}.py"],
                findings=[psm_finding],
                summary=f"Slice {i}",
            )

    start_gate = asyncio.Event()
    with SliceSemanticCache(db_path=cache_db, max_entries=128) as cache:
        psm = ProjectSecurityMemory(psm_db)

        async def promote_from_sem(i: int) -> None:
            await start_gate.wait()
            cached = await asyncio.to_thread(cache.get, f"sem-key-{i}")
            assert cached is not None and len(cached) == 1
            cand = CandidateFinding.model_validate({**cached[0], "slice_id": f"s{i:02d}sem"})
            saved = await _add_reused_finding(board, cand, f"s{i:02d}sem")
            assert saved is not None

        async def promote_from_psm(i: int) -> None:
            await start_gate.wait()
            cached = await asyncio.to_thread(
                psm.lookup_reusable_slice, "proj-promote", f"psmsl-{i:02d}", f"fp-{i:02d}"
            )
            assert cached is not None and len(cached["findings"]) == 1
            cand = CandidateFinding.model_validate(
                {**cached["findings"][0], "slice_id": f"p{i:02d}mem"}
            )
            saved = await _add_reused_finding(board, cand, f"p{i:02d}mem")
            assert saved is not None

        coros = [promote_from_sem(i) for i in range(28)] + [promote_from_psm(i) for i in range(28)]
        tasks = [asyncio.create_task(c) for c in coros]
        start_gate.set()
        await asyncio.gather(*tasks)

    snap = await board.to_snapshot()
    assert len(snap["findings"]) == 56
    assert len({f["file_path"] for f in snap["findings"].values()}) == 56


# ---------------------------------------------------------------------------
# 2. SliceSemanticCache: 60+ threads, multi-instance cold WAL, LRU promotion
# ---------------------------------------------------------------------------


def test_slice_semantic_cache_60_threads_lru_promotions_and_cold_multi_instance(
    tmp_path: Path,
) -> None:
    rng = random.Random(SEED + 2)
    shared_db = tmp_path / "shared_sem.sqlite3"
    max_entries = 16
    max_bytes = 32_768

    with SliceSemanticCache(
        db_path=shared_db, max_entries=max_entries, max_bytes=max_bytes
    ) as cache:
        # Seed hot keys that readers will continuously promote via get().
        hot_keys = [
            compute_slice_semantic_key(
                [f"hot_{idx}.py"],
                {f"hot_{idx}.py": f"def hot_{idx}(x):\n    return x  # comment {idx}\n"},
                model_id="m1",
                project_scope="proj-sem",
            )
            for idx in range(4)
        ]
        for idx, hk in enumerate(hot_keys):
            assert cache.put(hk, [{"finding_id": f"hot-{idx}", "idx": idx}])

        cold_keys = [f"cold-key-{i:03d}" for i in range(48)]
        thread_actions = [rng.choice(["put_cold", "promote_hot", "stats"]) for _ in range(60)]

        def shared_worker(tid: int) -> None:
            action = thread_actions[tid]
            for round_idx in range(4):
                if action == "promote_hot" or round_idx % 2 == 0:
                    hk = hot_keys[(tid + round_idx) % len(hot_keys)]
                    hit = cache.get(hk)
                    if hit is not None:
                        assert isinstance(hit, list) and "finding_id" in hit[0]
                if action == "put_cold" or tid % 3 == 0:
                    ck = cold_keys[(tid + round_idx * 7) % len(cold_keys)]
                    ok = cache.put(ck, [{"finding_id": ck, "writer": tid, "round": round_idx}])
                    assert ok is True
                if action == "stats":
                    st = cache.stats()
                    assert st["entries"] <= max_entries
                    assert st["payload_bytes"] <= max_bytes

        errs = _run_threads_with_barrier(60, shared_worker)
        assert errs == []
        final_stats = cache.stats()
        assert final_stats["entries"] <= max_entries
        assert final_stats["payload_bytes"] <= max_bytes
        assert final_stats["writes"] > 0
        assert final_stats["evictions"] > 0

        # Deterministic LRU promotion check: reading hot_keys[0] protects it across subsequent puts.
        assert cache.put(hot_keys[0], [{"finding_id": "hot-0", "pinned": True}]) is True
        for fill_idx in range(max_entries - 1):
            assert cache.put(f"evict-fill-{fill_idx}", [{"idx": fill_idx}]) is True
        assert cache.get(hot_keys[0]) == [{"finding_id": "hot-0", "pinned": True}]
        assert cache.put("evict-trigger-1", [{"idx": 999}]) is True
        assert cache.get(hot_keys[0]) == [{"finding_id": "hot-0", "pinned": True}]
        assert cache.get("evict-fill-0") is None

    # Part B: 56 independent SliceSemanticCache instances racing on an uninitialized DB file.
    cold_db = tmp_path / "cold_multi_sem.sqlite3"
    multi_max_entries = 20

    def cold_worker(tid: int) -> None:
        key = f"multi-k-{tid % 32}"
        with SliceSemanticCache(db_path=cold_db, max_entries=multi_max_entries) as inst:
            assert inst.put(key, [{"tid": tid, "key": key}]) is True
            got = inst.get(key)
            if got is not None:
                assert isinstance(got, list) and got[0]["key"] == key
            st = inst.stats()
            assert st["entries"] <= multi_max_entries

    multi_errs = _run_threads_with_barrier(56, cold_worker)
    assert multi_errs == []

    with SliceSemanticCache(db_path=cold_db, max_entries=multi_max_entries) as verifier:
        st = verifier.stats()
        assert st["entries"] == multi_max_entries
        # Deterministic key normalization check across comment/whitespace edits.
        k_a = compute_slice_semantic_key(
            ["./app/a.py"], {"app/a.py": "def f(x):\n    # c1\n    return x + 1\n"}
        )
        k_b = compute_slice_semantic_key(
            ["app\\a.py"], {"./app/a.py": "def f(x):\n\n    return x + 1  # c2\n"}
        )
        assert k_a == k_b


# ---------------------------------------------------------------------------
# 3. ProjectSecurityMemory: 60+ threads across separate WAL instances
# ---------------------------------------------------------------------------


def test_project_security_memory_60_threads_summaries_slices_and_triage_dedup(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "psm_concurrency.sqlite"
    rng = random.Random(SEED + 3)

    # Pre-assign deterministic work across 60 concurrent callers using separate instances.
    roles = [
        rng.choice(["summary", "slice", "triage_fp", "triage_tuple", "read"]) for _ in range(60)
    ]
    roles[:12] = ["summary"] * 12
    roles[12:24] = ["slice"] * 12
    roles[24:36] = ["triage_fp"] * 12
    roles[36:48] = ["triage_tuple"] * 12

    def psm_worker(tid: int) -> None:
        mem = ProjectSecurityMemory(db_file)
        role = roles[tid]
        proj = f"proj-{tid % 2}"
        if role == "summary":
            file_sha = hashlib.sha256(f"file-{tid}".encode()).hexdigest()
            written = mem.record_verified_summaries(
                proj,
                [
                    {
                        "file_sha256": file_sha,
                        "symbol_key": f"sym_{tid}",
                        "file_path": f"src/f_{tid}.py",
                        "signature": f"fn_{tid}(arg)",
                        "function_summary": {"sinks_reached": ["execute"], "tid": tid},
                        "defenses": [{"name": "Auth", "category": "auth"}],
                    }
                ],
            )
            assert written == 1
            hit = mem.lookup_reusable_summaries(proj, {f"src/f_{tid}.py": file_sha})
            assert f"sym_{tid}" in hit
        elif role == "slice":
            mem.record_verified_slice(
                proj,
                f"slice-{tid}",
                f"fp-{tid}",
                target_files=[f"src/slice_{tid}.py"],
                findings=[
                    {"finding_id": f"F-{tid}", "file_path": f"src/slice_{tid}.py", "line_start": 5}
                ],
                summary=f"verified-{tid}",
            )
            hit = mem.lookup_reusable_slice(proj, f"slice-{tid}", f"fp-{tid}")
            assert hit is not None and hit["summary"] == f"verified-{tid}"
        elif role == "triage_fp":
            # 12 threads hammer 3 shared fingerprints on proj-triage -> must stay deduplicated to 3 rows.
            mem.record_triage_feedback(
                "proj-triage",
                {
                    "fingerprint": f"shared-fp-{tid % 3}",
                    "cwe_id": "CWE-89",
                    "file_path": "app.py",
                    "symbol_name": f"fn_{tid % 3}",
                },
                "false_positive",
                triage_reason=f"reason-{tid}",
            )
        elif role == "triage_tuple":
            # 12 threads hammer 2 empty-fingerprint tuples -> BEGIN IMMEDIATE prevents duplicate inserts.
            mem.record_triage_feedback(
                "proj-tuple",
                {
                    "fingerprint": "",
                    "cwe_id": "CWE-79",
                    "file_path": "views.py",
                    "symbol_name": f"render_{tid % 2}",
                },
                "confirmed",
                triage_reason=f"tuple-{tid}",
            )
        else:
            _ = mem.list_triage_memory("proj-triage")
            _ = mem.format_triage_memory_digest("proj-triage")
            st = mem.get_project_memory_stats()
            assert st["db_path"] == "psm_concurrency.sqlite"
            assert str(tmp_path) not in json.dumps(st)

    errs = _run_threads_with_barrier(60, psm_worker)
    assert errs == []

    verifier = ProjectSecurityMemory(db_file)
    summary_tids = [tid for tid, role in enumerate(roles) if role == "summary"]
    slice_tids = [tid for tid, role in enumerate(roles) if role == "slice"]

    # Zero lost updates across ALL summary and slice writer threads.
    for tid in summary_tids:
        proj = f"proj-{tid % 2}"
        file_sha = hashlib.sha256(f"file-{tid}".encode()).hexdigest()
        res = verifier.lookup_reusable_summaries(proj, {f"src/f_{tid}.py": file_sha})
        assert f"sym_{tid}" in res and res[f"sym_{tid}"]["function_summary"]["tid"] == tid
    for tid in slice_tids:
        proj = f"proj-{tid % 2}"
        res = verifier.lookup_reusable_slice(proj, f"slice-{tid}", f"fp-{tid}")
        assert res is not None and res["findings"][0]["finding_id"] == f"F-{tid}"

    # Zero duplicate triage rows under concurrent updates.
    assert verifier.count_triage_memory("proj-triage") == 3
    assert len(verifier.list_triage_memory("proj-triage")) == 3
    assert verifier.count_triage_memory("proj-tuple") == 2
    assert len(verifier.list_triage_memory("proj-tuple")) == 2

    # Concurrent delete + read of triage entries maintains exact count parity.
    triage_entries = verifier.list_triage_memory("proj-triage")
    assert verifier.delete_triage_memory_entry("proj-triage", triage_entries[0]["id"]) is True
    assert verifier.count_triage_memory("proj-triage") == 2
    assert verifier.delete_triage_memory_entry("proj-triage", triage_entries[0]["id"]) is False

    # Purge proj-0 leaves proj-1 intact.
    expected_p1_summaries = sum(1 for tid in summary_tids if tid % 2 == 1)
    assert verifier.purge_project_memory("proj-0") > 0
    assert verifier.get_stats("proj-0")["entries"] == 0
    assert verifier.get_stats("proj-1")["entries"] == expected_p1_summaries


# ---------------------------------------------------------------------------
# 4. SuppressionService (suppression_store): 60+ threads + multiprocess flock
# ---------------------------------------------------------------------------


def test_suppression_service_60_threads_flock_atomic_updates_and_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supp_dir = tmp_path / "suppressions"
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(supp_dir))
    rng = random.Random(SEED + 4)

    statuses = ("false_positive", "accepted_risk", "wont_fix")
    expected_alpha_fps = {f"alpha-fp-{i}" for i in range(40)}

    def supp_worker(tid: int) -> None:
        if tid < 40:
            saved = suppression_store.upsert_suppression(
                "proj-alpha",
                fingerprint=f"alpha-fp-{tid}",
                status=rng.choice(statuses),
                reason=f"alpha reason {tid}",
                finding_title=f"Finding {tid}",
            )
            assert saved["fingerprint"] == f"alpha-fp-{tid}"
        elif tid < 50:
            # Case-distinct project ID must stay strictly isolated on case-insensitive FS.
            saved = suppression_store.upsert_suppression(
                "ProjAlpha",
                fingerprint=f"alpha-fp-{tid - 40}",
                status="accepted_risk",
                reason=f"upper reason {tid}",
            )
            assert saved["project_id"] == "ProjAlpha"
        else:
            # Concurrent readers + transient create/delete cycle on separate fingerprint.
            temp_rule = suppression_store.upsert_suppression(
                "proj-alpha",
                fingerprint=f"temp-fp-{tid}",
                status="wont_fix",
                reason="transient",
            )
            _ = suppression_store.list_suppressions("proj-alpha", active_only=True)
            _ = suppression_store.get_active_suppression_map("proj-alpha")
            assert suppression_store.delete_suppression("proj-alpha", temp_rule["id"]) is True

    errs = _run_threads_with_barrier(60, supp_worker)
    assert errs == []

    alpha_rules = suppression_store.list_suppressions("proj-alpha")
    upper_rules = suppression_store.list_suppressions("ProjAlpha")
    assert {r["fingerprint"] for r in alpha_rules} == expected_alpha_fps
    assert len(alpha_rules) == 40
    assert len(upper_rules) == 10
    assert all(r["reason"].startswith("upper reason") for r in upper_rules)

    # Zero leftover temp files and zero leaked in-process lock entries.
    assert not any(p.name.endswith(".tmp") for p in supp_dir.iterdir())
    assert suppression_store._PROJECT_LOCKS == {}


def test_suppression_service_multiprocess_flock_zero_lost_updates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supp_dir = tmp_path / "mp_suppressions"
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(supp_dir))
    backend_dir = Path(__file__).resolve().parents[1]

    worker_script = (
        "import sys\n"
        "from app.services import suppression_store\n"
        "wid = int(sys.argv[1])\n"
        "for idx in range(10):\n"
        "    suppression_store.upsert_suppression(\n"
        "        'proj-mp-w11',\n"
        "        fingerprint=f'mp-{wid}-{idx}',\n"
        "        status='false_positive',\n"
        "        reason=f'worker-{wid}-{idx}',\n"
        "    )\n"
        "    _ = suppression_store.get_active_suppression_map('proj-mp-w11')\n"
    )
    env = {
        **os.environ,
        "SHADOWLENS_SUPPRESSION_DIR": str(supp_dir),
        "PYTHONPATH": str(backend_dir),
    }
    procs = [
        subprocess.Popen([sys.executable, "-c", worker_script, str(wid)], env=env)
        for wid in range(6)
    ]
    for proc in procs:
        assert proc.wait(timeout=15) == 0

    rules = suppression_store.list_suppressions("proj-mp-w11")
    assert len(rules) == 60
    assert {r["fingerprint"] for r in rules} == {
        f"mp-{wid}-{idx}" for wid in range(6) for idx in range(10)
    }


# ---------------------------------------------------------------------------
# 5. AnalysisCacheManager: 60+ threads, flock, lock state, no Docker
# ---------------------------------------------------------------------------


def test_analysis_cache_60_threads_lock_state_and_multiprocess_flock(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('w11')\n", encoding="utf-8")
    tree_hash = compute_source_tree_hash(repo)
    assert tree_hash == compute_source_tree_hash(repo)

    cache_root = tmp_path / "analysis_cache"
    source_artifact = tmp_path / "seed.bin"
    source_artifact.write_bytes(b"seed-from-file-payload")

    distinct_expected: dict[int, tuple[str, bytes, str]] = {}
    for idx in range(30):
        payload = f"distinct-payload-{idx}".encode()
        distinct_expected[idx] = (
            f"tree-distinct-{idx}",
            payload,
            hashlib.sha256(payload).hexdigest(),
        )

    def ac_worker(tid: int) -> None:
        mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
        if tid < 30:
            t_hash, payload, expected_sha = distinct_expected[tid]
            entry = mgr.store_bytes(
                "joern",
                "2.0.0",
                t_hash,
                payload,
                filename="cpg.bin",
                query_pack_hash="qp-w11",
                project_id=f"proj-{tid % 3}",
            )
            assert entry.content_sha256 == expected_sha
            hit = mgr.lookup(
                "joern",
                "2.0.0",
                t_hash,
                query_pack_hash="qp-w11",
                project_id=f"proj-{tid % 3}",
            )
            assert hit is not None
            assert hit.entry.content_sha256 == expected_sha
            assert hit.read_bytes() == payload
        elif tid < 50:
            # 20 threads contend on the exact same key via store_bytes/store + lookup.
            for rnd in range(3):
                if tid % 5 == 0 and rnd == 0:
                    mgr.store(
                        "codeql",
                        "2.19.0",
                        tree_hash,
                        source_artifact,
                        query_pack_hash="qp-shared",
                        project_id="proj-shared",
                    )
                else:
                    mgr.store_bytes(
                        "codeql",
                        "2.19.0",
                        tree_hash,
                        f"shared-writer-{tid}-{rnd}".encode(),
                        filename="seed.bin",
                        query_pack_hash="qp-shared",
                        project_id="proj-shared",
                    )
                hit = mgr.lookup(
                    "codeql",
                    "2.19.0",
                    tree_hash,
                    query_pack_hash="qp-shared",
                    project_id="proj-shared",
                )
                assert hit is not None
                data = hit.read_bytes()
                assert data == b"seed-from-file-payload" or data.startswith(b"shared-writer-")
        else:
            # 10 concurrent lookup readers on the contended shared key.
            for _ in range(5):
                hit = mgr.lookup(
                    "codeql",
                    "2.19.0",
                    tree_hash,
                    query_pack_hash="qp-shared",
                    project_id="proj-shared",
                )
                if hit is not None:
                    data = hit.read_bytes()
                    assert data == b"seed-from-file-payload" or data.startswith(b"shared-writer-")

    errs = _run_threads_with_barrier(60, ac_worker)
    assert errs == []

    # Verify clean post-concurrency disk/lock state and cache_stats().
    manager = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
    assert not any(p.name.startswith((".tmp-", ".old-")) for p in cache_root.iterdir())
    lock_dir = cache_root / ".locks"
    assert lock_dir.is_dir()
    assert len(list(lock_dir.glob("*.lock"))) == 31

    stats = manager.cache_stats()
    assert stats["total_entries"] == 31
    assert stats["ready_entries"] == 31
    assert stats["corrupt_entries"] == 0
    assert stats["by_engine"]["joern"]["entries"] == 30
    assert stats["by_engine"]["codeql"]["entries"] == 1
    assert str(tmp_path) not in json.dumps(stats)

    # Cross-process flock stress on the same key with 6 subprocesses.
    backend_dir = Path(__file__).resolve().parents[1]
    mp_script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager\n"
        "root = Path(sys.argv[1])\n"
        "wid = int(sys.argv[2])\n"
        "mgr = AnalysisCacheManager(cache_root=root, ttl_days=7)\n"
        "for r in range(5):\n"
        "    mgr.store_bytes('joern', '2.0.0', 'mp-tree', f'mp-{wid}-{r}'.encode(), filename='cpg.bin', project_id='mp')\n"
        "    hit = mgr.lookup('joern', '2.0.0', 'mp-tree', project_id='mp')\n"
        "    assert hit is not None and hit.read_bytes().startswith(b'mp-')\n"
    )
    env = {**os.environ, "PYTHONPATH": str(backend_dir)}
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", mp_script, str(cache_root), str(wid)],
            env=env,
        )
        for wid in range(6)
    ]
    for proc in procs:
        assert proc.wait(timeout=15) == 0

    mp_hit = manager.lookup("joern", "2.0.0", "mp-tree", project_id="mp")
    assert mp_hit is not None
    mp_bytes = mp_hit.read_bytes()
    assert hashlib.sha256(mp_bytes).hexdigest() == mp_hit.entry.content_sha256
    assert not any(p.name.startswith((".tmp-", ".old-")) for p in cache_root.iterdir())

    # Project-scoped purge removes proj-0 entries (10) while keeping proj-1/proj-2/proj-shared/mp.
    purged_p0 = manager.purge_project_cache("proj-0")
    assert purged_p0["deleted_entries"] == 10
    assert (
        manager.lookup(
            "joern", "2.0.0", "tree-distinct-0", query_pack_hash="qp-w11", project_id="proj-0"
        )
        is None
    )
    assert (
        manager.lookup(
            "joern", "2.0.0", "tree-distinct-1", query_pack_hash="qp-w11", project_id="proj-1"
        )
        is not None
    )

    # WeakValueDictionary lock table must not leak locks once references drop.
    del mp_hit, manager
    gc.collect()
    leaked_for_root = [k for k in analysis_cache_mod._KEY_LOCKS if k[0] == cache_root.resolve()]
    assert leaked_for_root == []
    assert time.monotonic() > 0


def test_analysis_cache_concurrent_purge_all_preserves_locks_and_staging(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Bug 1 regression: purge_all_cache acquires key locks, preserves .locks & active staging."""
    cache_root = tmp_path / "analysis_cache_bug1"
    mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)

    shared_entry = mgr.store_bytes(
        "joern",
        "2.0.0",
        "shared-tree",
        b"payload-seed",
        filename="seed.bin",
        project_id="proj-shared",
    )
    lock_dir = cache_root / ".locks"
    lock_file = lock_dir / f"{shared_entry.key}.lock"
    assert lock_file.is_file()
    lock_dir_inode = lock_dir.stat().st_ino
    lock_file_inode = lock_file.stat().st_ino

    # Backdate shared entry dir mtime so its .old-* backup would look old if not refreshed.
    old_ts = time.time() - 7200
    os.utime(cache_root / shared_entry.key, (old_ts, old_ts))

    # Plant truly stale orphaned staging dirs that purge_all_cache SHOULD reap.
    stale_tmp = cache_root / ".tmp-stale-orphan"
    stale_old = cache_root / ".old-stale-orphan"
    stale_tmp.mkdir()
    stale_old.mkdir()
    (stale_tmp / "leftover.bin").write_bytes(b"stale")
    (stale_old / "leftover.bin").write_bytes(b"stale")
    os.utime(stale_tmp, (old_ts, old_ts))
    os.utime(stale_old, (old_ts, old_ts))

    with caplog.at_level(logging.WARNING, logger=analysis_cache_mod.logger.name):

        def worker(tid: int) -> None:
            local_mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
            if tid < 3:
                for _ in range(6):
                    res = local_mgr.purge_all_cache()
                    assert res["deleted_entries"] >= 0
                    assert res["freed_bytes"] >= 0
                    time.sleep(0.001)
            elif tid < 15:
                for rnd in range(6):
                    t_hash = "shared-tree" if tid % 2 == 0 else f"distinct-{tid}-{rnd}"
                    proj = "proj-shared" if tid % 2 == 0 else f"proj-{tid}"
                    payload = f"payload-{tid}-{rnd}".encode()
                    local_mgr.store_bytes(
                        "joern",
                        "2.0.0",
                        t_hash,
                        payload,
                        filename=f"cpg_{tid}_{rnd}.bin",
                        project_id=proj,
                    )
                    hit = local_mgr.lookup("joern", "2.0.0", t_hash, project_id=proj)
                    if hit is not None:
                        data = hit.read_bytes()
                        assert len(data) == hit.entry.size_bytes
                        assert hashlib.sha256(data).hexdigest() == hit.entry.content_sha256
                        assert data.startswith(b"payload-")
            else:
                for _ in range(8):
                    hit = local_mgr.lookup(
                        "joern", "2.0.0", "shared-tree", project_id="proj-shared"
                    )
                    if hit is not None:
                        data = hit.read_bytes()
                        assert len(data) == hit.entry.size_bytes
                        assert hashlib.sha256(data).hexdigest() == hit.entry.content_sha256
                        assert data.startswith(b"payload-")

        errs = _run_threads_with_barrier(20, worker)
        assert errs == []

    assert not any(
        "Removing corrupt or expired analysis cache entry" in rec.message for rec in caplog.records
    )
    assert lock_dir.is_dir()
    assert lock_dir.stat().st_ino == lock_dir_inode
    assert lock_file.is_file()
    assert lock_file.stat().st_ino == lock_file_inode
    assert not stale_tmp.exists()
    assert not stale_old.exists()
    assert not any(p.name.startswith((".tmp-", ".old-")) for p in cache_root.iterdir())


def test_analysis_cache_concurrent_cache_stats_zero_false_corrupt(tmp_path: Path) -> None:
    """Bug 2 regression: cache_stats acquires per-key locks so live swaps never report corrupt."""
    cache_root = tmp_path / "analysis_cache_bug2"
    mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
    mgr.store_bytes(
        "codeql",
        "2.19.0",
        "hot-stats-tree",
        b"seed-payload",
        filename="bundle_0.tar.gz",
        project_id="proj-hot",
    )

    observed_stats: list[dict[str, Any]] = []
    stats_lock = threading.Lock()

    def worker(tid: int) -> None:
        local_mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
        if tid < 12:
            for rnd in range(15):
                local_mgr.store_bytes(
                    "codeql",
                    "2.19.0",
                    "hot-stats-tree",
                    f"hot-writer-{tid}-{rnd}".encode(),
                    filename=f"bundle_{rnd % 3}.tar.gz",
                    project_id="proj-hot",
                )
        elif tid < 18:
            for rnd in range(8):
                local_mgr.store_bytes(
                    "joern",
                    "2.0.0",
                    f"churn-{tid}-{rnd}",
                    f"churn-bytes-{tid}-{rnd}".encode(),
                    filename="cpg.bin",
                    project_id="proj-churn",
                )
                local_mgr.purge_project_cache("proj-churn")
        else:
            for _ in range(25):
                st = local_mgr.cache_stats()
                with stats_lock:
                    observed_stats.append(st)

    errs = _run_threads_with_barrier(24, worker)
    assert errs == []
    assert len(observed_stats) == 150
    for st in observed_stats:
        assert st["corrupt_entries"] == 0
        assert st["ready_entries"] == st["total_entries"]
        assert st["total_entries"] >= 1


def test_analysis_cache_concurrent_purges_and_hit_read_bytes_integrity(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Bug 3 regression: locked purges and snapshotted CacheHit.read_bytes preserve SHA-256."""
    cache_root = tmp_path / "analysis_cache_bug3"
    mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)

    mgr.store_bytes(
        "joern",
        "2.0.0",
        "overwritten-tree",
        b"payload-init",
        filename="init.bin",
        project_id="proj-keep",
    )
    mgr.store_bytes(
        "joern",
        "2.0.0",
        "ephemeral-tree",
        b"ephemeral-init",
        filename="eph_0.bin",
        project_id="proj-ephemeral",
    )

    with caplog.at_level(logging.WARNING, logger=analysis_cache_mod.logger.name):

        def worker(tid: int) -> None:
            local_mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
            if tid < 8:
                for rnd in range(12):
                    local_mgr.store_bytes(
                        "joern",
                        "2.0.0",
                        "overwritten-tree",
                        f"payload-{tid}-{rnd}".encode(),
                        filename=f"cpg_{tid}_{rnd}.bin",
                        project_id="proj-keep",
                    )
                    if tid % 2 == 0:
                        local_mgr.store_bytes(
                            "joern",
                            "2.0.0",
                            "ephemeral-tree",
                            f"ephemeral-{tid}-{rnd}".encode(),
                            filename=f"eph_{tid}_{rnd}.bin",
                            project_id="proj-ephemeral",
                        )
            elif tid < 12:
                for _ in range(10):
                    local_mgr.purge_project_cache("proj-ephemeral")
                    local_mgr.purge_expired(ttl_days=7)
                    time.sleep(0.001)
            else:
                for rnd in range(16):
                    for t_hash, proj, prefix in (
                        ("overwritten-tree", "proj-keep", b"payload-"),
                        ("ephemeral-tree", "proj-ephemeral", b"ephemeral-"),
                    ):
                        hit = local_mgr.lookup("joern", "2.0.0", t_hash, project_id=proj)
                        if hit is not None:
                            if rnd % 3 == 0:
                                # Widen race window between lookup() and read_bytes().
                                time.sleep(0.0005)
                            data = hit.read_bytes()
                            assert len(data) == hit.entry.size_bytes
                            assert hashlib.sha256(data).hexdigest() == hit.entry.content_sha256
                            assert data.startswith(prefix)

        errs = _run_threads_with_barrier(24, worker)
        assert errs == []

    assert not any(
        "Removing corrupt or expired analysis cache entry" in rec.message for rec in caplog.records
    )

    # Concurrent purge_expired removes truly expired entries under key lock without corrupting active ones.
    exp_entry = mgr.store_bytes(
        "codeql",
        "2.19.0",
        "expired-tree",
        b"expired-payload",
        filename="exp.tgz",
        project_id="proj-exp",
    )
    exp_manifest = cache_root / exp_entry.key / "manifest.json"
    manifest_data = json.loads(exp_manifest.read_text(encoding="utf-8"))
    manifest_data["created_at"] = time.time() - 10 * 86400
    exp_manifest.write_text(json.dumps(manifest_data), encoding="utf-8")

    purged = mgr.purge_expired(ttl_days=7)
    assert purged["deleted_entries"] == 1
    assert mgr.lookup("codeql", "2.19.0", "expired-tree", project_id="proj-exp") is None
    keep_hit = mgr.lookup("joern", "2.0.0", "overwritten-tree", project_id="proj-keep")
    assert keep_hit is not None
    keep_bytes = keep_hit.read_bytes()
    assert hashlib.sha256(keep_bytes).hexdigest() == keep_hit.entry.content_sha256

    # Direct CacheHit without snapshot still verifies SHA-256 and rejects tampered disk bytes.
    keep_hit.artifact_path.write_bytes(b"tampered-on-disk")
    direct_hit = analysis_cache_mod.CacheHit(
        entry=keep_hit.entry,
        artifact_path=keep_hit.artifact_path,
        _manager=mgr,
    )
    with pytest.raises(ValueError, match="integrity check failed"):
        direct_hit.read_bytes()
