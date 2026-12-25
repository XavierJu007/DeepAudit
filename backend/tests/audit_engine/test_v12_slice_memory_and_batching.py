"""Tests for Wave 12A slice audit memory, deterministic fingerprinting, and critic batching."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from app.services.audit_engine.call_chain_engine import CompositionalSummaryRecord
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.review_batcher import group_findings_for_critic
from app.services.audit_engine.slice_memory import (
    compute_auth_route_config_fingerprint,
    compute_slice_fingerprint,
    validate_cached_slice_findings,
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. ProjectSecurityMemory: slice_audit_memory table, stats, and purge
# ---------------------------------------------------------------------------


def test_slice_audit_memory_roundtrip_stats_and_purge(tmp_path: Path):
    db_file = tmp_path / "project_security_memory.sqlite"
    memory = ProjectSecurityMemory(db_file)

    # Read-only lookup / stats on missing DB must not create file.
    assert memory.lookup_reusable_slice("proj-1", "slice-a", "fp-1") is None
    empty_stats = memory.get_stats("proj-1")
    assert empty_stats["entries"] == 0
    assert empty_stats["slice_entries"] == 0
    assert empty_stats["projects"] == 0
    assert not db_file.exists()

    findings_v1 = [
        {
            "finding_id": "FIND-001",
            "title": "SQL injection in search",
            "severity": "high",
            "file_path": "app/repo.py",
            "line_start": 12,
        }
    ]
    memory.record_verified_slice(
        "proj-1",
        "slice-search",
        "fp-aaa",
        target_files=["./app/routes.py", "app/repo.py"],
        findings=findings_v1,
        summary="1 high SQLi finding",
        core_version="v12",
    )
    memory.record_verified_slice(
        "proj-2",
        "slice-billing",
        "fp-bbb",
        target_files=["billing/api.py"],
        findings=[],
        summary="Clean slice",
    )

    # Confirm schema table and index exist.
    with sqlite3.connect(str(db_file)) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        indexes = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
    assert "slice_audit_memory" in tables
    assert "idx_sam_project_slice" in indexes

    # Exact hit returns persisted fields.
    hit = memory.lookup_reusable_slice("proj-1", "slice-search", "fp-aaa")
    assert hit is not None
    assert hit["project_id"] == "proj-1"
    assert hit["slice_key"] == "slice-search"
    assert hit["slice_fingerprint"] == "fp-aaa"
    assert hit["target_files"] == ["app/routes.py", "app/repo.py"]
    assert hit["findings"] == findings_v1
    assert hit["summary"] == "1 high SQLi finding"
    assert hit["core_version"] == "v12"
    assert hit["verified_at"] > 0

    # Miss on mismatched fingerprint, slice_key, or project_id.
    assert memory.lookup_reusable_slice("proj-1", "slice-search", "fp-stale") is None
    assert memory.lookup_reusable_slice("proj-1", "slice-other", "fp-aaa") is None
    assert memory.lookup_reusable_slice("proj-2", "slice-search", "fp-aaa") is None

    # Upsert updates existing row without duplicating.
    memory.record_verified_slice(
        "proj-1",
        "slice-search",
        "fp-aaa",
        target_files=["app/routes.py", "app/repo.py"],
        findings=[],
        summary="Updated clean summary",
        core_version="v12.1",
    )
    updated = memory.lookup_reusable_slice("proj-1", "slice-search", "fp-aaa")
    assert updated is not None
    assert updated["findings"] == []
    assert updated["summary"] == "Updated clean summary"
    assert updated["core_version"] == "v12.1"

    # Also add one function summary to proj-1 and verify combined stats & purge.
    memory.record_verified_summaries(
        "proj-1",
        [
            {
                "file_sha256": "sha-1",
                "symbol_key": "app/repo.py::run",
                "file_path": "app/repo.py",
                "function_summary": {"sinks_reached": ["execute"]},
            }
        ],
    )
    stats_p1 = memory.get_stats("proj-1")
    assert stats_p1["entries"] == 1
    assert stats_p1["slice_entries"] == 1
    assert stats_p1["projects"] == 1
    assert stats_p1["latest_verified_at"] is not None

    stats_p2 = memory.get_stats("proj-2")
    assert stats_p2["entries"] == 0
    assert stats_p2["slice_entries"] == 1
    assert stats_p2["projects"] == 1

    stats_all = memory.get_stats()
    assert stats_all["entries"] == 1
    assert stats_all["slice_entries"] == 2
    assert stats_all["projects"] == 2

    # Purging proj-1 removes both summary and slice entries for proj-1 while keeping proj-2.
    deleted_p1 = memory.purge_project("proj-1")
    assert deleted_p1 == 2
    assert memory.lookup_reusable_slice("proj-1", "slice-search", "fp-aaa") is None
    assert memory.lookup_reusable_slice("proj-2", "slice-billing", "fp-bbb") is not None

    deleted_all = memory.purge_project()
    assert deleted_all == 1
    assert memory.get_stats()["slice_entries"] == 0


def test_slice_memory_handles_pre_v12_sqlite_without_slice_table(tmp_path: Path):
    db_file = tmp_path / "legacy.sqlite"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute(
            """
            CREATE TABLE project_security_memory (
                project_id TEXT NOT NULL,
                file_sha256 TEXT NOT NULL,
                symbol_key TEXT NOT NULL,
                file_path TEXT NOT NULL,
                signature TEXT NOT NULL DEFAULT '',
                function_summary_json TEXT NOT NULL,
                defenses_json TEXT NOT NULL DEFAULT '[]',
                core_version TEXT NOT NULL DEFAULT 'v11',
                verified_at REAL NOT NULL,
                PRIMARY KEY (project_id, file_sha256, symbol_key)
            )
            """
        )
        conn.commit()
    memory = ProjectSecurityMemory(db_file)
    assert memory.lookup_reusable_slice("proj-1", "s1", "fp-1") is None
    stats = memory.get_project_memory_stats("proj-1")
    assert stats["entries"] == 0
    assert stats["slice_entries"] == 0


# ---------------------------------------------------------------------------
# 2. slice_memory.py fingerprinting & invalidation invariants
# ---------------------------------------------------------------------------


def test_auth_route_config_fingerprint_invalidates_on_auth_middleware_config_and_rule(
    tmp_path: Path,
):
    repo = tmp_path / "repo"
    (repo / "app" / "middleware").mkdir(parents=True)
    (repo / "app" / "utils").mkdir(parents=True)
    (repo / "app" / "middleware" / "auth.py").write_text("def require_auth(): pass\n")
    (repo / "app" / "routes.py").write_text("@app.get('/items')\ndef list_items(): pass\n")
    (repo / "app" / "utils" / "math_helper.py").write_text("def add(a, b): return a + b\n")
    (repo / "requirements.txt").write_text("fastapi==0.115.0\n")

    base_hashes = {
        "app/middleware/auth.py": _sha("def require_auth(): pass\n"),
        "app/routes.py": _sha("@app.get('/items')\ndef list_items(): pass\n"),
        "app/utils/math_helper.py": _sha("def add(a, b): return a + b\n"),
        "requirements.txt": _sha("fastapi==0.115.0\n"),
    }
    recon_v1 = {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "frameworks": ["fastapi"],
        "defenses": [
            {
                "name": "RequireAuth",
                "category": "auth",
                "file_path": "app/middleware/auth.py",
                "scope": "global",
            }
        ],
        "entrypoints": [{"file_path": "app/routes.py", "symbol": "list_items", "kind": "http"}],
        "route_anomalies": [],
    }
    recon_v1_later = {**recon_v1, "generated_at": "2026-12-25T12:00:00+00:00"}

    fp_base = compute_auth_route_config_fingerprint(
        repo, recon_v1, base_hashes, rule_version="v12", audit_profile="standard"
    )
    # Volatile generated_at timestamp does NOT break determinism.
    assert (
        compute_auth_route_config_fingerprint(
            repo, recon_v1_later, base_hashes, rule_version="v12", audit_profile="standard"
        )
        == fp_base
    )

    # Editing an unrelated leaf helper does NOT invalidate global auth/route/config fingerprint.
    hashes_leaf_edited = {**base_hashes, "app/utils/math_helper.py": _sha("def add(a,b): return 0")}
    assert (
        compute_auth_route_config_fingerprint(
            repo, recon_v1, hashes_leaf_edited, rule_version="v12", audit_profile="standard"
        )
        == fp_base
    )

    # Editing sibling auth middleware invalidates.
    hashes_auth_edited = {
        **base_hashes,
        "app/middleware/auth.py": _sha("def require_auth(): return True"),
    }
    assert (
        compute_auth_route_config_fingerprint(
            repo, recon_v1, hashes_auth_edited, rule_version="v12", audit_profile="standard"
        )
        != fp_base
    )

    # Editing disk-only config file not in file_hashes also invalidates.
    (repo / "requirements.txt").write_text("fastapi==0.115.0\npyyaml==5.3.1\n")
    hashes_without_manifest = {k: v for k, v in base_hashes.items() if k != "requirements.txt"}
    fp_disk_v1 = compute_auth_route_config_fingerprint(repo, recon_v1, hashes_without_manifest)
    (repo / "requirements.txt").write_text("fastapi==0.115.0\npyyaml==6.0.2\n")
    fp_disk_v2 = compute_auth_route_config_fingerprint(repo, recon_v1, hashes_without_manifest)
    assert fp_disk_v1 != fp_disk_v2

    # Editing route file invalidates.
    hashes_route_edited = {
        **base_hashes,
        "app/routes.py": _sha("@app.post('/admin')\ndef x(): pass"),
    }
    assert compute_auth_route_config_fingerprint(repo, recon_v1, hashes_route_edited) != fp_base

    # Changing rule_version or audit_profile invalidates.
    assert (
        compute_auth_route_config_fingerprint(
            repo, recon_v1, base_hashes, rule_version="v12.1", audit_profile="standard"
        )
        != fp_base
    )
    assert (
        compute_auth_route_config_fingerprint(
            repo, recon_v1, base_hashes, rule_version="v12", audit_profile="deep"
        )
        != fp_base
    )


def test_slice_fingerprint_invalidates_on_target_callee_auth_or_rule():
    file_hashes = {
        "app/service.py": "sha-service-1",
        "app/repo.py": "sha-repo-1",
        "app/other.py": "sha-other-1",
    }
    summaries = {
        "app/service.py::handle": CompositionalSummaryRecord(
            symbol_key="app/service.py::handle",
            file_path="app/service.py",
            line_start=1,
            line_end=10,
            signature="def handle(x)",
            content_sha256="sha-service-1",
            callee_summary_sha256="callee-sha-v1",
        ),
        "app/other.py::unrelated": {
            "file_path": "app/other.py",
            "callee_summary_sha256": "other-callee-v1",
        },
    }

    fp_base = compute_slice_fingerprint(
        ["app/service.py"], file_hashes, summaries, "auth-fp-1", rule_version="v12"
    )
    # Order-independent and ignores unrelated files & unrelated callee summaries.
    summaries_unrelated_changed = {
        **summaries,
        "app/other.py::unrelated": {
            "file_path": "app/other.py",
            "callee_summary_sha256": "other-callee-v2",
        },
    }
    hashes_unrelated_changed = {**file_hashes, "app/other.py": "sha-other-2"}
    assert (
        compute_slice_fingerprint(
            ["./app/service.py"],
            hashes_unrelated_changed,
            summaries_unrelated_changed,
            "auth-fp-1",
            rule_version="v12",
        )
        == fp_base
    )

    # Target file SHA changed -> invalidates.
    assert (
        compute_slice_fingerprint(
            ["app/service.py"],
            {**file_hashes, "app/service.py": "sha-service-2"},
            summaries,
            "auth-fp-1",
            rule_version="v12",
        )
        != fp_base
    )

    # Matching callee_summary_sha256 changed -> invalidates even though app/service.py SHA unchanged!
    summaries_callee_changed = {
        **summaries,
        "app/service.py::handle": CompositionalSummaryRecord(
            symbol_key="app/service.py::handle",
            file_path="app/service.py",
            line_start=1,
            line_end=10,
            signature="def handle(x)",
            content_sha256="sha-service-1",
            callee_summary_sha256="callee-sha-v2",
        ),
    }
    assert (
        compute_slice_fingerprint(
            ["app/service.py"],
            file_hashes,
            summaries_callee_changed,
            "auth-fp-1",
            rule_version="v12",
        )
        != fp_base
    )

    # auth_config_fp changed -> invalidates.
    assert (
        compute_slice_fingerprint(
            ["app/service.py"], file_hashes, summaries, "auth-fp-2", rule_version="v12"
        )
        != fp_base
    )

    # rule_version changed -> invalidates.
    assert (
        compute_slice_fingerprint(
            ["app/service.py"], file_hashes, summaries, "auth-fp-1", rule_version="v13"
        )
        != fp_base
    )


def test_validate_cached_slice_findings_rejects_traversal_host_paths_and_non_dicts():
    valid_sqli = {
        "finding_id": "F-1",
        "title": "SQL injection",
        "severity": "high",
        "file_path": "./app/repo.py",
        "line_start": 10,
        "evidence_chain": [
            {
                "step": 1,
                "role": "source",
                "file_path": "app/routes.py",
                "line_start": 5,
                "line_end": 5,
                "code_snippet": "q = request.args['q']",
                "explanation": "User input enters endpoint /api/search",
            }
        ],
    }
    valid_lfi_with_poc = {
        "finding_id": "F-2",
        "title": "Path traversal in file download",
        "severity": "high",
        "file_path": "app/download.py",
        "poc_script": "curl 'http://127.0.0.1:8000/download?name=../../etc/passwd'",
    }
    poisoned = [
        "not-a-dict",
        123,
        None,
        ["list"],
        {"finding_id": "BAD-TRAV", "file_path": "../../etc/passwd", "severity": "high"},
        {"finding_id": "BAD-NESTED-TRAV", "file_path": "app/../../secret.py", "severity": "high"},
        {"finding_id": "BAD-ABS-UNIX", "file_path": "/Users/alice/repo/app.py", "severity": "high"},
        {"finding_id": "BAD-ABS-ETC", "file_path": "/etc/passwd", "severity": "high"},
        {
            "finding_id": "BAD-ABS-WIN",
            "file_path": r"C:\Users\alice\repo\app.py",
            "severity": "high",
        },
        {
            "finding_id": "BAD-SUMMARY-HOST",
            "file_path": "app/repo.py",
            "summary": "Leaked host path /Users/alice/secret/repo/app/repo.py",
        },
        {
            "finding_id": "BAD-SOCKET",
            "file_path": "app/repo.py",
            "summary": "Connected via unix:///var/run/docker.sock",
        },
        {
            "finding_id": "BAD-EVIDENCE-PATH",
            "file_path": "app/repo.py",
            "evidence_chain": [{"step": 1, "file_path": "../escape.py"}],
        },
        {
            "finding_id": "BAD-EVIDENCE-TYPE",
            "file_path": "app/repo.py",
            "evidence_chain": ["not-a-dict-step"],
        },
    ]

    result = validate_cached_slice_findings([valid_sqli, *poisoned, valid_lfi_with_poc])
    assert [f["finding_id"] for f in result] == ["F-1", "F-2"]
    assert result[0]["file_path"] == "app/repo.py"
    # Returned items are deep copies.
    result[0]["title"] = "mutated"
    assert valid_sqli["title"] == "SQL injection"


# ---------------------------------------------------------------------------
# 3. review_batcher.py: High/Critical isolation & same-file Medium/Low batching
# ---------------------------------------------------------------------------


def test_group_findings_for_critic_isolates_high_critical_and_batches_same_file_low_medium():
    assert group_findings_for_critic([]) == []

    findings = [
        {"finding_id": "C1", "severity": "critical", "file_path": "app/a.py"},
        {"finding_id": "H1", "severity": "high", "file_path": "app/a.py"},
        {"finding_id": "H2", "severity": "HIGH", "file_path": "app/a.py"},
        {"finding_id": "M1", "severity": "medium", "file_path": "app/a.py"},
        {"finding_id": "M2", "severity": "medium", "file_path": "app/b.py"},
        {"finding_id": "L1", "severity": "low", "file_path": "./app/a.py"},
        {"finding_id": "I1", "severity": "info", "file_path": "app/a.py"},
        {"finding_id": "M3", "severity": "medium", "file_path": "app/a.py"},
        {"finding_id": "M4", "severity": "medium", "file_path": "app/a.py"},
        {"finding_id": "L2", "severity": "low", "file_path": "app/b.py"},
        {"finding_id": "M_NOFILE_1", "severity": "medium", "file_path": None},
        {"finding_id": "M_NOFILE_2", "severity": "low", "file_path": ""},
    ]

    batches = group_findings_for_critic(findings, dual_critic_high_severity=True, max_batch_size=4)
    id_batches = [[item["finding_id"] for item in batch] for batch in batches]

    # Every critical/high finding is strictly isolated as a singleton.
    assert ["C1"] in id_batches
    assert ["H1"] in id_batches
    assert ["H2"] in id_batches
    # Same-file medium/low/info from app/a.py (5 items) splits into [4, 1].
    assert ["M1", "L1", "I1", "M3"] in id_batches
    assert ["M4"] in id_batches
    # Same-file medium/low from app/b.py grouped together.
    assert ["M2", "L2"] in id_batches
    # Missing file_path findings stay isolated.
    assert ["M_NOFILE_1"] in id_batches
    assert ["M_NOFILE_2"] in id_batches

    # Exact preservation of all findings (no drops or duplicates).
    flat_ids = [item["finding_id"] for batch in batches for item in batch]
    assert sorted(flat_ids) == sorted(f["finding_id"] for f in findings)
    assert len(flat_ids) == len(findings)

    # Even with dual_critic_high_severity=False, critical/high remain singletons.
    batches_single_critic = group_findings_for_critic(
        findings, dual_critic_high_severity=False, max_batch_size=4
    )
    for batch in batches_single_critic:
        assert 1 <= len(batch) <= 4
        if any(str(f.get("severity") or "").lower() in {"critical", "high"} for f in batch):
            assert len(batch) == 1


def test_validate_cached_slice_findings_preserves_http_user_routes():
    findings = [
        {
            "finding_id": "F-SQLI-USERS",
            "title": "SQLi in GET /users/search",
            "description": "Untrusted query reaches SQL via /api/admin/users/safe and /users/search",
            "file_path": "app/routers/users.py",
            "evidence_chain": [
                {
                    "step": 1,
                    "file_path": "app/routers/users.py",
                    "path": "/users/search",
                    "code_snippet": '@router.get("/users/search")',
                }
            ],
            "poc_steps": ["curl -s 'http://127.0.0.1:8000/users/search?q=1'"],
        },
        {
            "finding_id": "F-BAD-HOST-URL",
            "file_path": "app/routers/users.py",
            "description": "Leaked file:///Users/alice/repo/app/routers/users.py",
        },
        {
            "finding_id": "F-BAD-HOST-HOME",
            "file_path": "app/routers/users.py",
            "description": "Leaked /home/dev/project/secret.env",
        },
    ]
    valid = validate_cached_slice_findings(findings)
    assert [f["finding_id"] for f in valid] == ["F-SQLI-USERS"]


async def test_record_slice_to_memory_fails_closed_when_validation_drops_findings(
    tmp_path: Path, monkeypatch
):
    from unittest.mock import AsyncMock

    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
    from app.services.audit_engine.blackboard import AuditBlackboard
    from app.services.audit_engine.blackboard.models import AuditSlice, CandidateFinding
    from app.services.audit_engine.pipeline import AuditPipelineConfig
    from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
    from app.services.audit_engine.slice_memory import compute_slice_fingerprint

    db_path = tmp_path / "mem.sqlite"
    mem = ProjectSecurityMemory(db_path=db_path)
    monkeypatch.setattr(
        "app.services.audit_engine.agents.orchestrator.ProjectSecurityMemory",
        lambda: mem,
    )

    target = tmp_path / "app" / "routes.py"
    target.parent.mkdir(parents=True)
    target.write_text("def handle(): pass\n", encoding="utf-8")

    sl = AuditSlice(
        slice_id="slice-cmdi",
        slice_type="entrypoint_module",
        title="CMDi slice",
        priority="P0",
        target_files=["app/routes.py"],
        status="completed",
    )
    board = AuditBlackboard("t-fail-closed", tmp_path)
    await board.add_slice(sl)
    # Seed a finding containing a real host path so validate_cached_slice_findings drops it.
    poisoned_finding = CandidateFinding(
        finding_id="f-cmdi-1",
        slice_id="slice-cmdi",
        title="CMDi /Users/alice/secret/app.py",
        vulnerability_type="command_injection",
        severity="critical",
        file_path="app/routes.py",
        line_start=1,
        line_end=1,
        symbol_name="handle",
        summary="Command injection with leaked host path /Users/alice/secret/app.py",
        impact="RCE",
        evidence_chain=[
            {
                "step": 1,
                "role": "source",
                "file_path": "app/routes.py",
                "line_start": 1,
                "line_end": 1,
                "symbol_name": "handle",
                "code_snippet": "def handle(): pass",
                "explanation": "entry",
            }
        ],
        hard_gate_passed=True,
        author_agent_id="hunter-1",
    )
    await board.add_finding(poisoned_finding)

    orch = object.__new__(AuditOrchestrator)
    orch.root = tmp_path
    orch.config = AuditPipelineConfig(
        project_root=tmp_path, project_id="proj-1", enable_project_security_memory=True
    )
    orch.board = board
    orch.nodes = {}
    orch.cancel = __import__("asyncio").Event()
    orch.budget_limited = False
    orch.warnings = []
    orch._warn = AsyncMock()
    orch._scope_file_hashes = {"app/routes.py": "sha-1"}
    orch.compositional_summaries = {}
    orch.recon_model = {}
    orch._auth_config_fp = "auth-fp"
    fp = compute_slice_fingerprint(
        ["app/routes.py"], {"app/routes.py": "sha-1"}, {}, "auth-fp", rule_version="v12"
    )
    orch._compute_slice_memory_fingerprint = AsyncMock(
        return_value=(__import__("app.services.audit_engine.slice_memory", fromlist=["*"]), fp)
    )

    await orch._record_slice_to_memory(sl)

    assert mem.lookup_reusable_slice("proj-1", "slice-cmdi", fp) is None
    orch._warn.assert_awaited_once()
