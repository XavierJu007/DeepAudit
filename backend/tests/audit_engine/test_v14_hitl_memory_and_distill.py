"""Tests for Wave 14D HITL triage memory persistence, recall digest, and private rule distillation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
import yaml

from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.rule_distiller import distill_finding_to_private_pack
from app.services.audit_engine.sast.custom_rules import _validate as validate_custom_rule


def test_triage_memory_roundtrip_match_digest_stats_and_purge(tmp_path: Path):
    db_file = tmp_path / "project_security_memory.sqlite"
    memory = ProjectSecurityMemory(db_file)

    # Read-only operations on missing DB must not create the SQLite file.
    assert memory.list_project_triage_memories("proj-1") == []
    assert memory.match_triage_memory("proj-1", {"fingerprint": "fp-1"}) is None
    assert memory.format_triage_memory_digest("proj-1") == ""
    assert not db_file.exists()

    sqli_finding = {
        "finding_id": "F-1",
        "fingerprint": "fp-sqli-1",
        "title": "SQL injection in search",
        "cwe_id": "cwe-89",
        "vulnerability_type": "sql_injection",
        "file_path": "./app/repo.py",
        "symbol_name": "OrderRepo.search(query)",
        "code_snippet": 'cursor.execute("SELECT * FROM orders WHERE q=" + q)',
    }
    fp_rec = memory.record_triage_feedback(
        "proj-1",
        sqli_finding,
        "false_positive",
        triage_reason="parameterized_upstream",
        note='Validated with password = "SuperSecretValue123!" in test fixture',
    )
    assert fp_rec["id"] >= 1
    assert fp_rec["project_id"] == "proj-1"
    assert fp_rec["fingerprint"] == "fp-sqli-1"
    assert fp_rec["cwe_id"] == "CWE-89"
    assert fp_rec["file_path"] == "app/repo.py"
    assert fp_rec["symbol_name"] == "OrderRepo.search(query)"
    assert fp_rec["verdict"] == "false_positive"
    assert fp_rec["triage_reason"] == "parameterized_upstream"
    assert "SuperSecretValue123!" not in fp_rec["note"]
    assert "[REDACTED]" in fp_rec["note"]
    assert "SELECT * FROM orders" in fp_rec["code_signature"]
    assert fp_rec["created_at"] <= fp_rec["updated_at"]

    # Verify table schema columns exist cleanly without Alembic.
    with sqlite3.connect(str(db_file)) as conn:
        cols = [row[1] for row in conn.execute("PRAGMA table_info(triage_memories)").fetchall()]
    assert cols == [
        "id",
        "project_id",
        "fingerprint",
        "cwe_id",
        "file_path",
        "symbol_name",
        "verdict",
        "triage_reason",
        "note",
        "code_signature",
        "created_at",
        "updated_at",
    ]

    # Record confirmed finding for same project and another project.
    cmdi_finding = {
        "title": "OS command injection",
        "vulnerability_type": "command_injection",
        "file_path": "/workspace/app/exec.py",
        "symbol_name": "run_job",
        "evidence_chain": [
            {
                "step": 1,
                "role": "sink",
                "file_path": "app/exec.py",
                "line_start": 12,
                "line_end": 12,
                "code_snippet": "subprocess.run(cmd, shell=True)",
                "explanation": "shell exec",
            }
        ],
    }
    tp_rec = memory.record_triage_feedback(
        "proj-1",
        cmdi_finding,
        "confirmed",
        triage_reason="verified_rce",
    )
    assert tp_rec["fingerprint"] == ""
    assert tp_rec["cwe_id"] == "command_injection"
    assert tp_rec["file_path"] == "app/exec.py"

    memory.record_triage_feedback(
        "proj-2",
        {"fingerprint": "fp-sqli-1", "cwe_id": "CWE-89", "file_path": "app/repo.py"},
        "confirmed",
        triage_reason="real_in_proj_2",
    )

    # Exact fingerprint match wins first and stays project-scoped.
    hit_fp = memory.match_triage_memory("proj-1", {"fingerprint": "fp-sqli-1"})
    assert hit_fp is not None
    assert hit_fp["match_kind"] == "fingerprint"
    assert hit_fp["verdict"] == "false_positive"

    hit_p2 = memory.match_triage_memory("proj-2", {"fingerprint": "fp-sqli-1"})
    assert hit_p2 is not None
    assert hit_p2["verdict"] == "confirmed"

    # Tuple fallback match (canonical_cwe_or_type, norm_file_path, norm_symbol) after line shift.
    shifted_sqli = {
        "fingerprint": "fp-sqli-shifted",
        "cwe_id": "CWE-89",
        "file_path": "app/repo.py",
        "symbol_name": "pkg.OrderRepo#search",
    }
    hit_tuple = memory.match_triage_memory("proj-1", shifted_sqli)
    assert hit_tuple is not None
    assert hit_tuple["match_kind"] == "tuple"
    assert hit_tuple["verdict"] == "false_positive"

    # Different symbol in same file must NOT match tuple fallback.
    other_symbol = {
        "fingerprint": "fp-other-sym",
        "cwe_id": "CWE-89",
        "file_path": "app/repo.py",
        "symbol_name": "OrderRepo.delete",
    }
    assert memory.match_triage_memory("proj-1", other_symbol) is None

    # Verdict filter on list.
    assert len(memory.list_project_triage_memories("proj-1")) == 2
    assert len(memory.list_project_triage_memories("proj-1", verdict="false_positive")) == 1
    assert len(memory.list_project_triage_memories("proj-1", verdict="confirmed")) == 1

    # Re-triaging same fingerprint updates in place and preserves created_at.
    updated = memory.record_triage_feedback(
        "proj-1",
        sqli_finding,
        "confirmed",
        triage_reason="bypass_found",
        note="ORM raw clause bypassed",
    )
    assert updated["id"] == fp_rec["id"]
    assert updated["created_at"] == fp_rec["created_at"]
    assert updated["updated_at"] >= fp_rec["updated_at"]
    assert updated["verdict"] == "confirmed"
    assert len(memory.list_project_triage_memories("proj-1")) == 2

    # Digest formatting stays compact and includes verdict, CWE/type, file, and reason.
    digest = memory.format_triage_memory_digest("proj-1", max_items=10)
    assert "Historical Triage Memory (2 items)" in digest
    assert "[CONFIRMED]" in digest
    assert "CWE-89" in digest
    assert "app/repo.py" in digest
    assert "bypass_found" in digest
    assert "verified_rce" in digest

    # Stats and purge include triage_memories.
    stats_p1 = memory.get_project_memory_stats("proj-1")
    assert stats_p1["triage_entries"] == 2
    assert stats_p1["projects"] == 1
    assert stats_p1["latest_verified_at"] is not None

    stats_all = memory.get_project_memory_stats()
    assert stats_all["triage_entries"] == 3
    assert stats_all["projects"] == 2

    deleted_p1 = memory.purge_project_memory("proj-1")
    assert deleted_p1 == 2
    assert memory.list_project_triage_memories("proj-1") == []
    assert len(memory.list_project_triage_memories("proj-2")) == 1


def test_triage_memory_validation_and_pre_v14_compat(tmp_path: Path):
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
    assert memory.list_project_triage_memories("proj-1") == []
    assert memory.match_triage_memory("proj-1", {"fingerprint": "x"}) is None
    assert memory.get_stats("proj-1")["triage_entries"] == 0

    with pytest.raises(ValueError, match="verdict"):
        memory.record_triage_feedback("proj-1", {"fingerprint": "x"}, "maybe")
    with pytest.raises(ValueError, match="project_id"):
        memory.record_triage_feedback("", {"fingerprint": "x"}, "confirmed")
    with pytest.raises(ValueError, match="verdict"):
        memory.list_project_triage_memories("proj-1", verdict="invalid")


def test_triage_memory_empty_fingerprint_upsert_normalizes_symbol(tmp_path: Path):
    memory = ProjectSecurityMemory(tmp_path / "mem.sqlite")
    first = memory.record_triage_feedback(
        "proj-1",
        {
            "cwe_id": "CWE-79",
            "file_path": "./src/view.ts",
            "symbol_name": "App.render(html)",
        },
        "false_positive",
        triage_reason="escaped",
    )
    second = memory.record_triage_feedback(
        "proj-1",
        {
            "cwe_id": "cwe-79",
            "file_path": "src/view.ts",
            "symbol_name": "web.App#render",
        },
        "confirmed",
        triage_reason="dom_sink",
    )
    assert second["id"] == first["id"]
    assert second["verdict"] == "confirmed"
    assert len(memory.list_project_triage_memories("proj-1")) == 1


def test_distill_confirmed_ast_grep_rule_and_secret_redaction(tmp_path: Path):
    finding = {
        "finding_id": "FIND-101",
        "title": "SQL injection with leaked secret",
        "cwe_id": "CWE-89",
        "severity": "high",
        "file_path": "app/db.py",
        "symbol_name": "run_query",
        "code_snippet": 'cursor.execute(sql, password="TopSecretPassword!99", key="sk-abc1234567890xyz")',
        "note": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigval123",
    }
    res = distill_finding_to_private_pack(
        finding,
        verdict="confirmed",
        triage_reason="verified with api_key=AKIAIOSFODNN7EXAMPLE",
        repo_root=tmp_path,
    )
    assert res["rule_kind"] == "ast_grep"
    assert res["verdict"] == "confirmed"
    assert res["private_pack_isolated"] is True
    assert res["relative_path"].startswith("packs/private/distilled_rules/")
    assert res["relative_path"].endswith(".yml")
    assert res["gitignored_reminder"] is not None

    out_path = tmp_path / res["relative_path"]
    assert out_path.is_file()
    written = out_path.read_text(encoding="utf-8")
    assert written == res["yaml_preview"]

    # Secrets must NEVER appear in YAML output.
    for raw_secret in (
        "TopSecretPassword!99",
        "sk-abc1234567890xyz",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigval123",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert raw_secret not in written
        assert raw_secret not in res["triage_reason"]

    # YAML parses cleanly and satisfies ShadowLens ast_grep rule validator.
    parsed = yaml.safe_load(written)
    assert isinstance(parsed, dict)
    assert parsed["id"] == res["rule_id"]
    assert parsed["language"] == "python"
    assert parsed["severity"] == "error"
    assert parsed["rule"]["pattern"]
    validate_custom_rule("ast_grep", written)


def test_distill_false_positive_suppression_and_gitignore_detection(tmp_path: Path):
    (tmp_path / ".gitignore").write_text("node_modules/\n/packs/private/\n", encoding="utf-8")
    finding = {
        "finding_id": "FIND-202",
        "fingerprint": "fp-safe-auth",
        "title": "Possible auth bypass",
        "cwe_id": "CWE-862",
        "file_path": "src/admin.go",
        "symbol_name": "AdminHandler",
        "code_snippet": 'token := os.Getenv("TOKEN") // db_pass=my_super_secret_pw',
        "note": "Protected by global RequireAdmin middleware",
    }
    res = distill_finding_to_private_pack(
        finding,
        verdict="false_positive",
        triage_reason="global_middleware_guard",
        repo_root=tmp_path,
    )
    assert res["rule_kind"] == "defense_suppression"
    assert res["verdict"] == "false_positive"
    assert res["private_pack_isolated"] is True
    assert res["gitignored_reminder"] is None

    parsed = yaml.safe_load((tmp_path / res["relative_path"]).read_text(encoding="utf-8"))
    assert parsed["kind"] == "defense_suppression"
    assert parsed["action"] == "suppress_in_critic"
    assert parsed["match"]["fingerprint"] == "fp-safe-auth"
    assert parsed["match"]["file_path"] == "src/admin.go"
    assert parsed["match"]["symbol_name"] == "AdminHandler"
    assert "my_super_secret_pw" not in res["yaml_preview"]


def test_distill_rejects_traversal_null_bytes_symlinks_and_bad_verdict(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Traversal / unsafe characters in rule_id or finding_id.
    with pytest.raises(ValueError, match="unsafe path characters"):
        distill_finding_to_private_pack(
            {"rule_id": "../../escape", "file_path": "app.py"},
            verdict="confirmed",
            repo_root=repo,
        )
    with pytest.raises(ValueError, match="unsafe path characters"):
        distill_finding_to_private_pack(
            {"finding_id": "bad/id", "file_path": "app.py"},
            verdict="confirmed",
            repo_root=repo,
        )
    with pytest.raises(ValueError, match="null byte"):
        distill_finding_to_private_pack(
            {"file_path": "app.py\x00.txt"},
            verdict="confirmed",
            repo_root=repo,
        )
    with pytest.raises(ValueError, match="verdict"):
        distill_finding_to_private_pack(
            {"file_path": "app.py"},
            verdict="unknown",
            repo_root=repo,
        )

    # Symlink inside packs/private must be rejected.
    packs_dir = repo / "packs"
    packs_dir.mkdir()
    (packs_dir / "private").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        distill_finding_to_private_pack(
            {"finding_id": "SAFE-1", "file_path": "app.py", "code_snippet": "eval(x)"},
            verdict="confirmed",
            repo_root=repo,
        )
    assert list(outside.iterdir()) == []
