"""Exercise the actual 008 and 009 revisions on a foreign-key-enforcing SQLite database."""

from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command, context
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from app.models import (
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskPhase,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditIssue,
    AuditProfile,
    AuditSastSignal,
    AuditSlice,
    AuditTask,
    CriticVerdict,
    EngineMode,
    FindingReview,
    PatchVerificationRun,
    ProjectTestProfile,
    SecurityAuditLog,
    TaskControlEvent,
    User,
    VerificationTier,
)
from sqlalchemy.orm import Session

V1 = "009_encrypt_embedding_keys"
V2 = "010_audit_v2_evolution"
V12 = "012_add_user_token_version"
V13 = "013_shadowlens_audit_quality"
V14 = "014_shadowlens_team_gov"
HEAD = "015_shadowlens_research_wb"
LEGACY_TABLES = (
    "agent_tasks",
    "agent_findings",
    "agent_events",
    "agent_tree_nodes",
    "agent_checkpoints",
)


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'audit.db'}")

    @sa.event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    # Supply a synchronous SQLite connection in place of env.py's configured
    # async production connection. Alembic still traverses and stamps the real revisions.
    def run_sqlite_env(_):
        with engine.connect() as connection:
            context.configure(connection=connection)
            with context.begin_transaction():
                context.run_migrations()

    monkeypatch.setattr(ScriptDirectory, "run_env", run_sqlite_env)
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "alembic"))
    try:
        command.upgrade(config, V1)
        yield engine, config
    finally:
        engine.dispose()


def seed_v1(engine):
    metadata = sa.MetaData()
    with engine.begin() as conn:
        metadata.reflect(conn, only=(*LEGACY_TABLES, "users", "projects"))
        tables = metadata.tables
        conn.execute(
            tables["users"].insert(),
            {
                "id": "owner",
                "email": "owner@example.test",
                "hashed_password": "test-hash",
            },
        )
        conn.execute(
            tables["projects"].insert(),
            {
                "id": "project",
                "name": "Example repository",
                "owner_id": "owner",
            },
        )
        conn.execute(
            tables["agent_tasks"].insert(),
            {
                "id": "v1-task",
                "project_id": "project",
                "created_by": "owner",
                "name": "Release audit",
                "branch_name": "release/3.8",
                "status": "completed",
                "current_phase": "reporting",
                "audit_scope": {"paths": ["src"]},
                "total_files": 18,
                "indexed_files": 18,
                "total_chunks": 41,
                "files_with_findings": 2,
                "findings_count": 2,
                "verified_count": 1,
                "false_positive_count": 0,
            },
        )
        for finding_id, verified in (("confirmed", True), ("unreviewed", False)):
            conn.execute(
                tables["agent_findings"].insert(),
                {
                    "id": finding_id,
                    "task_id": "v1-task",
                    "title": "Review configuration",
                    "vulnerability_type": "other",
                    "severity": "medium",
                    "file_path": f"src/{finding_id}.py",
                    "line_start": 12,
                    "is_verified": verified,
                    "status": "verified" if verified else "new",
                    "verification_result": {"confirmed": True} if verified else None,
                },
            )
        conn.execute(
            tables["agent_events"].insert(),
            {
                "id": "event",
                "task_id": "v1-task",
                "event_type": "finding_verified",
                "phase": "verification",
                "message": "Review complete",
                "finding_id": "confirmed",
                "sequence": 7,
                "event_metadata": {"source": "review"},
            },
        )
        conn.execute(
            tables["agent_tree_nodes"].insert(),
            {
                "id": "v1-node",
                "task_id": "v1-task",
                "agent_id": "root",
                "agent_name": "Coordinator",
                "agent_type": "orchestrator",
                "status": "completed",
                "knowledge_modules": ["config"],
            },
        )
        conn.execute(
            tables["agent_checkpoints"].insert(),
            {
                "id": "checkpoint",
                "task_id": "v1-task",
                "agent_id": "root",
                "agent_name": "Coordinator",
                "agent_type": "orchestrator",
                "status": "completed",
                "iteration": 3,
                "state_data": '{"phase":"reporting"}',
                "checkpoint_type": "final",
            },
        )
    return [tables[name] for name in LEGACY_TABLES]


def legacy_rows(conn, tables):
    # Tables reflected at 008 select precisely the old columns, including timestamps and JSON.
    return {table.name: conn.execute(table.select().order_by(table.c.id)).all() for table in tables}


def test_all_legacy_rows_survive_upgrade_and_downgrade(database):
    engine, config = database
    tables = seed_v1(engine)
    with engine.connect() as conn:
        before = legacy_rows(conn, tables)
        old_tables = sa.inspect(conn).get_table_names()

    command.upgrade(config, V2)
    with engine.connect() as conn:
        assert MigrationContext.configure(conn).get_current_revision() == V2
        assert legacy_rows(conn, tables) == before
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []
        meta_v2 = sa.MetaData()
        meta_v2.reflect(conn, only=("agent_tasks", "agent_findings", "agent_events"))
        tasks_t = meta_v2.tables["agent_tasks"]
        findings_t = meta_v2.tables["agent_findings"]
        events_t = meta_v2.tables["agent_events"]
        assert (
            conn.execute(
                sa.select(tasks_t.c.engine_version).where(tasks_t.c.id == "v1-task")
            ).scalar_one()
            == "v1"
        )
        assert (
            conn.execute(
                sa.select(findings_t.c.verification_tier).where(findings_t.c.id == "confirmed")
            ).scalar_one()
            == VerificationTier.LEGACY_VERIFIED
        )
        assert (
            conn.execute(
                sa.select(findings_t.c.verification_tier).where(findings_t.c.id == "unreviewed")
            ).scalar_one()
            == VerificationTier.UNVERIFIED
        )
        event_row = conn.execute(
            sa.select(
                events_t.c.event_metadata,
                events_t.c.finding_id,
                events_t.c.sequence,
                events_t.c.event_type,
                events_t.c.agent_id,
                events_t.c.payload,
            ).where(events_t.c.id == "event")
        ).one()
        assert event_row.event_metadata == {"source": "review"}
        assert event_row.finding_id == "confirmed"
        assert event_row.sequence == 7 and event_row.event_type == "finding_verified"
        assert event_row.agent_id is None and event_row.payload is None

    command.downgrade(config, V1)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V1
        assert inspector.get_table_names() == old_tables
        for table in tables:
            assert [c["name"] for c in inspector.get_columns(table.name)] == list(table.c.keys())
        assert legacy_rows(conn, tables) == before
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []
        assert any(
            i["unique"] and i["column_names"] == ["agent_id"]
            for i in inspector.get_indexes("agent_tree_nodes")
        )


def test_v2_records_and_task_scoped_agent_ids(database):
    engine, config = database
    seed_v1(engine)
    # Query live head ORM models on HEAD (013), then step back to 010 to verify the 010->009 guard.
    command.upgrade(config, HEAD)
    evidence = [
        {
            "step": 1,
            "role": "source",
            "file_path": "src/config.py",
            "line_start": 12,
            "line_end": 12,
            "symbol": "read_config",
            "code_snippet": "config = read_config()",
            "explanation": "Reads settings.",
        }
    ]
    slice_ = AuditSlice(
        slice_key="config",
        slice_type="entrypoint_module",
        title="Configuration",
        target_files=["src/config.py"],
    )
    signal = AuditSastSignal(
        tool_name="semgrep",
        rule_id="config-review",
        severity="medium",
        file_path="src/config.py",
        line_start=12,
        message="Review configuration",
        raw_metadata={"scan": 1},
    )
    finding = AgentFinding(
        title="Configuration finding",
        vulnerability_type="other",
        severity="low",
        slice=slice_,
        signal=signal,
        cwe_id="CWE-16",
        original_severity="medium",
        evidence_chain=evidence,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.DOWNGRADED,
        critic_reasoning="Limited scope",
        critic_confidence=0.9,
        counter_evidence=[{"scope": "internal"}],
        attack_preconditions="Local access",
        verification_tier=VerificationTier.TIER_B_SCRIPT,
        poc_output="Check passed",
    )
    with Session(engine) as session:
        session.add(
            AgentTask(
                id="v2-task",
                project_id="project",
                created_by="owner",
                slices=[slice_],
                sast_signals=[signal],
                findings=[finding],
                blackboard_notes=[
                    AuditBlackboardNote(
                        note_type="entrypoint",
                        note_key="config",
                        payload={"path": "src/config.py"},
                        author_agent_id="root",
                    )
                ],
                tree_nodes=[
                    AgentTreeNode(
                        agent_id="root",
                        agent_name="Coordinator",
                        agent_type="agent",
                        role="architect",
                        slice=slice_,
                        checkpoint_state={"step": 2},
                    )
                ],
                events=[
                    AgentEvent(event_type="progress", agent_id="root", payload={"completed": 1})
                ],
            )
        )
        session.commit()

    # A fresh session exercises persisted relationships, generated IDs and JSON decoding.
    with Session(engine) as session:
        task = session.get(AgentTask, "v2-task")
        assert (
            task.engine_version,
            task.engine_mode,
            task.audit_profile,
            task.max_concurrency,
        ) == (
            "v2",
            EngineMode.STANDARD,
            AuditProfile.STANDARD,
            6,
        )
        assert task.progress_percentage == 0.0
        assert (
            task.slices[0].target_files == ["src/config.py"] and task.slices[0].status == "pending"
        )
        assert task.sast_signals[0].raw_metadata == {"scan": 1}
        assert task.blackboard_notes[0].payload == {"path": "src/config.py"}
        assert task.tree_nodes[0].checkpoint_state == {"step": 2}
        assert task.tree_nodes[0].slice_id == task.slices[0].id
        event = task.events[0].to_sse_dict()
        assert event["agent_id"] == "root" and event["payload"] == {"completed": 1}
        serialized = task.findings[0].to_dict()
        expected = {
            "title": "Configuration finding",
            "is_verified": False,
            "slice_id": task.slices[0].id,
            "signal_id": task.sast_signals[0].id,
            "cwe_id": "CWE-16",
            "original_severity": "medium",
            "evidence_chain": evidence,
            "hard_gate_passed": True,
            "critic_verdict": "downgraded",
            "critic_confidence": 0.9,
            "critic_reasoning": "Limited scope",
            "counter_evidence": [{"scope": "internal"}],
            "attack_preconditions": "Local access",
            "verification_tier": "tier_b_script",
            "poc_output": "Check passed",
        }
        assert {key: serialized[key] for key in expected} == expected
        assert set(
            session.scalars(
                sa.select(AgentTreeNode.task_id).where(AgentTreeNode.agent_id == "root")
            )
        ) == {
            "v1-task",
            "v2-task",
        }
        with pytest.raises(sa.exc.IntegrityError), session.begin_nested():
            session.add(
                AgentTreeNode(
                    task_id=task.id, agent_id="root", agent_name="Duplicate", agent_type="agent"
                )
            )
            session.flush()

    # Delete-orphan and SET NULL must preserve the review if its inputs are removed.
    with Session(engine) as session:
        task = session.get(AgentTask, "v2-task")
        task.slices.clear()
        task.sast_signals.clear()
        session.flush()
        session.expire_all()
        assert task.findings[0].slice_id is None and task.findings[0].signal_id is None
        assert task.tree_nodes[0].slice_id is None
        session.rollback()

    command.downgrade(config, V2)
    with engine.connect() as conn:
        assert MigrationContext.configure(conn).get_current_revision() == V2

    # 008 cannot represent both root IDs. Refuse before modifying the schema or data.
    with pytest.raises(CommandError, match="agent_id 'root'"):
        command.downgrade(config, V1)
    with engine.begin() as conn:
        assert MigrationContext.configure(conn).get_current_revision() == V2
        conn.exec_driver_sql(
            "UPDATE agent_tree_nodes SET agent_id = 'v2-root' WHERE task_id = 'v2-task'"
        )

    command.downgrade(config, V1)
    with engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT agent_id FROM agent_tree_nodes ORDER BY agent_id"
        ).scalars().all() == [
            "root",
            "v2-root",
        ]
        assert conn.exec_driver_sql("SELECT count(*) FROM agent_findings").scalar_one() == 3


@pytest.mark.parametrize("constraint_name", [None, "agent_tree_nodes_agent_id_key"])
def test_legacy_agent_id_unique_constraint(database, constraint_name):
    engine, config = database
    # Some 008 installations have an inline UNIQUE instead of 007's explicit unique index.
    with engine.begin() as conn:
        nodes = sa.Table("agent_tree_nodes", sa.MetaData(), autoload_with=conn)
        nodes.drop(conn)
        nodes.indexes.remove(
            next(i for i in nodes.indexes if i.name == "ix_agent_tree_nodes_agent_id")
        )
        nodes.append_constraint(sa.UniqueConstraint(nodes.c.agent_id, name=constraint_name))
        nodes.create(conn)

    command.upgrade(config, V2)
    inspector = sa.inspect(engine)
    assert [
        (c["name"], c["column_names"]) for c in inspector.get_unique_constraints("agent_tree_nodes")
    ] == [
        ("uq_agent_tree_nodes_task_agent", ["task_id", "agent_id"]),
    ]
    assert all(not i["unique"] for i in inspector.get_indexes("agent_tree_nodes"))


def test_failed_upgrade_preserves_008_for_retry(database):
    engine, config = database
    tables = seed_v1(engine)
    with engine.begin() as conn:
        # A legacy installation missing its global index can contain a pair
        # that even the new per-task constraint cannot represent.
        conn.exec_driver_sql("DROP INDEX ix_agent_tree_nodes_agent_id")
        conn.execute(
            sa.text(
                "INSERT INTO agent_tree_nodes (id, task_id, agent_id, agent_name, agent_type) "
                "VALUES ('extra-node', 'v1-task', 'root', 'Second coordinator', 'orchestrator')"
            )
        )
        before = legacy_rows(conn, tables)
        original_tables = sa.inspect(conn).get_table_names()

    with pytest.raises(sa.exc.IntegrityError):
        command.upgrade(config, V2)
    with engine.begin() as conn:
        assert MigrationContext.configure(conn).get_current_revision() == V1
        assert sa.inspect(conn).get_table_names() == original_tables
        assert legacy_rows(conn, tables) == before
        conn.exec_driver_sql(
            "UPDATE agent_tree_nodes SET agent_id = 'second' WHERE id = 'extra-node'"
        )

    command.upgrade(config, V2)
    with engine.connect() as conn:
        assert set(
            conn.exec_driver_sql(
                "SELECT agent_id FROM agent_tree_nodes WHERE task_id = 'v1-task'"
            ).scalars()
        ) == {
            "root",
            "second",
        }


def test_migration_013_round_trip_and_finding_reviews(database):
    engine, config = database
    seed_v1(engine)
    command.upgrade(config, V12)

    with engine.begin() as conn:
        assert MigrationContext.configure(conn).get_current_revision() == V12
        meta = sa.MetaData()
        meta.reflect(
            conn, only=("users", "audit_tasks", "audit_issues", "agent_tasks", "agent_findings")
        )
        conn.execute(
            meta.tables["users"].insert(),
            {
                "id": "reviewer",
                "email": "reviewer@example.test",
                "hashed_password": "test-hash",
                "full_name": "Sec Reviewer",
            },
        )
        conn.execute(
            meta.tables["audit_tasks"].insert(),
            {
                "id": "scan-legacy",
                "project_id": "project",
                "created_by": "owner",
                "task_type": "repository",
                "status": "completed",
            },
        )
        conn.execute(
            meta.tables["audit_issues"].insert(),
            {
                "id": "issue-legacy",
                "task_id": "scan-legacy",
                "file_path": "app.py",
                "issue_type": "security",
                "severity": "high",
                "status": "open",
                "message": "Legacy issue",
            },
        )
        tracked = ("audit_tasks", "audit_issues", "agent_tasks", "agent_findings")
        before = {
            name: conn.execute(meta.tables[name].select().order_by(meta.tables[name].c.id)).all()
            for name in tracked
        }
        old_cols = {
            name: [c["name"] for c in sa.inspect(conn).get_columns(name)] for name in tracked
        }

    command.upgrade(config, V13)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V13
        assert "finding_reviews" in inspector.get_table_names()

        fr_cols = {c["name"] for c in inspector.get_columns("finding_reviews")}
        assert fr_cols == {
            "id",
            "finding_kind",
            "finding_id",
            "task_id",
            "project_id",
            "reviewer_id",
            "from_status",
            "to_status",
            "note",
            "created_at",
        }
        fr_fks = inspector.get_foreign_keys("finding_reviews")
        assert any(
            fk["constrained_columns"] == ["reviewer_id"]
            and fk["referred_table"] == "users"
            and fk["referred_columns"] == ["id"]
            and (fk.get("options") or {}).get("ondelete", "").upper() == "SET NULL"
            for fk in fr_fks
        )
        fr_indexes = {
            idx["name"]: idx["column_names"] for idx in inspector.get_indexes("finding_reviews")
        }
        assert fr_indexes["ix_finding_reviews_target"] == [
            "finding_kind",
            "finding_id",
            "created_at",
        ]
        assert fr_indexes["ix_finding_reviews_task_id"] == ["task_id"]

        assert {c["name"] for c in inspector.get_columns("audit_issues")} == {
            c.name for c in AuditIssue.__table__.columns
        }
        assert {c["name"] for c in inspector.get_columns("audit_tasks")} == {
            c.name for c in AuditTask.__table__.columns
        }
        assert {c["name"] for c in inspector.get_columns("agent_tasks")} == {
            c.name for c in AgentTask.__table__.columns
        }
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Verify defaults on legacy rows + ORM round-trip + ON DELETE SET NULL on reviewer_id.
    with Session(engine) as session:
        legacy_scan = session.get(AuditTask, "scan-legacy")
        assert (
            legacy_scan.tokens_used,
            legacy_scan.tokens_prompt,
            legacy_scan.tokens_completion,
            legacy_scan.tokens_cached,
            legacy_scan.duration_ms,
        ) == (0, 0, 0, 0, 0)
        assert legacy_scan.estimated_cost_usd is None
        assert legacy_scan.commit_sha is None
        assert legacy_scan.diff_base is None
        assert legacy_scan.provenance is None

        # Write ORM records with new 013 columns without mutating pre-existing legacy rows.
        new_scan = AuditTask(
            id="scan-013",
            project_id="project",
            created_by="owner",
            task_type="repository",
            status="completed",
            tokens_used=120,
            tokens_prompt=80,
            tokens_completion=40,
            tokens_cached=20,
            estimated_cost_usd=0.01,
            duration_ms=450,
            commit_sha="abc1234",
            diff_base="main",
            provenance={"model": "gpt-4o-mini"},
        )
        new_issue = AuditIssue(
            id="issue-013",
            task_id="scan-013",
            file_path="app.py",
            line_number=12,
            line_end=15,
            issue_type="security",
            severity="medium",
            status="needs_review",
            message="New issue",
            code_context='{"start_line":1,"end_line":15}',
            fix_code="--- a/app.py\n+++ b/app.py\n@@ -15,1 +15,1 @@\n-bad\n+good",
            counter_evidence=["auth.py:10 [auth]"],
            grounding_status="grounded",
            confidence=0.85,
        )
        new_agent = AgentTask(
            id="agent-013",
            project_id="project",
            created_by="owner",
            commit_sha="def5678",
            diff_base="origin/main",
            provenance={"policy_version": "v1"},
            max_cost_usd=2.5,
        )
        session.add_all([new_scan, new_issue, new_agent])
        session.commit()

    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO finding_reviews "
                "(id, finding_kind, finding_id, task_id, project_id, reviewer_id, from_status, to_status, note) "
                "VALUES ('rev-1', 'audit_issue', 'issue-013', 'scan-013', 'project', 'reviewer', "
                "'open', 'accepted_risk', 'Accepted for v1')"
            )
        )

    with Session(engine) as session:
        assert session.get(AuditTask, "scan-013").commit_sha == "abc1234"
        assert session.get(AuditIssue, "issue-013").line_end == 15
        assert session.get(AgentTask, "agent-013").max_cost_usd == 2.5

    with engine.begin() as conn:
        conn.exec_driver_sql("DELETE FROM users WHERE id = 'reviewer'")
        reviewer_after = conn.exec_driver_sql(
            "SELECT reviewer_id, note FROM finding_reviews WHERE id = 'rev-1'"
        ).one()
        assert reviewer_after == (None, "Accepted for v1")
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Downgrade 013 -> 012: drops finding_reviews and new columns, keeps all pre-existing rows intact.
    command.downgrade(config, V12)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V12
        assert "finding_reviews" not in inspector.get_table_names()
        for name in tracked:
            assert [c["name"] for c in inspector.get_columns(name)] == old_cols[name]
            after = conn.execute(
                meta.tables[name]
                .select()
                .where(meta.tables[name].c.id.in_([row.id for row in before[name]]))
                .order_by(meta.tables[name].c.id)
            ).all()
            assert after == before[name]
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Re-upgrade 012 -> 013 cleanly restores the schema without losing rows.
    command.upgrade(config, V13)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V13
        assert "finding_reviews" in inspector.get_table_names()
        assert conn.exec_driver_sql("SELECT count(*) FROM audit_tasks").scalar_one() == 2
        assert conn.exec_driver_sql("SELECT count(*) FROM audit_issues").scalar_one() == 2
        assert conn.exec_driver_sql("SELECT count(*) FROM agent_tasks").scalar_one() == 2
        assert conn.exec_driver_sql("SELECT count(*) FROM agent_findings").scalar_one() == 2
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []


def test_migration_014_round_trip_and_team_governance(database):
    engine, config = database
    seed_v1(engine)
    command.upgrade(config, V13)

    with engine.begin() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V13
        assert "username" not in {c["name"] for c in inspector.get_columns("users")}
        assert "security_audit_logs" not in inspector.get_table_names()
        users_before = conn.exec_driver_sql(
            "SELECT id, email, hashed_password FROM users ORDER BY id"
        ).all()

    command.upgrade(config, V14)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V14
        assert "username" in {c["name"] for c in inspector.get_columns("users")}
        user_indexes = {idx["name"]: idx for idx in inspector.get_indexes("users")}
        assert "ix_users_username" in user_indexes
        # SQLAlchemy's SQLite inspector skips expression-based partial indexes; verify via PRAGMA.
        pragma_indexes = {
            row[1]: row for row in conn.exec_driver_sql("PRAGMA index_list('users')").all()
        }
        assert "uq_users_username_lower" in pragma_indexes
        assert pragma_indexes["uq_users_username_lower"][2] == 1
        index_sql = conn.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='uq_users_username_lower'"
        ).scalar_one()
        assert "lower(username)" in index_sql.lower()
        assert "where username is not null" in index_sql.lower()

        assert "security_audit_logs" in inspector.get_table_names()
        log_cols = {c["name"] for c in inspector.get_columns("security_audit_logs")}
        assert log_cols == {c.name for c in SecurityAuditLog.__table__.columns}
        log_indexes = {idx["name"] for idx in inspector.get_indexes("security_audit_logs")}
        assert {
            "ix_security_audit_logs_actor_id",
            "ix_security_audit_logs_action",
            "ix_security_audit_logs_resource_type",
            "ix_security_audit_logs_created_at",
            "ix_security_audit_logs_action_created",
        }.issubset(log_indexes)
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Multiple NULL usernames allowed; case-insensitive duplicates rejected.
    with Session(engine) as session:
        session.add_all(
            [
                User(
                    id="u-null-1",
                    email="null1@example.test",
                    hashed_password="h",
                    username=None,
                ),
                User(
                    id="u-alice",
                    email="alice@example.test",
                    hashed_password="h",
                    username="Alice_01",
                ),
                SecurityAuditLog(
                    id="log-1",
                    actor_id="u-alice",
                    actor_email="alice@example.test",
                    action="auth.login",
                    resource_type="user",
                    resource_id="u-alice",
                    status="success",
                    summary="User logged in",
                    details={"method": "username"},
                ),
            ]
        )
        session.commit()

        with pytest.raises(sa.exc.IntegrityError), session.begin_nested():
            session.add(
                User(
                    id="u-alice-dup",
                    email="alice2@example.test",
                    hashed_password="h",
                    username="alice_01",
                )
            )
            session.flush()

        log = session.get(SecurityAuditLog, "log-1")
        assert log is not None and log.details == {"method": "username"}

    # Downgrade 014 -> 013 drops security_audit_logs and users.username cleanly.
    command.downgrade(config, V13)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V13
        assert "security_audit_logs" not in inspector.get_table_names()
        assert "username" not in {c["name"] for c in inspector.get_columns("users")}
        users_after = conn.exec_driver_sql(
            "SELECT id, email, hashed_password FROM users WHERE id = 'owner' ORDER BY id"
        ).all()
        assert users_after == users_before
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Re-upgrade 013 -> 014 restores schema without losing existing users.
    command.upgrade(config, V14)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V14
        assert "security_audit_logs" in inspector.get_table_names()
        assert "username" in {c["name"] for c in inspector.get_columns("users")}
        assert conn.exec_driver_sql("SELECT count(*) FROM users").scalar_one() == 3


def test_migration_015_round_trip_and_research_wb(database):
    engine, config = database
    seed_v1(engine)
    command.upgrade(config, V14)

    new_tables = {
        "task_control_events",
        "project_test_profiles",
        "patch_verification_runs",
    }
    fp_cols = {
        "finding_fingerprint",
        "reviewed_tree_hash",
        "memory_enabled",
        "memory_expires_at",
    }
    with engine.begin() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V14
        assert new_tables.isdisjoint(inspector.get_table_names())
        old_fr_cols = [c["name"] for c in inspector.get_columns("finding_reviews")]
        assert fp_cols.isdisjoint(old_fr_cols)
        conn.execute(
            sa.text(
                "INSERT INTO finding_reviews "
                "(id, finding_kind, finding_id, task_id, project_id, reviewer_id, from_status, to_status, note) "
                "VALUES ('rev-legacy', 'agent_finding', 'confirmed', 'v1-task', 'project', 'owner', 'new', 'verified', 'Legacy review')"
            )
        )
        fr_before = conn.exec_driver_sql(
            "SELECT id, finding_kind, finding_id, task_id, project_id, reviewer_id, from_status, to_status, note "
            "FROM finding_reviews WHERE id = 'rev-legacy'"
        ).one()

    command.upgrade(config, HEAD)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == HEAD
        assert new_tables.issubset(inspector.get_table_names())

        fr_col_names = {c["name"] for c in inspector.get_columns("finding_reviews")}
        assert fr_col_names == {c.name for c in FindingReview.__table__.columns}
        fr_indexes = {
            idx["name"]: idx["column_names"] for idx in inspector.get_indexes("finding_reviews")
        }
        assert fr_indexes["ix_finding_reviews_fp_lookup"] == [
            "project_id",
            "finding_fingerprint",
            "memory_enabled",
            "created_at",
        ]

        assert {c["name"] for c in inspector.get_columns("task_control_events")} == {
            c.name for c in TaskControlEvent.__table__.columns
        }
        tc_indexes = {
            idx["name"]: idx["column_names"] for idx in inspector.get_indexes("task_control_events")
        }
        assert tc_indexes["ix_task_control_events_task_status"] == [
            "task_id",
            "status",
            "created_at",
        ]

        assert {c["name"] for c in inspector.get_columns("project_test_profiles")} == {
            c.name for c in ProjectTestProfile.__table__.columns
        }
        assert any(
            uq["name"] == "uq_project_test_profiles_project_name"
            and uq["column_names"] == ["project_id", "name"]
            for uq in inspector.get_unique_constraints("project_test_profiles")
        )

        pvr_col_names = {c["name"] for c in inspector.get_columns("patch_verification_runs")}
        assert pvr_col_names == {
            "id",
            "project_id",
            "finding_kind",
            "finding_id",
            "task_id",
            "profile_id",
            "profile_name",
            "actor_id",
            "source_tree_hash",
            "patch_sha256",
            "outcome",
            "exit_code",
            "duration_ms",
            "summary",
            "stdout_excerpt",
            "stderr_excerpt",
            "created_at",
        }
        pvr_indexes = {
            idx["name"]: idx["column_names"]
            for idx in inspector.get_indexes("patch_verification_runs")
        }
        assert pvr_indexes["ix_patch_verification_runs_project_created"] == [
            "project_id",
            "created_at",
        ]
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    with Session(engine) as session:
        legacy_rev = session.get(FindingReview, "rev-legacy")
        assert legacy_rev is not None
        assert legacy_rev.memory_enabled is False
        assert legacy_rev.finding_fingerprint is None
        assert legacy_rev.reviewed_tree_hash is None
        assert legacy_rev.memory_expires_at is None

        session.add(
            User(id="wb-actor", email="wb@example.test", hashed_password="h", full_name="WB Actor")
        )
        session.flush()
        profile = ProjectTestProfile(
            id="prof-1",
            project_id="project",
            name="pytest-default",
            preset="pytest",
            docker_image="python:3.12-slim",
            command_argv=["pytest", "-q"],
            created_by="wb-actor",
        )
        control = TaskControlEvent(
            id="ctrl-1",
            task_id="v1-task",
            project_id="project",
            actor_id="wb-actor",
            action="STEER",
            payload={"directive": "Focus on auth"},
        )
        session.add(profile)
        session.flush()
        session.add(control)
        session.commit()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO patch_verification_runs "
                "(id, project_id, finding_kind, finding_id, task_id, profile_id, profile_name, "
                "actor_id, source_tree_hash, patch_sha256, outcome, exit_code, duration_ms, summary) "
                "VALUES ('run-1', 'project', 'agent_finding', 'confirmed', 'v1-task', 'prof-1', "
                "'pytest-default', 'wb-actor', :tree, :patch, 'passed', 0, 250, 'All tests passed')"
            ),
            {"tree": "a" * 64, "patch": "b" * 64},
        )
    with Session(engine) as session:

        with pytest.raises(sa.exc.IntegrityError), session.begin_nested():
            session.add(
                ProjectTestProfile(
                    id="prof-dup",
                    project_id="project",
                    name="pytest-default",
                    docker_image="python:3.12-slim",
                    command_argv=["pytest"],
                )
            )
            session.flush()

    with engine.begin() as conn:
        conn.exec_driver_sql("DELETE FROM project_test_profiles WHERE id = 'prof-1'")
        conn.exec_driver_sql("DELETE FROM users WHERE id = 'wb-actor'")
        assert conn.exec_driver_sql(
            "SELECT profile_id, actor_id FROM patch_verification_runs WHERE id = 'run-1'"
        ).one() == (None, None)
        assert (
            conn.exec_driver_sql(
                "SELECT actor_id FROM task_control_events WHERE id = 'ctrl-1'"
            ).scalar_one()
            is None
        )
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Downgrade 015 -> 014 drops the 3 new tables and FP memory columns cleanly via batch_alter_table.
    command.downgrade(config, V14)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == V14
        assert new_tables.isdisjoint(inspector.get_table_names())
        assert [c["name"] for c in inspector.get_columns("finding_reviews")] == old_fr_cols
        fr_after = conn.exec_driver_sql(
            "SELECT id, finding_kind, finding_id, task_id, project_id, reviewer_id, from_status, to_status, note "
            "FROM finding_reviews WHERE id = 'rev-legacy'"
        ).one()
        assert fr_after == fr_before
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

    # Re-upgrade 014 -> 015 restores the schema cleanly without losing rows.
    command.upgrade(config, HEAD)
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        assert MigrationContext.configure(conn).get_current_revision() == HEAD
        assert new_tables.issubset(inspector.get_table_names())
        assert fp_cols.issubset({c["name"] for c in inspector.get_columns("finding_reviews")})
        assert conn.exec_driver_sql("SELECT count(*) FROM finding_reviews").scalar_one() == 1
        assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []


@pytest.mark.parametrize(
    ("phase", "completed", "total", "expected"),
    [
        (AgentTaskPhase.BASELINE, 0, 0, 5.0),
        (AgentTaskPhase.ARCHITECT, 0, 0, 15.0),
        (AgentTaskPhase.HUNTING, 0, 0, 20.0),
        (AgentTaskPhase.HUNTING, 1, 4, 32.5),
        (AgentTaskPhase.HUNTING, 4, 4, 70.0),
        (AgentTaskPhase.HUNTING, 5, 4, 70.0),
        (AgentTaskPhase.CRITIC, 4, 4, 75.0),
        (AgentTaskPhase.VERIFICATION, 4, 4, 87.5),
        (AgentTaskPhase.REPORTING, 4, 4, 97.5),
    ],
)
def test_v2_phase_progress(phase, completed, total, expected):
    task = AgentTask(
        engine_version="v2", current_phase=phase, slices_completed=completed, slices_total=total
    )
    assert task.progress_percentage == expected


def test_all_alembic_revision_ids_fit_postgres_varchar32():
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[2] / "alembic"))
    scripts = ScriptDirectory.from_config(config)
    too_long = [rev.revision for rev in scripts.walk_revisions() if len(rev.revision) > 32]
    assert too_long == []
