"""Add FP memory columns on finding_reviews and research workbench tables.

Revision ID: 015_shadowlens_research_wb
Revises: 014_shadowlens_team_gov
"""

import sqlalchemy as sa
from alembic import op

revision = "015_shadowlens_research_wb"
down_revision = "014_shadowlens_team_gov"
branch_labels = None
depends_on = None


def _begin_sqlite_ddl() -> None:
    # Keep SQLite DDL and Alembic's revision stamp atomic (matching 013/014).
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.add_column("finding_reviews", sa.Column("finding_fingerprint", sa.String(64), nullable=True))
    op.add_column("finding_reviews", sa.Column("reviewed_tree_hash", sa.String(64), nullable=True))
    op.add_column(
        "finding_reviews",
        sa.Column("memory_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "finding_reviews",
        sa.Column("memory_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_finding_reviews_fp_lookup",
        "finding_reviews",
        ["project_id", "finding_fingerprint", "memory_enabled", "created_at"],
    )

    op.create_table(
        "task_control_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "task_id",
            sa.String(36),
            sa.ForeignKey("agent_tasks.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column(
            "actor_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_task_control_events_task_status",
        "task_control_events",
        ["task_id", "status", "created_at"],
    )

    op.create_table(
        "project_test_profiles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("preset", sa.String(64), nullable=True),
        sa.Column("docker_image", sa.String(255), nullable=False),
        sa.Column("command_argv", sa.JSON(), nullable=False),
        sa.Column("working_subdir", sa.String(255), nullable=False, server_default="."),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False, server_default="180"),
        sa.Column("network_disabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_by",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("project_id", "name", name="uq_project_test_profiles_project_name"),
    )

    op.create_table(
        "patch_verification_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_kind", sa.String(32), nullable=True),
        sa.Column("finding_id", sa.String(36), nullable=True),
        sa.Column("task_id", sa.String(36), nullable=True),
        sa.Column(
            "profile_id",
            sa.String(36),
            sa.ForeignKey("project_test_profiles.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("profile_name", sa.String(128), nullable=True),
        sa.Column(
            "actor_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("source_tree_hash", sa.String(64), nullable=True),
        sa.Column("patch_sha256", sa.String(64), nullable=True),
        sa.Column("outcome", sa.String(48), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("summary", sa.String(512), nullable=False, server_default=""),
        sa.Column("stdout_excerpt", sa.Text(), nullable=True),
        sa.Column("stderr_excerpt", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_patch_verification_runs_project_created",
        "patch_verification_runs",
        ["project_id", "created_at"],
    )


def downgrade() -> None:
    _begin_sqlite_ddl()
    op.drop_index(
        "ix_patch_verification_runs_project_created",
        table_name="patch_verification_runs",
    )
    op.drop_table("patch_verification_runs")

    op.drop_table("project_test_profiles")

    op.drop_index("ix_task_control_events_task_status", table_name="task_control_events")
    op.drop_table("task_control_events")

    op.drop_index("ix_finding_reviews_fp_lookup", table_name="finding_reviews")
    with op.batch_alter_table("finding_reviews") as batch_op:
        batch_op.drop_column("memory_expires_at")
        batch_op.drop_column("memory_enabled")
        batch_op.drop_column("reviewed_tree_hash")
        batch_op.drop_column("finding_fingerprint")
