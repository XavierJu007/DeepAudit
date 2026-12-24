"""Add dual-proof columns on patch_verification_runs and CI automation tables.

Revision ID: 016_shadowlens_v9_ci
Revises: 015_shadowlens_research_wb
"""

import sqlalchemy as sa
from alembic import op

revision = "016_shadowlens_v9_ci"
down_revision = "015_shadowlens_research_wb"
branch_labels = None
depends_on = None


def _begin_sqlite_ddl() -> None:
    # Keep SQLite DDL and Alembic's revision stamp atomic (matching 013/014/015).
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.add_column(
        "patch_verification_runs",
        sa.Column(
            "verification_mode",
            sa.String(24),
            nullable=False,
            server_default="tests_only",
        ),
    )
    op.add_column(
        "patch_verification_runs",
        sa.Column("poc_before_outcome", sa.String(32), nullable=True),
    )
    op.add_column(
        "patch_verification_runs",
        sa.Column("poc_after_outcome", sa.String(32), nullable=True),
    )
    op.add_column(
        "patch_verification_runs",
        sa.Column("poc_before_excerpt", sa.Text(), nullable=True),
    )
    op.add_column(
        "patch_verification_runs",
        sa.Column("poc_after_excerpt", sa.Text(), nullable=True),
    )

    op.create_table(
        "project_webhooks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("provider", sa.String(24), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("encrypted_secret", sa.Text(), nullable=False),
        sa.Column("encrypted_pr_token", sa.Text(), nullable=True),
        sa.Column(
            "auto_comment_pr",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "audit_profile",
            sa.String(24),
            nullable=False,
            server_default="standard",
        ),
        sa.Column("target_branch", sa.String(128), nullable=True),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(32), nullable=True),
        sa.Column("last_task_id", sa.String(36), nullable=True),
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
    )
    op.create_index(
        "ix_project_webhooks_lookup",
        "project_webhooks",
        ["project_id", "provider", "enabled"],
    )

    op.create_table(
        "project_schedules",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("cron_expr", sa.String(64), nullable=False),
        sa.Column("branch", sa.String(128), nullable=True),
        sa.Column(
            "audit_profile",
            sa.String(24),
            nullable=False,
            server_default="standard",
        ),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(32), nullable=True),
        sa.Column("last_task_id", sa.String(36), nullable=True),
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
    )
    op.create_index(
        "ix_project_schedules_due",
        "project_schedules",
        ["enabled", "next_run_at"],
    )


def downgrade() -> None:
    _begin_sqlite_ddl()
    op.drop_index("ix_project_schedules_due", table_name="project_schedules")
    op.drop_table("project_schedules")

    op.drop_index("ix_project_webhooks_lookup", table_name="project_webhooks")
    op.drop_table("project_webhooks")

    with op.batch_alter_table("patch_verification_runs") as batch_op:
        batch_op.drop_column("poc_after_excerpt")
        batch_op.drop_column("poc_before_excerpt")
        batch_op.drop_column("poc_after_outcome")
        batch_op.drop_column("poc_before_outcome")
        batch_op.drop_column("verification_mode")
