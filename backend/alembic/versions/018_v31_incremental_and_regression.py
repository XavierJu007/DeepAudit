"""Add repo_index_snapshots and audit_regression_snapshots tables for ShadowLens v31.0.

Revision ID: 018_v31_incremental_and_regression
Revises: 017_system_settings
"""

import sqlalchemy as sa
from alembic import op

revision = "018_v31_incremental_and_regression"
down_revision = "017_system_settings"
branch_labels = None
depends_on = None


def _begin_sqlite_ddl() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.create_table(
        "repo_index_snapshots",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("repo_fingerprint", sa.String(128), nullable=False),
        sa.Column("tree_sha256", sa.String(64), nullable=False),
        sa.Column("index_db_path", sa.Text(), nullable=False),
        sa.Column("file_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("symbol_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("call_edge_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("language_counts_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("last_indexed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "project_id",
            "repo_fingerprint",
            name="uq_repo_index_snapshots_project_fingerprint",
        ),
    )

    op.create_table(
        "audit_regression_snapshots",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("base_task_id", sa.String(), nullable=False),
        sa.Column("target_task_id", sa.String(), nullable=False),
        sa.Column("new_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("fixed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("persisted_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("reopened_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verified_patch_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("summary_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("diff_payload_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_audit_regression_snapshots_project_created",
        "audit_regression_snapshots",
        ["project_id", "created_at"],
    )


def downgrade() -> None:
    _begin_sqlite_ddl()
    op.drop_index(
        "ix_audit_regression_snapshots_project_created",
        table_name="audit_regression_snapshots",
    )
    op.drop_table("audit_regression_snapshots")
    op.drop_table("repo_index_snapshots")
