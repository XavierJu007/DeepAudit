"""Add finding reviews, audit issue evidence fields, telemetry, and provenance metadata.

Revision ID: 013_shadowlens_p0_p1_audit_quality
Revises: 012_add_user_token_version
"""

import sqlalchemy as sa

from alembic import op

revision = "013_shadowlens_p0_p1_audit_quality"
down_revision = "012_add_user_token_version"
branch_labels = None
depends_on = None


def _audit_issue_columns():
    return (
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("code_context", sa.Text(), nullable=True),
        sa.Column("fix_code", sa.Text(), nullable=True),
        sa.Column("counter_evidence", sa.JSON(), nullable=True),
        sa.Column("grounding_status", sa.String(32), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
    )


def _audit_task_columns():
    return (
        sa.Column("tokens_used", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tokens_prompt", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tokens_completion", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tokens_cached", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("estimated_cost_usd", sa.Float(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("diff_base", sa.String(255), nullable=True),
        sa.Column("provenance", sa.JSON(), nullable=True),
    )


def _agent_task_columns():
    return (
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("diff_base", sa.String(255), nullable=True),
        sa.Column("provenance", sa.JSON(), nullable=True),
        sa.Column("max_cost_usd", sa.Float(), nullable=True),
    )


def _begin_sqlite_ddl():
    # sqlite3's legacy transaction mode otherwise autocommits DDL before the
    # first write. Keep schema changes and Alembic's revision stamp atomic.
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.create_table(
        "finding_reviews",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("finding_kind", sa.String(32), nullable=False),
        sa.Column("finding_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column(
            "reviewer_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("from_status", sa.String(32), nullable=True),
        sa.Column("to_status", sa.String(32), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index(
        "ix_finding_reviews_target",
        "finding_reviews",
        ["finding_kind", "finding_id", "created_at"],
    )
    op.create_index("ix_finding_reviews_task_id", "finding_reviews", ["task_id"])

    # Alter tables in place (matching 010/012) so SQLite never drops parent
    # rows via batch table recreation while PRAGMA foreign_keys=ON.
    for column in _audit_issue_columns():
        op.add_column("audit_issues", column)
    for column in _audit_task_columns():
        op.add_column("audit_tasks", column)
    for column in _agent_task_columns():
        op.add_column("agent_tasks", column)


def downgrade() -> None:
    _begin_sqlite_ddl()
    # Drop columns in place (matching 010/012); batch recreation of audit_tasks
    # or agent_tasks on SQLite would fail or cascade deletes under foreign_keys=ON.
    for column in reversed(_agent_task_columns()):
        op.drop_column("agent_tasks", column.name)
    for column in reversed(_audit_task_columns()):
        op.drop_column("audit_tasks", column.name)
    for column in reversed(_audit_issue_columns()):
        op.drop_column("audit_issues", column.name)

    op.drop_index("ix_finding_reviews_task_id", table_name="finding_reviews")
    op.drop_index("ix_finding_reviews_target", table_name="finding_reviews")
    op.drop_table("finding_reviews")
