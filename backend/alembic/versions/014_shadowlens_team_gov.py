"""Add user username column and security_audit_logs table for team governance.

Revision ID: 014_shadowlens_team_gov
Revises: 013_shadowlens_audit_quality
"""

import sqlalchemy as sa
from alembic import op

revision = "014_shadowlens_team_gov"
down_revision = "013_shadowlens_audit_quality"
branch_labels = None
depends_on = None


def _begin_sqlite_ddl() -> None:
    # Keep SQLite DDL and Alembic's revision stamp atomic (matching 013).
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.add_column("users", sa.Column("username", sa.String(64), nullable=True))
    op.create_index("ix_users_username", "users", ["username"], unique=False)

    bind = op.get_bind()
    if bind.dialect.name in {"postgresql", "sqlite"}:
        op.execute(
            sa.text(
                "CREATE UNIQUE INDEX uq_users_username_lower "
                "ON users (lower(username)) WHERE username IS NOT NULL"
            )
        )
    else:
        op.create_index("uq_users_username_lower", "users", ["username"], unique=True)

    op.create_table(
        "security_audit_logs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("actor_id", sa.String(36), nullable=True),
        sa.Column("actor_email", sa.String(255), nullable=True),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(128), nullable=True),
        sa.Column("status", sa.String(24), nullable=False, server_default="success"),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("summary", sa.String(512), nullable=False),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_security_audit_logs_actor_id", "security_audit_logs", ["actor_id"])
    op.create_index("ix_security_audit_logs_action", "security_audit_logs", ["action"])
    op.create_index(
        "ix_security_audit_logs_resource_type", "security_audit_logs", ["resource_type"]
    )
    op.create_index("ix_security_audit_logs_created_at", "security_audit_logs", ["created_at"])
    op.create_index(
        "ix_security_audit_logs_action_created",
        "security_audit_logs",
        ["action", "created_at"],
    )


def downgrade() -> None:
    _begin_sqlite_ddl()
    op.drop_index("ix_security_audit_logs_action_created", table_name="security_audit_logs")
    op.drop_index("ix_security_audit_logs_created_at", table_name="security_audit_logs")
    op.drop_index("ix_security_audit_logs_resource_type", table_name="security_audit_logs")
    op.drop_index("ix_security_audit_logs_action", table_name="security_audit_logs")
    op.drop_index("ix_security_audit_logs_actor_id", table_name="security_audit_logs")
    op.drop_table("security_audit_logs")

    op.drop_index("uq_users_username_lower", table_name="users")
    op.drop_index("ix_users_username", table_name="users")
    op.drop_column("users", "username")
