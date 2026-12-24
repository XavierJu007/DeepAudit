"""Add system_settings table for runtime admin-managed configuration.

Revision ID: 017_system_settings
Revises: 016_shadowlens_v9_ci
"""

import sqlalchemy as sa
from alembic import op

revision = "017_system_settings"
down_revision = "016_shadowlens_v9_ci"
branch_labels = None
depends_on = None


def _begin_sqlite_ddl() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite" and not bind.connection.driver_connection.in_transaction:
        bind.exec_driver_sql("BEGIN IMMEDIATE")


def upgrade() -> None:
    _begin_sqlite_ddl()
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(128), primary_key=True),
        sa.Column("value", sa.Text(), nullable=False, server_default="{}"),
        sa.Column(
            "updated_by",
            sa.String(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade() -> None:
    _begin_sqlite_ddl()
    op.drop_table("system_settings")
