"""groups

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-22 00:00:00.000000

Adds tenant-scoped ``groups`` with ``group_members`` and ``group_roles``.
Purely additive: without groups every decision stays the same.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _timestamp(name: str) -> sa.Column:
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )


def _link(column: str, target: str) -> sa.Column:
    return sa.Column(
        column,
        postgresql.UUID(as_uuid=False),
        sa.ForeignKey(f"{target}.id", ondelete="CASCADE"),
        primary_key=True,
    )


def upgrade() -> None:
    uuid = postgresql.UUID(as_uuid=False)
    op.create_table(
        "groups",
        sa.Column("id", uuid, primary_key=True),
        sa.Column(
            "tenant_id", uuid, sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("display_name", sa.String(255), nullable=False),
        sa.Column("external_id", sa.String(255), nullable=True),
        sa.Column("source", sa.String(16), nullable=False, server_default="local"),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.UniqueConstraint("tenant_id", "external_id"),
    )
    op.create_table(
        "group_members",
        _link("group_id", "groups"),
        _link("user_id", "users"),
        _timestamp("created_at"),
    )
    op.create_index("ix_group_members_user_id", "group_members", ["user_id"])
    op.create_table(
        "group_roles",
        _link("group_id", "groups"),
        _link("role_id", "roles"),
        _timestamp("created_at"),
    )


def downgrade() -> None:
    op.drop_table("group_roles")
    op.drop_index("ix_group_members_user_id", table_name="group_members")
    op.drop_table("group_members")
    op.drop_table("groups")
