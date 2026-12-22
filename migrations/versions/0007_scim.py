"""scim provisioning

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-22 00:00:01.000000

- ``scim_users`` — users an IdP provisioned into a tenant, with their
  per-tenant ``active`` flag (``false`` blocks every access in the tenant).
- ``groups.identity_mapping_id`` — the IdP a SCIM group belongs to.

Purely additive: without SCIM every decision stays the same.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    uuid = postgresql.UUID(as_uuid=False)
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.create_table(
        "scim_users",
        sa.Column(
            "mapping_id",
            uuid,
            sa.ForeignKey("tenant_identity_mappings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "user_id", uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column(
            "tenant_id", uuid, sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("external_id", sa.String(255), nullable=False),
        sa.Column("user_name", sa.String(255), nullable=False),
        sa.Column("user_name_key", sa.String(1024), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("deleted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("attributes", json_type, nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("mapping_id", "user_name_key"),
    )
    op.create_index("ix_scim_users_tenant_user", "scim_users", ["tenant_id", "user_id"])
    with op.batch_alter_table("groups") as batch:
        batch.add_column(sa.Column("identity_mapping_id", uuid, nullable=True))
        batch.create_foreign_key(
            "fk_groups_identity_mapping_id",
            "tenant_identity_mappings",
            ["identity_mapping_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch.create_index("ix_groups_identity_mapping_id", ["identity_mapping_id"])


def downgrade() -> None:
    with op.batch_alter_table("groups") as batch:
        batch.drop_index("ix_groups_identity_mapping_id")
        batch.drop_constraint("fk_groups_identity_mapping_id", type_="foreignkey")
        batch.drop_column("identity_mapping_id")
    op.drop_index("ix_scim_users_tenant_user", table_name="scim_users")
    op.drop_table("scim_users")
