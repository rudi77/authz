"""Resolves a Membership or Agent into the set of effective permission names."""

from __future__ import annotations

from authzkit.rbac.models import UserGrant
from authzkit.rbac.repository import RBACRepository
from authzkit.tenancy.models import Membership


class PermissionResolver:
    """Façade over RBACRepository that returns string permission sets."""

    def __init__(self, repository: RBACRepository) -> None:
        self.repository = repository

    def resolve_membership_permissions(
        self, membership: Membership, *, application_id: str | None = None
    ) -> set[str]:
        """The member's permissions in the membership's application.

        A tenant-wide membership names no application, so the caller passes
        the one it is asking about.
        """
        app_id = membership.application_id or application_id
        if app_id is None:
            raise ValueError("a tenant-wide membership needs an explicit application_id")
        return self.repository.resolve_user_permissions(
            tenant_id=membership.tenant_id,
            application_id=app_id,
            user_id=membership.user_id,
        )

    def is_user_active(self, *, tenant_id: str, application_id: str, user_id: str) -> bool:
        """Whether the user has access at all: by membership or by group."""
        return self.repository.is_user_membership_active(
            tenant_id=tenant_id, application_id=application_id, user_id=user_id
        )

    def list_user_grants(
        self, *, tenant_id: str, application_id: str, user_id: str
    ) -> list[UserGrant]:
        return self.repository.list_user_grants(
            tenant_id=tenant_id, application_id=application_id, user_id=user_id
        )

    def resolve_user_permissions(
        self, *, tenant_id: str, application_id: str, user_id: str
    ) -> set[str]:
        return self.repository.resolve_user_permissions(
            tenant_id=tenant_id,
            application_id=application_id,
            user_id=user_id,
        )

    def resolve_agent_permissions(
        self, *, tenant_id: str, application_id: str, agent_id: str
    ) -> set[str]:
        return self.repository.resolve_agent_permissions(
            tenant_id=tenant_id,
            application_id=application_id,
            agent_id=agent_id,
        )

    def resolve_tenant_permissions(
        self, *, tenant_id: str, application_id: str
    ) -> set[str]:
        return self.repository.resolve_tenant_permissions(
            tenant_id=tenant_id, application_id=application_id
        )
