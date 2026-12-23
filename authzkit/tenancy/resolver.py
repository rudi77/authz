"""Resolves an IdentityPrincipal into an internal UserContext."""

from __future__ import annotations

from dataclasses import dataclass, field

from authzkit.exceptions import (
    InvalidRequestError,
    NoActiveMembershipError,
    TenantNotActiveError,
)
from authzkit.identity.base import IdentityPrincipal
from authzkit.rbac.resolver import PermissionResolver
from authzkit.tenancy.models import (
    MEMBERSHIP_STATUS_ACTIVE,
    TENANT_STATUS_ACTIVE,
    Membership,
    Tenant,
    User,
)
from authzkit.tenancy.repository import TenancyRepository


@dataclass(frozen=True)
class UserContext:
    """The result of resolving a principal against tenant + application."""

    tenant_id: str
    application_id: str
    user_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)


class TenantContextResolver:
    """Maps a normalized IdentityPrincipal to a UserContext.

    Resolution order:
      1. Find or create the internal user from the external identity.
      2. Resolve the tenant — first via explicit application slug + membership,
         then via external tenant id mapping.
      3. Check the user's access to the tenant + application: an active
         membership, or a group role when there is no membership.
      4. Resolve the roles from both into permissions.

    Setting ``allow_auto_provision_user=True`` lets the resolver create the
    user record on first sight; auto-provisioning a tenant requires
    ``allow_auto_provision_tenant=True`` because that's a business decision.
    """

    def __init__(
        self,
        repository: TenancyRepository,
        permission_resolver: PermissionResolver,
        *,
        allow_auto_provision_user: bool = True,
        allow_auto_provision_tenant: bool = False,
    ) -> None:
        self.repository = repository
        self.permission_resolver = permission_resolver
        self.allow_auto_provision_user = allow_auto_provision_user
        self.allow_auto_provision_tenant = allow_auto_provision_tenant

    def resolve(
        self,
        principal: IdentityPrincipal,
        *,
        application_slug: str,
        explicit_tenant_id: str | None = None,
    ) -> UserContext:
        application = self.repository.get_application_by_slug(application_slug)
        if application is None:
            raise InvalidRequestError(f"unknown application: {application_slug}")

        user = self._resolve_user(principal)
        tenant = self._resolve_tenant(principal, application.id, explicit_tenant_id)
        if tenant.status != TENANT_STATUS_ACTIVE:
            raise TenantNotActiveError(tenant.id)

        if not self.permission_resolver.is_user_active(
            tenant_id=tenant.id, application_id=application.id, user_id=user.id
        ):
            raise NoActiveMembershipError(
                f"user {user.id} has no active membership in tenant {tenant.id}"
            )

        grants = self.permission_resolver.list_user_grants(
            tenant_id=tenant.id, application_id=application.id, user_id=user.id
        )
        return UserContext(
            tenant_id=tenant.id,
            application_id=application.id,
            user_id=user.id,
            roles=frozenset(g.role for g in grants),
            permissions=frozenset().union(*(g.permissions for g in grants)),
        )

    def _resolve_user(self, principal: IdentityPrincipal) -> User:
        existing = self.repository.find_user_by_external_identity(
            provider=principal.provider,
            issuer=principal.issuer,
            subject=principal.subject,
        )
        if existing is not None:
            return existing
        if not self.allow_auto_provision_user:
            raise NoActiveMembershipError("user not provisioned")
        user, _ = self.repository.upsert_user_from_identity(
            provider=principal.provider,
            issuer=principal.issuer,
            subject=principal.subject,
            email=principal.email,
            external_tenant_id=principal.external_tenant_id,
        )
        return user

    def _resolve_tenant(
        self,
        principal: IdentityPrincipal,
        application_id: str,
        explicit_tenant_id: str | None,
    ) -> Tenant:
        if explicit_tenant_id:
            tenant = self.repository.get_tenant(explicit_tenant_id)
            if tenant is None:
                raise InvalidRequestError(f"unknown tenant: {explicit_tenant_id}")
            return tenant
        if principal.external_tenant_id:
            tenant = self.repository.find_tenant_by_external(
                provider=principal.provider,
                issuer=principal.issuer,
                external_tenant_id=principal.external_tenant_id,
            )
            if tenant is not None:
                return tenant
        # Use the only tenant the user has access to when there's no ambiguity.
        user = self.repository.find_user_by_external_identity(
            principal.provider, principal.issuer, principal.subject
        )
        if user is not None:
            memberships: list[Membership] = self.repository.list_memberships_for_user(user.id)
            active = [m for m in memberships if m.status == MEMBERSHIP_STATUS_ACTIVE]
            unique_tenants = {m.tenant_id for m in active}
            unique_tenants |= {
                tenant_id
                for tenant_id in {
                    g.tenant_id for g in self.repository.list_groups_for_user(user.id)
                }
                - unique_tenants
                if self.permission_resolver.is_user_active(
                    tenant_id=tenant_id, application_id=application_id, user_id=user.id
                )
            }
            if len(unique_tenants) == 1:
                tenant_id = next(iter(unique_tenants))
                tenant = self.repository.get_tenant(tenant_id)
                if tenant is not None:
                    return tenant
        raise NoActiveMembershipError("could not resolve tenant for principal")
