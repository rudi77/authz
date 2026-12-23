"""Groups carry roles like memberships do. Both stores must behave the same."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from authzkit.exceptions import NoActiveMembershipError
from authzkit.identity.base import IdentityPrincipal
from authzkit.provisioning import UnknownNamesError
from authzkit.rbac.checker import (
    AuthorizationEngine,
    AuthorizeRequest,
    BulkAuthorizeRequest,
    Subject,
)
from authzkit.rbac.models import RoleScope
from authzkit.rbac.resolver import PermissionResolver
from authzkit.storage.memory import InMemoryStore
from authzkit.storage.sqlalchemy import SqlAlchemyStore, create_engine_from_url, init_schema
from authzkit.tenancy.resolver import TenantContextResolver

IDP = {"provider": "generic_oidc", "issuer": "https://idp.example"}


@pytest.fixture(params=["memory", "sql"])
def env(request, temp_db_url):
    if request.param == "memory":
        store = InMemoryStore()
    else:
        engine = create_engine_from_url(temp_db_url)
        init_schema(engine)
        request.addfinalizer(engine.dispose)
        store = SqlAlchemyStore(engine)
    tenant = store.create_tenant(slug="acme", name="ACME")
    app = store.create_application(slug="app", name="App")
    other_app = store.create_application(slug="other", name="Other")
    for a in (app, other_app):  # same names in both applications
        for p in ("docs.read", "docs.write"):
            store.create_permission(name=p, application_id=a.id)
        for name, perms in (("reader", {"docs.read"}), ("writer", {"docs.write"})):
            role = store.create_role(name=name, scope=RoleScope.APPLICATION, application_id=a.id)
            store.set_role_permissions(role.id, perms)
    user, _ = store.upsert_user_from_identity(
        **IDP, subject="alice", email=None, external_tenant_id=None
    )
    group = store.create_group(tenant_id=tenant.id, display_name="Legal")
    store.add_group_member(group.id, user.id)
    store.set_group_roles(group.id, application_id=app.id, role_names={"reader"})
    return SimpleNamespace(
        store=store, tenant=tenant.id, app=app.id, other_app=other_app.id,
        user=user.id, group=group.id,
    )  # fmt: skip


def _permissions(env, app: str | None = None, tenant: str | None = None) -> set[str]:
    return AuthorizationEngine(env.store).effective_permissions(
        tenant_id=tenant or env.tenant,
        application_id=app or env.app,
        subject=Subject(type="user", user_id=env.user),
    )


def _reason(env, resource: str, action: str) -> str:
    return (
        AuthorizationEngine(env.store)
        .authorize(
            AuthorizeRequest(
                tenant_id=env.tenant,
                application_id=env.app,
                subject=Subject(type="user", user_id=env.user),
                resource=resource,
                action=action,
            )
        )
        .reason
    )


def _membership(env, app: str | None, status: str = "active", roles: set[str] | None = None):
    return env.store.create_membership(
        tenant_id=env.tenant, application_id=app, user_id=env.user, status=status, roles=roles
    )


def _resolve(env, tenant: str | None = None):
    resolver = TenantContextResolver(env.store, PermissionResolver(env.store))
    return resolver.resolve(
        IdentityPrincipal(**IDP, subject="alice"),
        application_slug="app",
        explicit_tenant_id=tenant,
    )


def test_group_role_grants_access_without_membership(env):
    assert _permissions(env) == {"docs.read"}
    assert _reason(env, "docs", "read") == "permission_granted"
    assert _reason(env, "docs", "write") == "missing_permission"


def test_group_counts_only_in_its_application_and_tenant(env):
    elsewhere = env.store.create_tenant(slug="globex", name="Globex")
    assert _permissions(env, app=env.other_app) == set()
    assert _permissions(env, tenant=elsewhere.id) == set()


def test_group_without_roles_grants_no_access(env):
    env.store.set_group_roles(env.group, application_id=env.app, role_names=set())
    assert _reason(env, "docs", "read") == "no_active_membership"


def test_leaving_or_deleting_the_group_ends_access(env):
    env.store.remove_group_member(env.group, env.user)
    assert _reason(env, "docs", "read") == "no_active_membership"
    env.store.add_group_member(env.group, env.user)
    env.store.add_group_member(env.group, env.user)  # idempotent
    assert _permissions(env) == {"docs.read"}
    env.store.delete_group(env.group)
    assert _reason(env, "docs", "read") == "no_active_membership"


def test_membership_and_group_roles_add_up(env):
    _membership(env, env.app, roles={"writer"})
    assert _permissions(env) == {"docs.read", "docs.write"}


@pytest.mark.parametrize("status", ["suspended", "disabled", "removed", "invited"])
@pytest.mark.parametrize("tenant_wide", [False, True])
def test_blocked_membership_beats_the_group(env, status, tenant_wide):
    _membership(env, None if tenant_wide else env.app, status=status)
    assert _permissions(env) == set()
    assert _reason(env, "docs", "read") == "no_active_membership"
    with pytest.raises(NoActiveMembershipError):
        _resolve(env, tenant=env.tenant)


def test_tenant_wide_block_drops_group_roles_next_to_an_active_app_membership(env):
    _membership(env, None, status="suspended")
    _membership(env, env.app, roles={"writer"})
    assert _permissions(env) == {"docs.write"}


def test_block_in_another_application_does_not_matter(env):
    _membership(env, env.other_app, status="suspended")
    assert _permissions(env) == {"docs.read"}


def test_tenant_role_override_applies_to_groups(env):
    override = env.store.create_role(
        name="reader", scope=RoleScope.TENANT, application_id=env.app, tenant_id=env.tenant
    )
    env.store.set_role_permissions(override.id, {"docs.write"})
    assert _permissions(env) == {"docs.write"}


def test_agent_is_still_capped_by_the_group_permissions(env):
    agent_role = env.store.create_role(
        name="bot", scope=RoleScope.AGENT, application_id=env.app
    )
    env.store.set_role_permissions(agent_role.id, {"docs.read", "docs.write"})
    agent = env.store.create_agent(tenant_id=env.tenant, application_id=env.app, name="Bot")
    env.store.set_agent_roles(agent.id, {"bot"})
    decisions = AuthorizationEngine(env.store).bulk_authorize(
        BulkAuthorizeRequest(
            tenant_id=env.tenant,
            application_id=env.app,
            subject=Subject(type="agent", user_id=env.user, agent_id=agent.id),
            checks=[("docs", "read"), ("docs", "write")],
        )
    )
    assert [d.allowed for d in decisions] == [True, False]


def test_tenant_mask_applies_to_groups(env):
    env.store.set_tenant_permission_mask(
        tenant_id=env.tenant, application_id=env.app, permissions={"docs.write"}
    )
    assert _reason(env, "docs", "read") == "tenant_feature_disabled"


def test_set_group_roles_replaces_one_application_only(env):
    env.store.set_group_roles(env.group, application_id=env.other_app, role_names={"writer"})
    env.store.set_group_roles(env.group, application_id=env.app, role_names={"writer"})
    assert _permissions(env) == {"docs.write"}
    env.store.set_group_roles(env.group, application_id=env.app, role_names=set())
    assert _permissions(env, app=env.other_app) == {"docs.write"}


def test_unknown_role_changes_nothing(env):
    with pytest.raises(UnknownNamesError):
        env.store.set_group_roles(
            env.group, application_id=env.app, role_names={"writer", "nope"}
        )
    assert _permissions(env) == {"docs.read"}


def test_unknown_membership_role_changes_nothing(env):
    where = {"tenant_id": env.tenant, "application_id": env.app}
    user = env.user
    with pytest.raises(UnknownNamesError):
        env.store.create_membership(**where, user_id=user, roles={"writer", "nope"})
    assert env.store.get_membership(**where, user_id=user) is None

    membership = env.store.create_membership(**where, user_id=user, roles={"writer"})
    with pytest.raises(UnknownNamesError):
        env.store.set_membership_roles(membership.id, {"nope"})
    assert env.store.get_membership(**where, user_id=user).roles == {"writer"}


def test_other_tenants_role_is_not_assignable(env):
    elsewhere = env.store.create_tenant(slug="globex", name="Globex")
    env.store.create_role(
        name="theirs", scope=RoleScope.TENANT, application_id=env.app, tenant_id=elsewhere.id
    )
    with pytest.raises(UnknownNamesError):
        env.store.set_group_roles(env.group, application_id=env.app, role_names={"theirs"})


def test_grants_name_their_source(env):
    m = _membership(env, env.app, roles={"writer"})
    grants = env.store.list_user_grants(
        tenant_id=env.tenant, application_id=env.app, user_id=env.user
    )
    assert {(g.source, g.source_id, g.source_name, g.role, g.permissions) for g in grants} == {
        ("membership", m.id, None, "writer", frozenset({"docs.write"})),
        ("group", env.group, "Legal", "reader", frozenset({"docs.read"})),
    }


def test_resolve_context_through_a_group(env):
    ctx = _resolve(env)  # the only tenant with access is inferred
    assert (ctx.tenant_id, ctx.roles, ctx.permissions) == (env.tenant, {"reader"}, {"docs.read"})


def test_tenant_inference_ignores_groups_without_access_and_refuses_ambiguity(env):
    elsewhere = env.store.create_tenant(slug="globex", name="Globex")
    group = env.store.create_group(tenant_id=elsewhere.id, display_name="Everyone")
    env.store.add_group_member(group.id, env.user)
    assert _resolve(env).tenant_id == env.tenant
    env.store.set_group_roles(group.id, application_id=env.app, role_names={"reader"})
    with pytest.raises(NoActiveMembershipError):
        _resolve(env)
    assert _resolve(env, tenant=elsewhere.id).tenant_id == elsewhere.id


def test_resolve_context_with_tenant_wide_membership_has_permissions(env):
    """Regression: such a context used to come back without any permission."""
    env.store.delete_group(env.group)
    env.store.create_permission(name="platform.use", application_id=None)
    role = env.store.create_role(name="staff", scope=RoleScope.PLATFORM)
    env.store.set_role_permissions(role.id, {"platform.use"})
    membership = _membership(env, None, roles={"staff"})
    ctx = _resolve(env)
    assert (ctx.roles, ctx.permissions) == ({"staff"}, {"platform.use"})
    resolver = PermissionResolver(env.store)
    assert resolver.resolve_membership_permissions(membership, application_id=env.app) == {
        "platform.use"
    }
    with pytest.raises(ValueError):
        resolver.resolve_membership_permissions(membership)
