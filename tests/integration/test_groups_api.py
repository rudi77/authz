"""Groups over HTTP: management endpoints, SDK, ``managed_by`` and the CLI."""

from __future__ import annotations

import json
import uuid

import pytest

pytest.importorskip("jwt")
pytest.importorskip("cryptography")

from authz_sdk import AuthzAdminClient, AuthzServiceError
from tests.integration._managed_env import ADMIN_KEY, OPERATOR, make_env


@pytest.fixture()
def env(temp_db_url):
    env = make_env(temp_db_url)
    env.tenant = env.client.post(
        "/v1/tenants", json={"slug": "acme", "name": "ACME"}, headers=OPERATOR
    ).json()["id"]
    env.user = _user(env, "ada")
    return env


def _user(env, subject: str) -> str:
    r = env.client.post(
        "/v1/users",
        json={"provider": "generic_oidc", "issuer": "https://idp", "subject": subject},
        headers=OPERATOR,
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _group(env, **body) -> str:
    r = env.client.post(
        f"/v1/tenants/{env.tenant}/groups",
        json={"display_name": "Ops", **body},
        headers=OPERATOR,
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _set_roles(env, group: str, roles: list[str], headers=None):
    return env.client.put(
        f"/v1/groups/{group}/roles",
        json={"application_id": "dtm", "roles": roles},
        headers=headers or env.manager,
    )


def _join(env, group: str, user: str):
    return env.client.put(f"/v1/groups/{group}/members/{user}", headers=OPERATOR)


def _authorize(env, resource="runs", action="start") -> dict:
    return env.client.post(
        "/v1/authorize",
        json={
            "tenant_id": "acme",
            "application_id": "dtm",
            "subject": {"type": "user", "user_id": env.user},
            "resource": resource,
            "action": action,
        },
        headers=env.runtime,
    ).json()


def test_group_gives_access_until_the_user_leaves(env):
    group = _group(env)
    assert _set_roles(env, group, ["Operator"]).status_code == 200
    assert _authorize(env)["reason"] == "no_active_membership"
    assert _join(env, group, env.user).status_code == 204
    assert _authorize(env)["allowed"] is True

    r = env.client.delete(f"/v1/groups/{group}/members/{env.user}", headers=OPERATOR)
    assert r.status_code == 204
    assert _authorize(env)["reason"] == "no_active_membership"


def test_only_the_manager_assigns_roles_of_a_managed_application(env):
    group = _group(env)
    r = _set_roles(env, group, ["Operator"], headers=OPERATOR)
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "application_managed_externally"


def test_deleting_an_override_keeps_the_groups_default_role(env):
    """A group linked straight to the override falls back to the default role."""
    url = "/v1/applications/dtm/tenants/acme/roles/Operator"
    r = env.client.put(url, json={"permissions": ["mcp.sap-prod.read"]}, headers=env.manager)
    assert r.status_code == 200, r.text
    group = _group(env)
    _set_roles(env, group, ["Operator"])
    _join(env, group, env.user)
    assert _authorize(env, "mcp.sap-prod", "read")["allowed"] is True
    assert _authorize(env)["allowed"] is False

    assert env.client.delete(url, headers=env.manager).status_code < 300
    assert _authorize(env, "mcp.sap-prod", "read")["allowed"] is False
    assert _authorize(env)["allowed"] is True


def test_access_endpoint_explains_permissions(env):
    group = _group(env)
    _set_roles(env, group, ["Operator"])
    _join(env, group, env.user)
    url = f"/v1/tenants/acme/applications/dtm/users/{env.user}/access"
    body = env.client.get(url, headers=OPERATOR).json()
    assert body["active"] is True
    assert body["permissions"] == ["runs.start"]
    assert body["grants"] == [
        {
            "source": "group",
            "source_id": group,
            "source_name": "Ops",
            "role": "Operator",
            "permissions": ["runs.start"],
        }
    ]
    assert env.client.get(url, headers=env.runtime).status_code == 403


def test_errors(env):
    group = _group(env, external_id="g-1")
    c = env.client
    missing = uuid.uuid4()

    dup = c.post(
        "/v1/tenants/acme/groups",
        json={"display_name": "Copy", "external_id": "g-1"},
        headers=OPERATOR,
    )
    assert (dup.status_code, dup.json()["detail"]["reason"]) == (409, "group_external_id_taken")
    other = _group(env, external_id="g-2")
    r = c.patch(f"/v1/groups/{other}", json={"external_id": "g-1"}, headers=OPERATOR)
    assert r.status_code == 409

    assert c.get(f"/v1/groups/{missing}", headers=OPERATOR).status_code == 404
    assert c.get("/v1/groups/not-a-uuid", headers=OPERATOR).status_code == 422
    assert _join(env, group, str(missing)).json()["detail"]["reason"] == "user_not_found"
    r = _set_roles(env, group, ["Nope"])
    assert (r.status_code, r.json()["detail"]["error"]) == (422, "unknown_role")
    r = c.put(f"/v1/groups/{group}/roles", json={"roles": []}, headers=OPERATOR)
    assert r.status_code == 422  # application_id must be explicit
    r = c.post("/v1/tenants/acme/groups", json={"display_name": "X"}, headers=env.runtime)
    assert r.status_code == 403


def test_patch_keeps_or_clears_the_external_id(env):
    group = _group(env, external_id="g-1")
    url = f"/v1/groups/{group}"
    r = env.client.patch(url, json={"display_name": "New"}, headers=OPERATOR).json()
    assert (r["display_name"], r["external_id"]) == ("New", "g-1")
    r = env.client.patch(url, json={"external_id": None}, headers=OPERATOR).json()
    assert (r["display_name"], r["external_id"]) == ("New", None)


def test_admin_sdk(env):
    app = env.client.post(
        "/v1/applications", json={"slug": "app", "name": "App"}, headers=OPERATOR
    ).json()["id"]
    admin = AuthzAdminClient("http://testserver", api_key=ADMIN_KEY, http_client=env.client)
    admin.create_permission(app, name="docs.read")
    admin.upsert_role_with_permissions(app, name="reader", permissions=["docs.read"])

    group = admin.create_group(env.tenant, display_name="Legal", external_id="g-1")
    assert admin.list_groups(env.tenant, external_id="g-1") == [group]
    assert admin.list_groups(env.tenant, display_name="nope") == []
    assert admin.update_group(group.id, display_name="Law").external_id == "g-1"
    assert admin.get_group(group.id).display_name == "Law"
    assert [r.name for r in admin.set_group_roles(group.id, application_id=app, roles=["reader"])]
    assert [r.name for r in admin.list_group_roles(group.id)] == ["reader"]
    admin.add_group_member(group.id, env.user)
    assert [m.user_id for m in admin.list_group_members(group.id)] == [env.user]
    access = admin.get_user_access(env.tenant, app, env.user)
    assert access["grants"][0]["source_name"] == "Law"
    admin.remove_group_member(group.id, env.user)
    assert admin.list_group_members(group.id) == []
    admin.delete_group(group.id)
    with pytest.raises(AuthzServiceError):
        admin.get_group(group.id)


def test_cli_bootstrap_groups_is_repeatable(env, tmp_path, monkeypatch):
    from authz_service import cli

    monkeypatch.setattr(
        cli,
        "_admin_client",
        lambda _: AuthzAdminClient(
            "http://testserver", api_key=ADMIN_KEY, http_client=env.client
        ),
    )
    spec = {
        "tenant": {"slug": "acme", "name": "ACME"},
        "application": {
            "slug": "boot",
            "permissions": ["docs.read"],
            "roles": [{"name": "reader", "permissions": ["docs.read"]}],
        },
        "groups": [{"name": "Legal", "roles": ["reader"], "members": [env.user]}],
    }
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec))
    args = cli.build_parser().parse_args(["bootstrap", "--spec", str(path)])
    args.func(args)
    args.func(args)

    groups = env.client.get("/v1/tenants/acme/groups", headers=OPERATOR).json()
    assert [g["display_name"] for g in groups] == ["Legal"]
    access = env.client.get(
        f"/v1/tenants/acme/applications/boot/users/{env.user}/access", headers=OPERATOR
    ).json()
    assert access["permissions"] == ["docs.read"]
