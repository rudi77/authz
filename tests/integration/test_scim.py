"""SCIM endpoints end to end: provisioning decides who has access."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from authz_service.config import Settings, override_settings
from authz_service.dependencies import reset_engine

ADMIN = {"X-API-Key": "k"}
ISSUER = "https://login.example/tid/v2.0"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


class Env:
    def __init__(self, url: str) -> None:
        override_settings(Settings(database_url=url, api_keys=("k",), log_level="WARNING"))
        reset_engine()
        from authz_service.main import create_app

        self.client = TestClient(create_app())
        self.app = self.admin("POST", "/v1/applications", {"slug": "app", "name": "App"})["id"]
        self.admin("POST", f"/v1/applications/{self.app}/permissions", {"name": "docs.read"})
        role = self.admin("POST", f"/v1/applications/{self.app}/roles", {"name": "reader"})["id"]
        self.admin("PUT", f"/v1/roles/{role}/permissions", {"permissions": ["docs.read"]})
        self.tenant, self.base, self.idp = self.connect("acme", ISSUER)

    def admin(self, method: str, url: str, body=None):
        r = self.client.request(method, url, json=body, headers=ADMIN)
        assert r.status_code < 300, r.text
        return r.json() if r.content else None

    def connect(self, slug: str, issuer: str) -> tuple[str, str, dict]:
        """A tenant with an IdP connection: (tenant id, SCIM base URL, auth header)."""
        tenant = self.admin("POST", "/v1/tenants", {"slug": slug, "name": slug})["id"]
        mapping = self.admin(
            "POST",
            f"/v1/tenants/{tenant}/mappings",
            {"provider": "azure_entra", "issuer": issuer, "external_tenant_id": slug},
        )["id"]
        key = self.admin("POST", "/v1/api-keys", {"name": "idp", "scopes": [f"scim:{tenant}"]})
        return tenant, f"/scim/v2/{mapping}", {"Authorization": f"Bearer {key['key']}"}

    def scim(self, method: str, path: str, body=None, *, base=None, headers=None):
        return self.client.request(
            method,
            (base or self.base) + path,
            json=body,
            headers={"Content-Type": "application/scim+json", **(headers or self.idp)},
        )

    def user(self, name: str = "ada", **extra) -> str:
        r = self.scim("POST", "/Users", user(name, **extra))
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def group(self, members: list[str], name: str = "Legal", **extra) -> str:
        r = self.scim(
            "POST",
            "/Groups",
            {"displayName": name, "members": [{"value": m} for m in members], **extra},
        )
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def give_role(self, group: str) -> None:
        self.admin(
            "PUT", f"/v1/groups/{group}/roles", {"application_id": "app", "roles": ["reader"]}
        )

    def patch(self, path: str, *operations):
        return self.scim(
            "PATCH", path, {"schemas": [PATCH_SCHEMA], "Operations": list(operations)}
        )

    def allowed(self, user_id: str, tenant: str | None = None) -> bool:
        return self.admin(
            "POST",
            "/v1/authorize",
            {
                "tenant_id": tenant or self.tenant,
                "application_id": "app",
                "subject": {"type": "user", "user_id": user_id},
                "resource": "docs",
                "action": "read",
            },
        )["allowed"]


def user(name: str, **extra) -> dict:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": f"{name}@acme.test",
        "externalId": f"oid-{name}",
        "active": True,
        "displayName": name.title(),
        "emails": [{"value": f"{name}@acme.test", "type": "work", "primary": True}],
        **extra,
    }


@pytest.fixture()
def env(temp_db_url) -> Env:
    return Env(temp_db_url)


def test_provisioned_user_logs_in_with_the_groups_permissions(env):
    uid = env.user()
    group = env.group([uid])
    assert env.allowed(uid) is False  # SCIM alone grants nothing
    env.give_role(group)
    ctx = env.admin(
        "POST",
        "/v1/resolve-context",
        {
            "provider": "azure_entra",
            "issuer": ISSUER,
            "subject": "oid-ada",
            "external_tenant_id": "acme",
            "application_id": "app",
        },
    )
    assert (ctx["user_id"], ctx["roles"], ctx["permissions"]) == (uid, ["reader"], ["docs.read"])


def test_user_who_logged_in_first_is_linked(env):
    known = env.admin(
        "POST", "/v1/users", {"provider": "azure_entra", "issuer": ISSUER, "subject": "oid-ada"}
    )["id"]
    assert env.user() == known


def test_deactivation_beats_membership_and_group(env):
    uid = env.user()
    env.give_role(env.group([uid]))
    env.admin(
        "POST",
        f"/v1/tenants/{env.tenant}/memberships",
        {"user_id": uid, "application_id": "app", "roles": ["reader"]},
    )
    assert env.allowed(uid) is True
    r = env.patch(f"/Users/{uid}", {"op": "Replace", "path": "active", "value": "False"})
    assert (r.status_code, r.json()["active"]) == (200, False)
    assert env.allowed(uid) is False
    # A PUT that doesn't mention `active` must not reactivate.
    body = user("ada")
    del body["active"]
    assert env.scim("PUT", f"/Users/{uid}", body).json()["active"] is False
    assert env.allowed(uid) is False
    env.patch(f"/Users/{uid}", {"op": "replace", "value": {"active": True}})
    assert env.allowed(uid) is True


def test_deactivation_stays_within_the_tenant(env):
    uid = env.user()
    other, base, idp = env.connect("globex", "https://other-idp")
    env.admin(
        "POST",
        f"/v1/tenants/{other}/memberships",
        {"user_id": uid, "application_id": "app", "roles": ["reader"]},
    )
    env.patch(f"/Users/{uid}", {"op": "replace", "path": "active", "value": False})
    assert env.allowed(uid, other) is True
    # …and the other tenant's IdP doesn't see the user at all.
    assert env.scim("GET", f"/Users/{uid}", base=base, headers=idp).status_code == 404
    assert env.scim("GET", "/Users", base=base, headers=idp).json()["totalResults"] == 0
    r = env.scim(
        "POST",
        "/Groups",
        {"displayName": "G", "members": [{"value": uid}]},
        base=base,
        headers=idp,
    )
    assert (r.status_code, r.json()["scimType"]) == (400, "invalidValue")


def test_deleted_user_stays_blocked_until_provisioned_again(env):
    uid = env.user()
    group = env.group([uid])
    env.admin(
        "POST",
        f"/v1/tenants/{env.tenant}/memberships",
        {"user_id": uid, "application_id": "app", "roles": ["reader"]},
    )
    assert env.scim("DELETE", f"/Users/{uid}").status_code == 204
    assert env.allowed(uid) is False
    for method, body in (("GET", None), ("PUT", user("ada")), ("DELETE", None)):
        assert env.scim(method, f"/Users/{uid}", body).status_code == 404
    assert env.scim("GET", "/Users").json()["totalResults"] == 0
    assert env.scim("GET", f"/Groups/{group}").json()["members"] == []

    env.user("bob", userName="ada@acme.test")  # the name is free again
    assert env.user("ada", userName="ada2@acme.test") == uid
    assert env.allowed(uid) is True


def test_group_membership_changes(env):
    ada, bob = env.user("ada"), env.user("bob")
    group = env.group([ada])
    env.give_role(group)
    url = f"/Groups/{group}"
    r = env.patch(url, {"op": "Add", "path": "members", "value": [{"value": bob}]})
    assert (r.status_code, r.content) == (204, b"")
    assert (env.allowed(ada), env.allowed(bob)) == (True, True)
    env.patch(url, {"op": "Remove", "path": f'members[value eq "{ada}"]'})
    assert (env.allowed(ada), env.allowed(bob)) == (False, True)
    r = env.scim("PUT", url, {"displayName": "Law", "members": [{"value": ada}]})
    assert (r.json()["displayName"], r.json()["members"]) == (
        "Law", [{"value": ada, "type": "User"}],
    )  # fmt: skip
    assert (env.allowed(ada), env.allowed(bob)) == (True, False)
    # All or nothing.
    r = env.patch(
        url,
        {"op": "replace", "path": "displayName", "value": "Changed"},
        {"op": "add", "path": "members", "value": [{"value": str(uuid.uuid4())}]},
    )
    assert r.status_code == 400
    assert env.scim("GET", url).json()["displayName"] == "Law"
    assert env.scim("DELETE", url).status_code == 204
    assert env.allowed(ada) is False


def test_prepared_local_group_is_taken_over_with_its_roles(env):
    stranger = env.admin("POST", "/v1/users", {"provider": "p", "issuer": "i", "subject": "s"})[
        "id"
    ]
    local = env.admin(
        "POST", f"/v1/tenants/{env.tenant}/groups", {"display_name": "Prep", "external_id": "g-1"}
    )["id"]
    env.give_role(local)
    env.admin("PUT", f"/v1/groups/{local}/members/{stranger}")
    assert env.scim("GET", "/Groups").json()["totalResults"] == 0  # not the IdP's yet

    ada = env.user()
    assert env.group([ada], externalId="g-1") == local
    assert (env.allowed(ada), env.allowed(stranger)) == (True, False)
    r = env.scim("POST", "/Groups", {"displayName": "Again", "externalId": "g-1"})
    assert (r.status_code, r.json()["scimType"]) == (409, "uniqueness")
    # From now on only the IdP changes name and members.
    for method, url, body in (
        ("PATCH", f"/v1/groups/{local}", {"display_name": "X"}),
        ("PUT", f"/v1/groups/{local}/members/{stranger}", None),
        ("DELETE", f"/v1/groups/{local}/members/{ada}", None),
    ):
        r = env.client.request(method, url, json=body, headers=ADMIN)
        assert (r.status_code, r.json()["detail"]["reason"]) == (409, "group_managed_by_idp")


def test_lookup_and_paging(env):
    ids = {env.user(n) for n in ("ada", "bob", "cyd")}
    group = env.group(sorted(ids), name="Zoë Team")

    def users(**params) -> dict:
        r = env.client.get(env.base + "/Users", params=params, headers=env.idp)
        assert r.status_code == 200, r.text
        return r.json()

    assert users(filter='userName eq "ADA@acme.test"')["totalResults"] == 1
    assert users(filter='externalId eq "oid-bob"')["Resources"][0]["displayName"] == "Bob"
    assert users(filter='userName eq "nobody"') == {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 0,
        "startIndex": 1,
        "itemsPerPage": 0,
        "Resources": [],
    }
    first, second = users(count=2), users(startIndex=3, count=2)
    assert (first["totalResults"], first["itemsPerPage"], second["itemsPerPage"]) == (3, 2, 1)
    assert {u["id"] for u in first["Resources"] + second["Resources"]} == ids
    assert (users(count=0)["totalResults"], users(count=0)["Resources"]) == (3, [])

    def groups(**params) -> list[dict]:
        r = env.client.get(env.base + "/Groups", params=params, headers=env.idp)
        assert r.status_code == 200, r.text
        return r.json()["Resources"]

    found = groups(filter='displayName eq "Zoë Team"', excludedAttributes="members")
    assert [g["id"] for g in found] == [group]
    assert "members" not in found[0]
    some = next(iter(ids))
    assert len(groups(filter=f'id eq "{group}" and members eq "{some}"')) == 1
    assert groups(filter=f'members eq "{uuid.uuid4()}"') == []


def test_errors_are_scim_errors(env):
    uid = env.user()

    def check(response, status: int, scim_type: str | None = None) -> None:
        assert response.status_code == status, response.text
        assert response.headers["content-type"] == "application/scim+json"
        body = response.json()
        assert body["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
        assert (body["status"], body.get("scimType")) == (str(status), scim_type)

    check(env.scim("POST", "/Users", user("ada")), 409, "uniqueness")
    check(env.scim("POST", "/Users", user("eve", userName="ADA@acme.test")), 409, "uniqueness")
    check(env.scim("POST", "/Users", {"userName": "x"}), 400, "invalidValue")
    check(env.scim("POST", "/Users", ["x"]), 400, "invalidSyntax")
    check(env.scim("GET", '/Users?filter=userName co "a"'), 400, "invalidFilter")
    check(env.scim("GET", "/Users?count=many"), 400, "invalidSyntax")
    check(env.scim("GET", "/Users/not-a-uuid"), 404)
    check(env.scim("GET", f"/Groups/{uuid.uuid4()}"), 404)
    check(
        env.patch(f"/Users/{uid}", {"op": "replace", "path": "externalId", "value": "oid-eve"}),
        400,
        "mutability",
    )
    check(env.patch(f"/Users/{uid}", {"op": "remove", "path": "active"}), 400, "invalidValue")
    check(env.scim("GET", "/Users", headers={"Authorization": "Bearer wrong"}), 401)


def test_the_scim_credential_opens_only_its_own_directory(env):
    other, base, _ = env.connect("globex", "https://other-idp")
    foreign = env.scim("GET", "/Users", base=base)
    unknown = env.scim("GET", "/Users", base=f"/scim/v2/{uuid.uuid4()}")
    assert foreign.status_code == unknown.status_code == 403
    assert foreign.json() == unknown.json()
    # Neither management nor decisions.
    assert env.client.get("/v1/tenants", headers=env.idp).status_code == 403
    r = env.client.post(
        "/v1/effective-permissions",
        json={
            "tenant_id": env.tenant,
            "application_id": "app",
            "subject": {"type": "user", "user_id": str(uuid.uuid4())},
        },
        headers=env.idp,
    )
    assert r.status_code == 403
    # Other scopes don't provision.
    for scope in ("runtime", f"tenant:{env.tenant}"):
        key = env.admin("POST", "/v1/api-keys", {"name": "x", "scopes": [scope]})["key"]
        assert env.scim("GET", "/Users", headers={"X-API-Key": key}).status_code == 403
    assert env.scim("GET", "/Users", headers=ADMIN).status_code == 200


def test_discovery_and_location(env):
    config = env.scim("GET", "/ServiceProviderConfig").json()
    assert (config["patch"]["supported"], config["bulk"]["supported"]) == (True, False)
    assert [t["endpoint"] for t in env.scim("GET", "/ResourceTypes").json()["Resources"]] == [
        "/Users", "/Groups",
    ]  # fmt: skip
    assert env.scim("GET", "/Schemas").json()["totalResults"] == 2
    r = env.scim("POST", "/Users", user("ada"))
    assert r.headers["location"] == r.json()["meta"]["location"]
    assert env.client.get(r.headers["location"], headers=env.idp).json() == r.json()
