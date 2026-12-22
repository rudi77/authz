"""Changes to access leave audit entries."""

from __future__ import annotations

import json

import pytest

from tests.integration.test_scim import ADMIN, Env, user


@pytest.fixture()
def env(temp_db_url) -> Env:
    return Env(temp_db_url)


def _entries(env, **params) -> list[dict]:
    """Of the tenant unless filtered otherwise; oldest first."""
    params = params or {"tenant_id": env.tenant}
    r = env.client.get(
        "/v1/audit", params={"decision": "admin", "page_size": 500, **params}, headers=ADMIN
    )
    assert r.status_code == 200, r.text
    return r.json()[::-1]


def _reasons(env, **params) -> list[str]:
    return [e["reason"] for e in _entries(env, **params)]


def _account(env, subject: str) -> str:
    return env.admin(
        "POST", "/v1/users", {"provider": "p", "issuer": "i", "subject": subject}
    )["id"]


def test_admin_group_changes(env):
    uid = _account(env, "s")
    group = env.admin("POST", f"/v1/tenants/{env.tenant}/groups", {"display_name": "Ops"})["id"]
    url = f"/v1/groups/{group}"
    for _ in range(2):  # the repetition changes nothing
        env.admin("PATCH", url, {"display_name": "Ops 2"})
        env.give_role(group)
        env.admin("PUT", f"{url}/members/{uid}")
    env.admin("DELETE", url)

    entries = _entries(env)
    assert [(e["reason"], f"{e['resource']}.{e['action']}") for e in entries] == [
        ("group_created", "group.create"),
        ("group_updated", "group.update"),
        ("group_roles_changed", "group.set_roles"),
        ("group_member_added", "group.add_member"),
        ("group_member_removed", "group.remove_member"),
        ("group_deleted", "group.delete"),
    ]
    assert {e["tenant_id"] for e in entries} == {env.tenant}
    assert {e["request"]["actor"] for e in entries} == {"apikey:env"}
    assert {e["request"]["group_id"] for e in entries} == {group}
    assert entries[1]["response"] == {"previous": {"display_name": "Ops", "external_id": None}}
    assert entries[2]["application_id"] == env.app
    assert entries[2]["response"] == {"previous": [], "roles": ["reader"]}
    assert entries[5]["response"] == {"roles": [{"application_id": env.app, "name": "reader"}]}
    assert _reasons(env, user_id=uid) == ["group_member_added", "group_member_removed"]


def test_removing_someone_who_is_not_a_member_leaves_no_entry(env):
    group = env.admin("POST", f"/v1/tenants/{env.tenant}/groups", {"display_name": "Ops"})["id"]
    env.admin("DELETE", f"/v1/groups/{group}/members/{_account(env, 's')}")
    assert _reasons(env) == ["group_created"]


def test_a_users_scim_history(env):
    uid = env.user()
    group = env.group([uid])
    url = f"/Users/{uid}"
    off = {"op": "Replace", "path": "active", "value": "False"}
    env.patch(url, off)
    env.patch(url, off)
    env.scim("PUT", url, user("ada", displayName="Countess"))
    env.patch(url, {"op": "replace", "path": "displayName", "value": "Ada"})
    env.scim("DELETE", url)
    env.user()

    entries = _entries(env, user_id=uid)
    assert [e["reason"] for e in entries] == [
        "user_provisioned",
        "group_member_added",
        "user_deactivated",
        "user_activated",
        "user_updated",
        "group_member_removed",
        "user_deprovisioned",
        "user_provisioned",
    ]
    assert entries[3]["response"] == {"active": True, "changed": ["active", "displayName"]}
    for e in entries:
        assert e["request"]["source"] == "scim"
        assert e["request"]["mapping_id"] == env.base.rsplit("/", 1)[1]
        assert e["request"]["actor"].startswith("apikey:")
    assert entries[1]["request"]["group_id"] == group
    # Ids only: no user names or e-mail addresses.
    text = json.dumps(entries).lower()
    assert not any(s in text for s in ("acme.test", "countess", "oid-ada"))


def test_scim_group_changes(env):
    ada, bob = env.user("ada"), env.user("bob")
    group = env.group([ada])
    for _ in range(2):
        env.scim("PUT", f"/Groups/{group}", {"displayName": "Law", "members": [{"value": bob}]})
    env.scim("DELETE", f"/Groups/{group}")
    entries = [e for e in _entries(env) if e["resource"] == "group"]
    assert [(e["reason"], e["user_id"]) for e in entries] == [
        ("group_created", None),
        ("group_member_added", ada),
        ("group_updated", None),
        ("group_member_removed", ada),
        ("group_member_added", bob),
        ("group_member_removed", bob),
        ("group_deleted", None),
    ]


def test_take_over_records_local_members_losing_access(env):
    stranger = _account(env, "s")
    local = env.admin(
        "POST", f"/v1/tenants/{env.tenant}/groups", {"display_name": "P", "external_id": "g"}
    )["id"]
    env.admin("PUT", f"/v1/groups/{local}/members/{stranger}")
    env.group([], externalId="g")
    assert _reasons(env)[-2:] == ["group_taken_over", "group_member_removed"]


def test_a_rejected_change_leaves_no_entry(env):
    uid = env.user()
    env.user("bob")
    before = _reasons(env)
    r = env.patch(
        f"/Users/{uid}",
        {"op": "replace", "path": "active", "value": False},
        {"op": "replace", "path": "userName", "value": "bob@acme.test"},
    )
    assert r.status_code == 409
    assert _reasons(env) == before


def test_request_id_is_recorded_and_cut_to_the_column(env):
    r = env.client.post(
        f"/v1/tenants/{env.tenant}/groups",
        json={"display_name": "Ops"},
        headers={**ADMIN, "X-Request-Id": "r" * 100},
    )
    assert r.status_code == 201
    assert _entries(env)[-1]["request_id"] == "r" * 64


def _member(env, subject: str, **body) -> tuple[str, str]:
    """(user id, membership id)"""
    uid = _account(env, subject)
    body = {"user_id": uid, "application_id": env.app, **body}
    return uid, env.admin("POST", f"/v1/tenants/{env.tenant}/memberships", body)["id"]


def test_membership_history(env):
    uid, mid = _member(env, "s", roles=["reader", "unknown"])
    for _ in range(2):  # the repetition changes nothing
        env.admin("PATCH", f"/v1/memberships/{mid}", {"status": "suspended", "roles": []})
    entries = _entries(env, user_id=uid)
    assert [(e["reason"], f"{e['resource']}.{e['action']}") for e in entries] == [
        ("membership_created", "membership.create"),
        ("membership_updated", "membership.update"),
    ]
    for e in entries:
        assert (e["tenant_id"], e["application_id"]) == (env.tenant, env.app)
        assert e["request"] == {"actor": "apikey:env", "membership_id": mid}
    # What was assigned, not what was asked for.
    assert entries[0]["response"] == {"status": "active", "roles": ["reader"]}
    assert entries[1]["response"] == {
        "status": "suspended",
        "roles": [],
        "previous": {"status": "active", "roles": ["reader"]},
    }


def test_status_and_roles_can_be_patched_separately(env):
    _, mid = _member(env, "s", roles=["reader"])
    r = env.admin("PATCH", f"/v1/memberships/{mid}", {"status": "suspended"})
    assert (r["status"], r["roles"]) == ("suspended", ["reader"])
    r = env.admin("PATCH", f"/v1/memberships/{mid}", {"roles": []})
    assert (r["status"], r["roles"]) == ("suspended", [])


def test_accepted_invitation(env):
    invitation = env.admin(
        "POST",
        f"/v1/tenants/{env.tenant}/invitations",
        {"email": "ada@acme.test", "application_id": env.app, "roles": ["reader"]},
    )
    env.admin(
        "POST",
        f"/v1/invitations/{invitation['token']}/accept",
        {"provider": "p", "issuer": "i", "subject": "s"},
    )
    (entry,) = _entries(env)
    assert entry["reason"] == "membership_created"
    assert entry["user_id"] == _account(env, "s")
    assert entry["request"]["source"] == "invitation"
    assert entry["request"]["invitation_id"] == invitation["id"]
    assert invitation["token"] not in json.dumps(entry)


def _role_entries(env, app: str) -> list[tuple]:
    return [
        (e["reason"], e["request"]["role"], e["response"]["added"], e["response"]["removed"])
        for e in _entries(env, page=1)
        if e["resource"] == "role" and e["application_id"] == app
    ]


def test_role_permissions(env):
    role = env.admin("POST", f"/v1/applications/{env.app}/roles", {"name": "writer"})["id"]
    env.admin("POST", f"/v1/applications/{env.app}/permissions", {"name": "docs.write"})
    url = f"/v1/roles/{role}/permissions"
    for names in (["docs.read"], ["docs.read"], ["docs.write"]):
        env.admin("PUT", url, {"permissions": names})
    r = env.client.put(url, json={"permissions": ["nope.nope"]}, headers=ADMIN)
    assert r.status_code >= 400
    assert [e for e in _role_entries(env, env.app) if e[1] == "writer"] == [
        ("role_created", "writer", [], []),
        ("role_permissions_changed", "writer", ["docs.read"], []),
        ("role_permissions_changed", "writer", ["docs.write"], ["docs.read"]),
    ]


def _catalog(env, permissions: list[str], **roles: list[str]) -> str:
    return env.admin(
        "PUT",
        "/v1/applications/dtm/catalog",
        {
            "name": "DTM",
            "permissions": [{"name": p} for p in permissions],
            "default_roles": [{"name": n, "permissions": p} for n, p in roles.items()],
        },
    )["application_id"]


def test_catalog(env):
    for _ in range(2):
        app = _catalog(env, ["runs.read", "runs.start"], user=["runs.read", "runs.start"])
    _catalog(env, ["runs.read"], user=["runs.read"])
    _catalog(env, ["runs.read", "runs.start"], user=["runs.read"])
    assert _role_entries(env, app) == [
        ("role_created", "user", ["runs.read", "runs.start"], []),
        ("role_permissions_changed", "user", [], ["runs.start"]),
    ]
    assert [
        (e["reason"], e["response"])
        for e in _entries(env, page=1)
        if e["resource"] == "permission"
    ] == [
        ("permissions_deprecated", {"permissions": ["runs.start"]}),
        ("permissions_restored", {"permissions": ["runs.start"]}),
    ]


def test_tenant_role_override(env):
    app = _catalog(env, ["runs.read", "runs.start"], user=["runs.read"])
    url = "/v1/applications/dtm/tenants/acme/roles/user"
    env.admin("PUT", url, {"permissions": ["runs.start"]})
    env.admin("PUT", url, {"permissions": []})
    env.admin("DELETE", url)
    env.admin("DELETE", url)  # nothing left to remove
    assert _role_entries(env, app)[1:] == [
        ("role_created", "user", ["runs.start"], []),
        ("role_permissions_changed", "user", [], ["runs.start"]),
        ("role_deleted", "user", [], []),
    ]
    assert _reasons(env) == ["role_created", "role_permissions_changed", "role_deleted"]


def test_tenant_state(env):
    _catalog(env, ["runs.read", "runs.start"], user=["runs.read"], lead=["runs.start"])

    def put(members: dict[str, list[str]], agent_permissions: list[str]) -> None:
        env.admin(
            "PUT",
            "/v1/applications/dtm/tenants/acme/state",
            {
                "name": "acme",
                "members": [
                    {"user_ref": {"provider": "p", "issuer": "i", "subject": s}, "roles": roles}
                    for s, roles in members.items()
                ],
                "agents": [{"name": "bot", "permissions": agent_permissions}],
            },
        )

    for _ in range(2):
        put({"ada": ["user"], "bob": ["user"]}, ["runs.read"])
    put({"ada": ["lead"]}, ["runs.start"])

    ada, bob = _account(env, "ada"), _account(env, "bob")
    assert [(e["reason"], e["response"]) for e in _entries(env, user_id=ada)] == [
        ("membership_created", {"status": "active", "roles": ["user"]}),
        (
            "membership_updated",
            {
                "status": "active",
                "roles": ["lead"],
                "previous": {"status": "active", "roles": ["user"]},
            },
        ),
    ]
    assert [(e["reason"], e["response"]["status"]) for e in _entries(env, user_id=bob)] == [
        ("membership_created", "active"),
        ("membership_updated", "disabled"),
    ]
    agent_entries = [e for e in _entries(env) if e["resource"] == "role"]
    assert [(e["reason"], e["response"]) for e in agent_entries] == [
        ("role_permissions_changed", {"added": ["runs.read"], "removed": []}),
        ("role_permissions_changed", {"added": ["runs.start"], "removed": ["runs.read"]}),
    ]
    assert all(e["agent_id"] for e in agent_entries)
