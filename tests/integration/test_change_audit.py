"""Changes to groups and provisioned users leave audit entries."""

from __future__ import annotations

import json

import pytest

from tests.integration.test_scim import ADMIN, Env, user


@pytest.fixture()
def env(temp_db_url) -> Env:
    return Env(temp_db_url)


def _entries(env, **params) -> list[dict]:
    """Oldest first."""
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
