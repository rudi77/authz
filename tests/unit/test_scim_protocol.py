"""SCIM PATCH and filters, with the request shapes Entra ID and Okta send."""

from __future__ import annotations

import pytest

from authzkit.scim.protocol import (
    GROUP_ATTRIBUTES,
    USER_ATTRIBUTES,
    ScimError,
    apply_patch,
    parse_filter,
    parse_resource,
    project,
)

USER = {
    "userName": "ada@acme.test",
    "externalId": "oid-1",
    "active": True,
    "name": {"givenName": "Ada", "familyName": "L"},
    "emails": [{"value": "ada@acme.test", "type": "work"}],
}
GROUP = {"displayName": "Legal", "members": [{"value": "u1"}, {"value": "u2"}]}
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"


def _user(*operations) -> dict:
    return apply_patch(USER, {"Operations": list(operations)}, USER_ATTRIBUTES)


def _members(*operations) -> set[str]:
    out = apply_patch(GROUP, {"Operations": list(operations)}, GROUP_ATTRIBUTES)
    return {m["value"] for m in out.get("members", [])}


@pytest.mark.parametrize(
    "operation",
    [
        {"op": "Replace", "path": "active", "value": "False"},  # Entra
        {"op": "replace", "value": {"active": False}},  # Okta
        {"op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:active",
         "value": False},
    ],
)  # fmt: skip
def test_deactivate(operation):
    assert _user(operation)["active"] is False
    assert USER["active"] is True


def test_name_and_email_paths():
    out = _user(
        {"op": "Replace", "path": "name.familyName", "value": "Lovelace"},
        {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "new@acme.test"},
        {"op": "Add", "path": 'emails[type eq "home"].value', "value": "home@acme.test"},
        {"op": "add", "value": {"name.givenName": "Augusta", "displayName": "Ada L."}},
    )
    assert out["name"] == {"givenName": "Augusta", "familyName": "Lovelace"}
    assert out["emails"] == [
        {"value": "new@acme.test", "type": "work"},
        {"value": "home@acme.test", "type": "home"},
    ]
    assert out["displayName"] == "Ada L."


def test_unsupported_attributes_are_ignored():
    assert (
        _user(
            {"op": "Add", "path": "title", "value": "CTO"},
            {"op": "Add", "path": f"{ENTERPRISE}:department", "value": "R&D"},
            {"op": "Add", "value": {ENTERPRISE: {"department": "R&D"}, "id": "x"}},
        )
        == USER
    )


def test_members():
    assert _members({"op": "Add", "path": "members", "value": [{"value": "u3"}]}) == {
        "u1", "u2", "u3",
    }  # fmt: skip
    assert _members({"op": "remove", "path": 'members[value eq "u1"]'}) == {"u2"}
    assert _members({"op": "Remove", "path": "members", "value": [{"value": "u1"}]}) == {"u2"}
    assert _members({"op": "replace", "path": "members", "value": [{"value": "u9"}]}) == {"u9"}
    assert _members({"op": "remove", "path": "members"}) == set()
    # An empty list names nobody to remove; it must not empty the group.
    assert _members({"op": "remove", "path": "members", "value": []}) == {"u1", "u2"}


@pytest.mark.parametrize(
    ("operation", "scim_type"),
    [
        ({"op": "move", "path": "active"}, "invalidSyntax"),
        ({"op": "remove"}, "noTarget"),
        ({"op": "replace", "path": "active"}, "invalidValue"),
        ({"op": "replace", "path": "active", "value": "maybe"}, "invalidValue"),
        ({"op": "replace", "path": "emails[", "value": "x"}, "invalidPath"),
        ({"op": "replace", "path": "emails.value", "value": "x"}, "invalidPath"),
        ({"op": "replace", "path": 'emails[type co "w"].value', "value": "x"}, "invalidFilter"),
        ({"op": "replace", "path": "userName", "value": "x" * 256}, "invalidValue"),
        ({"op": "replace", "path": "userName", "value": {"a": 1}}, "invalidValue"),
        ("nonsense", "invalidSyntax"),
    ],
)
def test_invalid_operations(operation, scim_type):
    with pytest.raises(ScimError) as err:
        _user(operation)
    assert (err.value.status, err.value.scim_type) == (400, scim_type)


def test_filters():
    assert parse_filter('userName eq "a \\"b\\" and c"') == [("username", 'a "b" and c')]
    assert parse_filter('id eq "1" and members EQ "2"') == [("id", "1"), ("members", "2")]
    assert parse_filter("active eq True") == [("active", True)]
    for bad in ("", "userName", 'userName co "a"', 'a eq "1" or b eq "2"', 'a eq "1" and ',
                'a eq "\\x"', f'{ENTERPRISE}:department eq "x"'):  # fmt: skip
        with pytest.raises(ScimError) as err:
            parse_filter(bad)
        assert err.value.scim_type == "invalidFilter"


def test_parse_and_project():
    parsed = parse_resource(
        {"USERNAME": "ada", "title": "x", "displayName": None, "active": "true"}, USER_ATTRIBUTES
    )
    assert parsed == {"userName": "ada", "active": True}
    resource = {"id": "1", "schemas": [], "displayName": "G", "members": []}
    assert set(project(resource, None, "members,id")) == {"id", "schemas", "displayName"}
    assert set(project(resource, "displayName", None)) == {"id", "schemas", "displayName"}
