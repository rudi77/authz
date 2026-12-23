"""The storage-free part of SCIM: attributes, filters and PATCH.

Only what authorization needs is kept; every other attribute an IdP sends
(title, address, enterprise extension, …) is ignored, as RFC 7644 allows.
Deviations of Entra ID and Okta from the RFC that are accepted on purpose
are marked "IdP quirk".
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from copy import deepcopy
from typing import Any

SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCHEMA_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
SCHEMA_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
MEDIA_TYPE = "application/scim+json"
MAX_RESULTS = 200

_MAX_LENGTH = 255
_NAME_PARTS = (
    "formatted",
    "familyName",
    "givenName",
    "middleName",
    "honorificPrefix",
    "honorificSuffix",
)
# Attribute -> its sub-attributes (none: a simple attribute).
USER_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "userName": (),
    "externalId": (),
    "active": (),
    "displayName": (),
    "name": _NAME_PARTS,
    "emails": ("value", "type", "primary"),
}
GROUP_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "displayName": (),
    "externalId": (),
    "members": ("value", "type"),
}
_MULTI_VALUED = frozenset({"emails", "members"})


class ScimError(Exception):
    """Becomes a SCIM error response (RFC 7644 §3.12)."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schemas": [SCHEMA_ERROR],
            "status": str(self.status),
            "detail": self.detail,
        }
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def _invalid(detail: str) -> ScimError:
    return ScimError(400, detail, "invalidValue")


# ---- Attributes --------------------------------------------------------------


def _match(name: str, known: Iterable[str]) -> str | None:
    """Attribute names are case-insensitive (RFC 7643 §2.1)."""
    return next((k for k in known if k.lower() == name.lower()), None)


def _strip_schema(name: str) -> str | None:
    """``name`` without a core schema prefix; ``None`` for an extension's attribute."""
    if not name.lower().startswith("urn:"):
        return name
    for schema in (SCHEMA_USER, SCHEMA_GROUP):
        if name.lower().startswith(schema.lower() + ":"):
            return name[len(schema) + 1 :]
    return None


def _complex(attribute: str, value: Any, subs: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{attribute} must be an object")
    out: dict[str, Any] = {}
    for key, item in value.items():
        sub = _match(key, subs)
        if sub is not None and item is not None:
            out[sub] = _scalar(f"{attribute}.{sub}", item)
    return out


def _scalar(attribute: str, value: Any) -> Any:
    if attribute in ("active", "emails.primary"):
        if isinstance(value, bool):
            return value
        # IdP quirk: Entra sends "True" / "False" as strings.
        if isinstance(value, str) and value.lower() in ("true", "false"):
            return value.lower() == "true"
        raise _invalid(f"{attribute} must be a boolean")
    if not isinstance(value, str):
        raise _invalid(f"{attribute} must be a string")
    if "\x00" in value:
        raise _invalid(f"{attribute} contains a NUL character")
    if len(value) > _MAX_LENGTH:
        raise _invalid(f"{attribute} is longer than {_MAX_LENGTH} characters")
    return value


def _normalize(attribute: str, value: Any, subs: tuple[str, ...]) -> Any:
    """``value`` in canonical form; ``None`` means unassigned."""
    if value is None:
        return None
    if attribute in _MULTI_VALUED:
        items = value if isinstance(value, list) else [value]
        return _unique(_complex(attribute, i, subs) for i in items)
    if subs:
        return _complex(attribute, value, subs)
    return _scalar(attribute, value)


def _unique(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Entries without duplicates (same value and type); the last one wins."""
    return list({(i.get("value"), i.get("type")): i for i in items}.values())


def parse_resource(
    payload: dict[str, Any], attributes: dict[str, tuple[str, ...]]
) -> dict[str, Any]:
    """The supported attributes of a POST / PUT body in canonical form."""
    out: dict[str, Any] = {}
    for key, value in payload.items():
        name = _match(key, attributes)
        if name is not None:
            normalized = _normalize(name, value, attributes[name])
            if normalized is not None:
                out[name] = normalized
    return out


def required_string(resource: dict[str, Any], attribute: str) -> str:
    value = resource.get(attribute)
    if not isinstance(value, str) or not value.strip():
        raise _invalid(f"{attribute} is required")
    return value


# ---- Filters -----------------------------------------------------------------

_CLAUSE = re.compile(
    r'\s*(?P<attr>[A-Za-z][\w:.$-]*)\s+eq\s+(?P<value>"(?:[^"\\]|\\.)*"|true|false)\s*',
    re.IGNORECASE,
)
_AND = re.compile(r"and\s", re.IGNORECASE)


def parse_filter(text: str) -> list[tuple[str, str | bool]]:
    """``attr eq value [and …]`` as (lower-cased attribute, value) pairs.

    That is what IdPs send to look up a resource; anything else is
    ``invalidFilter`` instead of a wrong result.
    """
    clauses: list[tuple[str, str | bool]] = []
    pos = 0
    while True:
        m = _CLAUSE.match(text, pos)
        if m is None:
            raise _unsupported_filter(text)
        try:
            raw = m["value"]
            value = json.loads(raw if raw.startswith('"') else raw.lower())
        except ValueError as exc:
            raise _unsupported_filter(text) from exc
        attribute = _strip_schema(m["attr"])
        if attribute is None:
            raise _unsupported_filter(text)
        clauses.append((attribute.lower(), value))
        pos = m.end()
        if pos == len(text):
            return clauses
        joined = _AND.match(text, pos)
        if joined is None:
            raise _unsupported_filter(text)
        pos = joined.end()


def _unsupported_filter(text: str) -> ScimError:
    return ScimError(400, f"unsupported filter: {text}", "invalidFilter")


# ---- PATCH -------------------------------------------------------------------

_PATH = re.compile(
    r"(?P<attr>[A-Za-z][\w$-]*)(?:\[(?P<filter>.+)\])?(?:\.(?P<sub>[A-Za-z][\w$-]*))?", re.DOTALL
)


def apply_patch(
    resource: dict[str, Any],
    payload: dict[str, Any],
    attributes: dict[str, tuple[str, ...]],
) -> dict[str, Any]:
    """``resource`` after a PATCH request body (RFC 7644 §3.5.2); the input
    stays untouched, so an invalid operation changes nothing."""
    operations = payload.get(_match("Operations", payload) or "")
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations must be a non-empty list", "invalidSyntax")
    out = deepcopy(resource)
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "an operation must be an object", "invalidSyntax")
        # IdP quirk: Entra capitalizes ("Add", "Replace").
        op = str(operation.get("op", "")).lower()
        if op not in ("add", "replace", "remove"):
            raise ScimError(400, f"unknown op {operation.get('op')!r}", "invalidSyntax")
        path, value = operation.get("path"), operation.get("value")
        if path is not None and not isinstance(path, str):
            raise ScimError(400, "path must be a string", "invalidPath")
        if op != "remove" and "value" not in operation:
            raise _invalid(f"{op} needs a value")
        if path:
            _patch_path(out, op, path, value, attributes)
            continue
        if op == "remove":
            raise ScimError(400, "remove needs a path", "noTarget")
        if not isinstance(value, dict):
            raise _invalid(f"{op} without a path needs an object")
        for key, item in value.items():  # IdP quirk: keys may be paths ("name.familyName")
            _patch_path(out, op, key, item, attributes)
    return out


def _patch_path(
    resource: dict[str, Any],
    op: str,
    path: str,
    value: Any,
    attributes: dict[str, tuple[str, ...]],
) -> None:
    local = _strip_schema(path)
    if local is None:
        return  # an extension's attribute
    m = _PATH.fullmatch(local)
    if m is None:
        raise ScimError(400, f"invalid path: {path}", "invalidPath")
    name = _match(m["attr"], attributes)
    if name is None:
        return  # not kept
    subs = attributes[name]
    sub = None
    if m["sub"] is not None:
        if not subs:
            raise ScimError(400, f"invalid path: {path}", "invalidPath")
        sub = _match(m["sub"], subs)
        if sub is None:
            return  # not kept
    if name in _MULTI_VALUED:
        if m["filter"] is None and sub is not None:
            raise ScimError(400, f"{path} needs a filter", "invalidPath")
        items = resource.get(name) or []
        if m["filter"] is None:
            resource[name] = _patch_list(name, items, op, value, subs)
        else:
            resource[name] = _patch_matching(name, items, op, m["filter"], sub, value, subs)
        return
    if m["filter"] is not None:
        raise ScimError(400, f"{name} is not multi-valued", "invalidPath")
    if sub is not None:
        current = dict(resource.get(name) or {})
        current.pop(sub, None)
        if op != "remove" and value is not None:
            current[sub] = _scalar(f"{name}.{sub}", value)
        resource[name] = current
        return
    normalized = None if op == "remove" else _normalize(name, value, subs)
    if normalized is None:
        resource.pop(name, None)
    elif subs:
        resource[name] = {**(resource.get(name) or {}), **normalized}
    else:
        resource[name] = normalized


def _patch_list(
    name: str, items: list[dict], op: str, value: Any, subs: tuple[str, ...]
) -> list[dict]:
    if op == "remove" and value is None:
        return []
    given = _normalize(name, value, subs) or []
    if op == "add":
        return _unique([*items, *given])
    if op == "replace":
        return given
    # IdP quirk: Entra removes members with a value list instead of a path filter.
    values = {i.get("value") for i in given}
    return [i for i in items if i.get("value") not in values]


def _patch_matching(
    name: str,
    items: list[dict],
    op: str,
    filter_text: str,
    sub: str | None,
    value: Any,
    subs: tuple[str, ...],
) -> list[dict]:
    wanted: dict[str, Any] = {}
    for attribute, expected in parse_filter(filter_text):
        key = _match(attribute, subs)
        if key is None:
            raise _unsupported_filter(filter_text)
        wanted[key] = expected

    def matches(item: dict) -> bool:
        return all(_same(item.get(k), v) for k, v in wanted.items())

    if op == "remove":
        if sub is None:
            return [i for i in items if not matches(i)]
        return [
            {k: v for k, v in i.items() if k != sub} if matches(i) else i for i in items
        ]
    change = (
        {sub: _scalar(f"{name}.{sub}", value)} if sub is not None else _complex(name, value, subs)
    )
    if not any(matches(i) for i in items):
        # IdP quirk: Entra sets `emails[type eq "work"].value` on users without one.
        return _unique([*items, {**wanted, **change}])
    return _unique({**i, **change} if matches(i) else i for i in items)


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a is b or a == b


# ---- Responses ---------------------------------------------------------------


def project(
    resource: dict[str, Any], attributes: str | None, excluded: str | None
) -> dict[str, Any]:
    """Apply ``attributes`` / ``excludedAttributes`` (top-level attributes)."""

    def names(text: str) -> set[str]:
        plain = (_strip_schema(n.strip()) for n in text.split(","))
        return {n.split(".")[0].lower() for n in plain if n}

    always = {"id", "schemas"}
    if attributes:
        keep = names(attributes) | always
        return {k: v for k, v in resource.items() if k.lower() in keep}
    if excluded:
        drop = names(excluded) - always
        return {k: v for k, v in resource.items() if k.lower() not in drop}
    return resource


def list_response(resources: list[dict], total: int, start_index: int) -> dict[str, Any]:
    return {
        "schemas": [SCHEMA_LIST],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": len(resources),
        "Resources": resources,
    }


# ---- Discovery (RFC 7644 §4) ---------------------------------------------------


def service_provider_config() -> dict[str, Any]:
    unsupported = {"supported": False}
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_RESULTS},
        "changePassword": unsupported,
        "sort": unsupported,
        "etag": unsupported,
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "Bearer token",
                "description": "An authz API key with the scope scim:<tenant id>",
                "primary": True,
            }
        ],
    }


def resource_types() -> list[dict[str, Any]]:
    return [
        {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name,
            "name": name,
            "endpoint": f"/{name}s",
            "schema": schema,
        }
        for name, schema in (("User", SCHEMA_USER), ("Group", SCHEMA_GROUP))
    ]


def schemas() -> list[dict[str, Any]]:
    required = {SCHEMA_USER: {"userName", "externalId"}, SCHEMA_GROUP: {"displayName"}}

    def attribute(name: str, subs: tuple[str, ...], schema: str) -> dict[str, Any]:
        kind = "complex" if subs else "boolean" if name in ("active", "primary") else "string"
        out: dict[str, Any] = {
            "name": name,
            "type": kind,
            "multiValued": name in _MULTI_VALUED,
            "required": name in required[schema],
            "caseExact": name in ("externalId", "value"),
            "mutability": "immutable"
            if schema == SCHEMA_USER and name == "externalId"
            else "readWrite",
            "returned": "default",
            "uniqueness": "server"
            if name in ("userName", "externalId")
            else "none",
        }
        if subs:
            out["subAttributes"] = [attribute(s, (), schema) for s in subs]
        return out

    return [
        {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": schema,
            "name": name,
            "attributes": [attribute(a, subs, schema) for a, subs in attributes.items()],
        }
        for name, schema, attributes in (
            ("User", SCHEMA_USER, USER_ATTRIBUTES),
            ("Group", SCHEMA_GROUP, GROUP_ATTRIBUTES),
        )
    ]
