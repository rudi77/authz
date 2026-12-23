"""A tenant's users and groups as one identity provider sees them over SCIM.

The IdP is identified by a tenant identity mapping (tenant, provider,
issuer). It only ever sees and changes what it provisioned itself:

- A SCIM user is a :class:`~authzkit.storage.orm.ScimUser` row linking the
  mapping to an authz user. ``externalId`` must be the subject of the user's
  tokens, so provisioning and login meet at the same user; e-mail addresses
  are never used for matching. ``active: false`` blocks the user in this
  tenant only. Users are shared between tenants, so their profile is not
  changed here (name and e-mail are set when the user is new).
- A SCIM group is a :class:`~authzkit.storage.orm.Group` of that mapping.
  Its roles are assigned in authz, never through SCIM.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Select, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from authzkit.audit.logger import ChangeAudit
from authzkit.provisioning import UserRef
from authzkit.scim.protocol import (
    GROUP_ATTRIBUTES,
    MAX_RESULTS,
    SCHEMA_GROUP,
    SCHEMA_USER,
    USER_ATTRIBUTES,
    ScimError,
    apply_patch,
    list_response,
    parse_filter,
    parse_resource,
    required_string,
)
from authzkit.storage import orm
from authzkit.tenancy.models import GROUP_SOURCE_LOCAL, GROUP_SOURCE_SCIM, TenantIdentityMapping

if TYPE_CHECKING:
    from authzkit.storage.sqlalchemy import SqlAlchemyStore

# Kept in ``ScimUser.attributes``; the others have their own column.
_PROFILE = ("displayName", "name", "emails")
_CHUNK = 1000  # bound parameters per statement


def _chunks(ids: Iterable[str]) -> Iterator[list[str]]:
    items = sorted(ids)
    for i in range(0, len(items), _CHUNK):
        yield items[i : i + _CHUNK]


def _key(user_name: str) -> str:
    """``userName`` is unique and compared without case (RFC 7643 §4.1.1)."""
    return user_name.casefold()


def _timestamp(value: datetime) -> str:
    utc = value.astimezone(UTC) if value.tzinfo else value
    return utc.replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"


def _conflict(detail: str) -> ScimError:
    return ScimError(409, detail, "uniqueness")


class ScimDirectory:
    """One IdP's view of one tenant. ``audit`` records every change in its transaction; repeated requests
    that change nothing leave no entry."""

    def __init__(
        self,
        store: SqlAlchemyStore,
        mapping: TenantIdentityMapping,
        *,
        audit: ChangeAudit | None = None,
    ) -> None:
        self.store = store
        self.mapping = mapping
        self.audit = audit

    def _record_user(
        self, s: Session, user_id: str, reason: str, action: str, response: dict[str, Any]
    ) -> None:
        if self.audit is not None:
            entry = self.audit.entry(
                reason,
                resource="user",
                action=action,
                tenant_id=self.mapping.tenant_id,
                user_id=user_id,
                response=response,
            )
            self.store.record_change(s, entry)

    # ---- Users ---------------------------------------------------------------

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Provision a user; one deleted earlier comes back under its old id."""
        data = parse_resource(payload, USER_ATTRIBUTES)
        user_name = required_string(data, "userName")
        external_id = required_string(data, "externalId")
        with self.store.session() as s:
            user_id = self._find_or_create_user(s, external_id, data)
            row = s.get(orm.ScimUser, (self.mapping.id, user_id), with_for_update=True)
            if row is not None and not row.deleted:
                raise _conflict(f"a user with externalId {external_id!r} already exists")
            if row is None:
                row = orm.ScimUser(
                    mapping_id=self.mapping.id,
                    user_id=user_id,
                    tenant_id=self.mapping.tenant_id,
                    external_id=external_id,
                )
                s.add(row)
            row.deleted = False
            self._write_user(row, {"active": True, **data})
            self._record_user(
                s, user_id, "user_provisioned", "provision", {"active": row.active}
            )
            self._commit(s, f"userName {user_name!r} is already taken")
            return self._user_out(row)

    def _find_or_create_user(self, s: Session, external_id: str, data: dict[str, Any]) -> str:
        ref = UserRef(self.mapping.provider, self.mapping.issuer, external_id)
        identity = s.scalar(
            select(orm.ExternalIdentity).where(
                orm.ExternalIdentity.provider == ref.provider,
                orm.ExternalIdentity.issuer == ref.issuer,
                orm.ExternalIdentity.subject == ref.subject,
            )
        )
        emails = data.get("emails") or []
        primary = next((e for e in emails if e.get("primary")), emails[0] if emails else {})
        try:
            user, _ = self.store._upsert_identity(
                s,
                identity,
                ref,
                email=primary.get("value"),
                external_tenant_id=self.mapping.external_tenant_id,
                display_name=data.get("displayName") or (data.get("name") or {}).get("formatted"),
            )
            s.flush()
        except IntegrityError as exc:  # the user logged in for the first time just now
            raise _conflict(f"externalId {external_id!r} is being created; retry") from exc
        return user.id

    def get_user(self, user_id: str) -> dict[str, Any]:
        with self.store.session() as s:
            return self._user_out(self._user(s, user_id))

    def list_users(
        self, *, filter_text: str | None = None, start_index: int = 1, count: int | None = None
    ) -> dict[str, Any]:
        stmt = select(orm.ScimUser).where(
            orm.ScimUser.mapping_id == self.mapping.id, orm.ScimUser.deleted.is_(False)
        )
        for attribute, value in parse_filter(filter_text) if filter_text else []:
            if attribute == "active" and isinstance(value, bool):
                stmt = stmt.where(orm.ScimUser.active.is_(value))
            elif attribute == "username" and isinstance(value, str):
                stmt = stmt.where(orm.ScimUser.user_name_key == _key(value))
            elif attribute == "externalid" and isinstance(value, str):
                stmt = stmt.where(orm.ScimUser.external_id == value)
            elif attribute == "id" and isinstance(value, str):
                stmt = stmt.where(orm.ScimUser.user_id == _uuid_or_none(value))
            else:
                raise ScimError(400, f"cannot filter users by {attribute}", "invalidFilter")
        with self.store.session() as s:
            rows, total, start = _page(s, stmt, orm.ScimUser.user_id, start_index, count)
            return list_response([self._user_out(r) for r in rows], total, start)

    def replace_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """PUT. Without ``active`` the user stays as active as they were:
        an incomplete request must not reactivate anyone."""
        data = parse_resource(payload, USER_ATTRIBUTES)
        with self.store.session() as s:
            row = self._user(s, user_id, lock=True)
            return self._update_user(s, row, {"active": row.active, **data})

    def patch_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.store.session() as s:
            row = self._user(s, user_id, lock=True)
            data = apply_patch(self._user_attributes(row), payload, USER_ATTRIBUTES)
            return self._update_user(s, row, data)

    def delete_user(self, user_id: str) -> None:
        """The row stays as a tombstone that keeps the user blocked: a
        membership from before must not give access again."""
        with self.store.session() as s:
            row = self._user(s, user_id, lock=True)
            row.deleted = True
            row.active = False
            row.user_name_key = None  # free for someone else
            row.attributes = {}
            members = orm.group_members
            groups = s.scalars(
                select(orm.Group)
                .join(members, members.c.group_id == orm.Group.id)
                .where(
                    members.c.user_id == row.user_id,
                    orm.Group.identity_mapping_id == self.mapping.id,
                )
            ).all()
            s.execute(
                delete(members).where(
                    members.c.user_id == row.user_id,
                    members.c.group_id.in_([g.id for g in groups]),
                )
            )
            for group in groups:
                self.store.record_members(s, self.audit, group, removed=[row.user_id])
            self._record_user(
                s, row.user_id, "user_deprovisioned", "deprovision", {"active": False}
            )
            s.commit()

    def _user(self, s: Session, user_id: str, *, lock: bool = False) -> orm.ScimUser:
        key = _uuid_or_none(user_id)
        row = (
            s.get(orm.ScimUser, (self.mapping.id, key), with_for_update=lock or None)
            if key
            else None
        )
        if row is None or row.deleted:
            raise ScimError(404, f"user {user_id} not found")
        return row

    def _update_user(
        self, s: Session, row: orm.ScimUser, data: dict[str, Any]
    ) -> dict[str, Any]:
        user_name = required_string(data, "userName")
        if data.get("externalId", row.external_id) != row.external_id:
            raise ScimError(
                400,
                "externalId identifies the login and cannot change; delete and recreate the user",
                "mutability",
            )
        if not isinstance(data.get("active"), bool):
            raise ScimError(400, "active cannot be removed", "invalidValue")
        before = self._user_attributes(row)
        self._write_user(row, data)
        after = self._user_attributes(row)
        changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        if changed:
            reason, action = "user_updated", "update"
            if "active" in changed:
                reason, action = (
                    ("user_activated", "activate")
                    if row.active
                    else ("user_deactivated", "deactivate")
                )
            self._record_user(
                s, row.user_id, reason, action, {"active": row.active, "changed": changed}
            )
        self._commit(s, f"userName {user_name!r} is already taken")
        return self._user_out(row)

    @staticmethod
    def _write_user(row: orm.ScimUser, data: dict[str, Any]) -> None:
        row.user_name = data["userName"]
        row.user_name_key = _key(row.user_name)
        row.active = data["active"]
        row.attributes = {k: data[k] for k in _PROFILE if data.get(k)}

    @staticmethod
    def _user_attributes(row: orm.ScimUser) -> dict[str, Any]:
        return {
            "userName": row.user_name,
            "externalId": row.external_id,
            "active": row.active,
            **row.attributes,
        }

    def _user_out(self, row: orm.ScimUser) -> dict[str, Any]:
        return {
            "schemas": [SCHEMA_USER],
            "id": row.user_id,
            **self._user_attributes(row),
            "meta": _meta("User", row),
        }

    # ---- Groups --------------------------------------------------------------

    def create_group(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Provision a group.

        A local group with the same ``externalId`` was prepared for this one:
        it is taken over with its roles, and the IdP's members replace its own.
        """
        data = parse_resource(payload, GROUP_ATTRIBUTES)
        required_string(data, "displayName")
        external_id = data.get("externalId")
        with self.store.session() as s:
            row = None
            if external_id is not None:
                row = s.scalar(
                    select(orm.Group)
                    .where(
                        orm.Group.tenant_id == self.mapping.tenant_id,
                        orm.Group.external_id == external_id,
                    )
                    .with_for_update()
                )
                if row is not None and row.source != GROUP_SOURCE_LOCAL:
                    raise _conflict(f"a group with externalId {external_id!r} already exists")
            if row is not None:
                change = ("group_taken_over", "take_over")
                current = self._member_ids(s, [row.id])[row.id]
            else:
                change, current = ("group_created", "create"), set()
                row = orm.Group(id=str(uuid.uuid4()), tenant_id=self.mapping.tenant_id)
                s.add(row)
            row.source = GROUP_SOURCE_SCIM
            row.identity_mapping_id = self.mapping.id
            return self._write_group(s, row, data, current, change)

    def get_group(self, group_id: str, *, members: bool = True) -> dict[str, Any]:
        with self.store.session() as s:
            row = self._group(s, group_id)
            return self._group_out(row, self._member_ids(s, [row.id])[row.id] if members else None)

    def list_groups(
        self,
        *,
        filter_text: str | None = None,
        start_index: int = 1,
        count: int | None = None,
        members: bool = True,
    ) -> dict[str, Any]:
        stmt = select(orm.Group).where(orm.Group.identity_mapping_id == self.mapping.id)
        for attribute, value in parse_filter(filter_text) if filter_text else []:
            if not isinstance(value, str):
                raise ScimError(400, f"{attribute} needs a string", "invalidFilter")
            if attribute == "displayname":
                # The exact comparison covers non-ASCII, which SQLite doesn't lower-case.
                stmt = stmt.where(
                    or_(
                        orm.Group.display_name == value,
                        func.lower(orm.Group.display_name) == value.lower(),
                    )
                )
            elif attribute == "externalid":
                stmt = stmt.where(orm.Group.external_id == value)
            elif attribute == "id":
                stmt = stmt.where(orm.Group.id == _uuid_or_none(value))
            elif attribute in ("members", "members.value"):
                stmt = stmt.where(
                    orm.Group.id.in_(
                        select(orm.group_members.c.group_id).where(
                            orm.group_members.c.user_id == _uuid_or_none(value)
                        )
                    )
                )
            else:
                raise ScimError(400, f"cannot filter groups by {attribute}", "invalidFilter")
        with self.store.session() as s:
            rows, total, start = _page(s, stmt, orm.Group.id, start_index, count)
            ids = self._member_ids(s, [r.id for r in rows]) if members else {}
            return list_response([self._group_out(r, ids.get(r.id)) for r in rows], total, start)

    def replace_group(self, group_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = parse_resource(payload, GROUP_ATTRIBUTES)
        with self.store.session() as s:
            row = self._group(s, group_id, lock=True)
            return self._write_group(s, row, data, self._member_ids(s, [row.id])[row.id])

    def patch_group(self, group_id: str, payload: dict[str, Any]) -> None:
        with self.store.session() as s:
            row = self._group(s, group_id, lock=True)
            current = self._member_ids(s, [row.id])[row.id]
            before: dict[str, Any] = {
                "displayName": row.display_name,
                "members": [{"value": i, "type": "User"} for i in current],
            }
            if row.external_id is not None:
                before["externalId"] = row.external_id
            data = apply_patch(before, payload, GROUP_ATTRIBUTES)
            self._write_group(s, row, data, current)

    def delete_group(self, group_id: str) -> None:
        with self.store.session() as s:
            row_id = self._group(s, group_id).id
        self.store.delete_group(row_id, audit=self.audit)

    def _group(self, s: Session, group_id: str, *, lock: bool = False) -> orm.Group:
        key = _uuid_or_none(group_id)
        row = s.get(orm.Group, key, with_for_update=lock or None) if key else None
        if row is None or row.identity_mapping_id != self.mapping.id:
            raise ScimError(404, f"group {group_id} not found")
        return row

    @staticmethod
    def _member_ids(s: Session, group_ids: list[str]) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {i: set() for i in group_ids}
        members = orm.group_members.c
        for group_id, user_id in s.execute(
            select(members.group_id, members.user_id).where(members.group_id.in_(group_ids))
        ).all():
            out[group_id].add(user_id)
        return out

    def _write_group(
        self,
        s: Session,
        row: orm.Group,
        data: dict[str, Any],
        current: set[str],
        change: tuple[str, str] | None = None,
    ) -> dict[str, Any]:
        """Write name, external id and members. ``change`` is the audit reason
        and action when the group is new to this IdP."""
        before = self.store.group_identity(row)
        row.display_name = required_string(data, "displayName")
        row.external_id = data.get("externalId") or None
        row.updated_at = datetime.now(UTC)  # also when only members change
        self._flush(s, f"externalId {row.external_id!r} is already taken")
        members = orm.group_members
        wanted = {str(m.get("value") or "").lower() for m in data.get("members") or []}
        self._check_members(s, wanted - current)
        for ids in _chunks(current - wanted):
            s.execute(
                delete(members).where(members.c.group_id == row.id, members.c.user_id.in_(ids))
            )
        for ids in _chunks(wanted - current):
            s.execute(members.insert(), [{"group_id": row.id, "user_id": i} for i in ids])
        if change is not None:
            self.store.record_group_change(s, self.audit, row, *change)
        elif self.store.group_identity(row) != before:
            self.store.record_group_change(
                s, self.audit, row, "group_updated", "update", response={"previous": before}
            )
        self.store.record_members(
            s, self.audit, row, added=sorted(wanted - current), removed=sorted(current - wanted)
        )
        s.commit()
        return self._group_out(row, wanted)

    def _check_members(self, s: Session, ids: set[str]) -> None:
        """New members must be users of this IdP (which excludes nested groups)."""
        known: set[str] = set()
        for chunk in _chunks(i for i in ids if _uuid_or_none(i)):
            known.update(
                s.scalars(
                    select(orm.ScimUser.user_id).where(
                        orm.ScimUser.mapping_id == self.mapping.id,
                        orm.ScimUser.deleted.is_(False),
                        orm.ScimUser.user_id.in_(chunk),
                    )
                ).all()
            )
        unknown = sorted(ids - known)
        if unknown:
            raise ScimError(
                400,
                f"members must be provisioned users (no nested groups); unknown: "
                f"{', '.join(repr(i) for i in unknown[:5])}",
                "invalidValue",
            )

    @staticmethod
    def _group_out(row: orm.Group, members: set[str] | None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schemas": [SCHEMA_GROUP],
            "id": row.id,
            "displayName": row.display_name,
        }
        if row.external_id is not None:
            out["externalId"] = row.external_id
        if members is not None:
            out["members"] = [{"value": i, "type": "User"} for i in sorted(members)]
        out["meta"] = _meta("Group", row)
        return out

    # ---- helpers -------------------------------------------------------------

    @staticmethod
    def _flush(s: Session, conflict: str) -> None:
        try:
            s.flush()
        except IntegrityError as exc:
            raise _conflict(conflict) from exc

    @classmethod
    def _commit(cls, s: Session, conflict: str) -> None:
        cls._flush(s, conflict)
        s.commit()


def _uuid_or_none(value: str) -> str | None:
    """Postgres rejects anything but a UUID for an id column."""
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _meta(resource_type: str, row: orm.ScimUser | orm.Group) -> dict[str, Any]:
    return {
        "resourceType": resource_type,
        "created": _timestamp(row.created_at),
        "lastModified": _timestamp(row.updated_at),
    }


def _page(
    s: Session, stmt: Select, order: Any, start_index: int, count: int | None
) -> tuple[list[Any], int, int]:
    """(rows, total, effective 1-based start) of one page (RFC 7644 §3.4.2.4)."""
    start = max(1, start_index)
    limit = MAX_RESULTS if count is None else max(0, min(count, MAX_RESULTS))
    total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = s.scalars(stmt.order_by(order).offset(start - 1).limit(limit)).all() if limit else []
    return list(rows), total, start
