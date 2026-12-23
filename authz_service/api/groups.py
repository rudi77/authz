"""Group management: a tenant's groups, their members and their roles.

Members are tenant directory data, like users. Roles are an application's
access data, so assigning them passes the ``managed_by`` guard.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from authz_service.dependencies import get_authorization_engine, get_store, require_admin
from authz_service.management import Audit, Guard
from authz_service.middleware import paginate_params
from authz_service.references import require_application, require_tenant
from authzkit.rbac.checker import SUBJECT_USER, AuthorizationEngine, Subject
from authzkit.storage.sqlalchemy import SqlAlchemyStore
from authzkit.tenancy.models import GROUP_SOURCE_LOCAL, Application, Group

router = APIRouter(prefix="/v1", tags=["groups"])

Store = Annotated[SqlAlchemyStore, Depends(get_store)]


class GroupIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=255)
    external_id: str | None = Field(default=None, min_length=1, max_length=255)


class GroupPatch(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    external_id: str | None = Field(
        default=None, min_length=1, max_length=255, description="Explicit null clears it"
    )


class GroupOut(BaseModel):
    id: str
    tenant_id: str
    display_name: str
    external_id: str | None
    source: str


class GroupMemberOut(BaseModel):
    user_id: str
    display_name: str | None
    email: str | None


class GroupRolesIn(BaseModel):
    # Required, so that a forgotten application never means "platform roles".
    application_id: str | None = Field(description="Id or slug; null for platform roles")
    roles: list[str]


class GroupRoleOut(BaseModel):
    id: str
    name: str
    application_id: str | None
    tenant_id: str | None


class UserGrantOut(BaseModel):
    source: str
    source_id: str
    source_name: str | None
    role: str
    permissions: list[str]


class UserAccessOut(BaseModel):
    tenant_id: str
    application_id: str
    user_id: str
    active: bool
    permissions: list[str]
    grants: list[UserGrantOut]


def _out(group: Group) -> GroupOut:
    return GroupOut(
        id=group.id,
        tenant_id=group.tenant_id,
        display_name=group.display_name,
        external_id=group.external_id,
        source=group.source,
    )


def _external_id_taken() -> HTTPException:
    return HTTPException(status_code=409, detail={"reason": "group_external_id_taken"})


def _existing_group(group_id: UUID, store: Store) -> Group:
    group = store.get_group(str(group_id))
    if group is None:
        raise HTTPException(status_code=404, detail={"reason": "group_not_found"})
    return group


ExistingGroup = Annotated[Group, Depends(_existing_group)]


def _local_group(group: ExistingGroup) -> Group:
    """Name and members of a SCIM group belong to the IdP, which would not
    notice a change made here. Roles and deletion stay possible."""
    if group.source != GROUP_SOURCE_LOCAL:
        raise HTTPException(status_code=409, detail={"reason": "group_managed_by_idp"})
    return group


LocalGroup = Annotated[Group, Depends(_local_group)]


def _require_user(store: SqlAlchemyStore, user_id: UUID) -> str:
    if store.get_user(str(user_id)) is None:
        raise HTTPException(status_code=404, detail={"reason": "user_not_found"})
    return str(user_id)


@router.post(
    "/tenants/{tenant_id}/groups",
    response_model=GroupOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin)],
)
def create_group(tenant_id: str, body: GroupIn, store: Store, audit: Audit) -> GroupOut:
    tenant = require_tenant(store, tenant_id)
    try:
        return _out(
            store.create_group(
                tenant_id=tenant.id,
                display_name=body.display_name,
                external_id=body.external_id,
                audit=audit,
            )
        )
    except IntegrityError as exc:
        raise _external_id_taken() from exc


@router.get(
    "/tenants/{tenant_id}/groups",
    response_model=list[GroupOut],
    dependencies=[Depends(require_admin)],
)
def list_groups(
    tenant_id: str,
    store: Store,
    display_name: str | None = None,
    external_id: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> list[GroupOut]:
    """Groups of a tenant; ``display_name`` / ``external_id`` match exactly."""
    tenant = require_tenant(store, tenant_id)
    offset, limit = paginate_params(page, page_size)
    return [
        _out(g)
        for g in store.list_groups(
            tenant_id=tenant.id,
            display_name=display_name,
            external_id=external_id,
            offset=offset,
            limit=limit,
        )
    ]


@router.get("/groups/{group_id}", response_model=GroupOut, dependencies=[Depends(require_admin)])
def get_group(group: ExistingGroup) -> GroupOut:
    return _out(group)


@router.patch(
    "/groups/{group_id}", response_model=GroupOut, dependencies=[Depends(require_admin)]
)
def update_group(
    body: GroupPatch, group: LocalGroup, store: Store, audit: Audit
) -> GroupOut:
    try:
        updated = store.update_group(
            group.id,
            display_name=body.display_name or group.display_name,
            external_id=body.external_id
            if "external_id" in body.model_fields_set
            else group.external_id,
            audit=audit,
        )
    except IntegrityError as exc:
        raise _external_id_taken() from exc
    return _out(updated or group)


@router.delete(
    "/groups/{group_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_admin)],
)
def delete_group(group: ExistingGroup, store: Store, audit: Audit) -> Response:
    store.delete_group(group.id, audit=audit)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/groups/{group_id}/members",
    response_model=list[GroupMemberOut],
    dependencies=[Depends(require_admin)],
)
def list_group_members(
    group: ExistingGroup, store: Store, page: int = 1, page_size: int = 50
) -> list[GroupMemberOut]:
    offset, limit = paginate_params(page, page_size)
    return [
        GroupMemberOut(user_id=u.id, display_name=u.display_name, email=u.email)
        for u in store.list_group_members(group.id, offset=offset, limit=limit)
    ]


@router.put(
    "/groups/{group_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_admin)],
)
def add_group_member(
    user_id: UUID, group: LocalGroup, store: Store, audit: Audit
) -> Response:
    """Idempotent."""
    store.add_group_member(group.id, _require_user(store, user_id), audit=audit)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete(
    "/groups/{group_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_admin)],
)
def remove_group_member(
    user_id: UUID, group: LocalGroup, store: Store, audit: Audit
) -> Response:
    """Idempotent."""
    store.remove_group_member(group.id, str(user_id), audit=audit)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _group_roles(store: SqlAlchemyStore, group_id: str) -> list[GroupRoleOut]:
    return [
        GroupRoleOut(
            id=r.id, name=r.name, application_id=r.application_id, tenant_id=r.tenant_id
        )
        for r in store.list_group_roles(group_id)
    ]


@router.get(
    "/groups/{group_id}/roles",
    response_model=list[GroupRoleOut],
    dependencies=[Depends(require_admin)],
)
def list_group_roles(group: ExistingGroup, store: Store) -> list[GroupRoleOut]:
    """The group's roles in all applications."""
    return _group_roles(store, group.id)


def _roles_application(body: GroupRolesIn, guard: Guard) -> Application | None:
    return guard.application(body.application_id) if body.application_id is not None else None


@router.put("/groups/{group_id}/roles", response_model=list[GroupRoleOut])
def set_group_roles(
    body: GroupRolesIn,
    app: Annotated[Application | None, Depends(_roles_application)],
    group: ExistingGroup,
    store: Store,
    audit: Audit,
) -> list[GroupRoleOut]:
    """Replace the group's roles in one application; others stay.

    Returns the group's roles in all applications.
    """
    store.set_group_roles(
        group.id,
        application_id=app.id if app else None,
        role_names=set(body.roles),
        audit=audit,
    )
    return _group_roles(store, group.id)


@router.get(
    "/tenants/{tenant_id}/applications/{application_id}/users/{user_id}/access",
    response_model=UserAccessOut,
    dependencies=[Depends(require_admin)],
)
def get_user_access(
    tenant_id: str,
    application_id: str,
    user_id: UUID,
    store: Store,
    engine: Annotated[AuthorizationEngine, Depends(get_authorization_engine)],
) -> UserAccessOut:
    """Why a user can do what they can do: every role with its source.

    ``permissions`` is the effective set (tenant mask applied, ABAC not);
    ``grants`` show what each role would contribute. ``active: false`` means
    no access at all, whatever the grants say.
    """
    tenant = require_tenant(store, tenant_id)
    app = require_application(store, application_id)
    uid = _require_user(store, user_id)
    grants = store.list_user_grants(tenant_id=tenant.id, application_id=app.id, user_id=uid)
    return UserAccessOut(
        tenant_id=tenant.id,
        application_id=app.id,
        user_id=uid,
        active=store.is_user_membership_active(
            tenant_id=tenant.id, application_id=app.id, user_id=uid
        ),
        permissions=sorted(
            engine.effective_permissions(
                tenant_id=tenant.id,
                application_id=app.id,
                subject=Subject(type=SUBJECT_USER, user_id=uid),
            )
        ),
        grants=[
            UserGrantOut(
                source=g.source,
                source_id=g.source_id,
                source_name=g.source_name,
                role=g.role,
                permissions=sorted(g.permissions),
            )
            for g in sorted(grants, key=lambda g: (g.source, g.source_name or "", g.role))
        ],
    )
