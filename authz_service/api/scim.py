"""SCIM 2.0 endpoints: an IdP provisions a tenant's users and groups.

Base URL per tenant and IdP: ``/scim/v2/{mapping_id}``, where the mapping is
the tenant identity mapping of ``POST /v1/tenants/{id}/mappings``. The
caller needs the scope ``scim:<tenant id>`` (or ``admin``).
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import replace
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from authz_service.dependencies import get_store, require_caller
from authz_service.management import Audit
from authzkit.scim import protocol
from authzkit.scim.directory import ScimDirectory
from authzkit.scim.protocol import ScimError
from authzkit.security.api_keys import SCOPE_ADMIN, scim_scope
from authzkit.security.principal import Principal, principal_tenant_id
from authzkit.storage.sqlalchemy import SqlAlchemyStore


class ScimResponse(JSONResponse):
    media_type = protocol.MEDIA_TYPE


class ScimRoute(APIRoute):
    """Every error, authentication included, in the SCIM error format."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def scim_handler(request: Request) -> Response:
            headers = None
            try:
                return await handler(request)
            except ScimError as exc:
                error = exc
            except RequestValidationError as exc:
                first = exc.errors()[0]
                where = ".".join(str(p) for p in first["loc"])
                error = ScimError(400, f"{where}: {first['msg']}", "invalidSyntax")
            except HTTPException as exc:
                detail = exc.detail
                if isinstance(detail, dict):
                    detail = detail.get("error") or detail.get("reason") or str(detail)
                error = ScimError(exc.status_code, str(detail))
                headers = exc.headers
            return ScimResponse(error.body(), status_code=error.status, headers=headers)

        return scim_handler


router = APIRouter(
    prefix="/scim/v2/{mapping_id}",
    tags=["scim"],
    route_class=ScimRoute,
    default_response_class=ScimResponse,
)


def scim_directory(
    mapping_id: str,
    principal: Annotated[Principal, Depends(require_caller)],
    store: Annotated[SqlAlchemyStore, Depends(get_store)],
    audit: Audit,
) -> ScimDirectory:
    mapping = store.get_tenant_identity_mapping(mapping_id)
    pin = principal_tenant_id(principal)
    allowed = mapping is not None and (
        SCOPE_ADMIN in principal.scopes or scim_scope(mapping.tenant_id) in principal.scopes
    )
    if allowed and mapping is not None and pin in (None, mapping.tenant_id):
        return ScimDirectory(
            store,
            mapping,
            audit=replace(audit, details={"source": "scim", "mapping_id": mapping.id}),
        )
    if mapping is None and pin is None and SCOPE_ADMIN in principal.scopes:
        raise ScimError(404, "unknown tenant identity mapping")
    # The same answer for a foreign and an unknown mapping: no probing.
    raise ScimError(403, "this credential may not provision here")


Directory = Annotated[ScimDirectory, Depends(scim_directory)]
Payload = Annotated[dict[str, Any], Body()]


def _located(request: Request, resource: dict[str, Any]) -> dict[str, Any]:
    kind = resource["meta"]["resourceType"]
    mapping_id = request.path_params["mapping_id"]
    base = str(request.base_url).rstrip("/")
    resource["meta"]["location"] = f"{base}/scim/v2/{mapping_id}/{kind}s/{resource['id']}"
    return resource


def _created(request: Request, resource: dict[str, Any]) -> ScimResponse:
    body = _located(request, resource)
    return ScimResponse(body, status_code=201, headers={"Location": body["meta"]["location"]})


class _View:
    """``attributes`` / ``excludedAttributes`` of a request."""

    def __init__(
        self,
        request: Request,
        attributes: str | None = None,
        excluded: Annotated[str | None, Query(alias="excludedAttributes")] = None,
    ) -> None:
        self.request = request
        self.attributes = attributes
        self.excluded = excluded

    @property
    def members(self) -> bool:
        """Whether to read group members at all (Entra excludes them)."""
        probe = protocol.project({"members": 1}, self.attributes, self.excluded)
        return "members" in probe

    def one(self, resource: dict[str, Any]) -> dict[str, Any]:
        return protocol.project(
            _located(self.request, resource), self.attributes, self.excluded
        )

    def page(self, listing: dict[str, Any]) -> dict[str, Any]:
        return {**listing, "Resources": [self.one(r) for r in listing["Resources"]]}


View = Annotated[_View, Depends()]


class _ListQuery:
    def __init__(
        self,
        filter_text: Annotated[str | None, Query(alias="filter")] = None,
        start_index: Annotated[int, Query(alias="startIndex")] = 1,
        count: int | None = None,
    ) -> None:
        self.args: dict[str, Any] = {
            "filter_text": filter_text,
            "start_index": start_index,
            "count": count,
        }


ListQuery = Annotated[_ListQuery, Depends()]


# ---- Discovery ----------------------------------------------------------------


@router.get("/ServiceProviderConfig")
def service_provider_config(_: Directory) -> ScimResponse:
    return ScimResponse(protocol.service_provider_config())


@router.get("/ResourceTypes")
def resource_types(_: Directory) -> ScimResponse:
    types = protocol.resource_types()
    return ScimResponse(protocol.list_response(types, len(types), 1))


@router.get("/Schemas")
def schemas(_: Directory) -> ScimResponse:
    found = protocol.schemas()
    return ScimResponse(protocol.list_response(found, len(found), 1))


# ---- Users ----------------------------------------------------------------------


@router.get("/Users")
def list_users(directory: Directory, query: ListQuery, view: View) -> ScimResponse:
    return ScimResponse(view.page(directory.list_users(**query.args)))


@router.post("/Users", status_code=201)
def create_user(body: Payload, directory: Directory, request: Request) -> ScimResponse:
    return _created(request, directory.create_user(body))


@router.get("/Users/{user_id}")
def get_user(user_id: str, directory: Directory, view: View) -> ScimResponse:
    return ScimResponse(view.one(directory.get_user(user_id)))


@router.put("/Users/{user_id}")
def replace_user(user_id: str, body: Payload, directory: Directory, view: View) -> ScimResponse:
    return ScimResponse(view.one(directory.replace_user(user_id, body)))


@router.patch("/Users/{user_id}")
def patch_user(user_id: str, body: Payload, directory: Directory, view: View) -> ScimResponse:
    return ScimResponse(view.one(directory.patch_user(user_id, body)))


@router.delete("/Users/{user_id}", status_code=204)
def delete_user(user_id: str, directory: Directory) -> Response:
    directory.delete_user(user_id)
    return Response(status_code=204)


# ---- Groups ---------------------------------------------------------------------


@router.get("/Groups")
def list_groups(directory: Directory, query: ListQuery, view: View) -> ScimResponse:
    return ScimResponse(view.page(directory.list_groups(**query.args, members=view.members)))


@router.post("/Groups", status_code=201)
def create_group(body: Payload, directory: Directory, request: Request) -> ScimResponse:
    return _created(request, directory.create_group(body))


@router.get("/Groups/{group_id}")
def get_group(group_id: str, directory: Directory, view: View) -> ScimResponse:
    return ScimResponse(view.one(directory.get_group(group_id, members=view.members)))


@router.put("/Groups/{group_id}")
def replace_group(group_id: str, body: Payload, directory: Directory, view: View) -> ScimResponse:
    return ScimResponse(view.one(directory.replace_group(group_id, body)))


@router.patch("/Groups/{group_id}", status_code=204)
def patch_group(group_id: str, body: Payload, directory: Directory) -> Response:
    """204 rather than the group: it may have thousands of members."""
    directory.patch_group(group_id, body)
    return Response(status_code=204)


@router.delete("/Groups/{group_id}", status_code=204)
def delete_group(group_id: str, directory: Directory) -> Response:
    directory.delete_group(group_id)
    return Response(status_code=204)
