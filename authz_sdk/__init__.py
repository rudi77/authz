"""Python SDK for the AuthZ Service.

Re-exports :class:`ToolGuard` / :class:`MCPGuard` from authzkit so applications
that already depend on the SDK get them without importing the core library.
"""

from authz_sdk.admin import (
    Agent,
    ApiKey,
    Application,
    AuthzAdminClient,
    Group,
    GroupMember,
    GroupRole,
    Invitation,
    Membership,
    Permission,
    Role,
    Tenant,
)
from authz_sdk.client import (
    AuthorizeResult,
    AuthzClient,
    AuthzClientError,
    AuthzServiceError,
    BulkCheck,
    BulkCheckResult,
    Delegation,
    ResolvedContext,
    Subject,
    UserRef,
)
from authzkit.agents.guard import AgentGuard
from authzkit.exceptions import PermissionDeniedError
from authzkit.mcp.guard import MCPGuard
from authzkit.tools.guard import ToolGuard

__all__ = [
    "Agent",
    "AgentGuard",
    "ApiKey",
    "Application",
    "AuthorizeResult",
    "AuthzAdminClient",
    "AuthzClient",
    "AuthzClientError",
    "AuthzServiceError",
    "BulkCheck",
    "BulkCheckResult",
    "Delegation",
    "Group",
    "GroupMember",
    "GroupRole",
    "Invitation",
    "MCPGuard",
    "Membership",
    "Permission",
    "PermissionDeniedError",
    "ResolvedContext",
    "Role",
    "Subject",
    "Tenant",
    "ToolGuard",
    "UserRef",
]
