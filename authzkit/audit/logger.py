"""AuditEntry + pluggable AuditLogger interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


@dataclass(frozen=True)
class AuditEntry:
    decision: str
    reason: str
    resource: str
    action: str
    tenant_id: str | None = None
    application_id: str | None = None
    user_id: str | None = None
    agent_id: str | None = None
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    request_id: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


DECISION_ADMIN = "admin"  # a management change, not a decision


@dataclass(frozen=True)
class ChangeAudit:
    """Who is changing access data. Passed to a write, it is recorded in the
    same transaction as the change: neither exists without the other.

    Entries name ids, group, role and permission names, and which user attributes changed,
    but no user names or e-mail addresses: they outlive the user.
    """

    actor: str
    request_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)  # added to every entry

    def entry(
        self,
        reason: str,
        *,
        resource: str,
        action: str,
        tenant_id: str | None,
        application_id: str | None = None,
        user_id: str | None = None,
        agent_id: str | None = None,
        request: dict[str, Any] | None = None,
        response: dict[str, Any] | None = None,
    ) -> AuditEntry:
        return AuditEntry(
            decision=DECISION_ADMIN,
            reason=reason,
            resource=resource,
            action=action,
            tenant_id=tenant_id,
            application_id=application_id,
            user_id=user_id,
            agent_id=agent_id,
            request={"actor": self.actor, **self.details, **(request or {})},
            response=response or {},
            request_id=self.request_id,
        )


class AuditLogger(Protocol):
    """Sink for authorization decision audit records."""

    def write(self, entry: AuditEntry) -> None: ...


class NullAuditLogger:
    """No-op logger for tests and minimal embedded use cases."""

    def write(self, entry: AuditEntry) -> None:  # noqa: D401 - protocol impl
        return None
