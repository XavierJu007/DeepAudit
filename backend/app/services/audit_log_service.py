"""Security and governance audit logging with secret redaction."""

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import SecurityAuditLog
from app.models.user import User
from app.utils.redaction import redact_secrets

_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "hashed_password",
    "authorization",
    "cookie",
    "private_key",
    "code",
    "content",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            redact_secrets(str(key)): (
                _REDACTED if _is_sensitive_key(str(key)) else _sanitize_value(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, str):
        return redact_secrets(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_secrets(str(value))


async def record_audit_event(
    db: AsyncSession,
    *,
    action: str,
    resource_type: str,
    summary: str,
    actor: User | None = None,
    actor_email: str | None = None,
    resource_id: str | None = None,
    status: str = "success",
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> SecurityAuditLog:
    """Persist a redacted security audit event."""
    resolved_email = actor_email if actor_email is not None else (actor.email if actor else None)
    safe_summary = redact_secrets(summary)[:512]
    safe_details = _sanitize_value(details) if details is not None else None

    entry = SecurityAuditLog(
        actor_id=actor.id if actor is not None else None,
        actor_email=resolved_email[:255] if resolved_email is not None else None,
        action=action[:64],
        resource_type=resource_type[:64],
        resource_id=resource_id[:128] if resource_id is not None else None,
        status=status[:24],
        ip_address=ip_address[:64] if ip_address is not None else None,
        summary=safe_summary,
        details=safe_details,
    )
    db.add(entry)
    if commit:
        await db.commit()
        await db.refresh(entry)
    else:
        await db.flush()
    return entry
