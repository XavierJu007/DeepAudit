"""Webhook URL masking, secret decryption/preview, channel serialization, and redaction."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.core.encryption import decrypt_sensitive_data, encryption_service
from app.utils.redaction import redact_log_value, redact_secrets

from . import _on_attr
from .constants import _DISCORD_HOOK_RE, _FEISHU_HOOK_RE, _SLACK_HOOK_RE


def _extract_url_query_secrets(url: str) -> list[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    secrets = [val for _, val in parse_qsl(parts.query, keep_blank_values=False) if val]
    for pattern in (_FEISHU_HOOK_RE, _SLACK_HOOK_RE, _DISCORD_HOOK_RE):
        match = pattern.search(parts.path)
        if match:
            suffix = parts.path[match.end(1) :].strip("/")
            if suffix:
                secrets.append(suffix)
                last_seg = suffix.rsplit("/", 1)[-1]
                if last_seg != suffix and len(last_seg) >= 6:
                    secrets.append(last_seg)
    return secrets


def mask_webhook_url(url: str) -> str:
    """Mask query tokens and known provider hook path tokens in a webhook URL."""
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return "***"
    path = _FEISHU_HOOK_RE.sub(r"\1***", parts.path)
    path = _SLACK_HOOK_RE.sub(r"\1***", path)
    path = _DISCORD_HOOK_RE.sub(r"\1***", path)
    query = ""
    if parts.query:
        masked_pairs = [
            (key, "***" if val else "")
            for key, val in parse_qsl(parts.query, keep_blank_values=True)
        ]
        query = urlencode(masked_pairs, safe="*")
    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def _decrypt_channel_secret(encrypted_value: str | None) -> str | None:
    if not encrypted_value:
        return None
    enc_svc = _on_attr("encryption_service", encryption_service)
    if encrypted_value.startswith("gAAAAA") and not enc_svc.is_encrypted(encrypted_value):
        return None
    decrypt_fn = _on_attr("decrypt_sensitive_data", decrypt_sensitive_data)
    plaintext = decrypt_fn(encrypted_value)
    return plaintext if plaintext else None


def mask_channel_secret(encrypted_secret: str | None) -> str | None:
    """Return a non-sensitive masked preview for a stored channel secret."""
    if not encrypted_secret:
        return None
    decrypt_secret_fn = _on_attr("_decrypt_channel_secret", _decrypt_channel_secret)
    plaintext = decrypt_secret_fn(encrypted_secret)
    if not plaintext:
        return "••••"
    if len(plaintext) >= 16:
        return f"••••{plaintext[-4:]}"
    return "••••"


def serialize_alert_channel(channel: dict[str, Any]) -> dict[str, Any]:
    """Serialize a stored alert channel with masked secret and URL query tokens."""
    encrypted_secret = channel.get("encrypted_secret")
    mask_url_fn = _on_attr("mask_webhook_url", mask_webhook_url)
    mask_secret_fn = _on_attr("mask_channel_secret", mask_channel_secret)
    return {
        "id": channel["id"],
        "project_id": channel["project_id"],
        "name": channel["name"],
        "provider": channel["provider"],
        "url_masked": mask_url_fn(str(channel.get("url") or "")),
        "has_secret": bool(encrypted_secret),
        "secret_preview": mask_secret_fn(encrypted_secret),
        "enabled": bool(channel.get("enabled", True)),
        "events": list(channel.get("events") or ["audit_completed"]),
        "domains": list(channel.get("domains") or ["all"]),
        "min_severity": str(channel.get("min_severity") or "high"),
        "only_if_new_findings": bool(channel.get("only_if_new_findings", False)),
        "created_at": channel.get("created_at"),
        "updated_at": channel.get("updated_at"),
    }


def _apply_extra_secret_redaction(value: Any, extra_secrets: tuple[str, ...]) -> Any:
    redact_fn = _on_attr("redact_secrets", redact_secrets)
    if isinstance(value, str):
        return redact_fn(value, *extra_secrets)
    if isinstance(value, dict):
        return {
            (redact_fn(k, *extra_secrets) if isinstance(k, str) else k): (
                _apply_extra_secret_redaction(v, extra_secrets)
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_apply_extra_secret_redaction(item, extra_secrets) for item in value]
    return value


def _redact_summary_payload(
    task_summary: dict[str, Any], *extra_secrets: str | None
) -> dict[str, Any]:
    redact_log_fn = _on_attr("redact_log_value", redact_log_value)
    sanitized = redact_log_fn(task_summary)
    if not isinstance(sanitized, dict):
        return {}
    active_secrets = tuple(s for s in extra_secrets if s)
    if active_secrets:
        redacted = _apply_extra_secret_redaction(sanitized, active_secrets)
        if isinstance(redacted, dict):
            return redacted
    return sanitized


__all__ = [
    "_apply_extra_secret_redaction",
    "_decrypt_channel_secret",
    "_extract_url_query_secrets",
    "_redact_summary_payload",
    "mask_channel_secret",
    "mask_webhook_url",
    "serialize_alert_channel",
]
