"""Atomic JSON sidecar persistence for alert channels and automation domain metadata."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.encryption import encrypt_sensitive_data
from app.services.audit_engine.audit_domain import AuditDomain, normalize_audit_domain

from . import _on_attr
from .constants import (
    _BACKEND_DIR,
    _SAFE_ID_RE,
    _STORE_LOCK,
    ALERT_PROVIDERS,
    VALID_ALERT_EVENTS,
    VALID_ALERT_SEVERITIES,
    AutomationKind,
    ResolverFn,
    logger,
)
from .ssrf import validate_outbound_webhook_url


def _alert_channels_dir() -> Path:
    os_mod = _on_attr("os", os)
    backend_dir = _on_attr("_BACKEND_DIR", _BACKEND_DIR)
    override = os_mod.getenv("SHADOWLENS_ALERT_CHANNELS_DIR")
    return Path(override) if override else backend_dir / "data" / "alert_channels"


def _automation_meta_dir() -> Path:
    os_mod = _on_attr("os", os)
    backend_dir = _on_attr("_BACKEND_DIR", _BACKEND_DIR)
    override = os_mod.getenv("SHADOWLENS_AUTOMATION_META_DIR")
    return Path(override) if override else backend_dir / "data" / "automation_meta"


def _safe_storage_id(raw_id: str, label: str = "id") -> str:
    if not isinstance(raw_id, str):
        raise ValueError(f"Invalid {label}")
    cleaned = raw_id.strip()
    if (
        not cleaned
        or len(cleaned) > 128
        or cleaned in {".", ".."}
        or not _SAFE_ID_RE.fullmatch(cleaned)
    ):
        raise ValueError(f"Invalid {label}: {raw_id!r}")
    return cleaned


def _sidecar_path(base_dir: Path, project_id: str) -> Path:
    safe_id = _safe_storage_id(project_id, "project_id")
    resolved_dir = base_dir.resolve()
    target = (resolved_dir / f"{safe_id}.json").resolve()
    if target.parent != resolved_dir:
        raise ValueError("Invalid sidecar path")
    return target


def _read_json_file(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.warning("Failed to parse JSON sidecar %s", path.name)
        return dict(default)
    return loaded if isinstance(loaded, dict) else dict(default)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    os_mod = _on_attr("os", os)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.stem}.",
        suffix=".tmp",
    )
    try:
        with os_mod.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os_mod.fsync(handle.fileno())
        os_mod.chmod(tmp_name, 0o600)
        os_mod.replace(tmp_name, path)
    except Exception:
        try:
            os_mod.unlink(tmp_name)
        except OSError:
            pass
        raise


def _normalize_events(events: Iterable[str] | None) -> list[str]:
    if events is None:
        return ["audit_completed"]
    cleaned: list[str] = []
    for raw in events:
        value = str(raw).strip().lower()
        if value not in VALID_ALERT_EVENTS:
            raise ValueError(f"Unsupported alert event: {raw!r}")
        if value not in cleaned:
            cleaned.append(value)
    if not cleaned:
        raise ValueError("At least one alert event is required")
    return cleaned


def _normalize_domains(domains: Iterable[str] | None) -> list[str]:
    if domains is None:
        return ["all"]
    cleaned: list[str] = []
    for raw in domains:
        value = str(raw).strip().lower()
        if value not in {"security", "quality", "performance", "all"}:
            raise ValueError(f"Unsupported alert domain: {raw!r}")
        if value not in cleaned:
            cleaned.append(value)
    if not cleaned:
        raise ValueError("At least one alert domain is required")
    return cleaned


def _normalize_severity(raw: str | None) -> str:
    value = str(raw or "high").strip().lower()
    if value not in VALID_ALERT_SEVERITIES:
        raise ValueError(f"Unsupported alert severity: {raw!r}")
    return value


def _load_channels_unlocked(project_id: str) -> list[dict[str, Any]]:
    channels_dir_fn = _on_attr("_alert_channels_dir", _alert_channels_dir)
    read_json_fn = _on_attr("_read_json_file", _read_json_file)
    path = _sidecar_path(channels_dir_fn(), project_id)
    data = read_json_fn(path, {"channels": []})
    raw_channels = data.get("channels")
    if not isinstance(raw_channels, list):
        return []
    return [ch for ch in raw_channels if isinstance(ch, dict) and ch.get("id")]


def _save_channels_unlocked(project_id: str, channels: list[dict[str, Any]]) -> None:
    channels_dir_fn = _on_attr("_alert_channels_dir", _alert_channels_dir)
    write_json_fn = _on_attr("_atomic_write_json", _atomic_write_json)
    path = _sidecar_path(channels_dir_fn(), project_id)
    if not channels:
        if path.is_file():
            path.unlink()
        return
    write_json_fn(path, {"channels": channels})


def list_alert_channels(project_id: str) -> list[dict[str, Any]]:
    """Return raw stored alert channels for a project (internal use)."""
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    with store_lock:
        return [dict(ch) for ch in _load_channels_unlocked(project_id)]


def get_alert_channel(project_id: str, channel_id: str) -> dict[str, Any] | None:
    """Return a single raw stored alert channel by id, or None."""
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    with store_lock:
        for ch in _load_channels_unlocked(project_id):
            if ch.get("id") == channel_id:
                return dict(ch)
    return None


def create_alert_channel(
    project_id: str,
    *,
    name: str,
    provider: str,
    url: str,
    secret: str | None = None,
    enabled: bool = True,
    events: Iterable[str] | None = None,
    domains: Iterable[str] | None = None,
    min_severity: str = "high",
    only_if_new_findings: bool = False,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist a new outbound alert channel."""
    safe_project_id = _safe_storage_id(project_id, "project_id")
    norm_provider = str(provider).strip().lower()
    if norm_provider not in ALERT_PROVIDERS:
        raise ValueError(f"Unsupported alert provider: {provider!r}")
    clean_name = name.strip()
    if not clean_name or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_name):
        raise ValueError("Invalid alert channel name")
    validate_url_fn = _on_attr("validate_outbound_webhook_url", validate_outbound_webhook_url)
    encrypt_fn = _on_attr("encrypt_sensitive_data", encrypt_sensitive_data)
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    validated_url = validate_url_fn(url, resolver=resolver)
    encrypted_secret = encrypt_fn(secret.strip()) if secret and secret.strip() else None
    now_iso = datetime.now(UTC).isoformat()
    record: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "project_id": safe_project_id,
        "name": clean_name,
        "provider": norm_provider,
        "url": validated_url,
        "encrypted_secret": encrypted_secret,
        "enabled": bool(enabled),
        "events": _normalize_events(events),
        "domains": _normalize_domains(domains),
        "min_severity": _normalize_severity(min_severity),
        "only_if_new_findings": bool(only_if_new_findings),
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    with store_lock:
        channels = _load_channels_unlocked(safe_project_id)
        channels.append(record)
        _save_channels_unlocked(safe_project_id, channels)
    return dict(record)


def update_alert_channel(
    project_id: str,
    channel_id: str,
    *,
    updates: dict[str, Any],
    clear_secret: bool = False,
    resolver: ResolverFn | None = None,
) -> dict[str, Any] | None:
    """Validate and atomically update an existing alert channel."""
    safe_project_id = _safe_storage_id(project_id, "project_id")
    validate_url_fn = _on_attr("validate_outbound_webhook_url", validate_outbound_webhook_url)
    encrypt_fn = _on_attr("encrypt_sensitive_data", encrypt_sensitive_data)
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    validated_url: str | None = None
    if "url" in updates and updates["url"] is not None:
        with store_lock:
            exists = any(
                ch.get("id") == channel_id for ch in _load_channels_unlocked(safe_project_id)
            )
        if not exists:
            return None
        validated_url = validate_url_fn(str(updates["url"]), resolver=resolver)
    with store_lock:
        channels = _load_channels_unlocked(safe_project_id)
        for idx, existing in enumerate(channels):
            if existing.get("id") != channel_id:
                continue
            updated = dict(existing)
            if "name" in updates and updates["name"] is not None:
                clean_name = str(updates["name"]).strip()
                if not clean_name or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_name):
                    raise ValueError("Invalid alert channel name")
                updated["name"] = clean_name
            if "provider" in updates and updates["provider"] is not None:
                norm_provider = str(updates["provider"]).strip().lower()
                if norm_provider not in ALERT_PROVIDERS:
                    raise ValueError(f"Unsupported alert provider: {updates['provider']!r}")
                updated["provider"] = norm_provider
            if validated_url is not None:
                updated["url"] = validated_url
            if clear_secret:
                updated["encrypted_secret"] = None
            elif "secret" in updates and updates["secret"] is not None:
                cleaned_secret = str(updates["secret"]).strip()
                updated["encrypted_secret"] = encrypt_fn(cleaned_secret) if cleaned_secret else None
            if "enabled" in updates and updates["enabled"] is not None:
                updated["enabled"] = bool(updates["enabled"])
            if "events" in updates and updates["events"] is not None:
                updated["events"] = _normalize_events(updates["events"])
            if "domains" in updates and updates["domains"] is not None:
                updated["domains"] = _normalize_domains(updates["domains"])
            if "min_severity" in updates and updates["min_severity"] is not None:
                updated["min_severity"] = _normalize_severity(updates["min_severity"])
            if "only_if_new_findings" in updates and updates["only_if_new_findings"] is not None:
                updated["only_if_new_findings"] = bool(updates["only_if_new_findings"])
            updated["updated_at"] = datetime.now(UTC).isoformat()
            channels[idx] = updated
            _save_channels_unlocked(safe_project_id, channels)
            return dict(updated)
    return None


def delete_alert_channel(project_id: str, channel_id: str) -> bool:
    """Delete an alert channel by id, returning True if a channel was removed."""
    safe_project_id = _safe_storage_id(project_id, "project_id")
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    with store_lock:
        channels = _load_channels_unlocked(safe_project_id)
        remaining = [ch for ch in channels if ch.get("id") != channel_id]
        if len(remaining) == len(channels):
            return False
        _save_channels_unlocked(safe_project_id, remaining)
        return True


def _validate_meta_kind(kind: str) -> AutomationKind:
    if kind == "webhooks":
        return "webhooks"
    if kind == "schedules":
        return "schedules"
    raise ValueError(f"Unsupported automation metadata kind: {kind!r}")


def get_automation_domain(
    project_id: str,
    kind: AutomationKind,
    item_id: str,
    *,
    default: AuditDomain = "security",
) -> AuditDomain:
    """Read audit_domain for a webhook or schedule from the project sidecar."""
    valid_kind = _validate_meta_kind(kind)
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    meta_dir_fn = _on_attr("_automation_meta_dir", _automation_meta_dir)
    read_json_fn = _on_attr("_read_json_file", _read_json_file)
    with store_lock:
        path = _sidecar_path(meta_dir_fn(), project_id)
        data = read_json_fn(path, {"webhooks": {}, "schedules": {}})
    bucket = data.get(valid_kind)
    if not isinstance(bucket, dict):
        return default
    entry = bucket.get(item_id)
    if not isinstance(entry, dict):
        return default
    return normalize_audit_domain(entry.get("audit_domain"), default)


def set_automation_domain(
    project_id: str,
    kind: AutomationKind,
    item_id: str,
    audit_domain: str,
) -> AuditDomain:
    """Persist audit_domain for a webhook or schedule atomically."""
    valid_kind = _validate_meta_kind(kind)
    safe_item_id = _safe_storage_id(item_id, "item_id")
    resolved = normalize_audit_domain(audit_domain, "security")
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    meta_dir_fn = _on_attr("_automation_meta_dir", _automation_meta_dir)
    read_json_fn = _on_attr("_read_json_file", _read_json_file)
    write_json_fn = _on_attr("_atomic_write_json", _atomic_write_json)
    with store_lock:
        path = _sidecar_path(meta_dir_fn(), project_id)
        data = read_json_fn(path, {"webhooks": {}, "schedules": {}})
        raw_webhooks = data.get("webhooks")
        raw_schedules = data.get("schedules")
        webhooks = raw_webhooks if isinstance(raw_webhooks, dict) else {}
        schedules = raw_schedules if isinstance(raw_schedules, dict) else {}
        next_data: dict[str, dict[str, Any]] = {
            "webhooks": dict(webhooks),
            "schedules": dict(schedules),
        }
        next_data[valid_kind][safe_item_id] = {"audit_domain": resolved}
        write_json_fn(path, next_data)
    return resolved


def delete_automation_domain(
    project_id: str,
    kind: AutomationKind,
    item_id: str,
) -> None:
    """Remove persisted audit_domain metadata for a deleted webhook or schedule."""
    valid_kind = _validate_meta_kind(kind)
    store_lock = _on_attr("_STORE_LOCK", _STORE_LOCK)
    meta_dir_fn = _on_attr("_automation_meta_dir", _automation_meta_dir)
    read_json_fn = _on_attr("_read_json_file", _read_json_file)
    write_json_fn = _on_attr("_atomic_write_json", _atomic_write_json)
    with store_lock:
        path = _sidecar_path(meta_dir_fn(), project_id)
        if not path.is_file():
            return
        data = read_json_fn(path, {"webhooks": {}, "schedules": {}})
        raw_webhooks = data.get("webhooks")
        raw_schedules = data.get("schedules")
        webhooks = raw_webhooks if isinstance(raw_webhooks, dict) else {}
        schedules = raw_schedules if isinstance(raw_schedules, dict) else {}
        next_data: dict[str, dict[str, Any]] = {
            "webhooks": dict(webhooks),
            "schedules": dict(schedules),
        }
        if item_id not in next_data[valid_kind]:
            return
        next_data[valid_kind].pop(item_id, None)
        if not next_data["webhooks"] and not next_data["schedules"]:
            path.unlink()
        else:
            write_json_fn(path, next_data)


__all__ = [
    "_alert_channels_dir",
    "_atomic_write_json",
    "_automation_meta_dir",
    "_load_channels_unlocked",
    "_normalize_domains",
    "_normalize_events",
    "_normalize_severity",
    "_read_json_file",
    "_safe_storage_id",
    "_save_channels_unlocked",
    "_sidecar_path",
    "_validate_meta_kind",
    "create_alert_channel",
    "delete_alert_channel",
    "delete_automation_domain",
    "get_alert_channel",
    "get_automation_domain",
    "list_alert_channels",
    "set_automation_domain",
    "update_alert_channel",
]
