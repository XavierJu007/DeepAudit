"""SSRF-safe outbound alert channels, delivery dispatcher, and automation metadata sidecar."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from app.core.encryption import decrypt_sensitive_data, encrypt_sensitive_data, encryption_service
from app.services.audit_engine.audit_domain import AuditDomain, normalize_audit_domain
from app.utils.redaction import redact_log_value, redact_secrets

logger = logging.getLogger(__name__)

AlertProvider = Literal["feishu", "dingtalk", "slack", "wecom", "generic"]
AlertEvent = Literal["audit_completed", "audit_failed", "new_critical_high", "pr_review_posted"]
AlertSeverity = Literal["critical", "high", "medium", "low", "info"]
AutomationKind = Literal["webhooks", "schedules"]

ALERT_PROVIDERS: tuple[AlertProvider, ...] = ("feishu", "dingtalk", "slack", "wecom", "generic")
VALID_ALERT_EVENTS: tuple[AlertEvent, ...] = (
    "audit_completed",
    "audit_failed",
    "new_critical_high",
    "pr_review_posted",
)
VALID_ALERT_SEVERITIES: tuple[AlertSeverity, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")
_UNICODE_DOTS = ("\u3002", "\uff0e", "\uff61")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FEISHU_HOOK_RE = re.compile(r"(/open-apis/bot/v2/hook/)[^/?#]+", re.I)
_SLACK_HOOK_RE = re.compile(r"(/services/).+", re.I)
_DISCORD_HOOK_RE = re.compile(r"(/api/webhooks/\d+/)[^/?#]+", re.I)
_OUTBOUND_TIMEOUT_SECONDS = 10.0
_MAX_ERROR_BODY_CHARS = 240
_BACKEND_DIR = Path(__file__).resolve().parents[2]
_STORE_LOCK = threading.Lock()

ResolverFn = Callable[[str, int], Iterable[Any]]


def _alert_channels_dir() -> Path:
    override = os.getenv("SHADOWLENS_ALERT_CHANNELS_DIR")
    return Path(override) if override else _BACKEND_DIR / "data" / "alert_channels"


def _automation_meta_dir() -> Path:
    override = os.getenv("SHADOWLENS_AUTOMATION_META_DIR")
    return Path(override) if override else _BACKEND_DIR / "data" / "automation_meta"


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
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.stem}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _is_blocked_ip(raw_ip: str) -> bool:
    if "%" in raw_ip:
        return True
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id is not None:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    )


def _parse_webhook_host(
    raw_host: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    if not raw_host or any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw_host):
        raise ValueError("Webhook URL contains invalid characters")
    if "%" in raw_host:
        raise ValueError(f"Webhook host must not contain IPv6 zone identifier: {raw_host}")
    if any(dot in raw_host for dot in _UNICODE_DOTS):
        raise ValueError(f"Webhook host contains disallowed Unicode dot separator: {raw_host}")

    raw_lower = raw_host.lower().rstrip(".")
    if not raw_lower:
        raise ValueError("Webhook URL must include a hostname")

    if ":" in raw_lower:
        host = raw_lower
    else:
        try:
            host = raw_lower.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise ValueError(f"Webhook host is not a valid domain name: {raw_host}") from None
        if not host:
            raise ValueError("Webhook URL must include a hostname")

    if host in {"localhost", "localhost.localdomain"} or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Webhook host is not allowed: {host}")

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if raw_lower != host or _is_blocked_ip(str(ip_literal)):
            raise ValueError(f"Webhook IP address is not allowed: {raw_host}")
        return host, ip_literal

    if ":" not in host:
        try:
            socket.inet_aton(host)
        except OSError:
            pass
        else:
            raise ValueError(f"Webhook IP address is not allowed: {raw_host}")

    return host, None


def _extract_resolved_ip(entry: Any) -> str | None:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, (tuple, list)) and len(entry) >= 5:
        sockaddr = entry[4]
        if isinstance(sockaddr, (tuple, list)) and sockaddr and isinstance(sockaddr[0], str):
            return sockaddr[0]
    return None


def _resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: ResolverFn | None = None,
) -> list[str]:
    try:
        records = (
            list(resolver(host, port))
            if resolver is not None
            else socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        )
    except OSError as exc:
        raise ValueError(f"Failed to resolve webhook host {host}: {exc}") from None

    resolved_ips: list[str] = []
    for record in records:
        ip_str = _extract_resolved_ip(record)
        if ip_str:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"Webhook host resolved to no addresses: {host}")

    for ip_str in resolved_ips:
        try:
            blocked = _is_blocked_ip(ip_str)
        except ValueError:
            raise ValueError(f"Invalid resolved IP address for host {host}") from None
        if blocked:
            raise ValueError(f"Webhook host {host} resolves to a disallowed IP address")
    return resolved_ips


def validate_outbound_webhook_url(
    url: str,
    *,
    resolver: ResolverFn | None = None,
    resolve_dns: bool = True,
) -> str:
    """Validate an outbound HTTPS webhook URL against SSRF targets.

    Rejects non-HTTPS schemes, embedded credentials, localhost/internal hosts,
    non-public IP literals, and DNS resolutions containing private, loopback,
    link-local, multicast, reserved, unspecified, or CGNAT (100.64.0.0/10) IPs.
    """
    if not isinstance(url, str):
        raise ValueError("Webhook URL must be a string")
    if any(ch in url for ch in ("\t", "\r", "\n")):
        raise ValueError("Webhook URL contains invalid characters")
    cleaned = url.strip(" ")
    if not cleaned:
        raise ValueError("Webhook URL is required")
    if "\\" in cleaned or any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Webhook URL contains invalid characters")

    parts = urlsplit(cleaned)
    if parts.scheme.lower() != "https":
        raise ValueError("Webhook URL must use https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Webhook URL must not embed credentials")

    raw_host = parts.hostname
    if not raw_host:
        raise ValueError("Webhook URL must include a hostname")
    raw_port = parts.port
    if raw_port is not None and raw_port == 0:
        raise ValueError("Webhook URL port must be between 1 and 65535")
    port = raw_port if raw_port is not None else 443
    host, ip_literal = _parse_webhook_host(raw_host)
    if ip_literal is not None:
        return cleaned

    if not resolve_dns:
        return cleaned

    _resolve_public_ips(host, port, resolver=resolver)
    return cleaned


def build_pinned_public_transport(
    *,
    resolver: ResolverFn | None = None,
) -> httpx.AsyncHTTPTransport:
    """Build an httpx transport that validates DNS once per TCP connect and pins the IP."""
    import httpcore
    from httpcore._backends.anyio import AnyIOBackend

    class _PinnedPublicNetworkBackend(AnyIOBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            if port <= 0 or port > 65535:
                raise ValueError("Webhook URL port must be between 1 and 65535")
            clean_host, ip_literal = _parse_webhook_host(host)
            if ip_literal is not None:
                pinned_ip = str(ip_literal)
            else:
                pinned_ip = (
                    await asyncio.to_thread(
                        _resolve_public_ips, clean_host, port, resolver=resolver
                    )
                )[0]
            return await super().connect_tcp(
                pinned_ip,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

    transport = httpx.AsyncHTTPTransport(trust_env=False)
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
        network_backend=_PinnedPublicNetworkBackend(),
    )
    return transport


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
    if encrypted_value.startswith("gAAAAA") and not encryption_service.is_encrypted(
        encrypted_value
    ):
        return None
    plaintext = decrypt_sensitive_data(encrypted_value)
    return plaintext if plaintext else None


def mask_channel_secret(encrypted_secret: str | None) -> str | None:
    """Return a non-sensitive masked preview for a stored channel secret."""
    if not encrypted_secret:
        return None
    plaintext = _decrypt_channel_secret(encrypted_secret)
    if not plaintext:
        return "••••"
    if len(plaintext) >= 16:
        return f"••••{plaintext[-4:]}"
    return "••••"


def serialize_alert_channel(channel: dict[str, Any]) -> dict[str, Any]:
    """Serialize a stored alert channel with masked secret and URL query tokens."""
    encrypted_secret = channel.get("encrypted_secret")
    return {
        "id": channel["id"],
        "project_id": channel["project_id"],
        "name": channel["name"],
        "provider": channel["provider"],
        "url_masked": mask_webhook_url(str(channel.get("url") or "")),
        "has_secret": bool(encrypted_secret),
        "secret_preview": mask_channel_secret(encrypted_secret),
        "enabled": bool(channel.get("enabled", True)),
        "events": list(channel.get("events") or ["audit_completed"]),
        "domains": list(channel.get("domains") or ["all"]),
        "min_severity": str(channel.get("min_severity") or "high"),
        "only_if_new_findings": bool(channel.get("only_if_new_findings", False)),
        "created_at": channel.get("created_at"),
        "updated_at": channel.get("updated_at"),
    }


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
    path = _sidecar_path(_alert_channels_dir(), project_id)
    data = _read_json_file(path, {"channels": []})
    raw_channels = data.get("channels")
    if not isinstance(raw_channels, list):
        return []
    return [ch for ch in raw_channels if isinstance(ch, dict) and ch.get("id")]


def _save_channels_unlocked(project_id: str, channels: list[dict[str, Any]]) -> None:
    path = _sidecar_path(_alert_channels_dir(), project_id)
    if not channels:
        if path.is_file():
            path.unlink()
        return
    _atomic_write_json(path, {"channels": channels})


def list_alert_channels(project_id: str) -> list[dict[str, Any]]:
    """Return raw stored alert channels for a project (internal use)."""
    with _STORE_LOCK:
        return [dict(ch) for ch in _load_channels_unlocked(project_id)]


def get_alert_channel(project_id: str, channel_id: str) -> dict[str, Any] | None:
    """Return a single raw stored alert channel by id, or None."""
    with _STORE_LOCK:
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
    validated_url = validate_outbound_webhook_url(url, resolver=resolver)
    encrypted_secret = encrypt_sensitive_data(secret.strip()) if secret and secret.strip() else None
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
    with _STORE_LOCK:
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
    validated_url: str | None = None
    if "url" in updates and updates["url"] is not None:
        with _STORE_LOCK:
            exists = any(
                ch.get("id") == channel_id for ch in _load_channels_unlocked(safe_project_id)
            )
        if not exists:
            return None
        validated_url = validate_outbound_webhook_url(str(updates["url"]), resolver=resolver)
    with _STORE_LOCK:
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
                updated["encrypted_secret"] = (
                    encrypt_sensitive_data(cleaned_secret) if cleaned_secret else None
                )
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
    with _STORE_LOCK:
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
    with _STORE_LOCK:
        path = _sidecar_path(_automation_meta_dir(), project_id)
        data = _read_json_file(path, {"webhooks": {}, "schedules": {}})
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
    with _STORE_LOCK:
        path = _sidecar_path(_automation_meta_dir(), project_id)
        data = _read_json_file(path, {"webhooks": {}, "schedules": {}})
        raw_webhooks = data.get("webhooks")
        raw_schedules = data.get("schedules")
        webhooks = raw_webhooks if isinstance(raw_webhooks, dict) else {}
        schedules = raw_schedules if isinstance(raw_schedules, dict) else {}
        next_data: dict[str, dict[str, Any]] = {
            "webhooks": dict(webhooks),
            "schedules": dict(schedules),
        }
        next_data[valid_kind][safe_item_id] = {"audit_domain": resolved}
        _atomic_write_json(path, next_data)
    return resolved


def delete_automation_domain(
    project_id: str,
    kind: AutomationKind,
    item_id: str,
) -> None:
    """Remove persisted audit_domain metadata for a deleted webhook or schedule."""
    valid_kind = _validate_meta_kind(kind)
    with _STORE_LOCK:
        path = _sidecar_path(_automation_meta_dir(), project_id)
        if not path.is_file():
            return
        data = _read_json_file(path, {"webhooks": {}, "schedules": {}})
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
            _atomic_write_json(path, next_data)


def _highest_severity(task_summary: dict[str, Any]) -> str | None:
    explicit = task_summary.get("highest_severity")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        if norm in _SEVERITY_RANK:
            return norm

    sev_counts = task_summary.get("severity_counts")
    if isinstance(sev_counts, dict):
        for sev in VALID_ALERT_SEVERITIES:
            try:
                if int(sev_counts.get(sev) or 0) > 0:
                    return sev
            except (TypeError, ValueError):
                continue

    for sev in VALID_ALERT_SEVERITIES:
        raw_count = task_summary.get(f"{sev}_count")
        try:
            if raw_count is not None and int(raw_count) > 0:
                return sev
        except (TypeError, ValueError):
            continue

    findings = task_summary.get("findings")
    if isinstance(findings, list):
        best: str | None = None
        for item in findings:
            if isinstance(item, dict):
                raw_sev = str(item.get("severity") or "").strip().lower()
                if raw_sev in _SEVERITY_RANK and (
                    best is None or _SEVERITY_RANK[raw_sev] > _SEVERITY_RANK[best]
                ):
                    best = raw_sev
        if best is not None:
            return best
    return None


def _channel_matches(
    channel: dict[str, Any],
    task_summary: dict[str, Any],
    event: str,
) -> bool:
    if not channel.get("enabled", True):
        return False
    events = channel.get("events") or ["audit_completed"]
    if event not in events:
        return False

    task_domain = normalize_audit_domain(task_summary.get("audit_domain"), "security")
    ch_domains = channel.get("domains") or ["all"]
    if "all" not in ch_domains and task_domain != "all" and task_domain not in ch_domains:
        return False

    if event == "audit_failed":
        return True

    if channel.get("only_if_new_findings"):
        raw_new = task_summary.get("new_findings_count")
        if raw_new is None:
            raw_new = task_summary.get("new_count")
        try:
            if int(raw_new or 0) <= 0:
                return False
        except (TypeError, ValueError):
            return False

    min_sev = str(channel.get("min_severity") or "high").strip().lower()
    min_rank = _SEVERITY_RANK.get(min_sev, _SEVERITY_RANK["high"])
    highest = _highest_severity(task_summary)
    if highest is None:
        return False
    return _SEVERITY_RANK[highest] >= min_rank


def _apply_extra_secret_redaction(value: Any, extra_secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, *extra_secrets)
    if isinstance(value, dict):
        return {
            (redact_secrets(k, *extra_secrets) if isinstance(k, str) else k): (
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
    sanitized = redact_log_value(task_summary)
    if not isinstance(sanitized, dict):
        return {}
    active_secrets = tuple(s for s in extra_secrets if s)
    if active_secrets:
        redacted = _apply_extra_secret_redaction(sanitized, active_secrets)
        if isinstance(redacted, dict):
            return redacted
    return sanitized


def _format_alert_message(
    project_id: str,
    event: str,
    redacted_summary: dict[str, Any],
) -> tuple[str, str, str]:
    task_name = str(
        redacted_summary.get("task_name") or redacted_summary.get("name") or "Audit Task"
    )
    task_id = str(redacted_summary.get("task_id") or "")
    status = str(redacted_summary.get("status") or event)
    audit_domain = normalize_audit_domain(redacted_summary.get("audit_domain"), "security")
    findings_count = redacted_summary.get("findings_count", 0)
    critical = redacted_summary.get("critical_count", 0)
    high = redacted_summary.get("high_count", 0)
    medium = redacted_summary.get("medium_count", 0)
    low = redacted_summary.get("low_count", 0)

    if event == "audit_failed" or (isinstance(critical, int) and critical > 0):
        color = "red"
    elif isinstance(high, int) and high > 0:
        color = "orange"
    else:
        color = "blue"

    title = f"[ShadowLens] {event}: {task_name}"
    lines = [
        f"- **Project**: `{project_id}`",
        f"- **Status**: `{status}` | **Domain**: `{audit_domain}`",
    ]
    if task_id:
        lines.append(f"- **Task**: `{task_id}`")
    lines.append(
        f"- **Findings**: total `{findings_count}` "
        f"(critical `{critical}`, high `{high}`, medium `{medium}`, low `{low}`)"
    )
    new_count = redacted_summary.get("new_findings_count", redacted_summary.get("new_count"))
    if new_count is not None:
        lines.append(f"- **New Findings**: `{new_count}`")
    error_message = redacted_summary.get("error_message")
    if isinstance(error_message, str) and error_message.strip():
        lines.append(f"- **Error**: {error_message.strip()[:300]}")
    return title, "\n".join(lines), color


def _build_signed_request(
    provider: str,
    url: str,
    secret: str | None,
    *,
    project_id: str,
    event: str,
    title: str,
    body_md: str,
    color: str,
    redacted_summary: dict[str, Any],
) -> tuple[str, bytes, dict[str, str]]:
    headers = {"Content-Type": "application/json"}
    request_url = url

    if provider == "feishu":
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "title": {"tag": "plain_text", "content": title},
                    "template": color,
                },
                "elements": [{"tag": "markdown", "content": body_md}],
            },
        }
        if secret:
            timestamp = str(int(time.time()))
            string_to_sign = f"{timestamp}\n{secret}".encode()
            sign = base64.b64encode(
                hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
            ).decode("utf-8")
            payload["timestamp"] = timestamp
            payload["sign"] = sign
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "dingtalk":
        payload = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": f"### {title}\n{body_md}"},
        }
        if secret:
            timestamp = str(int(time.time() * 1000))
            string_to_sign = f"{timestamp}\n{secret}".encode()
            sign = base64.b64encode(
                hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
            ).decode("utf-8")
            parts = urlsplit(request_url)
            params = parse_qsl(parts.query, keep_blank_values=True)
            params.append(("timestamp", timestamp))
            params.append(("sign", sign))
            request_url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(params), "")
            )
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "slack":
        payload = {"text": f"*{title}*\n{body_md}"}
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": f"### {title}\n{body_md}"}}
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    # generic
    payload = {
        "event": event,
        "project_id": project_id,
        "title": title,
        "summary": body_md,
        "task": redacted_summary,
        "timestamp": int(time.time()),
    }
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if secret:
        sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-ShadowLens-Signature-256"] = sig
    return request_url, raw_body, headers


async def send_alert_channel(
    channel: dict[str, Any],
    task_summary: dict[str, Any],
    *,
    event: str = "audit_completed",
    project_id: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Send a single alert message with strict SSRF validation and secret redaction."""
    ch_id = str(channel.get("id") or "")
    provider = str(channel.get("provider") or "generic").strip().lower()
    raw_url = str(channel.get("url") or "")
    resolved_project_id = str(project_id or channel.get("project_id") or "")
    secret = _decrypt_channel_secret(channel.get("encrypted_secret"))
    redact_tokens = (secret, raw_url, *_extract_url_query_secrets(raw_url))

    try:
        validated_url = await asyncio.to_thread(
            validate_outbound_webhook_url, raw_url, resolver=resolver
        )
        redacted_summary = _redact_summary_payload(task_summary, *redact_tokens)
        title, body_md, color = _format_alert_message(resolved_project_id, event, redacted_summary)
        title = redact_secrets(title, *redact_tokens)
        body_md = redact_secrets(body_md, *redact_tokens)
        request_url, raw_body, headers = _build_signed_request(
            provider,
            validated_url,
            secret,
            project_id=resolved_project_id,
            event=event,
            title=title,
            body_md=body_md,
            color=color,
            redacted_summary=redacted_summary,
        )
        active_transport = (
            transport if transport is not None else build_pinned_public_transport(resolver=resolver)
        )
        async with httpx.AsyncClient(
            timeout=_OUTBOUND_TIMEOUT_SECONDS,
            follow_redirects=False,
            trust_env=False,
            transport=active_transport,
        ) as client:
            response = await client.post(request_url, content=raw_body, headers=headers)
        ok = 200 <= response.status_code < 300
        error: str | None = None
        if not ok:
            snippet = (response.text or "")[:_MAX_ERROR_BODY_CHARS]
            error = redact_secrets(
                f"HTTP {response.status_code}: {snippet}".strip(), *redact_tokens
            )
        return {
            "channel_id": ch_id,
            "provider": provider,
            "sent": ok,
            "status_code": response.status_code,
            "url_masked": mask_webhook_url(raw_url),
            "error": error,
        }
    except Exception as exc:
        safe_error = redact_secrets(str(exc), *redact_tokens)
        logger.warning(
            "Outbound alert channel %s (%s) delivery failed: %s",
            ch_id,
            provider,
            safe_error,
        )
        return {
            "channel_id": ch_id,
            "provider": provider,
            "sent": False,
            "status_code": None,
            "url_masked": mask_webhook_url(raw_url),
            "error": safe_error,
        }


async def dispatch_task_alerts(
    project_id: str,
    task_summary: dict[str, Any],
    *,
    event: str = "audit_completed",
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Match enabled alert channels for a project and send concurrently without raising."""
    try:
        channels = list_alert_channels(project_id)
    except Exception as exc:
        safe_err = redact_secrets(str(exc))
        logger.warning("Failed to load alert channels for %s: %s", project_id, safe_err)
        return {
            "project_id": project_id,
            "event": event,
            "matched": 0,
            "sent": 0,
            "failed": 0,
            "results": [],
            "error": safe_err,
        }

    matched = [ch for ch in channels if _channel_matches(ch, task_summary, event)]
    if not matched:
        return {
            "project_id": project_id,
            "event": event,
            "matched": 0,
            "sent": 0,
            "failed": 0,
            "results": [],
        }

    raw_results = await asyncio.gather(
        *(
            send_alert_channel(
                ch,
                task_summary,
                event=event,
                project_id=project_id,
                transport=transport,
                resolver=resolver,
            )
            for ch in matched
        ),
        return_exceptions=True,
    )
    results: list[dict[str, Any]] = []
    sent_count = 0
    failed_count = 0
    for ch, res in zip(matched, raw_results, strict=True):
        if isinstance(res, BaseException):
            failed_count += 1
            results.append(
                {
                    "channel_id": str(ch.get("id") or ""),
                    "provider": str(ch.get("provider") or "generic"),
                    "sent": False,
                    "status_code": None,
                    "url_masked": mask_webhook_url(str(ch.get("url") or "")),
                    "error": redact_secrets(str(res)),
                }
            )
        else:
            results.append(res)
            if res.get("sent"):
                sent_count += 1
            else:
                failed_count += 1

    return {
        "project_id": project_id,
        "event": event,
        "matched": len(matched),
        "sent": sent_count,
        "failed": failed_count,
        "results": results,
    }


__all__ = [
    "ALERT_PROVIDERS",
    "AlertEvent",
    "AlertProvider",
    "AlertSeverity",
    "AutomationKind",
    "VALID_ALERT_EVENTS",
    "VALID_ALERT_SEVERITIES",
    "build_pinned_public_transport",
    "create_alert_channel",
    "delete_alert_channel",
    "delete_automation_domain",
    "dispatch_task_alerts",
    "get_alert_channel",
    "get_automation_domain",
    "list_alert_channels",
    "mask_channel_secret",
    "mask_webhook_url",
    "send_alert_channel",
    "serialize_alert_channel",
    "set_automation_domain",
    "update_alert_channel",
    "validate_outbound_webhook_url",
]
