"""SSRF-safe outbound alert channels, delivery dispatcher, and automation metadata sidecar.

Implementation lives in ``outbound_notify_pkg/``; this module is a thin
backward-compatible facade re-exporting public APIs, internal helpers, and
monkeypatchable collaborator bindings.
"""

from __future__ import annotations

import os
import socket
import time

import httpx

from app.core.encryption import decrypt_sensitive_data, encrypt_sensitive_data, encryption_service
from app.services.audit_engine.audit_domain import AuditDomain, normalize_audit_domain
from app.utils.redaction import redact_log_value, redact_secrets

from .outbound_notify_pkg import _on_attr
from .outbound_notify_pkg.constants import (
    _BACKEND_DIR,
    _BLOCKED_HOST_SUFFIXES,
    _CGNAT_NET,
    _DISCORD_HOOK_RE,
    _FEISHU_HOOK_RE,
    _MAX_ERROR_BODY_CHARS,
    _OUTBOUND_TIMEOUT_SECONDS,
    _SAFE_ID_RE,
    _SEVERITY_RANK,
    _SLACK_HOOK_RE,
    _STORE_LOCK,
    _UNICODE_DOTS,
    ALERT_PROVIDERS,
    VALID_ALERT_EVENTS,
    VALID_ALERT_SEVERITIES,
    AlertEvent,
    AlertProvider,
    AlertSeverity,
    AutomationKind,
    ResolverFn,
    logger,
)
from .outbound_notify_pkg.delivery import (
    _build_signed_request,
    _channel_matches,
    _format_alert_message,
    _highest_severity,
    dispatch_task_alerts,
    send_alert_channel,
)
from .outbound_notify_pkg.redaction import (
    _apply_extra_secret_redaction,
    _decrypt_channel_secret,
    _extract_url_query_secrets,
    _redact_summary_payload,
    mask_channel_secret,
    mask_webhook_url,
    serialize_alert_channel,
)
from .outbound_notify_pkg.ssrf import (
    _extract_resolved_ip,
    _is_blocked_ip,
    _parse_webhook_host,
    _resolve_public_ips,
    build_pinned_public_transport,
    validate_outbound_webhook_url,
)
from .outbound_notify_pkg.storage import (
    _alert_channels_dir,
    _atomic_write_json,
    _automation_meta_dir,
    _load_channels_unlocked,
    _normalize_domains,
    _normalize_events,
    _normalize_severity,
    _read_json_file,
    _safe_storage_id,
    _save_channels_unlocked,
    _sidecar_path,
    _validate_meta_kind,
    create_alert_channel,
    delete_alert_channel,
    delete_automation_domain,
    get_alert_channel,
    get_automation_domain,
    list_alert_channels,
    set_automation_domain,
    update_alert_channel,
)

__all__ = [
    "ALERT_PROVIDERS",
    "AlertEvent",
    "AlertProvider",
    "AlertSeverity",
    "AuditDomain",
    "AutomationKind",
    "ResolverFn",
    "VALID_ALERT_EVENTS",
    "VALID_ALERT_SEVERITIES",
    "_BACKEND_DIR",
    "_BLOCKED_HOST_SUFFIXES",
    "_CGNAT_NET",
    "_DISCORD_HOOK_RE",
    "_FEISHU_HOOK_RE",
    "_MAX_ERROR_BODY_CHARS",
    "_OUTBOUND_TIMEOUT_SECONDS",
    "_SAFE_ID_RE",
    "_SEVERITY_RANK",
    "_SLACK_HOOK_RE",
    "_STORE_LOCK",
    "_UNICODE_DOTS",
    "_alert_channels_dir",
    "_apply_extra_secret_redaction",
    "_atomic_write_json",
    "_automation_meta_dir",
    "_build_signed_request",
    "_channel_matches",
    "_decrypt_channel_secret",
    "_extract_resolved_ip",
    "_extract_url_query_secrets",
    "_format_alert_message",
    "_highest_severity",
    "_is_blocked_ip",
    "_load_channels_unlocked",
    "_normalize_domains",
    "_normalize_events",
    "_normalize_severity",
    "_on_attr",
    "_parse_webhook_host",
    "_read_json_file",
    "_redact_summary_payload",
    "_resolve_public_ips",
    "_safe_storage_id",
    "_save_channels_unlocked",
    "_sidecar_path",
    "_validate_meta_kind",
    "build_pinned_public_transport",
    "create_alert_channel",
    "decrypt_sensitive_data",
    "delete_alert_channel",
    "delete_automation_domain",
    "dispatch_task_alerts",
    "encrypt_sensitive_data",
    "encryption_service",
    "get_alert_channel",
    "get_automation_domain",
    "httpx",
    "list_alert_channels",
    "logger",
    "mask_channel_secret",
    "mask_webhook_url",
    "normalize_audit_domain",
    "os",
    "redact_log_value",
    "redact_secrets",
    "send_alert_channel",
    "serialize_alert_channel",
    "set_automation_domain",
    "socket",
    "time",
    "update_alert_channel",
    "validate_outbound_webhook_url",
]
