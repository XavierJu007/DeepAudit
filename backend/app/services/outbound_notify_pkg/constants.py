"""Shared types, constants, regexes, and storage lock for outbound notifications."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger("app.services.outbound_notify")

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
_BACKEND_DIR = Path(__file__).resolve().parents[3]
_STORE_LOCK = threading.Lock()

ResolverFn = Callable[[str, int], Iterable[Any]]

__all__ = [
    "ALERT_PROVIDERS",
    "AlertEvent",
    "AlertProvider",
    "AlertSeverity",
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
    "logger",
]
