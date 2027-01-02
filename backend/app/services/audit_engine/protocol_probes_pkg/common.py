"""Shared validation, redaction, and finding helpers for live protocol probes."""

from __future__ import annotations

import urllib.parse
from collections.abc import Sequence
from typing import Any

from app.utils.redaction import redact_secrets

_MAX_SAMPLE_CHARS = 400
_SENSITIVE_KEY_MARKERS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DANGEROUS_CMD_SUBSTRINGS = (
    "--privileged",
    "--pid=host",
    "--net=host",
    "--network=host",
    "--ipc=host",
    "--cap-add",
    "--device",
    "--security-opt",
    "--mount",
    "--volume",
    "docker.sock",
)
_DANGEROUS_BINARIES = frozenset({"docker", "podman", "nsenter", "sudo", "su"})
_SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ash", "cmd", "cmd.exe", "powershell"})


def _redact_obj(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, str):
        redacted = redact_secrets(value)
        return redacted[:_MAX_SAMPLE_CHARS] + ("..." if len(redacted) > _MAX_SAMPLE_CHARS else "")
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:40]:
            ks = str(k)
            if any(marker in ks.lower() for marker in _SENSITIVE_KEY_MARKERS):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = _redact_obj(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_obj(item, depth=depth + 1) for item in value[:25]]
    return value


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _build_same_origin_url(base_url: str, endpoint: str) -> str:
    base_clean = (base_url or "").strip().rstrip("/")
    if _has_surrogate(base_clean):
        raise ValueError("Invalid base_url: contains surrogate codepoint")
    parsed_base = urllib.parse.urlsplit(base_clean)
    base_port = parsed_base.port or (443 if parsed_base.scheme == "https" else 80)
    if (
        parsed_base.scheme not in {"http", "https"}
        or not parsed_base.hostname
        or parsed_base.username is not None
        or parsed_base.password is not None
        or any(ch in base_clean for ch in ("\r", "\n", "\x00"))
    ):
        raise ValueError(f"Invalid base_url: {redact_secrets(base_clean)[:80]}")
    ep = (endpoint or "/graphql").strip()
    if (
        _has_surrogate(ep)
        or any(ch in ep for ch in ("\r", "\n", "\x00"))
        or ep.startswith("//")
        or ep.startswith("\\")
    ):
        raise ValueError("Off-origin or malformed endpoint blocked")
    if "://" in ep:
        parsed_ep = urllib.parse.urlsplit(ep)
        ep_port = parsed_ep.port or (443 if parsed_ep.scheme == "https" else 80)
        if (
            parsed_ep.scheme != parsed_base.scheme
            or parsed_ep.hostname != parsed_base.hostname
            or ep_port != base_port
            or parsed_ep.username is not None
            or parsed_ep.password is not None
        ):
            raise ValueError("Off-origin endpoint blocked")
        return ep
    if not ep.startswith("/"):
        ep = "/" + ep
    return base_clean + ep


def _parse_ws_url(ws_url: str) -> tuple[str, str, int, str]:
    raw = (ws_url or "").strip()
    if _has_surrogate(raw) or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("Malformed ws_url")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme not in {"ws", "wss"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("ws_url must use ws:// or wss:// with a valid host and no credentials")
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return parsed.scheme, parsed.hostname, port, path


def _validate_entry_cmd(entry_cmd: Sequence[str]) -> list[str]:
    if isinstance(entry_cmd, (str, bytes)) or not isinstance(entry_cmd, Sequence):
        raise ValueError("entry_cmd must be a list/sequence of strings, not a shell string")
    cmd = list(entry_cmd)
    if not cmd:
        raise ValueError("entry_cmd must not be empty")
    for arg in cmd:
        if not isinstance(arg, str) or not arg or "\x00" in arg:
            raise ValueError("entry_cmd contains an invalid empty or non-string argument")
        low = arg.lower()
        for bad in _DANGEROUS_CMD_SUBSTRINGS:
            if bad in low:
                raise ValueError(f"Disallowed flag or path in entry_cmd: {arg}")
    exe = PurePosixPath_name(cmd[0]).lower()
    if exe in _DANGEROUS_BINARIES:
        raise ValueError(f"Disallowed executable in entry_cmd: {exe}")
    if exe in _SHELL_BINARIES and any(a.lower() in {"-c", "/c", "-command"} for a in cmd[1:]):
        raise ValueError("Shell interpolation (-c) is disallowed in entry_cmd")
    return cmd


def PurePosixPath_name(token: str) -> str:
    return token.replace("\\", "/").rsplit("/", 1)[-1]


def _make_finding(
    protocol: str,
    rule_id: str,
    severity: str,
    title: str,
    evidence: Any,
    cwe: str,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "evidence": _redact_obj(evidence),
        "cwe": cwe,
    }


__all__ = [
    "_MAX_SAMPLE_CHARS",
    "_SENSITIVE_KEY_MARKERS",
    "_LOOPBACK_HOSTS",
    "_DANGEROUS_CMD_SUBSTRINGS",
    "_DANGEROUS_BINARIES",
    "_SHELL_BINARIES",
    "_redact_obj",
    "_build_same_origin_url",
    "_parse_ws_url",
    "_validate_entry_cmd",
    "PurePosixPath_name",
    "_make_finding",
]
