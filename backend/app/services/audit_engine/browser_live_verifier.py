"""Sandboxed headless Chromium verifier for browser-class security findings.

Runs ``docker/sandbox/browser_probe.py`` inside an ephemeral
``deepaudit/sandbox-browser:latest`` container attached strictly to the target
stack's ``internal=True`` Docker network with zero host mounts, dropped
capabilities, non-root execution, and origin-locked request routing.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import time
import urllib.parse
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from docker.errors import DockerException, ImageNotFound, NotFound  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets

from .sandbox.client import create_docker_client
from .sandbox.models import SandboxProfile

logger = logging.getLogger(__name__)

BROWSER_SANDBOX_IMAGE = SandboxProfile.BROWSER.image
MAX_JOB_BYTES = 256 * 1024
MAX_STDOUT_BYTES = 128 * 1024
MAX_LIST_ITEMS = 20
MAX_TEXT_LEN = 512
DEFAULT_PROBE_TIMEOUT_SECONDS = 30
_BUILTIN_OR_UNSAFE_NETWORKS = frozenset({"", "host", "bridge", "none"})
_VALID_MODES = frozenset({"dom_xss", "stored_xss", "reflected_xss", "postmessage", "csrf"})
_VALID_SETUP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_CONTROL_OR_BACKSLASH_RE = re.compile(r"[\x00-\x1f\x7f\\]")
_BROWSER_CWE_RE = re.compile(r"\bCWE-(?:79|352)\b", re.I)
_BROWSER_VULN_RE = re.compile(
    r"\b(?:dom[-_ ]?xss|stored[-_ ]?xss|reflected[-_ ]?xss|cross[-_ ]?site[-_ ]?scripting|"
    r"xss|postmessage|csrf|cross[-_ ]?site[-_ ]?request[-_ ]?forgery)\b|"
    r"javascript:\s*(?:redirect|uri|url|href|navigation)",
    re.I,
)
_UNIX_USER_PATH_RE = re.compile(r"(?:/Users|/home)/[^/\s'\"(),]+(?:/[^\s'\"(),]*)?")
_RUN_USER_PATH_RE = re.compile(r"/run/user/\d+(?:/[^\s'\"(),]*)?")
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s'\"(),]+(?:\\[^\s'\"(),]*)?", re.I)


def _sanitize_text(text: Any, max_len: int = MAX_TEXT_LEN) -> str:
    cleaned = redact_secrets(str(text) if text is not None else "")
    home_str = str(Path.home())
    if len(home_str) > 1:
        cleaned = cleaned.replace(home_str, "[HOST_PATH]")
    cleaned = _UNIX_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _RUN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    return cleaned[:max_len]


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, parsed.hostname.lower(), port)


def _validate_base_url(target_base_url: str) -> tuple[str, tuple[str, str, int]]:
    raw = str(target_base_url or "").strip()
    if not raw or _CONTROL_OR_BACKSLASH_RE.search(raw) or any(ch.isspace() for ch in raw):
        raise ValueError("Invalid target_base_url")
    origin = _origin_tuple(raw)
    if origin is None:
        raise ValueError("target_base_url must be an http/https URL without credentials")
    parsed = urllib.parse.urlsplit(raw)
    normalized = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", ""))
    return normalized, origin


def _has_traversal_segment(path: str) -> bool:
    unquoted = path
    for _ in range(2):
        unquoted = urllib.parse.unquote(unquoted)
    return ".." in unquoted.split("/")


def _resolve_locked_url(
    raw_candidate: Any,
    base_url: str,
    base_origin: tuple[str, str, int],
) -> str:
    candidate = str(raw_candidate if raw_candidate is not None else "/").strip() or "/"
    if _CONTROL_OR_BACKSLASH_RE.search(candidate):
        raise ValueError("URL contains control characters or backslashes")
    if candidate.startswith("//"):
        raise ValueError("Scheme-relative cross-origin URL rejected")
    parsed_raw = urllib.parse.urlsplit(candidate)
    if parsed_raw.scheme:
        if _origin_tuple(candidate) != base_origin:
            raise ValueError("Cross-origin or non-http(s) URL rejected")
    if _has_traversal_segment(parsed_raw.path):
        raise ValueError("Path traversal segment rejected")
    resolved = urllib.parse.urljoin(base_url, candidate)
    if _origin_tuple(resolved) != base_origin:
        raise ValueError("Resolved URL escaped target origin")
    parsed_resolved = urllib.parse.urlsplit(resolved)
    if _has_traversal_segment(parsed_resolved.path):
        raise ValueError("Resolved URL contains path traversal segment")
    return resolved


_BROWSER_ARTIFACT_KEYS = (
    "browser_mode",
    "probe_mode",
    "target_url",
    "url",
    "endpoint",
    "path",
    "param",
    "parameter",
    "payload",
    "setup_requests",
    "csrf_form",
    "postmessage_payload",
    "timeout_ms",
    "headers",
    "cookies",
    "cwe",
    "cwes",
    "vuln_type",
    "category",
    "type",
)


def _as_finding_mapping(finding: Any) -> Mapping[str, Any]:
    """Normalize a ``Mapping`` or Pydantic/attribute finding model into a ``Mapping``."""
    if isinstance(finding, Mapping):
        return finding
    data: dict[str, Any] = {}
    model_dump = getattr(finding, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(exclude_none=True)
        if isinstance(dumped, Mapping):
            data.update(dumped)
    else:
        for attr in (
            "cwe",
            "cwe_id",
            "cwes",
            "vuln_type",
            "vulnerability_type",
            "category",
            "type",
            "title",
            "verification_artifact",
            *_BROWSER_ARTIFACT_KEYS,
        ):
            val = getattr(finding, attr, None)
            if val is not None:
                data[attr] = val
    artifact = data.get("verification_artifact")
    if isinstance(artifact, Mapping):
        for key in _BROWSER_ARTIFACT_KEYS:
            if data.get(key) is None and artifact.get(key) is not None:
                data[key] = artifact[key]
    return data


def _finding_classification_text(finding: Mapping[str, Any] | Any) -> tuple[str, str]:
    finding_map = _as_finding_mapping(finding)
    cwe_parts: list[str] = []
    for key in ("cwe", "cwe_id", "cwes"):
        val = finding_map.get(key)
        if isinstance(val, (list, tuple, set)):
            cwe_parts.extend(str(item) for item in val if item)
        elif val:
            cwe_parts.append(str(val))
    text_parts = [
        str(finding_map.get(key) or "")
        for key in ("vuln_type", "vulnerability_type", "category", "type", "title")
    ]
    return " ".join(cwe_parts), " ".join(text_parts)


def _infer_browser_mode(finding: Mapping[str, Any] | Any) -> str:
    finding_map = _as_finding_mapping(finding)
    explicit = str(finding_map.get("browser_mode") or finding_map.get("probe_mode") or "").strip().lower()
    if explicit in _VALID_MODES:
        return explicit
    cwe_text, title_text = _finding_classification_text(finding_map)
    combined = f"{cwe_text} {title_text}".lower()
    if "postmessage" in combined:
        return "postmessage"
    if "csrf" in combined or "request forgery" in combined or "cwe-352" in cwe_text.lower():
        return "csrf"
    if "stored" in combined:
        return "stored_xss"
    if "dom" in combined or "javascript:" in combined:
        return "dom_xss"
    return "reflected_xss"


@dataclass(frozen=True)
class BrowserLiveProof:
    confirmed: bool
    mode: str
    verification_tier: str
    evidence_summary: str
    probe_output: dict[str, Any] = field(default_factory=dict)
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmed": self.confirmed,
            "mode": self.mode,
            "verification_tier": self.verification_tier,
            "evidence_summary": self.evidence_summary,
            "probe_output": dict(self.probe_output),
            "duration_ms": self.duration_ms,
        }


def is_browser_sandbox_available(client: Any = None) -> bool:
    """Return True if ``deepaudit/sandbox-browser:latest`` is available locally."""
    engine = client
    owns_client = client is None
    try:
        if engine is None:
            engine = create_docker_client(timeout=5)
        engine.images.get(BROWSER_SANDBOX_IMAGE)
        return True
    except (ImageNotFound, DockerException, OSError, TimeoutError, RuntimeError):
        return False
    finally:
        if owns_client and engine is not None:
            with suppress(Exception):
                engine.close()


def is_browser_verifiable_finding(finding: Mapping[str, Any] | Any) -> bool:
    """Return True for DOM/Reflected/Stored XSS, postMessage, CSRF, and javascript: findings."""
    cwe_text, title_text = _finding_classification_text(finding)
    if _BROWSER_CWE_RE.search(cwe_text):
        return True
    return bool(_BROWSER_VULN_RE.search(title_text))


def _inject_probe_payload(
    target_url: str, mode: str, payload: str, finding: Mapping[str, Any] | Any
) -> str:
    if not payload or mode in ("stored_xss", "csrf", "postmessage"):
        return target_url
    finding_map = _as_finding_mapping(finding)
    encoded = urllib.parse.quote(payload, safe="")
    if "__PAYLOAD__" in target_url:
        return target_url.replace("__PAYLOAD__", encoded)
    if payload in target_url or encoded in target_url:
        return target_url
    parsed = urllib.parse.urlsplit(target_url)
    param = str(finding_map.get("param") or finding_map.get("parameter") or "").strip()
    if param and _PARAM_NAME_RE.match(param):
        query_items = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        updated = [(k, payload if k == param else v) for k, v in query_items]
        if not any(k == param for k, _ in updated):
            updated.append((param, payload))
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(updated), parsed.fragment)
        )
    if mode == "dom_xss" and not parsed.fragment:
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, payload)
        )
    return target_url


def build_browser_probe_job(
    finding: Mapping[str, Any] | Any,
    *,
    target_base_url: str,
    canary: str | None = None,
) -> dict[str, Any]:
    """Build a strictly origin-locked JSON job for ``docker/sandbox/browser_probe.py``."""
    finding_map = _as_finding_mapping(finding)
    base_url, base_origin = _validate_base_url(target_base_url)
    mode = _infer_browser_mode(finding_map)
    chosen_canary = (canary or "").strip() or f"slc_{secrets.token_hex(8)}"
    raw_target = (
        finding_map.get("target_url")
        or finding_map.get("url")
        or finding_map.get("endpoint")
        or finding_map.get("path")
        or "/"
    )
    target_url = _resolve_locked_url(raw_target, base_url, base_origin)

    raw_payload = finding_map.get("payload")
    if raw_payload is not None:
        payload = str(raw_payload)
    elif mode == "csrf":
        payload = ""
    else:
        payload = f"<img src=x onerror=\"window.__slCanary('{chosen_canary}')\">"

    target_url = _inject_probe_payload(target_url, mode, payload, finding_map)
    if _origin_tuple(target_url) != base_origin:
        raise ValueError("Prepared target_url escaped target origin")

    setup_requests: list[dict[str, Any]] = []
    raw_setups = finding_map.get("setup_requests")
    if isinstance(raw_setups, list):
        for req in raw_setups[:MAX_LIST_ITEMS]:
            if not isinstance(req, Mapping):
                continue
            method = str(req.get("method") or "POST").upper()
            if method not in _VALID_SETUP_METHODS:
                raise ValueError(f"Unsupported setup request method: {method}")
            req_url = _resolve_locked_url(req.get("url") or "/", base_url, base_origin)
            entry: dict[str, Any] = {
                "method": method,
                "url": req_url,
                "headers": dict(req.get("headers") or {}),
            }
            if req.get("json") is not None:
                entry["json"] = req["json"]
            elif isinstance(req.get("form"), Mapping):
                entry["form"] = dict(req["form"])
            elif req.get("data") is not None:
                entry["data"] = req["data"]
            setup_requests.append(entry)

    csrf_form: dict[str, Any] | None = None
    raw_csrf = finding_map.get("csrf_form")
    if isinstance(raw_csrf, Mapping) and raw_csrf.get("action"):
        csrf_action = _resolve_locked_url(raw_csrf["action"], base_url, base_origin)
        raw_fields = raw_csrf.get("fields")
        csrf_form = {
            "action": csrf_action,
            "method": str(raw_csrf.get("method") or "POST").upper(),
            "fields": dict(raw_fields) if isinstance(raw_fields, Mapping) else {},
        }

    postmessage_payload = finding_map.get("postmessage_payload")
    if mode == "postmessage" and postmessage_payload is None:
        postmessage_payload = {
            "type": "shadowlens_probe",
            "html": payload,
            "canary": chosen_canary,
        }

    timeout_raw = finding_map.get("timeout_ms", 15_000)
    try:
        timeout_ms = max(1_000, min(int(timeout_raw), 60_000))
    except (TypeError, ValueError):
        timeout_ms = 15_000

    job: dict[str, Any] = {
        "mode": mode,
        "target_url": target_url,
        "setup_requests": setup_requests,
        "payload": payload,
        "canary": chosen_canary,
        "headers": dict(finding_map.get("headers") or {}),
        "cookies": list(finding_map.get("cookies") or []),
        "postmessage_payload": postmessage_payload,
        "csrf_form": csrf_form,
        "timeout_ms": timeout_ms,
    }
    encoded = json.dumps(job, ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_JOB_BYTES:
        raise ValueError("Browser probe job exceeds 256 KiB limit")
    return job


def _redact_probe_output(parsed: Mapping[str, Any], mode: str) -> dict[str, Any]:
    return {
        "confirmed": bool(parsed.get("confirmed", False)),
        "mode": _sanitize_text(parsed.get("mode") or mode, 64),
        "evidence_kind": _sanitize_text(parsed.get("evidence_kind") or "none", 64),
        "canary_triggered": bool(parsed.get("canary_triggered", False)),
        "dialog_messages": [
            _sanitize_text(item) for item in list(parsed.get("dialog_messages") or [])[:MAX_LIST_ITEMS]
        ],
        "console_hits": [
            _sanitize_text(item) for item in list(parsed.get("console_hits") or [])[:MAX_LIST_ITEMS]
        ],
        "dom_matches": [
            _sanitize_text(item) for item in list(parsed.get("dom_matches") or [])[:MAX_LIST_ITEMS]
        ],
        "final_status": (
            int(parsed["final_status"])
            if isinstance(parsed.get("final_status"), int)
            and not isinstance(parsed.get("final_status"), bool)
            else None
        ),
        "error": _sanitize_text(parsed["error"]) if parsed.get("error") else None,
    }


def _parse_probe_stdout(raw_logs: Any, mode: str) -> dict[str, Any]:
    if isinstance(raw_logs, (bytes, bytearray)):
        text = raw_logs[:MAX_STDOUT_BYTES].decode("utf-8", errors="replace").strip()
    elif isinstance(raw_logs, str):
        text = raw_logs[:MAX_STDOUT_BYTES].strip()
    else:
        return _redact_probe_output({"error": "invalid_probe_output_type"}, mode)
    if not text:
        return _redact_probe_output({"error": "empty_probe_output"}, mode)
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return _redact_probe_output(parsed, mode)
    return _redact_probe_output({"error": "unparseable_probe_output"}, mode)


def _send_job_stdin(container: Any, job_bytes: bytes) -> None:
    sock = container.attach_socket(params={"stdin": 1, "stream": 1})
    try:
        transport = getattr(sock, "_sock", sock)
        transport.sendall(job_bytes)
        if hasattr(transport, "shutdown"):
            with suppress(OSError):
                transport.shutdown(socket.SHUT_WR)
    finally:
        with suppress(Exception):
            sock.close()


def run_browser_live_verification(
    finding: Mapping[str, Any] | Any,
    *,
    network_name: str,
    target_base_url: str,
    task_id: str,
    run_id: str,
    timeout_seconds: int = DEFAULT_PROBE_TIMEOUT_SECONDS,
    client: Any = None,
) -> BrowserLiveProof:
    """Run an ephemeral browser probe attached strictly to ``network_name``."""
    net = str(network_name or "").strip()
    if net.lower() in _BUILTIN_OR_UNSAFE_NETWORKS:
        raise ValueError("network_name must name an isolated stack network")
    if not str(task_id or "").strip() or not str(run_id or "").strip():
        raise ValueError("task_id and run_id must be non-empty")

    job = build_browser_probe_job(finding, target_base_url=target_base_url)
    mode = job["mode"]
    job_bytes = json.dumps(job, ensure_ascii=True).encode("utf-8") + b"\n"
    bounded_timeout = max(1, int(timeout_seconds))
    started = time.monotonic()

    engine = client
    owns_client = client is None
    container = None
    try:
        if engine is None:
            engine = create_docker_client(timeout=bounded_timeout)
        container = engine.containers.create(
            BROWSER_SANDBOX_IMAGE,
            command=["python", "/opt/shadowlens/browser_probe.py"],
            network=net,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            privileged=False,
            devices=[],
            ipc_mode="private",
            mem_limit="1024m",
            memswap_limit="1024m",
            pids_limit=256,
            user="sandbox",
            read_only=True,
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
                "/home/sandbox": "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=64m",
            },
            environment={
                "HOME": "/home/sandbox",
                "XDG_CONFIG_HOME": "/tmp/.config",
                "XDG_CACHE_HOME": "/tmp/.cache",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1",
            },
            stdin_open=True,
            detach=True,
            auto_remove=False,
            labels={
                "shadowlens.managed": "true",
                "deepaudit.managed": "true",
                "deepaudit.ephemeral": "true",
                "deepaudit.task_id": str(task_id),
                "deepaudit.run_id": str(run_id),
                "shadowlens.role": "browser_verifier",
            },
        )
        container.start()
        _send_job_stdin(container, job_bytes)
        container.wait(timeout=bounded_timeout)
        raw_logs = container.logs(stdout=True, stderr=False)
        probe_output = _parse_probe_stdout(raw_logs, mode)
    except Exception as exc:
        err_msg = _sanitize_text(str(exc))
        probe_output = _redact_probe_output({"error": err_msg}, mode)
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug(
                    "Ignoring error while removing browser verifier container",
                    exc_info=True,
                )
        if owns_client and engine is not None:
            with suppress(Exception):
                engine.close()

    duration_ms = round((time.monotonic() - started) * 1000.0, 2)
    confirmed = bool(probe_output.get("confirmed"))
    tier = "tier_a_live_verified" if confirmed else "unverified"
    if confirmed:
        summary = (
            f"Browser probe confirmed {mode} via {probe_output.get('evidence_kind', 'execution')}"
        )
    elif probe_output.get("error"):
        summary = f"Browser probe failed for {mode}: {probe_output['error']}"
    else:
        summary = f"Browser probe did not confirm {mode} ({probe_output.get('evidence_kind', 'none')})"
    return BrowserLiveProof(
        confirmed=confirmed,
        mode=mode,
        verification_tier=tier,
        evidence_summary=_sanitize_text(summary),
        probe_output=probe_output,
        duration_ms=duration_ms,
    )
