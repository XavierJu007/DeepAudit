"""Copy-ready curl and Burp HTTP PoC evidence formatting with secret redaction."""

from __future__ import annotations

import re
import shlex
import urllib.parse
from typing import Any

from app.utils.redaction import redact_secrets

from . import _vls_attr
from .models import _TOKEN_USERINFO_PREFIX_RE, _URL_USERINFO_RE


def _redact(text: str) -> str:
    fn: Any = _vls_attr("redact_secrets", redact_secrets)
    return str(fn(text))


def _redact_text_preserving_at_poc(text: str) -> str:
    """Redact credentials and tokens via ``redact_secrets`` while keeping ``@`` parser-differential PoCs intact."""
    preserved: dict[str, str] = {}

    def _shield(match: re.Match[str]) -> str:
        userinfo = match.group(2)
        if _TOKEN_USERINFO_PREFIX_RE.match(userinfo):
            return match.group(0)
        if "\\" in userinfo or ":" not in userinfo:
            placeholder = f"__SL_AT_POC_{len(preserved)}__"
            preserved[placeholder] = match.group(0)
            return placeholder
        return match.group(0)

    shielded = _URL_USERINFO_RE.sub(_shield, text)
    redacted = _redact(shielded)
    for placeholder, original in preserved.items():
        redacted = redacted.replace(placeholder, original)
    return redacted


def _split_url_for_http(clean_url: str) -> tuple[str, str]:
    """Return ``(request_target, host_header)`` safely even when userinfo is ``[REDACTED]``."""
    safe_probe = clean_url.replace("[REDACTED]@", "")
    try:
        parsed = urllib.parse.urlsplit(safe_probe)
    except ValueError:
        match = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]*)(.*)$", safe_probe, re.IGNORECASE)
        if not match:
            return clean_url or "/", ""
        host_header = match.group(1)
        rest = match.group(2).split("#", 1)[0]
        return (rest if rest.startswith("/") else f"/{rest}") if rest else "/", host_header

    if parsed.scheme and parsed.netloc:
        path_part = parsed.path or "/"
        request_target = f"{path_part}?{parsed.query}" if parsed.query else path_part
        return request_target, parsed.netloc
    return clean_url or "/", ""


def _sanitize_header_part(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _redact_header_pair(name: str, value: str) -> tuple[str, str]:
    clean_name = _sanitize_header_part(str(name))
    clean_value = _sanitize_header_part(str(value))
    combined = _redact(f"{clean_name}: {clean_value}")
    if ":" in combined:
        _, redacted_val = combined.split(":", 1)
        return clean_name, redacted_val.strip()
    return clean_name, _redact(clean_value)


def build_burp_and_curl_evidence(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    status_code: int | None = None,
    response_excerpt: str | None = None,
) -> dict[str, str]:
    """Build copy-ready ``curl_command`` and raw HTTP ``burp_request`` with secret redaction."""
    norm_method = (method or "GET").strip().upper()
    clean_url = _redact_text_preserving_at_poc(str(url or "").strip())
    redacted_headers = [
        _redact_header_pair(k, v) for k, v in (headers or {}).items() if str(k).strip()
    ]
    clean_body = _redact_text_preserving_at_poc(body) if body is not None else None

    curl_parts = ["curl", "-i", "-sS", "-X", norm_method]
    for hk, hv in redacted_headers:
        curl_parts.extend(["-H", f"{hk}: {hv}"])
    if clean_body is not None and clean_body != "":
        curl_parts.extend(["--data-raw", clean_body])
    curl_parts.append(clean_url)
    curl_command = " ".join(shlex.quote(part) for part in curl_parts)

    request_target, host_header = _split_url_for_http(clean_url)

    burp_headers = list(redacted_headers)
    has_host = any(hk.lower() == "host" for hk, _ in burp_headers)
    if host_header and not has_host:
        burp_headers.insert(0, ("Host", host_header))

    lines = [f"{norm_method} {request_target} HTTP/1.1"]
    lines.extend(f"{hk}: {hv}" for hk, hv in burp_headers)
    burp_request = "\r\n".join(lines) + "\r\n\r\n"
    if clean_body:
        burp_request += clean_body

    evidence: dict[str, str] = {
        "curl_command": curl_command,
        "burp_request": burp_request,
    }
    if status_code is not None or response_excerpt is not None:
        clean_excerpt = (
            _redact_text_preserving_at_poc(response_excerpt) if response_excerpt is not None else ""
        )
        if status_code is not None:
            evidence["burp_response"] = (
                f"HTTP/1.1 {int(status_code)}\r\n\r\n{clean_excerpt}"
                if clean_excerpt
                else f"HTTP/1.1 {int(status_code)}\r\n\r\n"
            )
        else:
            evidence["burp_response"] = clean_excerpt
    return evidence
