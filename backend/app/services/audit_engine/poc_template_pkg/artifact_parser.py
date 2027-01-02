"""Parsing, classification, and provenance artifact builders for verification templates."""

from __future__ import annotations

import re
from typing import Any

from ..blackboard.models import CandidateFinding
from .common import (
    _CURL_START_RE,
    _HTTP_REQUEST_LINE_RE,
    _SCRIPT_INDICATOR_RE,
    _collect_evidence_refs,
)


def extract_curl_and_http(text: str | None) -> tuple[str | None, str | None]:
    """Extract curl command(s) and/or raw HTTP/1.1 request block(s) from a verification template."""
    if not text or not text.strip():
        return None, None

    lines = text.replace("\r\n", "\n").splitlines()
    curl_blocks: list[str] = []
    http_blocks: list[str] = []

    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            idx += 1
            continue

        if _CURL_START_RE.match(raw_line):
            first = re.sub(r"^\s*\$\s+", "", raw_line).strip()
            block = [first]
            cont = first.endswith("\\")
            idx += 1
            while idx < len(lines) and cont:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("```"):
                    break
                block.append(nxt.rstrip())
                cont = nxt_stripped.endswith("\\")
                idx += 1
            curl_blocks.append("\n".join(block).strip())
            continue

        if _HTTP_REQUEST_LINE_RE.match(raw_line):
            block = [stripped]
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if nxt_stripped.startswith("```"):
                    break
                if nxt_stripped.startswith("# ") and (
                    "curl" in nxt_stripped.lower()
                    or "burp" in nxt_stripped.lower()
                    or "step " in nxt_stripped.lower()
                ):
                    break
                if _CURL_START_RE.match(nxt) or _HTTP_REQUEST_LINE_RE.match(nxt):
                    break
                block.append(nxt.rstrip())
                idx += 1
            while block and not block[-1].strip():
                block.pop()
            if block:
                http_blocks.append("\n".join(block))
            continue

        idx += 1

    curl_command = "\n\n".join(curl_blocks) if curl_blocks else None
    http_raw = "\n\n".join(http_blocks) if http_blocks else None
    return curl_command, http_raw


def classify_poc_format(text: str | None) -> str:
    """Classify a verification script/template as 'curl', 'http_raw', 'script', or 'steps'."""
    if not text or not text.strip():
        return "steps"

    curl_command, http_raw = extract_curl_and_http(text)
    if curl_command:
        return "curl"
    if http_raw:
        return "http_raw"
    if _SCRIPT_INDICATOR_RE.search(text):
        return "script"
    return "steps"


def build_verification_artifact(
    finding: CandidateFinding,
    *,
    not_executed: bool,
    sandbox_provenance: dict[str, Any] | None = None,
    auth_bootstrap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the standardized verification_artifact JSON object for persistence and API output."""
    poc_text = (finding.poc_script or "").strip() or None
    curl_command, http_raw = extract_curl_and_http(poc_text)
    fmt = classify_poc_format(poc_text)
    expected_observation = (finding.expected_observation or "").strip() or None
    artifact: dict[str, Any] = {
        "kind": "static_request_template" if not_executed else "sandbox_executed",
        "not_executed": bool(not_executed),
        "format": fmt,
        "curl_command": curl_command,
        "http_raw": http_raw,
        "expected_observation": expected_observation,
        "evidence_refs": _collect_evidence_refs(finding),
        "sandbox_provenance": None
        if not_executed
        else (dict(sandbox_provenance) if sandbox_provenance else None),
    }
    if isinstance(auth_bootstrap, dict) and auth_bootstrap.get("requires_auth") is True:
        artifact["auth_bootstrap"] = dict(auth_bootstrap)
    return artifact
