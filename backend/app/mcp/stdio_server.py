"""Newline-delimited JSON-RPC 2.0 stdio transport forwarding to ShadowLens HTTP MCP."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

import httpx

from app.mcp.protocol import (
    INTERNAL_ERROR,
    INVALID_REQUEST,
    NOT_FOUND,
    PARSE_ERROR,
    PERMISSION_DENIED,
    build_initialize_result,
    error_result,
    ok_result,
    sanitize_mcp_text,
)

DEFAULT_API_URL = "http://127.0.0.1:8000/api/v1/mcp"


def _write_json_line(stream: TextIO, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    stream.flush()


def _write_stderr(stream: TextIO, message: str, token: str = "") -> None:
    clean = sanitize_mcp_text(message, token or None)
    stream.write(clean + "\n")
    stream.flush()


def _handle_line(
    raw_line: str,
    *,
    client: httpx.Client,
    api_url: str,
    api_token: str,
    stdout: TextIO,
    stderr: TextIO,
) -> None:
    line = raw_line.strip()
    if not line:
        return

    try:
        message = json.loads(line)
    except ValueError:
        _write_json_line(stdout, error_result(None, PARSE_ERROR, "Invalid JSON input."))
        return

    if not isinstance(message, dict):
        _write_json_line(
            stdout, error_result(None, INVALID_REQUEST, "Request must be a JSON object.")
        )
        return

    has_id = "id" in message
    req_id = message.get("id")
    if message.get("jsonrpc") != "2.0":
        _write_json_line(stdout, error_result(req_id, INVALID_REQUEST, "jsonrpc must equal '2.0'."))
        return

    method = message.get("method")
    if not isinstance(method, str) or not method.strip():
        _write_json_line(
            stdout, error_result(req_id, INVALID_REQUEST, "method must be a non-empty string.")
        )
        return

    if method == "notifications/initialized" and not has_id:
        if api_token:
            try:
                client.post(
                    api_url,
                    json=message,
                    headers={
                        "Authorization": f"Bearer {api_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
            except httpx.HTTPError as exc:
                _write_stderr(stderr, f"MCP notification forward failed: {exc}", api_token)
        return

    if not api_token:
        if method == "initialize":
            _write_json_line(stdout, ok_result(req_id, build_initialize_result()))
            return
        if method == "ping":
            _write_json_line(stdout, ok_result(req_id, {}))
            return
        _write_json_line(
            stdout,
            error_result(req_id, PERMISSION_DENIED, "SHADOWLENS_API_TOKEN is not configured."),
        )
        return

    try:
        response = client.post(
            api_url,
            json=message,
            headers={
                "Authorization": f"Bearer {api_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
    except httpx.HTTPError as exc:
        _write_stderr(stderr, f"MCP HTTP transport error: {exc}", api_token)
        _write_json_line(
            stdout,
            error_result(req_id, INTERNAL_ERROR, f"Failed to reach ShadowLens API: {exc}"),
        )
        return

    if response.status_code == 202 and not has_id:
        return
    if response.status_code in (401, 403):
        _write_json_line(
            stdout,
            error_result(
                req_id,
                PERMISSION_DENIED,
                f"Authentication or authorization failed (HTTP {response.status_code}).",
            ),
        )
        return
    if response.status_code == 404:
        _write_json_line(
            stdout,
            error_result(req_id, NOT_FOUND, "MCP endpoint not found (HTTP 404)."),
        )
        return
    if response.status_code >= 400:
        _write_stderr(
            stderr,
            f"MCP HTTP server returned status {response.status_code}",
            api_token,
        )
        _write_json_line(
            stdout,
            error_result(
                req_id,
                INTERNAL_ERROR,
                f"ShadowLens API returned HTTP {response.status_code}.",
            ),
        )
        return

    if not response.content.strip():
        if has_id:
            _write_json_line(
                stdout,
                error_result(req_id, INTERNAL_ERROR, "Empty response from ShadowLens API."),
            )
        return

    try:
        payload = response.json()
    except ValueError:
        _write_stderr(stderr, "MCP HTTP server returned non-JSON response.", api_token)
        _write_json_line(
            stdout,
            error_result(req_id, INTERNAL_ERROR, "Invalid JSON response from ShadowLens API."),
        )
        return

    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        _write_json_line(
            stdout,
            error_result(req_id, INTERNAL_ERROR, "Invalid JSON-RPC response from ShadowLens API."),
        )
        return

    _write_json_line(stdout, payload)


def run_stdio_server(
    *,
    api_url: str | None = None,
    api_token: str | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    timeout: float = 60.0,
) -> int:
    """Run the stdio MCP bridge until EOF on stdin."""
    resolved_url = (api_url or os.environ.get("SHADOWLENS_API_URL") or DEFAULT_API_URL).strip()
    resolved_token = (
        api_token if api_token is not None else os.environ.get("SHADOWLENS_API_TOKEN", "")
    ).strip()
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    with httpx.Client(timeout=timeout) as client:
        for raw_line in in_stream:
            _handle_line(
                raw_line,
                client=client,
                api_url=resolved_url,
                api_token=resolved_token,
                stdout=out_stream,
                stderr=err_stream,
            )
    return 0
