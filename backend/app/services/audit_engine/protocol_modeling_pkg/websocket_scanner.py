"""Static WebSocket and Socket.IO endpoint/handler security modeling."""

from __future__ import annotations

import re
from typing import Any

from . import _pm_attr
from .common import _add_finding, _line_of, _window
from .constants import (
    _SINK_PATTERNS,
    _WS_AUTH_RE,
    _WS_ORIGIN_ALLOW_ALL_RE,
    _WS_ORIGIN_CHECK_RE,
    _WS_PAYLOAD_RE,
)


def _scan_websocket(
    rel_path: str,
    text: str,
    suffix: str,
    ws_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    ws_origin_check_re = _pm_attr("_WS_ORIGIN_CHECK_RE", _WS_ORIGIN_CHECK_RE)
    ws_origin_allow_all_re = _pm_attr("_WS_ORIGIN_ALLOW_ALL_RE", _WS_ORIGIN_ALLOW_ALL_RE)
    ws_auth_re = _pm_attr("_WS_AUTH_RE", _WS_AUTH_RE)
    ws_payload_re = _pm_attr("_WS_PAYLOAD_RE", _WS_PAYLOAD_RE)
    sink_patterns = _pm_attr("_SINK_PATTERNS", _SINK_PATTERNS)
    line_of = _pm_attr("_line_of", _line_of)
    window = _pm_attr("_window", _window)
    add_finding = _pm_attr("_add_finding", _add_finding)

    lines = text.splitlines()
    endpoint_patterns: list[tuple[str, re.Pattern[str]]] = []
    handler_patterns: list[tuple[str, re.Pattern[str]]] = []

    if suffix == ".py":
        endpoint_patterns = [
            ("fastapi", re.compile(r"""@\w+\.websocket\s*\(\s*["']([^"']+)["']""")),
            ("starlette", re.compile(r"""\badd_websocket_route\s*\(\s*["']([^"']+)["']""")),
            ("websockets", re.compile(r"\bwebsockets\.serve\s*\(")),
            ("socketio", re.compile(r"\bsocketio\.(?:Async)?Server\s*\(")),
        ]
        handler_patterns = [
            ("socketio", re.compile(r"""@\w+\.on\s*\(\s*["']([^"']+)["']""")),
            ("ws", re.compile(r"\breceive_(?:text|json|bytes)\s*\(")),
        ]
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        endpoint_patterns = [
            ("ws", re.compile(r"\bnew\s+(?:WebSocketServer|WebSocket\.Server)\s*\(")),
            ("socketio", re.compile(r"""\bio\.on\s*\(\s*["']connection["']""")),
            ("ws", re.compile(r"""\bwss\.on\s*\(\s*["']connection["']""")),
        ]
        handler_patterns = [
            ("ws", re.compile(r"""\b(?:ws|socket)\.on\s*\(\s*["']([^"']+)["']""")),
        ]
    elif suffix == ".go":
        endpoint_patterns = [
            ("gorilla/websocket", re.compile(r"\bwebsocket\.Upgrader\s*\{")),
            ("net/websocket", re.compile(r"\bwebsocket\.(?:Handler|Accept)\s*\(")),
        ]
        handler_patterns = [
            ("gorilla/websocket", re.compile(r"\.Read(?:Message|JSON)\s*\(")),
        ]
    elif suffix == ".java":
        endpoint_patterns = [
            ("jakarta-ws", re.compile(r"""@ServerEndpoint\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']""")),
            ("spring-ws", re.compile(r"\bregisterWebSocketHandlers\s*\(")),
        ]
        handler_patterns = [
            ("jakarta-ws", re.compile(r"@OnMessage\b")),
        ]

    has_any_origin_check = bool(ws_origin_check_re.search(text))
    for fw, pat in endpoint_patterns:
        for m in pat.finditer(text):
            ln = line_of(text, m.start())
            target = m.group(1) if m.lastindex else fw
            win = window(lines, ln, before=2, after=22)
            permissive = bool(ws_origin_allow_all_re.search(win))
            has_origin = has_any_origin_check or bool(ws_origin_check_re.search(win))
            auth_markers = sorted(set(ws_auth_re.findall(win)))
            ws_state["endpoints"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "target": target,
                    "framework": fw,
                    "has_origin_check": has_origin and not permissive,
                    "permissive_origin": permissive,
                    "has_handshake_auth": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                }
            )
            if permissive:
                add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-PERMISSIVE-ORIGIN",
                    severity="high",
                    title=f"WebSocket endpoint '{target}' allows arbitrary Origin (CSWSH risk)",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Validate the Origin header against a strict explicit allowlist.",
                    cwe="CWE-346",
                )
            elif not has_origin:
                add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MISSING-ORIGIN-CHECK",
                    severity="medium",
                    title=f"WebSocket endpoint '{target}' has no detected Origin validation",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Check the Origin header during the WebSocket upgrade handshake.",
                    cwe="CWE-346",
                )
            if not auth_markers:
                add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MISSING-HANDSHAKE-AUTH",
                    severity="high",
                    title=f"WebSocket endpoint '{target}' lacks handshake authentication",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Authenticate the client during the upgrade handshake before accepting messages.",
                    cwe="CWE-306",
                )

    for fw, pat in handler_patterns:
        for m in pat.finditer(text):
            event = m.group(1) if m.lastindex else "message"
            if event in {"close", "error", "disconnect", "open", "connection"}:
                continue
            ln = line_of(text, m.start())
            win = window(lines, ln, before=1, after=16)
            has_auth = bool(ws_auth_re.search(win))
            sinks = (
                [k for k in ("shell", "sql", "eval") if sink_patterns[k].search(win)]
                if ws_payload_re.search(win)
                else []
            )
            ws_state["message_handlers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "event": event,
                    "framework": fw,
                    "has_auth_guard": has_auth,
                    "sink_clues": sinks,
                }
            )
            if not has_auth:
                add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MESSAGE-MISSING-AUTHZ",
                    severity="medium",
                    title=f"WebSocket handler '{event}' lacks per-message authorization check",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Re-verify principal permissions before processing sensitive WS messages.",
                    cwe="CWE-862",
                )
            if sinks:
                add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MESSAGE-DANGEROUS-SINK",
                    severity="critical" if ("shell" in sinks or "eval" in sinks) else "high",
                    title=f"WebSocket handler '{event}' passes payload near dangerous sink ({', '.join(sinks)})",
                    file_path=rel_path,
                    line=ln,
                    evidence=win.splitlines()[0] if win else lines[ln - 1],
                    remediation="Validate message schemas strictly and avoid passing WS payloads to SQL/shell/eval.",
                    cwe="CWE-78" if "shell" in sinks else ("CWE-89" if "sql" in sinks else "CWE-94"),
                )
