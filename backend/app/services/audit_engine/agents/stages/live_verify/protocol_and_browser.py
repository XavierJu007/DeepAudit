"""Browser payload normalization and modern protocol (GraphQL/WS/gRPC/MCP) live probes."""

from __future__ import annotations

import os
import re
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from app.utils.redaction import redact_secrets

from ....blackboard import CandidateFinding
from ....blind_reproducer import ExternalStagingHttpTransport, ManagedStackHttpTransport
from ....protocol_probes import (
    probe_graphql_live,
    probe_grpc_reflection_live,
    probe_mcp_sandbox_live,
    probe_websocket_live,
)
from .. import _extract_recon_routes, _orch_attr
from . import _lv_attr
from .helpers_and_transports import _ManagedToHttpxTransport, _safe_url_port, _try_url_port


class _BrowserFindingMapping(dict[str, Any]):
    """Mapping view of a CandidateFinding preserving attribute access for test stubs."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


_BROWSER_COPY_ARTIFACT_KEYS = (
    "target_url",
    "url",
    "endpoint",
    "path",
    "param",
    "parameter",
    "payload",
    "browser_mode",
    "probe_mode",
    "setup_requests",
    "csrf_form",
    "postmessage_payload",
    "headers",
    "cookies",
    "timeout_ms",
)
_BROWSER_RAW_HTTP_LINE_RE = re.compile(
    r"(?m)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*|https?://\S+)\s+HTTP/(?:1\.[01]|2)\b"
)
_BROWSER_URL_RE = re.compile(r"https?://[^\s'\"`]+")
_BROWSER_ROUTE_KEYS = ("target_url", "url", "endpoint", "path")


def _extract_route_and_param_from_text(text: str | None) -> tuple[str | None, str | None]:
    if not text or not text.strip():
        return None, None
    raw_target: str | None = None
    m_http = _BROWSER_RAW_HTTP_LINE_RE.search(text)
    if m_http:
        raw_target = m_http.group(1)
    else:
        m_url = _BROWSER_URL_RE.search(text)
        if m_url:
            raw_target = m_url.group(0).rstrip(".,;)")
    if not raw_target:
        return None, None
    if raw_target.startswith(("http://", "https://")):
        m_path = re.match(r"^https?://[^/?#\s]+(.*)$", raw_target)
        raw_target = (m_path.group(1) if m_path else "") or "/"
    if "<PARAM_VALUE>" in raw_target:
        raw_target = raw_target.replace("<PARAM_VALUE>", "__PAYLOAD__")
    parsed = urllib.parse.urlsplit(raw_target)
    param_name: str | None = None
    for k, _v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$", k):
            param_name = k
            break
    return raw_target, param_name


def _build_browser_finding_payload(
    cand: Any,
    *,
    raw_route_matrix: Any = None,
    recon_model: Any = None,
) -> _BrowserFindingMapping:
    data: dict[str, Any] = cand.model_dump() if hasattr(cand, "model_dump") else dict(cand)
    art = data.get("verification_artifact")
    if isinstance(art, Mapping):
        for key in _BROWSER_COPY_ARTIFACT_KEYS:
            if not data.get(key) and art.get(key) not in (None, "", []):
                data[key] = art[key]

    if not any(data.get(k) for k in _BROWSER_ROUTE_KEYS):
        candidates_text: list[str] = []
        if isinstance(art, Mapping):
            for k in ("http_raw", "curl_command"):
                val = art.get(k)
                if isinstance(val, str) and val.strip():
                    candidates_text.append(val)
        poc_script = data.get("poc_script")
        if isinstance(poc_script, str) and poc_script.strip():
            candidates_text.append(poc_script)
        for text in candidates_text:
            extracted_path, extracted_param = _extract_route_and_param_from_text(text)
            if extracted_path:
                data["path"] = extracted_path
                if extracted_param and not (data.get("param") or data.get("parameter")):
                    data["param"] = extracted_param
                break

    if not any(data.get(k) for k in _BROWSER_ROUTE_KEYS):
        from ....poc_template_synthesizer import (
            _extract_endpoint_from_evidence,
            _extract_params_and_body_hint,
            _match_route_matrix,
        )

        cand_obj = (
            cand if isinstance(cand, CandidateFinding) else CandidateFinding.model_validate(data)
        )
        params, prefer_json = _extract_params_and_body_hint(cand_obj)
        routes_list: list[dict[str, Any]] | None = None
        if isinstance(raw_route_matrix, Mapping):
            raw_routes = raw_route_matrix.get("routes")
            if isinstance(raw_routes, list):
                routes_list = raw_routes
        elif isinstance(raw_route_matrix, list):
            routes_list = raw_route_matrix
        elif recon_model is not None:
            routes_list = _orch_attr(
                "_extract_recon_routes", _lv_attr("_extract_recon_routes", _extract_recon_routes)
            )(recon_model)
        endpoint = _match_route_matrix(cand_obj, routes_list, params, prefer_json)
        if endpoint is None:
            endpoint = _extract_endpoint_from_evidence(cand_obj, params, prefer_json)
        if endpoint is not None and endpoint.path:
            data["path"] = endpoint.path
            if endpoint.params and not (data.get("param") or data.get("parameter")):
                data["param"] = endpoint.params[0]

    return _BrowserFindingMapping(data)


async def _run_modern_protocol_live_probes(
    project_root: Path,
    raw_route_matrix: Mapping[str, Any] | None,
    transport: Any,
    *,
    mode: str,
) -> dict[str, Any] | None:
    mp = (raw_route_matrix or {}).get("modern_protocols")
    if not isinstance(mp, Mapping):
        return None
    raw_gql = mp.get("graphql")
    raw_ws = mp.get("websocket")
    raw_grpc = mp.get("grpc")
    raw_mcp = mp.get("ai_mcp")
    gql: Mapping[str, Any] = raw_gql if isinstance(raw_gql, Mapping) else {}
    ws: Mapping[str, Any] = raw_ws if isinstance(raw_ws, Mapping) else {}
    grpc: Mapping[str, Any] = raw_grpc if isinstance(raw_grpc, Mapping) else {}
    ai_mcp: Mapping[str, Any] = raw_mcp if isinstance(raw_mcp, Mapping) else {}
    has_gql = bool(gql.get("schemas") or gql.get("resolvers"))
    has_ws = bool(ws.get("endpoints"))
    has_grpc = bool(grpc.get("services") or grpc.get("servers"))
    has_mcp = bool(ai_mcp.get("mcp_servers"))
    if not (has_gql or has_ws or has_grpc or has_mcp):
        return None

    base_url = str(getattr(transport, "base_url", "") or "").strip()
    parsed = urllib.parse.urlsplit(base_url)
    # Never open raw unpinned WS/gRPC sockets to external_staging hostnames (DNS-rebinding SSRF).
    host_reachable = mode != "external_staging" and parsed.hostname in {
        "127.0.0.1",
        "localhost",
        "::1",
    }
    report: dict[str, Any] = {
        "graphql": [],
        "websocket": [],
        "grpc": None,
        "mcp_sandbox": None,
    }

    if has_gql and base_url:
        gql_paths: list[str] = []
        for route in (raw_route_matrix or {}).get("routes") or ():
            rpath = str((route or {}).get("path") or "") if isinstance(route, Mapping) else ""
            if rpath.startswith("/") and "graphql" in rpath.lower() and rpath not in gql_paths:
                gql_paths.append(rpath)
        if not gql_paths:
            gql_paths = ["/graphql"]
        transport_cls = _orch_attr(
            "_ManagedToHttpxTransport",
            _lv_attr("_ManagedToHttpxTransport", _ManagedToHttpxTransport),
        )
        hx_transport = (
            transport_cls(transport)
            if isinstance(transport, (ManagedStackHttpTransport, ExternalStagingHttpTransport))
            else None
        )
        probe_graphql = _lv_attr("probe_graphql_live", probe_graphql_live)
        for ep in gql_paths[:2]:
            if hx_transport is None and mode == "external_staging":
                continue
            try:
                report["graphql"].append(
                    await probe_graphql(
                        base_url,
                        endpoint=ep,
                        transport=hx_transport,
                        timeout_s=10.0,
                    )
                )
            except Exception as exc:
                report["graphql"].append({"endpoint": ep, "error": redact_secrets(str(exc))[:200]})

    try_port = _lv_attr("_try_url_port", _try_url_port)
    ws_port_ok, ws_explicit_port = try_port(parsed)
    if has_ws and host_reachable and parsed.hostname and ws_port_ok:
        ws_scheme = "wss" if parsed.scheme == "https" else "ws"
        port = ws_explicit_port or (443 if ws_scheme == "wss" else 80)
        ws_paths: list[str] = []
        for item in ws.get("endpoints") or ():
            target = str(item.get("target") or "") if isinstance(item, Mapping) else ""
            if target.startswith("/") and target not in ws_paths:
                ws_paths.append(target)
        if not ws_paths:
            ws_paths = ["/ws"]
        probe_ws = _lv_attr("probe_websocket_live", probe_websocket_live)
        for path in ws_paths[:2]:
            ws_url = f"{ws_scheme}://{parsed.hostname}:{port}{path}"
            try:
                report["websocket"].append(await probe_ws(ws_url, timeout_s=8.0))
            except Exception as exc:
                report["websocket"].append({"ws_url": ws_url, "error": redact_secrets(str(exc))[:200]})

    safe_port = _lv_attr("_safe_url_port", _safe_url_port)
    grpc_port = safe_port(parsed)
    if has_grpc and host_reachable and parsed.hostname and grpc_port:
        probe_grpc = _lv_attr("probe_grpc_reflection_live", probe_grpc_reflection_live)
        try:
            report["grpc"] = await probe_grpc(parsed.hostname, grpc_port, timeout_s=8.0)
        except Exception as exc:
            report["grpc"] = {"error": redact_secrets(str(exc))[:200]}

    if has_mcp and mode == "managed_stack":
        servers = [s for s in (ai_mcp.get("mcp_servers") or ()) if isinstance(s, Mapping)]
        if len(servers) == 1:
            rel_entry = str(servers[0].get("file_path") or "").strip()
            if rel_entry.endswith(".py") and not rel_entry.startswith("/") and ".." not in rel_entry:
                probe_mcp = _lv_attr("probe_mcp_sandbox_live", probe_mcp_sandbox_live)
                try:
                    report["mcp_sandbox"] = await probe_mcp(
                        project_root,
                        ["python3", rel_entry],
                        transport_mode="stdio",
                        image=os.getenv("SHADOWLENS_MCP_PROBE_IMAGE", "python:3.12-slim-bookworm"),
                        timeout_s=15.0,
                    )
                except Exception as exc:
                    report["mcp_sandbox"] = {"error": redact_secrets(str(exc))[:200]}

    return report
