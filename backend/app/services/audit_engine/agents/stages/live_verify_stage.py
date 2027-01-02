"""Shared live app, sandbox lifecycle, modern protocol probes, blind repro, and dual-proof."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import re
import shlex
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

import httpx
from docker.errors import DockerException

from app.utils.redaction import redact_secrets

from ...attack_chain_composer import is_chain_live_confirmed
from ...audit_domain import classify_finding_domain, normalize_audit_domain
from ...blackboard import CandidateFinding
from ...blind_reproducer import (
    BlindReproResult,
    ExternalStagingHttpTransport,
    ManagedStackHttpTransport,
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
    deserialize_live_verification_from_storage,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from ...live_authz_prober import (
    MultiRoleSessionJar,
    extract_confirmed_authz_direct_pass,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from ...protocol_probes import (
    probe_graphql_live,
    probe_grpc_reflection_live,
    probe_mcp_sandbox_live,
    probe_websocket_live,
)
from ...route_matrix import extract_route_matrix
from ...rule_distiller import distill_repro_failure_lessons, load_repro_lessons
from ...runtime import ModelRole
from ...sandbox import (
    ManagedLiveStack,
    PersistentSandbox,
    SandboxImageRouter,
    SandboxSpec,
    detect_stack_blueprint,
)
from ...verifier_live_session import (
    SharedVerifierAppSession,
    build_burp_and_curl_evidence,
    detect_runnable_http_app,
)
from . import (
    _DYNAMIC_TIERS,
    _HIGH_SEVERITIES,
    _SEVERITY_RANK,
    _evaluate_finding_confirmation,
    _extract_recon_routes,
    _LoopBoundSandboxProxy,
    _orch_attr,
    _project_repro_lessons_path,
    _sanitize_ux_value,
)

logger = logging.getLogger("app.services.audit_engine.agents.orchestrator")

def _append_repro_lesson_hints(
    runtime_notes: str | None,
    lessons: Sequence[Mapping[str, Any]],
    *,
    limit: int = 3,
) -> str | None:
    if not lessons:
        return runtime_notes
    hints: list[str] = []
    for item in lessons[: max(1, limit)]:
        cat = str(item.get("failure_category") or "repro_note")
        pre = "; ".join(str(x) for x in (item.get("static_prechecks") or ())[:1])
        poc = "; ".join(str(x) for x in (item.get("poc_template_hints") or ())[:1])
        part = " | ".join(x for x in (cat, pre, poc) if x)
        if part:
            hints.append(redact_secrets(part)[:220])
    if not hints:
        return runtime_notes
    block = "Prior repro failure hints:\n- " + "\n- ".join(hints)
    return f"{runtime_notes}\n\n{block}" if runtime_notes else block

def _llm_endpoint_identity(llm: Any) -> tuple[str, str, str] | None:
    cfg = getattr(llm, "config", None) or getattr(llm, "_config", None)
    if cfg is None:
        return None
    provider = str(getattr(cfg, "provider", "") or getattr(cfg, "llm_provider", "") or "").lower()
    model = str(getattr(cfg, "model", "") or getattr(cfg, "llm_model", "") or "").lower()
    base_url = str(getattr(cfg, "base_url", "") or getattr(cfg, "llm_base_url", "") or "").rstrip(
        "/"
    )
    if not (provider or model or base_url):
        return None
    return (provider, model, base_url)

def _resolve_fallback_repro_llm(config: Any, gateway: Any, *, primary_llm: Any) -> Any | None:
    explicit = getattr(config, "fallback_reproducer_llm", None)
    if explicit is not None and explicit is not primary_llm:
        return explicit
    primary_id = _llm_endpoint_identity(primary_llm)
    if gateway is None or not callable(getattr(gateway, "for_role", None)):
        return None
    for role in (ModelRole.CRITIC, ModelRole.HUNTER):
        try:
            candidate = gateway.for_role(role)
        except Exception:
            continue
        if candidate is None or candidate is primary_llm:
            continue
        cand_id = _llm_endpoint_identity(candidate)
        if primary_id is None or (cand_id is not None and cand_id != primary_id):
            return candidate
    return None

def _index_direct_pass_evidence(
    probe_report: Mapping[str, Any] | None,
    eligible: Sequence[Any],
) -> dict[str, Mapping[str, Any]]:
    records = extract_confirmed_authz_direct_pass(probe_report, findings=eligible)
    indexed: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        for fid in rec.get("matched_finding_ids") or ():
            fid_str = str(fid)
            if fid_str and fid_str not in indexed:
                indexed[fid_str] = rec
    return indexed

_SHARED_HTTP_STATUS_RE = re.compile(r"\bHTTP/(?:1\.[01]|2(?:\.0)?)\s+([1-5]\d{2})\b")

_SHARED_RESPONSE_STATUS_LINE_RE = re.compile(r"^HTTP/(?:1\.[01]|2(?:\.0)?)\s+([1-5]\d{2})\b")

_SHARED_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

_SHARED_JSON_STATUS_RE = re.compile(r'"status(?:_code)?"\s*:\s*([1-5]\d{2})\b')

_SHARED_LABEL_STATUS_RE = re.compile(r"\bHTTP\s+status\s*:\s*([1-5]\d{2})\b", re.IGNORECASE)

_SHARED_CURL_METHOD_RE = re.compile(
    r"(?:-X|--request)\s+['\"]?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]?",
    re.IGNORECASE,
)

_SHARED_CURL_HEADER_RE = re.compile(r"(?:-H|--header)\s+(?:'([^']*)'|\"([^\"]*)\")")

_SHARED_CURL_DATA_RE = re.compile(
    r"(?:--data-raw|--data-binary|--data|-d)\s+(?:'([^']*)'|\"([^\"]*)\")"
)

_SHARED_RAW_HTTP_REQ_RE = re.compile(
    r"(?m)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/1\.[01]\r?$"
)

class _ManagedToHttpxTransport(httpx.AsyncBaseTransport):
    """Bridge ShadowLens locked HTTP transports (managed stack or staging) into httpx."""

    def __init__(self, transport: Any) -> None:
        self._transport = transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode("ascii", errors="replace") or "/"
        body: Any = None
        if request.content:
            raw = request.content.decode("utf-8", errors="replace")
            ctype = request.headers.get("content-type", "").lower()
            if "json" in ctype:
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = raw
            else:
                body = raw
        call_fn = getattr(self._transport, "probe_http", None) or getattr(
            self._transport, "request", None
        )
        if not callable(call_fn):
            raise httpx.ConnectError("Transport exposes neither probe_http nor request", request=request)
        resp = await call_fn(
            method=request.method,
            path=path,
            headers=dict(request.headers),
            body=body,
            timeout=10.0,
        )
        status = int(resp.get("status_code") or 0)
        err = resp.get("error")
        if status <= 0 or (err and status == 0):
            raise httpx.ConnectError(str(err or "Managed stack probe failed"), request=request)
        raw_headers = resp.get("headers") or {}
        headers = {
            str(k): str(v)
            for k, v in raw_headers.items()
            if str(k).lower() not in {"content-length", "content-encoding", "transfer-encoding"}
        }
        payload = resp.get("body")
        if payload is None:
            payload = resp.get("body_preview") or ""
        return httpx.Response(
            status_code=status,
            headers=headers,
            content=str(payload).encode("utf-8"),
            request=request,
        )

def _try_url_port(parsed: urllib.parse.SplitResult) -> tuple[bool, int | None]:
    try:
        return True, parsed.port
    except ValueError:
        return False, None


def _safe_url_port(parsed: urllib.parse.SplitResult) -> int | None:
    ok, port = _try_url_port(parsed)
    return port if ok else None


class _BrowserFindingMapping(dict):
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
    data = cand.model_dump() if hasattr(cand, "model_dump") else dict(cand)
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
        from ...poc_template_synthesizer import (
            _extract_endpoint_from_evidence,
            _extract_params_and_body_hint,
            _match_route_matrix,
        )

        cand_obj = (
            cand
            if isinstance(cand, CandidateFinding)
            else CandidateFinding.model_validate(data)
        )
        params, prefer_json = _extract_params_and_body_hint(cand_obj)
        routes_list: list[dict[str, Any]] | None = None
        if isinstance(raw_route_matrix, Mapping) and isinstance(
            raw_route_matrix.get("routes"), list
        ):
            routes_list = raw_route_matrix["routes"]
        elif isinstance(raw_route_matrix, list):
            routes_list = raw_route_matrix
        elif recon_model is not None:
            routes_list = _orch_attr("_extract_recon_routes", _extract_recon_routes)(recon_model)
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
    gql = mp.get("graphql") if isinstance(mp.get("graphql"), Mapping) else {}
    ws = mp.get("websocket") if isinstance(mp.get("websocket"), Mapping) else {}
    grpc = mp.get("grpc") if isinstance(mp.get("grpc"), Mapping) else {}
    ai_mcp = mp.get("ai_mcp") if isinstance(mp.get("ai_mcp"), Mapping) else {}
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
        hx_transport = (
            _orch_attr("_ManagedToHttpxTransport", _ManagedToHttpxTransport)(transport)
            if isinstance(transport, (ManagedStackHttpTransport, ExternalStagingHttpTransport))
            else None
        )
        for ep in gql_paths[:2]:
            if hx_transport is None and mode == "external_staging":
                continue
            try:
                report["graphql"].append(
                    await probe_graphql_live(
                        base_url,
                        endpoint=ep,
                        transport=hx_transport,
                        timeout_s=10.0,
                    )
                )
            except Exception as exc:
                report["graphql"].append(
                    {"endpoint": ep, "error": redact_secrets(str(exc))[:200]}
                )

    ws_port_ok, ws_explicit_port = _try_url_port(parsed)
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
        for path in ws_paths[:2]:
            ws_url = f"{ws_scheme}://{parsed.hostname}:{port}{path}"
            try:
                report["websocket"].append(await probe_websocket_live(ws_url, timeout_s=8.0))
            except Exception as exc:
                report["websocket"].append(
                    {"ws_url": ws_url, "error": redact_secrets(str(exc))[:200]}
                )

    grpc_port = _safe_url_port(parsed)
    if has_grpc and host_reachable and parsed.hostname and grpc_port:
        try:
            report["grpc"] = await probe_grpc_reflection_live(
                parsed.hostname, grpc_port, timeout_s=8.0
            )
        except Exception as exc:
            report["grpc"] = {"error": redact_secrets(str(exc))[:200]}

    if has_mcp and mode == "managed_stack":
        servers = [s for s in (ai_mcp.get("mcp_servers") or ()) if isinstance(s, Mapping)]
        if len(servers) == 1:
            rel_entry = str(servers[0].get("file_path") or "").strip()
            if rel_entry.endswith(".py") and not rel_entry.startswith("/") and ".." not in rel_entry:
                try:
                    report["mcp_sandbox"] = await probe_mcp_sandbox_live(
                        project_root,
                        ["python3", rel_entry],
                        transport_mode="stdio",
                        image=os.getenv("SHADOWLENS_MCP_PROBE_IMAGE", "python:3.12-slim-bookworm"),
                        timeout_s=15.0,
                    )
                except Exception as exc:
                    report["mcp_sandbox"] = {"error": redact_secrets(str(exc))[:200]}

    return report

_MAX_MEDIUM_BLIND_REPRO_FINDINGS = 8

_NON_HTTP_STATIC_TYPES = frozenset(
    {
        "weak_hash",
        "weak_crypto",
        "hardcoded_secret",
        "insecure_random",
        "missing_hsts",
        "insecure_cookie",
        "cleartext_storage",
        "weak_cipher",
        "improper_certificate_validation",
    }
)

_NON_HTTP_STATIC_CWES = frozenset(
    {
        "CWE-259",
        "CWE-295",
        "CWE-327",
        "CWE-328",
        "CWE-330",
        "CWE-338",
        "CWE-614",
        "CWE-798",
        "CWE-1004",
    }
)

_HTTP_ROUTE_HINT_RE = re.compile(
    r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[A-Za-z0-9_./{}:-]*",
    re.IGNORECASE,
)

_CWE_PREFIX_RE = re.compile(r"^(CWE-\d+)", re.IGNORECASE)

_LOGIN_ENDPOINT_RE = re.compile(
    r"(?:/login|/signin|/sign-in|/auth/login|/auth/token)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)

_LOGIN_CRED_RE = re.compile(r"(?:password|passwd|token|cookie|session)", re.IGNORECASE)

def _is_http_reproducible_medium(cand: CandidateFinding) -> bool:
    vtype = str(getattr(cand, "vulnerability_type", "") or "").strip().lower().replace("-", "_")
    raw_cwe = str(getattr(cand, "cwe_id", "") or "").strip().upper()
    cwe_match = _CWE_PREFIX_RE.match(raw_cwe)
    cwe = cwe_match.group(1).upper() if cwe_match else raw_cwe
    if vtype in _NON_HTTP_STATIC_TYPES or cwe in _NON_HTTP_STATIC_CWES:
        text = "\n".join(str(getattr(cand, attr, "") or "") for attr in ("poc_script", "summary"))
        return bool(_HTTP_ROUTE_HINT_RE.search(text))
    return True

def _is_login_first_candidate(cand: Any) -> bool:
    parts: list[str] = []
    for attr in ("poc_script", "poc_code", "poc", "description", "summary", "reproduction_steps"):
        val = getattr(cand, attr, None)
        if not val:
            continue
        if isinstance(val, (list, tuple)):
            parts.extend(str(item) for item in val if item)
        else:
            parts.append(str(val))
    artifact = getattr(cand, "verification_artifact", None)
    if artifact:
        parts.append(json.dumps(artifact, ensure_ascii=False, default=str))
    haystack = "\n".join(parts)
    return bool(_LOGIN_ENDPOINT_RE.search(haystack) and _LOGIN_CRED_RE.search(haystack))

class _LoopBoundStackAdapter:
    """Expose async ExternalStagingHttpTransport.probe_http synchronously to a worker thread."""

    mode = "external_staging"
    is_external_staging = True

    def __init__(self, transport: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._transport = transport
        self._loop = loop

    def _probe_http_sync(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 8.0,
    ) -> Any:
        coro = self._transport.probe_http(
            method=method,
            path=path,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=timeout + 5.0)

_VERIFIER_BASE_ITERATIONS = 14

_VERIFIER_HIGH_MULTIHOP_ITERATIONS = 18

_VERIFIER_EXTENSION_ITERATIONS = 4

_C_CPP_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"})
_REDOS_HINT_RE = re.compile(
    r"(?:redos|catastrophic\s+backtrack|exponential\s+backtrack|evil\s+regex|cwe-1333)",
    re.IGNORECASE,
)
_GO_RACE_HINT_RE = re.compile(r"(?:data\s*race|race\s+condition|concurrent\s+map|cwe-362)", re.I)
_RUST_SAFETY_HINT_RE = re.compile(
    r"(?:panic|overflow|unsafe|out[- ]of[- ]bounds|use[- ]after[- ]free|unwrap|cwe-(?:119|120|125|190|416|787))",
    re.IGNORECASE,
)
_CCPP_MEM_HINT_RE = re.compile(
    r"(?:buffer\s+overflow|heap|stack|use[- ]after[- ]free|\buaf\b|double[- ]free|"
    r"out[- ]of[- ]bounds|\boob\b|null\s+deref|asan|ubsan|"
    r"cwe-(?:119|120|121|122|125|190|415|416|476|787))",
    re.IGNORECASE,
)
_REGEX_LITERAL_RE = re.compile(
    r"""(?:re\.compile|re\.match|re\.search|re\.fullmatch|new\s+RegExp)\(\s*r?(['"])(.+?)\1""",
    re.DOTALL,
)
_MAX_NATIVE_HARNESS_BYTES = 64 * 1024


def _finding_text_blob(finding: Any) -> str:
    parts: list[str] = []
    for attr in ("vulnerability_type", "cwe_id", "title", "summary"):
        val = finding.get(attr) if isinstance(finding, Mapping) else getattr(finding, attr, None)
        if val:
            parts.append(str(val))
    return " ".join(parts).lower()


def _finding_file_path(finding: Any) -> str:
    val = finding.get("file_path") if isinstance(finding, Mapping) else getattr(finding, "file_path", None)
    return str(val or "").replace("\\", "/").strip()


def _classify_blind_oast_vuln_kind(finding: Any) -> str | None:
    """Classify a finding into a supported OAST blind vulnerability kind, or None."""
    blob = _finding_text_blob(finding)
    if not blob:
        return None
    is_blind = any(tok in blob for tok in ("blind", "oob", "out-of-band", "out of band"))
    if "jndi" in blob or "log4j" in blob or "log4shell" in blob:
        return "blind_jndi"
    if "rmi" in blob and (is_blind or "jndi" in blob or "deserial" in blob):
        return "blind_rmi"
    if "ldap" in blob and (is_blind or "jndi" in blob or "cwe-90" in blob):
        return "blind_ldap"
    if "smtp" in blob and is_blind:
        return "blind_smtp"
    if ("xxe" in blob or "cwe-611" in blob) and (
        is_blind or "dtd" in blob or "external entity" in blob
    ):
        return "blind_xxe"
    if "ssrf" in blob or "cwe-918" in blob:
        return "blind_ssrf"
    if is_blind and ("rce" in blob or "command" in blob or "cmdi" in blob or "cwe-78" in blob):
        return "blind_rce"
    return None


def _classify_native_verifier_kind(finding: Any) -> str | None:
    """Classify a finding for ReDoS, Go -race, Rust panic/overflow, or C/C++ ASan/UBSan."""
    blob = _finding_text_blob(finding)
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if _REDOS_HINT_RE.search(blob):
        return "redos"
    if suffix == ".go" and _GO_RACE_HINT_RE.search(blob):
        return "go_race"
    if suffix == ".rs" and _RUST_SAFETY_HINT_RE.search(blob):
        return "rust_safety"
    if suffix in _C_CPP_SUFFIXES and _CCPP_MEM_HINT_RE.search(blob):
        return "c_cpp_asan"
    return None


def _extract_redos_pattern(finding: Any) -> str | None:
    for container_name in ("verification_artifact", "finding_metadata"):
        container = (
            finding.get(container_name)
            if isinstance(finding, Mapping)
            else getattr(finding, container_name, None)
        )
        if isinstance(container, Mapping):
            raw = container.get("redos_pattern") or container.get("regex_pattern")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
    sources: list[str] = []
    for attr in ("code_context", "poc_script", "summary"):
        val = finding.get(attr) if isinstance(finding, Mapping) else getattr(finding, attr, None)
        if isinstance(val, str) and val.strip():
            sources.append(val)
    chain = (
        finding.get("evidence_chain")
        if isinstance(finding, Mapping)
        else getattr(finding, "evidence_chain", None)
    )
    for step in chain or ():
        if isinstance(step, Mapping) and step.get("code_snippet"):
            sources.append(str(step["code_snippet"]))
        elif getattr(step, "code_snippet", None):
            sources.append(str(step.code_snippet))
    for text in sources:
        match = _REGEX_LITERAL_RE.search(text)
        if match is not None and match.group(2).strip():
            return match.group(2).strip()
    return None


def _extract_native_source_harness(finding: Any, project_root: Path | None) -> str | None:
    art = (
        finding.get("verification_artifact")
        if isinstance(finding, Mapping)
        else getattr(finding, "verification_artifact", None)
    )
    if isinstance(art, Mapping):
        harness = art.get("native_harness") or art.get("go_test_source")
        if isinstance(harness, str) and harness.strip():
            return harness
    poc_script = (
        finding.get("poc_script")
        if isinstance(finding, Mapping)
        else getattr(finding, "poc_script", None)
    )
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if isinstance(poc_script, str) and poc_script.strip():
        if suffix in _C_CPP_SUFFIXES and ("#include" in poc_script or "int main" in poc_script):
            return poc_script
        if suffix == ".rs" and "fn main" in poc_script:
            return poc_script
        if suffix == ".go" and "package " in poc_script and "func Test" in poc_script:
            return poc_script
    if project_root is not None:
        rel = _finding_file_path(finding)
        if rel and not rel.startswith("/") and ".." not in PurePosixPath(rel).parts:
            root_res = Path(project_root).resolve()
            candidate = (root_res / rel).resolve()
            if candidate.is_relative_to(root_res) and candidate.is_file():
                try:
                    if candidate.stat().st_size <= _MAX_NATIVE_HARNESS_BYTES:
                        return candidate.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return None
    return None


async def run_oast_live_verification_for_finding(
    finding: CandidateFinding,
    *,
    trigger_fn: Any = None,
    session: Any = None,
    timeout_s: float = 5.0,
    docker_client_factory: Any = None,
    project_root: Path | None = None,
) -> dict[str, Any] | None:
    """Verify a blind finding via OAST canary callbacks and promote verified hits to Tier A."""
    vuln_kind = _classify_blind_oast_vuln_kind(finding)
    if vuln_kind is None or not callable(trigger_fn):
        return None
    try:
        from ...oast_canary_server import verify_blind_finding_with_oast
    except ImportError:
        return None
    try:
        proof = await asyncio.to_thread(
            verify_blind_finding_with_oast,
            vuln_kind,
            trigger_fn,
            session=session,
            timeout_s=timeout_s,
            docker_client_factory=docker_client_factory,
        )
    except Exception as exc:
        logger.debug(
            "OAST live verification failed for %s: %s",
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None
    raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else dict(proof)
    safe_proof = _sanitize_ux_value(dict(raw_proof), project_root)
    artifact = (
        dict(finding.verification_artifact)
        if isinstance(finding.verification_artifact, dict)
        else {}
    )
    artifact["oast_proof"] = safe_proof
    if bool(safe_proof.get("verified")):
        artifact["verification_mode"] = "oast_proof"
        artifact["is_verified"] = True
        finding.verification_tier = "tier_a_live_verified"
        finding.verification_status = "live_confirmed"
    finding.verification_artifact = artifact
    return safe_proof


async def run_native_live_verification_for_finding(
    finding: CandidateFinding,
    *,
    project_root: Path | None = None,
    use_docker: bool = True,
    timeout_s: float = 20.0,
    docker_client_factory: Any = None,
) -> tuple[str, dict[str, Any]] | None:
    """Run C/C++ ASan, Rust panic, Go -race, or ReDoS live verifier when harness/pattern exists."""
    kind = _classify_native_verifier_kind(finding)
    if kind is None:
        return None
    try:
        from ...native_live_verifier import (
            verify_c_cpp_memory_safety,
            verify_go_data_race,
            verify_redos_backtracking,
            verify_rust_safety,
        )
    except ImportError:
        return None

    proof_key = "native_crash_proof"
    try:
        if kind == "redos":
            pattern = _extract_redos_pattern(finding)
            if not pattern:
                return None
            proof_key = "redos_proof"
            proof = await asyncio.to_thread(
                verify_redos_backtracking,
                pattern,
                total_timeout_s=min(float(timeout_s), 12.0),
                use_docker=use_docker,
                docker_client_factory=docker_client_factory,
            )
        else:
            if not use_docker:
                return None
            source = _extract_native_source_harness(finding, project_root)
            if not source:
                return None
            if kind == "c_cpp_asan":
                suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
                lang = "cpp" if suffix in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
                proof = await asyncio.to_thread(
                    verify_c_cpp_memory_safety,
                    source,
                    language=lang,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            elif kind == "rust_safety":
                proof = await asyncio.to_thread(
                    verify_rust_safety,
                    source,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            elif kind == "go_race":
                proof = await asyncio.to_thread(
                    verify_go_data_race,
                    source,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            else:
                return None
    except Exception as exc:
        logger.debug(
            "Native live verification (%s) failed for %s: %s",
            kind,
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else dict(proof)
    safe_proof = _sanitize_ux_value(dict(raw_proof), project_root)
    artifact = (
        dict(finding.verification_artifact)
        if isinstance(finding.verification_artifact, dict)
        else {}
    )
    artifact[proof_key] = safe_proof
    if bool(safe_proof.get("verified")):
        artifact["verification_mode"] = proof_key
        artifact["is_verified"] = True
        finding.verification_tier = "tier_a_live_verified"
        finding.verification_status = "live_confirmed"
    finding.verification_artifact = artifact
    return proof_key, safe_proof


def _infer_fuzz_sink_kind(finding: Any) -> str:
    blob = _finding_text_blob(finding)
    if "sql" in blob or "cwe-89" in blob:
        return "sqli"
    if "command" in blob or "cmdi" in blob or "cwe-78" in blob:
        return "cmdi"
    if "path" in blob or "traversal" in blob or "cwe-22" in blob:
        return "path"
    if "xss" in blob or "cwe-79" in blob:
        return "xss"
    if "regex" in blob or "redos" in blob or "cwe-1333" in blob:
        return "regex"
    if "json" in blob:
        return "json"
    return "generic"


def _extract_python_fuzz_source(
    finding: Any,
    project_root: Path | None,
) -> tuple[str | None, str | None]:
    art = (
        finding.get("verification_artifact")
        if isinstance(finding, Mapping)
        else getattr(finding, "verification_artifact", None)
    )
    func_name: str | None = None
    if isinstance(art, Mapping):
        raw_fn = art.get("fuzz_target_func")
        if isinstance(raw_fn, str) and raw_fn.strip():
            func_name = raw_fn.strip()
        raw_src = art.get("fuzz_python_source")
        if isinstance(raw_src, str) and raw_src.strip():
            return raw_src, func_name
    poc_script = (
        finding.get("poc_script")
        if isinstance(finding, Mapping)
        else getattr(finding, "poc_script", None)
    )
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if isinstance(poc_script, str) and poc_script.strip() and suffix == ".py" and "def " in poc_script:
        return poc_script, func_name
    if project_root is not None and suffix == ".py":
        rel = _finding_file_path(finding)
        if rel and not rel.startswith("/") and ".." not in PurePosixPath(rel).parts:
            root_res = Path(project_root).resolve()
            candidate = (root_res / rel).resolve()
            if candidate.is_relative_to(root_res) and candidate.is_file():
                try:
                    if candidate.stat().st_size <= _MAX_NATIVE_HARNESS_BYTES:
                        return candidate.read_text(encoding="utf-8", errors="replace"), func_name
                except OSError:
                    return None, func_name
    return None, func_name


async def run_coverage_fuzz_verification_for_finding(
    finding: CandidateFinding,
    *,
    project_root: Path | None = None,
    use_docker: bool = True,
    sink_kind: str | None = None,
    target_func: str | None = None,
    seed_corpus: Sequence[str | bytes] | None = None,
    max_time_s: int | float = 6,
    max_runs: int = 50_000,
    max_iters: int = 300,
    timeout_s: float = 20.0,
    docker_client_factory: Any = None,
) -> dict[str, Any] | None:
    """Run libFuzzer (C/C++) or isolated Python grammar fuzzer and promote verified hits."""
    try:
        from ...coverage_fuzzer import (
            run_libfuzzer_c_cpp,
            run_python_grammar_fuzzer,
            synthesize_c_libfuzzer_harness,
        )
    except ImportError:
        return None

    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    art = (
        finding.verification_artifact
        if isinstance(finding.verification_artifact, Mapping)
        else {}
    )
    try:
        if suffix in _C_CPP_SUFFIXES or isinstance(art.get("libfuzzer_harness"), str):
            if not use_docker and docker_client_factory is None:
                return None
            raw_harness = art.get("libfuzzer_harness")
            source = (
                raw_harness
                if isinstance(raw_harness, str) and raw_harness.strip()
                else _extract_native_source_harness(finding, project_root)
            )
            if not source:
                return None
            if "LLVMFuzzerTestOneInput" not in source:
                try:
                    source = synthesize_c_libfuzzer_harness(source, target_func=target_func)
                except ValueError:
                    return None
            lang = "cpp" if suffix in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
            proof = await asyncio.to_thread(
                run_libfuzzer_c_cpp,
                source,
                language=lang,
                seed_corpus=seed_corpus,
                max_time_s=max_time_s,
                max_runs=max_runs,
                timeout_s=timeout_s,
                docker_client_factory=docker_client_factory,
            )
        elif suffix == ".py" or isinstance(art.get("fuzz_python_source"), str):
            if not use_docker and docker_client_factory is None:
                return None
            py_source, inferred_func = _extract_python_fuzz_source(finding, project_root)
            if not py_source:
                return None
            resolved_sink = sink_kind or str(art.get("fuzz_sink_kind") or "") or _infer_fuzz_sink_kind(finding)
            proof = await asyncio.to_thread(
                run_python_grammar_fuzzer,
                py_source,
                func_name=target_func or inferred_func,
                sink_kind=resolved_sink,
                max_iters=max_iters,
                timeout_s=min(float(timeout_s), 15.0),
                docker_client_factory=docker_client_factory,
            )
        else:
            return None
    except Exception as exc:
        logger.debug(
            "Coverage fuzz verification failed for %s: %s",
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else dict(proof)
    safe_proof = _sanitize_ux_value(dict(raw_proof), project_root)
    artifact = (
        dict(finding.verification_artifact)
        if isinstance(finding.verification_artifact, dict)
        else {}
    )
    artifact["fuzz_proof"] = safe_proof
    if bool(safe_proof.get("verified")):
        artifact["verification_mode"] = "fuzz_proof"
        artifact["is_verified"] = True
        finding.verification_tier = "tier_a_live_verified"
        finding.verification_status = "live_confirmed"
    finding.verification_artifact = artifact
    return safe_proof


_TOPOLOGY_SCENARIO_ALIASES: dict[str, str] = {
    "concurrent_toctou_race": "concurrent_toctou_race",
    "toctou": "concurrent_toctou_race",
    "race": "concurrent_toctou_race",
    "cross_service_ssrf": "cross_service_ssrf",
    "ssrf": "cross_service_ssrf",
    "second_order_db_worker": "second_order_db_worker",
    "second_order": "second_order_db_worker",
}


async def run_topology_verification_for_finding(
    finding: CandidateFinding,
    *,
    topology: Any = None,
    nodes: Sequence[Any] | None = None,
    scenario: str | None = None,
    scenario_kwargs: Mapping[str, Any] | None = None,
    project_root: Path | None = None,
    docker_client_factory: Any = None,
) -> dict[str, Any] | None:
    """Run an isolated microservice topology proof scenario and promote verified hits."""
    try:
        from ...sandbox.microservice_topology import (
            ManagedMicroserviceTopology,
            verify_concurrent_toctou_race,
            verify_cross_service_ssrf,
            verify_second_order_db_worker_chain,
        )
    except ImportError:
        return None

    art = (
        finding.verification_artifact
        if isinstance(finding.verification_artifact, Mapping)
        else {}
    )
    spec = art.get("topology_spec") if isinstance(art.get("topology_spec"), Mapping) else {}
    raw_scenario = str(scenario or spec.get("scenario") or "").strip().lower()
    norm_scenario = _TOPOLOGY_SCENARIO_ALIASES.get(raw_scenario)
    if norm_scenario is None:
        return None
    raw_kwargs = (
        dict(scenario_kwargs)
        if scenario_kwargs is not None
        else dict(spec.get("kwargs") or {})
        if isinstance(spec.get("kwargs"), Mapping)
        else {}
    )
    active_nodes = nodes if nodes is not None else spec.get("nodes")
    if topology is None and not active_nodes:
        return None

    verifier_map = {
        "concurrent_toctou_race": verify_concurrent_toctou_race,
        "cross_service_ssrf": verify_cross_service_ssrf,
        "second_order_db_worker": verify_second_order_db_worker_chain,
    }
    verifier_fn = verifier_map[norm_scenario]

    def _run_sync() -> Any:
        if topology is not None:
            return verifier_fn(topology, **raw_kwargs)
        with ManagedMicroserviceTopology(
            list(active_nodes or ()),
            docker_client_factory=docker_client_factory,
        ) as managed_topo:
            return verifier_fn(managed_topo, **raw_kwargs)

    try:
        proof = await asyncio.to_thread(_run_sync)
    except Exception as exc:
        logger.debug(
            "Topology verification (%s) failed for %s: %s",
            norm_scenario,
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else dict(proof)
    safe_proof = _sanitize_ux_value(dict(raw_proof), project_root)
    artifact = (
        dict(finding.verification_artifact)
        if isinstance(finding.verification_artifact, dict)
        else {}
    )
    artifact["topology_proof"] = safe_proof
    if bool(safe_proof.get("verified")):
        artifact["verification_mode"] = "topology_proof"
        artifact["is_verified"] = True
        finding.verification_tier = "tier_a_live_verified"
        finding.verification_status = "live_confirmed"
    finding.verification_artifact = artifact
    return safe_proof


def _build_oast_http_trigger(
    cand: CandidateFinding,
    transport: Any,
    *,
    loop: asyncio.AbstractEventLoop | None = None,
) -> Any | None:
    """Build an HTTP OAST trigger callable only when a finding cites an explicit callback route."""
    text = "\n".join(
        str(getattr(cand, attr, "") or "") for attr in ("poc_script", "summary")
    )
    route_match = _HTTP_ROUTE_HINT_RE.search(text)
    if route_match is None or not callable(getattr(transport, "probe_http", None)):
        return None
    parts = route_match.group(0).split(None, 1)
    if len(parts) != 2:
        return None
    method, path = parts[0].upper(), parts[1]
    if not any(marker in path.lower() for marker in ("oast", "url=", "callback=", "webhook=", "target=")):
        return None

    def _trigger(urls: dict[str, Any]) -> None:
        callback_url = str(urls.get("http") or urls.get("dns") or "")
        if not callback_url:
            return
        if "{{OAST_URL}}" in path:
            target = path.replace("{{OAST_URL}}", urllib.parse.quote(callback_url, safe=""))
        elif "{oast_url}" in path:
            target = path.replace("{oast_url}", urllib.parse.quote(callback_url, safe=""))
        else:
            sep = "&" if "?" in path else "?"
            target = f"{path}{sep}url={urllib.parse.quote(callback_url, safe='')}"
        coro = transport.probe_http(method=method, path=target, timeout=5.0)
        if inspect.isawaitable(coro):
            if loop is not None:
                asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=8.0)
            else:
                asyncio.run(coro)

    return _trigger


class LiveVerifyStageMixin:
    """Sandbox and live-app session lifecycle, blind reproduction, protocol probes, and dual-proof."""

    async def _ensure_shared_live_app(self, sandbox: Any) -> SharedVerifierAppSession | None:
        if sandbox is None or self._shared_live_app_attempted:
            return self._shared_live_app
        if self.config.verification_level != "sandbox":
            return None
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_domain in {"quality", "performance"}:
            return None
        if not callable(getattr(sandbox, "exec", None)):
            return None
        async with self._shared_live_app_lock:
            if self._shared_live_app_attempted:
                return self._shared_live_app
            self._shared_live_app_attempted = True
            try:
                spec = await asyncio.to_thread(
                    _orch_attr("detect_runnable_http_app", detect_runnable_http_app), self.root
                )
            except Exception as exc:
                self.repo_stats["shared_live_app"] = {
                    "status": "unavailable",
                    "error": redact_secrets(str(exc))[:200],
                }
                await self._warn(
                    redact_secrets(f"Shared verifier app detection failed: {exc}")[:200]
                )
                return None
            if spec is None:
                self.repo_stats["shared_live_app"] = {"status": "not_detected"}
                return None
            proxy = _orch_attr("_LoopBoundSandboxProxy", _LoopBoundSandboxProxy)(sandbox, asyncio.get_running_loop())
            session = _orch_attr("SharedVerifierAppSession", SharedVerifierAppSession)(proxy, spec)
            ready = False
            try:
                ready = bool(await asyncio.to_thread(session.start))
            except Exception as exc:
                session.error = redact_secrets(str(exc))[:240]
                ready = False
            if not ready:
                try:
                    await asyncio.to_thread(session.stop)
                except Exception:
                    pass
                err = redact_secrets(str(session.error or "startup failed"))[:240]
                self.repo_stats["shared_live_app"] = {
                    "status": "unavailable",
                    "framework": spec.framework,
                    "entrypoint": spec.entrypoint,
                    "error": err,
                }
                await self._warn(
                    f"Shared verifier app ({spec.framework}) unavailable; continuing without shared target. {err}"
                )
                return None
            self._shared_live_app = session
            if self._resources is not None:
                self._resources.push_async_callback(self._stop_shared_live_app)
            self.repo_stats["shared_live_app"] = {
                "status": "ready",
                "base_url": session.base_url,
                "framework": session.framework,
                "entrypoint": spec.entrypoint,
                "routes_hint": list(session.routes_hint[:20]),
            }
            return session

    async def _stop_shared_live_app(self) -> None:
        session = self._shared_live_app
        if session is None:
            return
        self._shared_live_app = None
        try:
            await asyncio.to_thread(session.stop)
        except Exception as exc:
            await self._warn(redact_secrets(f"Failed to stop shared verifier app: {exc}")[:200])

    async def _ensure_verification_sandbox(self):
        if self.sandbox is not None:
            await self._ensure_shared_live_app(self.sandbox)
            return self.sandbox
        if not self.config.use_sandbox or self.config.verification_level != "sandbox":
            return None
        async with self._sandbox_lock:
            if self.sandbox is not None:
                sandbox = self.sandbox
            else:
                sandbox = self._owned_sandbox
                if sandbox is None:
                    languages = list(self._sandbox_languages)
                    if not languages and isinstance(self.repo_stats.get("languages"), dict):
                        langs_map = self.repo_stats["languages"]
                        languages = sorted(langs_map, key=lambda lang: (-langs_map[lang], lang))
                    try:
                        selection = await asyncio.to_thread(
                            _orch_attr("SandboxImageRouter", SandboxImageRouter)().route, languages, self.config.engine_mode
                        )
                        sandbox = _orch_attr("PersistentSandbox", PersistentSandbox)(
                            SandboxSpec(
                                task_id=self.config.task_id,
                                profile=selection.profile,
                                image=selection.image,
                                labels={"deepaudit.run_id": self.config.run_id}
                                if self.config.run_id
                                else {},
                                exclude_patterns=self.config.exclude_patterns,
                            )
                        )
                        if self._resources is not None:
                            self._resources.push_async_callback(sandbox.close)
                        self._owned_sandbox = sandbox
                    except (DockerException, OSError, RuntimeError) as exc:
                        await self._warn(
                            f"Verification sandbox unavailable; continuing with static verification. {exc}"
                        )
                        return None
                try:
                    await sandbox.start(self.root)
                except (DockerException, OSError, RuntimeError) as exc:
                    try:
                        await sandbox.close()
                    except Exception:
                        pass
                    await self._warn(
                        f"Verification sandbox failed to start; continuing with static verification. {exc}"
                    )
                    return None
                self.sandbox = sandbox
                self._owns_sandbox = True
                self._sync_intelligence_sandbox(sandbox)
        await self._ensure_shared_live_app(sandbox)
        return sandbox

    async def _release_owned_sandbox(self) -> None:
        async with self._sandbox_lock:
            if not self._owns_sandbox or self.sandbox is None:
                await self._stop_shared_live_app()
                return
            sandbox = self.sandbox
            self.sandbox = None
            self.custom_rules = None
            self._sync_intelligence_sandbox(None)
            try:
                await self._stop_shared_live_app()
            finally:
                try:
                    await sandbox.close()
                except Exception as exc:
                    await self._warn(f"Failed to close owned sandbox: {exc}")

    @staticmethod
    def _extract_shared_live_http_candidates(
        poc_script: str,
        poc_output: str,
        verification_artifact: Mapping[str, Any] | None,
        *,
        port: int,
        base_url: str,
    ) -> list[tuple[str, str, dict[str, str], str | None]]:
        url_re = re.compile(rf"https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*{{}}]*")
        provenance_cmd_re = re.compile(
            rf"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*{{}}]*)",
            re.IGNORECASE,
        )
        candidates: list[tuple[str, str, dict[str, str], str | None]] = []
        seen: set[tuple[str, str, tuple[tuple[str, str], ...], str | None]] = set()

        def _is_non_root(raw_url: str) -> bool:
            parsed = urllib.parse.urlsplit(raw_url)
            return bool(parsed.query) or (parsed.path not in {"", "/"})

        def _add(
            method: str,
            raw_url: str,
            headers: dict[str, str] | None = None,
            body: str | None = None,
        ) -> None:
            norm_method = method.upper()
            norm_url = raw_url.rstrip(".,;:'\")}]>")
            norm_headers = dict(headers or {})
            if not norm_url or norm_method not in _SHARED_ALLOWED_METHODS:
                return
            key = (norm_method, norm_url, tuple(sorted(norm_headers.items())), body)
            if key in seen:
                return
            seen.add(key)
            candidates.append((norm_method, norm_url, norm_headers, body))

        def _parse_curl_line(line: str) -> tuple[str, dict[str, str], str | None]:
            method = "GET"
            method_match = _SHARED_CURL_METHOD_RE.search(line)
            if method_match is not None:
                method = method_match.group(1).upper()
            headers: dict[str, str] = {}
            for h_match in _SHARED_CURL_HEADER_RE.finditer(line):
                raw_hdr = h_match.group(1) or h_match.group(2) or ""
                if ":" in raw_hdr:
                    hk, hv = raw_hdr.split(":", 1)
                    if hk.strip():
                        headers[hk.strip()] = hv.strip()
            body: str | None = None
            data_match = _SHARED_CURL_DATA_RE.search(line)
            if data_match is not None:
                body = data_match.group(1) if data_match.group(1) is not None else data_match.group(2)
            return method, headers, body

        # Priority 1: executable (non-comment) lines of poc_script, joining shell continuations.
        merged_lines: list[str] = []
        pending = ""
        for raw_line in poc_script.replace("\r\n", "\n").splitlines():
            stripped_right = raw_line.rstrip()
            if pending:
                segment = stripped_right.lstrip()
            else:
                segment = stripped_right
            if not pending and segment.lstrip().startswith(("#", "//")):
                continue
            if segment.endswith("\\"):
                pending = f"{pending} {segment[:-1]}".strip()
                continue
            full_line = f"{pending} {segment}".strip() if pending else segment
            pending = ""
            if full_line:
                merged_lines.append(full_line)
        if pending:
            merged_lines.append(pending)

        exec_hits: list[tuple[str, str, dict[str, str], str | None]] = []
        for line in merged_lines:
            if line.lstrip().startswith(("#", "//")):
                continue
            for u_match in url_re.finditer(line):
                m, hdrs, b = _parse_curl_line(line)
                exec_hits.append((m, u_match.group(0), hdrs, b))
        exec_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
        for item in exec_hits:
            _add(*item)

        # Priority 2: recorded sandbox_http calls in verification_artifact.sandbox_provenance.commands_run.
        if isinstance(verification_artifact, Mapping):
            prov = verification_artifact.get("sandbox_provenance")
            commands = prov.get("commands_run") if isinstance(prov, Mapping) else None
            if isinstance(commands, Sequence) and not isinstance(commands, (str, bytes)):
                prov_hits: list[tuple[str, str]] = []
                for entry in commands:
                    if not isinstance(entry, str):
                        continue
                    pm = provenance_cmd_re.match(entry.strip())
                    if pm is not None:
                        prov_hits.append((pm.group(1).upper(), pm.group(2)))
                prov_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
                for m, u in prov_hits:
                    _add(m, u)

        # Priority 3: raw HTTP request blocks in poc_script (including commented templates) or poc_output.
        stripped_comment_script = "\n".join(
            re.sub(r"^\s*(?:#|//)\s?", "", ln) for ln in poc_script.replace("\r\n", "\n").splitlines()
        )
        for source in (poc_script, stripped_comment_script, poc_output):
            for req_match in _SHARED_RAW_HTTP_REQ_RE.finditer(source):
                method = req_match.group(1).upper()
                target = req_match.group(2)
                full_url = (
                    target
                    if target.startswith("http")
                    else f"{base_url}{target if target.startswith('/') else '/' + target}"
                )
                _add(method, full_url)

        # Priority 4: fallback URL scan across full poc_script and poc_output, preferring non-root paths.
        fallback_hits: list[tuple[str, str, dict[str, str], str | None]] = []
        for source, parse_curl in ((poc_script, True), (poc_output, False)):
            for raw_ln in source.replace("\r\n", "\n").splitlines():
                for u_match in url_re.finditer(raw_ln):
                    if parse_curl:
                        m, hdrs, b = _parse_curl_line(raw_ln)
                    else:
                        m, hdrs, b = "GET", {}, None
                    fallback_hits.append((m, u_match.group(0), hdrs, b))
        fallback_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
        for item in fallback_hits:
            _add(*item)

        return candidates

    async def _promote_shared_live_http_finding(
        self,
        finding_id: str,
        shared_app: SharedVerifierAppSession,
    ) -> dict | None:
        if not shared_app.ready:
            return None
        sandbox = getattr(shared_app, "sandbox", None) or getattr(shared_app, "_sandbox", None)
        if isinstance(sandbox, _LoopBoundSandboxProxy):
            sandbox = sandbox._sandbox
        exec_fn = getattr(sandbox, "exec", None)
        if not callable(exec_fn):
            return None
        cand = await self.board.get_finding(finding_id)
        if cand is None:
            return None
        if cand.verification_tier != "tier_a_poc" or cand.verification_status != "confirmed":
            return None
        poc_output = (cand.poc_output or "").strip()
        if not poc_output:
            return None
        poc_script = (cand.poc_script or "").strip()
        combined = f"{poc_script}\n{poc_output}"
        port = int(shared_app.spec.port)
        parsed_base = urllib.parse.urlsplit(shared_app.base_url)
        allowed_bases = (
            shared_app.base_url,
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        )
        if not any(
            prefix in combined for prefix in (*allowed_bases, f"127.0.0.1:{port}", f"localhost:{port}")
        ):
            return None
        status_match = (
            _SHARED_HTTP_STATUS_RE.search(poc_output)
            or _SHARED_LABEL_STATUS_RE.search(poc_output)
            or _SHARED_JSON_STATUS_RE.search(poc_output)
        )
        if status_match is None:
            logger.debug("Shared live promotion skipped for %s: no HTTP status in poc_output", finding_id)
            return None
        expected_status = int(status_match.group(1))
        candidates = self._extract_shared_live_http_candidates(
            poc_script,
            poc_output,
            cand.verification_artifact if isinstance(cand.verification_artifact, Mapping) else None,
            port=port,
            base_url=shared_app.base_url,
        )
        if not candidates:
            logger.debug("Shared live promotion skipped for %s: no loopback URL candidates found", finding_id)
            return None

        probed_count = 0
        replay_mode = "curl_replay"
        first_valid_candidate: tuple[str, str, dict[str, str], str | None] | None = None
        matched_proof: tuple[str, str, dict[str, str], str | None, int, str] | None = None
        for method, url, headers, body in candidates:
            if probed_count >= 3:
                break
            if not url or method not in _SHARED_ALLOWED_METHODS:
                continue
            parsed_url = urllib.parse.urlsplit(url)
            if (
                parsed_url.scheme != parsed_base.scheme
                or (parsed_url.hostname or "").lower() not in {"127.0.0.1", "localhost"}
                or _safe_url_port(parsed_url) != port
                or parsed_url.username is not None
                or parsed_url.password is not None
            ):
                continue
            request_target = (parsed_url.path or "/") + (
                f"?{parsed_url.query}" if parsed_url.query else ""
            )
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in request_target):
                continue
            probe_url = f"http://127.0.0.1:{port}{request_target}"
            if first_valid_candidate is None:
                first_valid_candidate = (method, probe_url, headers, body)

            probe_parts = [
                "curl",
                "-sS",
                "-i",
                "--max-time",
                "5",
                "--noproxy",
                "*",
                "--proto",
                "=http",
                "--max-redirs",
                "0",
                "-X",
                method,
            ]
            for hk, hv in headers.items():
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in f"{hk}{hv}"):
                    continue
                probe_parts.extend(["-H", f"{hk}: {hv}"])
            if body is not None:
                probe_parts.extend(["--data-raw", body])
            probe_parts.append(probe_url)
            probe_cmd = " ".join(shlex.quote(part) for part in probe_parts)
            probed_count += 1
            try:
                raw_probe = exec_fn(probe_cmd, timeout=8.0)
                if inspect.isawaitable(raw_probe):
                    raw_probe = await raw_probe
            except Exception as exc:
                logger.debug(
                    "Shared live probe error for %s: %s",
                    finding_id,
                    redact_secrets(str(exc))[:160],
                )
                continue
            if isinstance(raw_probe, Mapping):
                probe_exit = int(raw_probe.get("exit_code", -1))
                probe_stdout = str(raw_probe.get("stdout") or "")
            elif isinstance(raw_probe, tuple) and len(raw_probe) == 3:
                probe_exit = int(raw_probe[0])
                probe_stdout = str(raw_probe[1] or "")
            else:
                probe_exit = int(getattr(raw_probe, "exit_code", -1))
                probe_stdout = str(getattr(raw_probe, "stdout", "") or "")
            if probe_exit != 0 or not probe_stdout.strip():
                logger.debug(
                    "Shared live probe failed for %s (exit=%s, empty=%s)",
                    finding_id,
                    probe_exit,
                    not probe_stdout.strip(),
                )
                continue
            observed_match = _SHARED_RESPONSE_STATUS_LINE_RE.match(probe_stdout.lstrip())
            if observed_match is None:
                continue
            observed_status = int(observed_match.group(1))
            if observed_status != expected_status:
                logger.debug(
                    "Shared live probe status mismatch for %s: expected=%s observed=%s",
                    finding_id,
                    expected_status,
                    observed_status,
                )
                continue
            matched_proof = (method, probe_url, headers, body, observed_status, probe_stdout)
            break

        if (
            matched_proof is None
            and first_valid_candidate is not None
            and "VULN_CONFIRMED" in poc_script
            and "VULN_CONFIRMED" in poc_output
        ):
            import base64
            import secrets as _secrets

            first_line = poc_script.splitlines()[0].strip().lower() if poc_script else ""
            is_shell = (
                (first_line.startswith("#!") and "sh" in first_line and "python" not in first_line)
                or (
                    not first_line.startswith("#!")
                    and "curl " in poc_script
                    and "import " not in poc_script
                )
            )
            ext = ".sh" if is_shell else ".py"
            tmp_script = f"/tmp/sl_live_replay_{_secrets.token_hex(6)}{ext}"
            b64_payload = base64.b64encode((poc_script + "\n").encode("utf-8")).decode("ascii")
            runner_bin = "sh" if is_shell else "/opt/audit-venv/bin/python3"
            q_tmp = shlex.quote(tmp_script)
            q_b64 = shlex.quote(b64_payload)
            replay_cmd = (
                f"trap 'rm -f {q_tmp}' EXIT; "
                f"printf %s {q_b64} | base64 -d > {q_tmp} && "
                f"{runner_bin} {q_tmp}"
            )
            try:
                raw_replay = exec_fn(replay_cmd, timeout=12.0)
                if inspect.isawaitable(raw_replay):
                    raw_replay = await raw_replay
            except Exception as exc:
                logger.debug(
                    "Shared live script replay error for %s: %s",
                    finding_id,
                    redact_secrets(str(exc))[:160],
                )
                raw_replay = None
            if raw_replay is not None:
                if isinstance(raw_replay, Mapping):
                    replay_exit = int(raw_replay.get("exit_code", -1))
                    replay_stdout = str(raw_replay.get("stdout") or "")
                elif isinstance(raw_replay, tuple) and len(raw_replay) == 3:
                    replay_exit = int(raw_replay[0])
                    replay_stdout = str(raw_replay[1] or "")
                else:
                    replay_exit = int(getattr(raw_replay, "exit_code", -1))
                    replay_stdout = str(getattr(raw_replay, "stdout", "") or "")
                replay_status_match = (
                    _SHARED_HTTP_STATUS_RE.search(replay_stdout)
                    or _SHARED_LABEL_STATUS_RE.search(replay_stdout)
                    or _SHARED_JSON_STATUS_RE.search(replay_stdout)
                )
                if (
                    replay_exit == 0
                    and "VULN_CONFIRMED" in replay_stdout
                    and replay_status_match is not None
                    and int(replay_status_match.group(1)) == expected_status
                ):
                    m, pu, hdrs, bd = first_valid_candidate
                    matched_proof = (m, pu, hdrs, bd, expected_status, replay_stdout)
                    replay_mode = "script_live_replay"

        if matched_proof is None:
            logger.debug(
                "Shared live promotion did not match expected status %s for %s after %d probe(s)",
                expected_status,
                finding_id,
                probed_count,
            )
            return None

        method, probe_url, headers, body, observed_status, probe_stdout = matched_proof
        response_excerpt = redact_secrets(probe_stdout)[:1200]
        evidence = build_burp_and_curl_evidence(
            method,
            probe_url,
            headers=headers or None,
            body=body,
            status_code=observed_status,
            response_excerpt=response_excerpt,
        )
        artifact = dict(cand.verification_artifact) if isinstance(cand.verification_artifact, dict) else {}
        artifact.update(evidence)
        artifact["shared_target_url"] = shared_app.base_url
        artifact["shared_live_verified"] = True
        proof_payload: dict[str, Any] = {
            "method": method,
            "url": redact_secrets(probe_url),
            "status_code": observed_status,
            "response_excerpt": response_excerpt,
            "session_id": getattr(shared_app, "session_id", None),
            "port": port,
        }
        if replay_mode != "curl_replay":
            proof_payload["replay_mode"] = replay_mode
        artifact["shared_live_proof"] = proof_payload
        cand.verification_artifact = artifact
        cand.verification_tier = "tier_a_live_verified"
        cand.verification_status = "live_confirmed"
        async with self.board._lock:
            if finding_id in self.board._state.findings:
                cand.fingerprint = self.board._state.findings[finding_id].fingerprint
                self.board._state.findings[finding_id] = cand
        return cand.model_dump()

    async def _run_blind_live_reproduction(self) -> None:
        """Phase 4.5: Zero-source blind live reproduction gated by config.live_verification."""
        if (
            self.cancel.is_set()
            or self.status in {"cancelled", "failed", "timed_out"}
            or not hasattr(self, "board")
        ):
            return

        cur_audit_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_audit_domain in {"quality", "performance"}:
            self.repo_stats["blind_live_reproduction"] = {
                "mode": "skipped",
                "attempted": 0,
                "live_reproduced": 0,
                "skipped": 0,
                "reason": f"Pure static deep analysis for {cur_audit_domain} domain",
            }
            return

        raw_live = getattr(self.config, "live_verification", None)
        if not raw_live:
            return

        try:
            live_cfg = _orch_attr("deserialize_live_verification_from_storage", deserialize_live_verification_from_storage)(raw_live)
        except Exception as exc:
            err_msg = redact_secrets(f"Invalid live_verification config; skipping Phase 4.5: {exc}")
            await self._warn(err_msg)
            self.repo_stats["blind_live_reproduction"] = {
                "mode": "disabled",
                "attempted": 0,
                "error": err_msg,
            }
            return

        if live_cfg.mode == "disabled":
            return

        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        trigger_set = {s.lower() for s in live_cfg.trigger_severities}
        high_and_other: list[CandidateFinding] = []
        medium_candidates: list[CandidateFinding] = []
        for raw in raw_findings.values():
            cand = CandidateFinding.model_validate(raw)
            if cur_audit_domain == "all":
                resolved_dom = classify_finding_domain(cand, default_domain="security")
                if resolved_dom != "security":
                    continue
            sev = (cand.severity or "").lower()
            if (
                cand.critic_verdict != "rejected_fp"
                and sev in trigger_set
                and cand.verification_tier != "tier_a_live_verified"
            ):
                if sev == "medium":
                    if (
                        _orch_attr("_is_http_reproducible_medium", _is_http_reproducible_medium)(cand)
                        or _classify_native_verifier_kind(cand) is not None
                        or PurePosixPath(_finding_file_path(cand)).suffix.lower() in _C_CPP_SUFFIXES
                    ):
                        medium_candidates.append(cand)
                else:
                    high_and_other.append(cand)

        medium_candidates.sort(
            key=lambda c: (0 if _orch_attr("_is_login_first_candidate", _is_login_first_candidate)(c) else 1, c.finding_id)
        )
        eligible = high_and_other + medium_candidates[:_MAX_MEDIUM_BLIND_REPRO_FINDINGS]
        eligible.sort(
            key=lambda c: (-_SEVERITY_RANK.get((c.severity or "").lower(), 0), c.finding_id)
        )
        eligible.sort(key=lambda c: 0 if _orch_attr("_is_login_first_candidate", _is_login_first_candidate)(c) else 1)
        self._live_cfg_last = live_cfg
        self._live_sessions = None
        summary: dict[str, Any] = {
            "mode": live_cfg.mode,
            "attempted": 0,
            "live_reproduced": 0,
            "direct_pass_confirmed": 0,
            "unreproducible_likely_fp": 0,
            "report_incomplete": 0,
            "env_error": 0,
            "skipped": 0,
            "enriched_retries": 0,
            "distilled_lessons": 0,
            "error": None,
        }
        if not eligible:
            self.repo_stats["blind_live_reproduction"] = summary
            return

        repro_llm = getattr(self.config, "reproducer_llm", None) or self.gateway.for_role(
            ModelRole.VERIFIER
        )
        self._repro_llm = repro_llm
        fallback_repro_llm = _orch_attr("_resolve_fallback_repro_llm", _resolve_fallback_repro_llm)(
            self.config, getattr(self, "gateway", None), primary_llm=repro_llm
        )
        lessons_path = _orch_attr("_project_repro_lessons_path", _project_repro_lessons_path)(getattr(self.config, "project_id", None))
        prior_lessons: list[dict[str, Any]] = []
        try:
            prior_lessons = load_repro_lessons(lessons_path)
        except Exception as exc:
            await self._warn(redact_secrets(f"Prior repro lessons load skipped: {exc}"))
        collected_repro_records: list[dict[str, Any]] = []

        async def _persist_candidate(cand: CandidateFinding) -> None:
            async with self.board._lock:
                if cand.finding_id in self.board._state.findings:
                    cand.fingerprint = self.board._state.findings[cand.finding_id].fingerprint
                    self.board._state.findings[cand.finding_id] = cand

        async def _record_env_error_for_all(err_text: str) -> None:
            safe_err = redact_secrets(err_text)
            summary["error"] = safe_err
            await self._warn(f"Phase 4.5 blind live reproduction unavailable: {safe_err}")
            for cand in eligible:
                res = BlindReproResult(
                    verdict="env_error",
                    mode=live_cfg.mode,
                    error=safe_err,
                    previous_verification_tier=cand.verification_tier,
                    resulting_verification_tier=cand.verification_tier,
                )
                apply_blind_repro_to_candidate(cand, res)
                await _persist_candidate(cand)
                summary["env_error"] += 1
            self.repo_stats["blind_live_reproduction"] = summary

        def _is_non_http_for_blind_repro(cand: CandidateFinding) -> bool:
            art = (
                cand.verification_artifact
                if isinstance(cand.verification_artifact, Mapping)
                else {}
            )
            if art.get("deterministic_artifact_finding") is True:
                return True
            fpath = _finding_file_path(cand)
            pure = PurePosixPath(fpath)
            lower_name = pure.name.lower()
            suffix = pure.suffix.lower()
            if lower_name in {"dockerfile", "containerfile"} or lower_name.startswith(
                ("dockerfile.", "containerfile.")
            ):
                return True
            if suffix in {".jar", ".war", ".ear", ".class", ".whl", ".pyc", ".wasm"}:
                return True
            if suffix in _C_CPP_SUFFIXES or suffix in {".rs", ".go"}:
                has_http_hint = bool(art.get("url") or art.get("endpoint")) or (
                    "http://" in (cand.poc_script or "").lower()
                    or "https://" in (cand.poc_script or "").lower()
                )
                return not has_http_hint
            return False

        async def _execute_against_transport(
            transport: Any,
            *,
            runtime_credentials: dict[str, str] | None = None,
            runtime_notes: str | None = None,
            sessions: Any = None,
            direct_pass_by_id: Mapping[str, Mapping[str, Any]] | None = None,
        ) -> None:
            effective_notes = _orch_attr("_append_repro_lesson_hints", _append_repro_lesson_hints)(runtime_notes, prior_lessons)
            for cand in eligible:
                if _is_non_http_for_blind_repro(cand):
                    summary["skipped"] += 1
                    continue
                if self.cancel.is_set():
                    res = BlindReproResult(
                        verdict="skipped",
                        mode=live_cfg.mode,
                        error="Cancelled before blind reproduction",
                        previous_verification_tier=cand.verification_tier,
                        resulting_verification_tier=cand.verification_tier,
                    )
                    apply_blind_repro_to_candidate(cand, res)
                    await _persist_candidate(cand)
                    summary["skipped"] += 1
                    continue

                direct_ev = (direct_pass_by_id or {}).get(str(cand.finding_id))
                if direct_ev is not None:
                    direct_res = build_direct_pass_repro_result(
                        cand,
                        direct_ev,
                        mode=live_cfg.mode,
                        target_origin=getattr(transport, "base_url", None),
                    )
                    if direct_res is not None:
                        await self._event(
                            "progress",
                            f"Direct-pass live authz confirmation · {cand.finding_id}",
                            finding_id=cand.finding_id,
                            mode=live_cfg.mode,
                        )
                        apply_blind_repro_to_candidate(cand, direct_res)
                        await _persist_candidate(cand)
                        summary["attempted"] += 1
                        summary["direct_pass_confirmed"] += 1
                        if direct_res.verdict in summary:
                            summary[direct_res.verdict] += 1
                        continue

                await self._event(
                    "progress",
                    f"Blind live reproduction ({live_cfg.mode}) · {cand.finding_id}",
                    finding_id=cand.finding_id,
                    mode=live_cfg.mode,
                )
                try:
                    repro_call_kwargs: dict[str, Any] = {
                        "transport": transport,
                        "llm_service": repro_llm,
                        "config": live_cfg,
                        "project_root": self.root,
                        "runtime_credentials": runtime_credentials,
                        "runtime_notes": effective_notes,
                        "output_language": self.config.output_language,
                        "sessions": sessions,
                    }
                    if fallback_repro_llm is not None:
                        repro_call_kwargs["fallback_llm_service"] = fallback_repro_llm
                    res = await _orch_attr("run_blind_reproduction_for_finding", run_blind_reproduction_for_finding)(
                        cand,
                        **repro_call_kwargs,
                    )
                except Exception as exc:
                    res = BlindReproResult(
                        verdict="env_error",
                        mode=live_cfg.mode,
                        error=redact_secrets(f"Blind reproduction error: {exc}"),
                        previous_verification_tier=cand.verification_tier,
                        resulting_verification_tier=cand.verification_tier,
                    )
                collected_repro_records.append(
                    {
                        "finding_id": cand.finding_id,
                        "vulnerability_type": getattr(cand, "vulnerability_type", None),
                        "cwe_id": getattr(cand, "cwe_id", None),
                        "verdict": res.verdict,
                        "error": res.error,
                        "evidence_summary": res.evidence_summary,
                        "missing_info": list(res.missing_info or ()),
                        "http_transcript": list(res.http_transcript or ()),
                    }
                )
                apply_blind_repro_to_candidate(cand, res)
                await _persist_candidate(cand)
                summary["attempted"] += 1
                if res.enrichment_used:
                    summary["enriched_retries"] += 1
                if res.verdict in summary:
                    summary[res.verdict] += 1

        async def _run_browser_live_verification_for_stack(
            stack: Any,
            *,
            route_matrix_hint: Any = None,
        ) -> bool:
            network_name = getattr(stack, "network_name", None)
            target_base_url = getattr(stack, "app_internal_url", None) or getattr(
                stack, "base_url", None
            )
            if not network_name or not target_base_url:
                return False
            try:
                from ...browser_live_verifier import (
                    is_browser_sandbox_available,
                    is_browser_verifiable_finding,
                    run_browser_live_verification,
                )
            except ImportError:
                return False
            try:
                available = bool(await asyncio.to_thread(is_browser_sandbox_available))
            except Exception as exc:
                await self._warn(redact_secrets(f"Browser sandbox check skipped: {exc}")[:240])
                return False
            if not available:
                return False

            active_route_matrix = (
                route_matrix_hint
                if route_matrix_hint is not None
                else getattr(self, "_raw_route_matrix", None)
            )
            task_id_arg = str(getattr(self.config, "task_id", "") or "").strip() or "browser-verify"
            run_id_arg = str(getattr(self.config, "run_id", None) or "").strip() or task_id_arg
            confirmed_any = False
            for cand in eligible:
                if self.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
                    continue
                cand_payload = _build_browser_finding_payload(
                    cand,
                    raw_route_matrix=active_route_matrix,
                    recon_model=getattr(self, "recon_model", None),
                )
                if not bool(is_browser_verifiable_finding(cand_payload)):
                    continue
                await self._event(
                    "progress",
                    f"Browser live verification · {cand.finding_id}",
                    finding_id=cand.finding_id,
                    mode=live_cfg.mode,
                )
                try:
                    proof = await asyncio.to_thread(
                        run_browser_live_verification,
                        cand_payload,
                        network_name=str(network_name),
                        target_base_url=str(target_base_url),
                        task_id=task_id_arg,
                        run_id=run_id_arg,
                        timeout_seconds=30,
                    )
                except Exception as exc:
                    await self._warn(
                        redact_secrets(
                            f"Browser live verification failed for {cand.finding_id}: {exc}"
                        )[:240]
                    )
                    continue
                summary["browser_live_attempted"] = int(summary.get("browser_live_attempted") or 0) + 1
                raw_proof = proof.to_dict() if hasattr(proof, "to_dict") else {}
                safe_proof = (
                    _sanitize_ux_value(dict(raw_proof), getattr(self, "root", None))
                    if isinstance(raw_proof, Mapping)
                    else {}
                )
                safe_summary = redact_secrets(str(getattr(proof, "evidence_summary", "") or ""))[:800]
                artifact = (
                    dict(cand.verification_artifact)
                    if isinstance(cand.verification_artifact, dict)
                    else {}
                )
                artifact["browser_live_proof"] = safe_proof
                if safe_summary:
                    artifact["evidence_summary"] = safe_summary
                if getattr(proof, "confirmed", False):
                    artifact["verification_mode"] = "browser_live_proof"
                    artifact["is_verified"] = True
                    cand.verification_tier = "tier_a_live_verified"
                    cand.verification_status = "live_confirmed"
                    probe_output = redact_secrets(str(getattr(proof, "probe_output", "") or ""))[:1600]
                    if probe_output and not (cand.poc_output or "").strip():
                        cand.poc_output = probe_output
                    confirmed_any = True
                    summary["browser_live_confirmed"] = (
                        int(summary.get("browser_live_confirmed") or 0) + 1
                    )
                    summary["live_reproduced"] += 1
                cand.verification_artifact = artifact
                await _persist_candidate(cand)
            return confirmed_any

        async def _run_oast_live_verification_for_stack(
            stack: Any,
            transport: Any,
        ) -> bool:
            if os.getenv("SHADOWLENS_ENABLE_OAST", "1") == "0":
                return False
            network_name = getattr(stack, "network_name", None)
            injected_trigger = getattr(self, "_oast_trigger_fn", None)
            if not network_name and not callable(injected_trigger):
                return False
            confirmed_any = False
            for cand in eligible:
                if self.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
                    continue
                if _classify_blind_oast_vuln_kind(cand) is None:
                    continue
                running_loop = asyncio.get_running_loop()
                trigger_fn = (
                    (lambda urls, _c=cand: injected_trigger(_c, urls))
                    if callable(injected_trigger)
                    else _build_oast_http_trigger(cand, transport, loop=running_loop)
                )
                if trigger_fn is None:
                    continue
                proof = await run_oast_live_verification_for_finding(
                    cand,
                    trigger_fn=trigger_fn,
                    timeout_s=5.0,
                    project_root=self.root,
                )
                if proof is None:
                    continue
                summary["oast_live_attempted"] = int(summary.get("oast_live_attempted") or 0) + 1
                if proof.get("verified"):
                    confirmed_any = True
                    summary["oast_live_confirmed"] = (
                        int(summary.get("oast_live_confirmed") or 0) + 1
                    )
                    summary["live_reproduced"] += 1
                await _persist_candidate(cand)
            return confirmed_any

        async def _run_native_live_verification_for_candidates(*, docker_enabled: bool) -> bool:
            if os.getenv("SHADOWLENS_ENABLE_NATIVE_VERIFY", "1") == "0":
                return False
            confirmed_any = False
            for cand in eligible:
                if self.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
                    continue
                kind = _classify_native_verifier_kind(cand)
                if kind is None:
                    continue
                use_docker = bool(docker_enabled)
                if kind == "redos" and not use_docker and os.getenv("SHADOWLENS_NATIVE_REDOS_LOCAL", "0") != "1":
                    continue
                if kind != "redos" and not use_docker:
                    continue
                outcome = await run_native_live_verification_for_finding(
                    cand,
                    project_root=self.root,
                    use_docker=use_docker,
                )
                if outcome is None:
                    continue
                proof_key, proof = outcome
                if proof_key == "redos_proof":
                    summary["redos_live_attempted"] = int(summary.get("redos_live_attempted") or 0) + 1
                    if proof.get("verified"):
                        confirmed_any = True
                        summary["redos_live_confirmed"] = (
                            int(summary.get("redos_live_confirmed") or 0) + 1
                        )
                        summary["live_reproduced"] += 1
                else:
                    summary["native_live_attempted"] = int(summary.get("native_live_attempted") or 0) + 1
                    if proof.get("verified"):
                        confirmed_any = True
                        summary["native_live_confirmed"] = (
                            int(summary.get("native_live_confirmed") or 0) + 1
                        )
                        summary["live_reproduced"] += 1
                await _persist_candidate(cand)
            return confirmed_any

        async def _run_coverage_fuzz_verification_for_candidates(*, docker_enabled: bool) -> bool:
            if os.getenv("SHADOWLENS_ENABLE_COVERAGE_FUZZ", "1") == "0":
                return False
            confirmed_any = False
            for cand in eligible:
                if self.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
                    continue
                art = (
                    cand.verification_artifact
                    if isinstance(cand.verification_artifact, Mapping)
                    else {}
                )
                suffix = PurePosixPath(_finding_file_path(cand)).suffix.lower()
                is_c_cpp = suffix in _C_CPP_SUFFIXES or isinstance(art.get("libfuzzer_harness"), str)
                has_py_opt_in = (
                    isinstance(art.get("fuzz_python_source"), str)
                    or isinstance(art.get("fuzz_target_func"), str)
                    or os.getenv("SHADOWLENS_FUZZ_PYTHON_LOCAL", "0") == "1"
                )
                if is_c_cpp and not docker_enabled:
                    continue
                if not is_c_cpp and not (suffix == ".py" and has_py_opt_in):
                    continue
                proof = await run_coverage_fuzz_verification_for_finding(
                    cand,
                    project_root=self.root,
                    use_docker=bool(docker_enabled),
                )
                if proof is None:
                    continue
                summary["fuzz_live_attempted"] = int(summary.get("fuzz_live_attempted") or 0) + 1
                if proof.get("verified"):
                    confirmed_any = True
                    summary["fuzz_live_confirmed"] = (
                        int(summary.get("fuzz_live_confirmed") or 0) + 1
                    )
                    summary["live_reproduced"] += 1
                await _persist_candidate(cand)
            return confirmed_any

        async def _run_topology_verification_for_candidates() -> bool:
            if os.getenv("SHADOWLENS_ENABLE_TOPOLOGY_VERIFY", "1") == "0":
                return False
            injected_topo = getattr(self, "_topology_instance", None)
            confirmed_any = False
            for cand in eligible:
                if self.cancel.is_set() or cand.verification_tier == "tier_a_live_verified":
                    continue
                art = (
                    cand.verification_artifact
                    if isinstance(cand.verification_artifact, Mapping)
                    else {}
                )
                if not isinstance(art.get("topology_spec"), Mapping):
                    continue
                proof = await run_topology_verification_for_finding(
                    cand,
                    topology=injected_topo,
                    project_root=self.root,
                )
                if proof is None:
                    continue
                summary["topology_live_attempted"] = (
                    int(summary.get("topology_live_attempted") or 0) + 1
                )
                if proof.get("verified"):
                    confirmed_any = True
                    summary["topology_live_confirmed"] = (
                        int(summary.get("topology_live_confirmed") or 0) + 1
                    )
                    summary["live_reproduced"] += 1
                await _persist_candidate(cand)
            return confirmed_any

        async def _verify_composite_chains_live(
            transport: Any,
            *,
            sessions: Any = None,
        ) -> None:
            chains = list(self.repo_stats.get("composed_attack_chains") or ())
            if not chains or self.cancel.is_set():
                return
            current_findings = (await self.board.to_snapshot()).get("findings") or {}
            updated_chains: list[dict[str, Any]] = []
            verified_any = False
            for attack_chain in chains:
                if (
                    isinstance(attack_chain, Mapping)
                    and str(
                        attack_chain.get("composite_severity") or attack_chain.get("severity") or ""
                    )
                    .strip()
                    .lower()
                    in _HIGH_SEVERITIES
                    and not self.cancel.is_set()
                ):
                    verified_any = True
                    try:
                        updated_chain = await _orch_attr("run_composite_chain_live_verification", run_composite_chain_live_verification)(
                            attack_chain,
                            current_findings,
                            transport,
                            sessions=sessions,
                        )
                        updated_chains.append(updated_chain)
                    except Exception as exc:
                        await self._warn(
                            redact_secrets(f"Composite chain live verification failed: {exc}")
                        )
                        updated_chains.append(dict(attack_chain))
                else:
                    updated_chains.append(
                        dict(attack_chain) if isinstance(attack_chain, Mapping) else attack_chain
                    )
            if verified_any:
                self.repo_stats["composed_attack_chains"] = updated_chains
                self._refresh_live_confirmation_gate(list(current_findings.values()))

        if live_cfg.mode == "managed_stack":
            framework_truth = getattr(self, "framework_truth", None)
            if framework_truth is not None:
                blueprint = await asyncio.to_thread(
                    _orch_attr("detect_stack_blueprint", detect_stack_blueprint),
                    self.root,
                    framework_truth=framework_truth,
                )
            else:
                blueprint = await asyncio.to_thread(
                    _orch_attr("detect_stack_blueprint", detect_stack_blueprint), self.root
                )
            if blueprint is None:
                await _record_env_error_for_all(
                    "Could not detect a supported runnable application stack blueprint"
                )
                return
            stack_kwargs: dict[str, Any] = {
                "task_id": self.config.task_id,
                "allow_dependency_cache": live_cfg.allow_dependency_cache,
            }
            if framework_truth is not None:
                stack_kwargs["framework_truth"] = framework_truth
            stack = _orch_attr("ManagedLiveStack", ManagedLiveStack)(blueprint, self.root, **stack_kwargs)
            try:
                await stack.start()
                transport = ManagedStackHttpTransport(stack)
                raw_route_matrix = getattr(
                    self, "_raw_route_matrix", None
                ) or _orch_attr("_extract_recon_routes", _extract_recon_routes)(getattr(self, "recon_model", None))
                if raw_route_matrix is None:
                    raw_route_matrix = await asyncio.to_thread(_orch_attr("extract_route_matrix", extract_route_matrix), self.root)
                    self._raw_route_matrix = raw_route_matrix
                sessions: Any = None
                prov_kwargs: dict[str, Any] = {}
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    prov_kwargs["role_credentials"] = role_creds
                try:
                    sessions = await asyncio.to_thread(
                        _orch_attr("provision_multirole_sessions", provision_multirole_sessions),
                        stack,
                        framework_truth,
                        raw_route_matrix,
                        **prov_kwargs,
                    )
                except Exception as exc:
                    await self._warn(
                        redact_secrets(f"Multi-role session provisioning skipped: {exc}")
                    )
                    sessions = MultiRoleSessionJar()
                if sessions is None:
                    sessions = MultiRoleSessionJar()
                self._live_sessions = sessions
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                direct_pass_by_id: dict[str, Mapping[str, Any]] = {}
                if raw_route_matrix:
                    try:
                        probe_report = await asyncio.to_thread(
                            _orch_attr("probe_live_authz_matrix", probe_live_authz_matrix),
                            raw_route_matrix,
                            transport,
                            sessions,
                            allow_mutations=True,
                        )
                        self.repo_stats["live_authz_probe"] = probe_report
                        direct_pass_by_id = _orch_attr("_index_direct_pass_evidence", _index_direct_pass_evidence)(probe_report, eligible)
                    except Exception as exc:
                        await self._warn(redact_secrets(f"Live authz probe skipped: {exc}"))
                try:
                    proto_report = await _orch_attr("_run_modern_protocol_live_probes", _run_modern_protocol_live_probes)(
                        self.root,
                        raw_route_matrix,
                        transport,
                        mode=live_cfg.mode,
                    )
                    if proto_report is not None:
                        self.repo_stats["modern_protocol_probes"] = proto_report
                except Exception as exc:
                    await self._warn(redact_secrets(f"Modern protocol probes skipped: {exc}"))
                await _execute_against_transport(
                    transport,
                    runtime_credentials=stack.runtime_credentials,
                    runtime_notes=stack.runtime_notes,
                    sessions=sessions,
                    direct_pass_by_id=direct_pass_by_id,
                )
                if await _run_browser_live_verification_for_stack(
                    stack, route_matrix_hint=raw_route_matrix
                ):
                    refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                    self._refresh_live_confirmation_gate(list(refreshed_findings.values()))
                if await _run_oast_live_verification_for_stack(stack, transport):
                    refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                    self._refresh_live_confirmation_gate(list(refreshed_findings.values()))
                if await _run_native_live_verification_for_candidates(docker_enabled=True):
                    refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                    self._refresh_live_confirmation_gate(list(refreshed_findings.values()))
                if await _run_coverage_fuzz_verification_for_candidates(docker_enabled=True):
                    refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                    self._refresh_live_confirmation_gate(list(refreshed_findings.values()))
                if await _run_topology_verification_for_candidates():
                    refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                    self._refresh_live_confirmation_gate(list(refreshed_findings.values()))
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                await _verify_composite_chains_live(transport, sessions=sessions)
            except Exception as exc:
                await _record_env_error_for_all(f"ManagedLiveStack failed: {exc}")
                return
            finally:
                cleanup = asyncio.create_task(stack.close())
                try:
                    await asyncio.shield(cleanup)
                finally:
                    await cleanup
        elif live_cfg.mode == "external_staging":
            try:
                transport = _orch_attr("ExternalStagingHttpTransport", ExternalStagingHttpTransport)(
                    live_cfg.staging_url or "",
                    allow_private_staging=live_cfg.allow_private_staging,
                )
            except Exception as exc:
                await _record_env_error_for_all(f"Invalid external_staging target: {exc}")
                return
            async with transport:
                raw_route_matrix = getattr(
                    self, "_raw_route_matrix", None
                ) or _orch_attr("_extract_recon_routes", _extract_recon_routes)(getattr(self, "recon_model", None))
                self._raw_route_matrix = raw_route_matrix
                sessions = MultiRoleSessionJar()
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    adapter = _orch_attr("_LoopBoundStackAdapter", _LoopBoundStackAdapter)(transport, asyncio.get_running_loop())
                    try:
                        provisioned = await asyncio.to_thread(
                            _orch_attr("provision_multirole_sessions", provision_multirole_sessions),
                            adapter,
                            None,
                            raw_route_matrix,
                            seed_accounts=False,
                            role_credentials=role_creds,
                        )
                        if provisioned is not None:
                            sessions = provisioned
                    except Exception as exc:
                        await self._warn(
                            redact_secrets(f"External staging session provisioning skipped: {exc}")
                        )
                self._live_sessions = sessions
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                try:
                    proto_report = await _orch_attr("_run_modern_protocol_live_probes", _run_modern_protocol_live_probes)(
                        self.root,
                        raw_route_matrix,
                        transport,
                        mode=live_cfg.mode,
                    )
                    if proto_report is not None:
                        self.repo_stats["modern_protocol_probes"] = proto_report
                except Exception as exc:
                    await self._warn(redact_secrets(f"Modern protocol probes skipped: {exc}"))
                await _execute_against_transport(transport, sessions=sessions)
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                await _verify_composite_chains_live(transport, sessions=sessions)

        if collected_repro_records:
            try:
                distilled = distill_repro_failure_lessons(
                    collected_repro_records,
                    storage_path=lessons_path,
                )
                summary["distilled_lessons"] = int(distilled.get("total_lessons") or 0)
            except Exception as exc:
                await self._warn(redact_secrets(f"Repro lesson distillation skipped: {exc}"))
        self.repo_stats["blind_live_reproduction"] = summary

    async def _run_auto_dual_proof(self) -> None:
        cancel_ev = getattr(self, "cancel", None)
        if (
            (cancel_ev is not None and cancel_ev.is_set())
            or getattr(self, "status", None) in {"cancelled", "failed", "timed_out"}
            or not hasattr(self, "board")
        ):
            return
        sandbox_available = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        if not self.config.auto_dual_proof or not sandbox_available:
            return
        cur_audit_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_audit_domain in {"quality", "performance"}:
            return
        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        eligible: list[CandidateFinding] = []
        for raw in raw_findings.values():
            cand = CandidateFinding.model_validate(raw)
            if cur_audit_domain == "all" and (
                classify_finding_domain(cand, default_domain="security") != "security"
            ):
                continue
            artifact = cand.verification_artifact or {}
            if (
                cand.critic_verdict != "rejected_fp"
                and cand.verification_status in {"confirmed", "live_confirmed"}
                and cand.verification_tier in _DYNAMIC_TIERS
                and artifact.get("kind") != "static_request_template"
                and artifact.get("not_executed") is not True
                and (cand.poc_script or "").strip()
                and (cand.fix_diff or "").strip()
            ):
                eligible.append(cand)
        if not eligible:
            return

        from app.services.patch_verification_service import (
            OUTCOME_FIX_INCOMPLETE,
            OUTCOME_PATCH_NOT_APPLICABLE,
            OUTCOME_POC_NOT_REPRODUCED,
            OUTCOME_VERIFIED_FIX,
            run_dual_proof_verification,
        )

        def _detect_poc_language(file_path: str | None) -> str:
            suffix = PurePosixPath(file_path or "").suffix.lower()
            if suffix in {".js", ".ts", ".mjs", ".cjs"}:
                return "node"
            if suffix == ".go":
                return "go"
            if suffix == ".sh":
                return "sh"
            return "python"

        results: list[dict] = []
        for cand in eligible[:5]:
            poc_lang = _detect_poc_language(cand.file_path)
            try:
                res = await asyncio.to_thread(
                    run_dual_proof_verification,
                    self.root,
                    cand.fix_diff or "",
                    cand.poc_script or "",
                    poc_lang,
                )
                results.append(
                    {
                        "finding_id": cand.finding_id,
                        "outcome": res.outcome,
                        "poc_before_outcome": res.poc_before_outcome,
                        "poc_after_outcome": res.poc_after_outcome,
                        "duration_ms": res.duration_ms,
                        "summary": res.summary[:240],
                    }
                )
            except ValueError as exc:
                results.append(
                    {
                        "finding_id": cand.finding_id,
                        "outcome": OUTCOME_PATCH_NOT_APPLICABLE,
                        "poc_before_outcome": None,
                        "poc_after_outcome": None,
                        "duration_ms": 0,
                        "summary": redact_secrets(str(exc))[:240],
                    }
                )

        self.repo_stats["dual_proof_summary"] = {
            "attempted": len(results),
            "verified_fix": sum(1 for r in results if r["outcome"] == OUTCOME_VERIFIED_FIX),
            "fix_incomplete": sum(1 for r in results if r["outcome"] == OUTCOME_FIX_INCOMPLETE),
            "poc_not_reproduced": sum(
                1 for r in results if r["outcome"] == OUTCOME_POC_NOT_REPRODUCED
            ),
            "results": results,
        }

    def _refresh_live_confirmation_gate(
        self,
        findings: Sequence[Mapping[str, Any]],
        *,
        slices_completed: int | None = None,
    ) -> dict[str, Any]:
        finding_states: dict[str, str] = {}
        finding_is_verified: dict[str, bool] = {}
        live_confirmed_count = 0
        high_critical_needs_review_count = 0
        raw_needs_review_penalty = 0
        review_deductions = {"critical": 15, "high": 10}
        for finding in findings:
            fid = str(finding.get("finding_id") or "")
            state, is_verified = _orch_attr("_evaluate_finding_confirmation", _evaluate_finding_confirmation)(finding)
            if fid:
                finding_states[fid] = state
                finding_is_verified[fid] = is_verified
            if state == "rejected_fp":
                continue
            if is_verified:
                live_confirmed_count += 1
            sev = str(finding.get("severity") or "").strip().lower()
            if sev in _HIGH_SEVERITIES and state == "needs_review":
                high_critical_needs_review_count += 1
                raw_needs_review_penalty += review_deductions.get(sev, 0)
        chains = self.repo_stats.get("composed_attack_chains") or ()
        live_confirmed_chains = sum(
            1 for c in chains if isinstance(c, Mapping) and is_chain_live_confirmed(c)
        )
        static_hypothesis_chains = sum(
            1 for c in chains if isinstance(c, Mapping) and not is_chain_live_confirmed(c)
        )
        deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        headline_score: int | None = None
        needs_review_penalty = 0
        if self.status == "completed" and (slices_completed or 0) > 0:
            confirmed_accepted = [
                f
                for f in findings
                if f.get("critic_verdict") in {"accepted", "downgraded"}
                and _orch_attr("_evaluate_finding_confirmation", _evaluate_finding_confirmation)(f)[1]
            ]
            confirmed_deduction = sum(
                deductions.get(str(f.get("severity") or "").lower(), 3)
                for f in confirmed_accepted
            )
            if live_confirmed_count == 0 and high_critical_needs_review_count > 0:
                needs_review_penalty = min(40, raw_needs_review_penalty)
            headline_score = max(0, 100 - confirmed_deduction - needs_review_penalty)
        summary_counts: dict[str, Any] = {
            "live_confirmed_count": live_confirmed_count,
            "high_critical_needs_review_count": high_critical_needs_review_count,
            "needs_review_penalty": needs_review_penalty,
            "live_confirmed_chains_count": live_confirmed_chains,
            "static_hypothesis_chains_count": static_hypothesis_chains,
            "headline_security_score": headline_score,
        }
        self.repo_stats["live_confirmation_gate"] = {
            **summary_counts,
            "finding_states": finding_states,
            "finding_is_verified": finding_is_verified,
        }
        return summary_counts

    async def _detect_auth_bootstrap(self, finding: dict) -> dict[str, Any] | None:
        try:
            from ...auth_poc_harness import detect_auth_bootstrap
        except ImportError:
            return None
        try:
            result = await asyncio.to_thread(
                detect_auth_bootstrap,
                getattr(self, "root", None),
                getattr(self, "recon_model", None),
                finding,
            )
        except Exception as exc:
            await self._warn(f"Auth bootstrap detection skipped: {exc}")
            return None
        return result if isinstance(result, dict) and result else None

    def _sync_intelligence_sandbox(self, sandbox: Any) -> None:
        intelligence = getattr(self, "intelligence", None)
        if intelligence is None:
            return
        if hasattr(intelligence, "search") and intelligence.search is not None:
            intelligence.search.sandbox = sandbox
        if hasattr(intelligence, "lsp") and intelligence.lsp is not None:
            intelligence.lsp.sandbox = sandbox

    def _verifier_iteration_budget(self, finding: Mapping[str, Any]) -> tuple[int, int]:
        severity = str(finding.get("severity") or "").strip().lower()
        chain = finding.get("evidence_chain") or ()
        files = {
            str(step.get("file_path") or "")
            for step in chain
            if isinstance(step, Mapping) and step.get("file_path")
        }
        is_multihop = len(chain) >= 3 or len(files) >= 2
        iterations = (
            _VERIFIER_HIGH_MULTIHOP_ITERATIONS
            if (severity in _HIGH_SEVERITIES and is_multihop)
            else _VERIFIER_BASE_ITERATIONS
        )
        return iterations, _VERIFIER_EXTENSION_ITERATIONS

    def _critic_iteration_budget(self, finding_ids: Sequence[str]) -> int:
        if self.audit_domain in {"quality", "performance"}:
            return max(12, 4 * len(finding_ids))
        return max(30, 15 * len(finding_ids))
