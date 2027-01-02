"""Shared constants, typing host contract, HTTP adapters, and proof helpers."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import urllib.parse
from collections.abc import Awaitable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

import httpx

from app.utils.redaction import redact_secrets

from ....blackboard import CandidateFinding
from ....live_authz_prober import extract_confirmed_authz_direct_pass
from ....runtime import ModelRole
from .. import _sanitize_ux_value
from . import _resolve_lv_attr

if TYPE_CHECKING:
    from contextlib import AsyncExitStack

    from ....blackboard import AuditBlackboard
    from ....framework_truth import FrameworkTruthTable
    from ....pipeline import AuditPipelineConfig
    from ....verifier_live_session import SharedVerifierAppSession
    from ...budget import AuditGateway

logger = logging.getLogger(__name__)


class _LiveVerifyHostMixin:
    """Typing-only host contract satisfied by ``AuditOrchestrator`` and test stubs."""

    if TYPE_CHECKING:
        config: AuditPipelineConfig
        root: Path
        sandbox: Any
        _owns_sandbox: bool
        _owned_sandbox: Any
        _sandbox_languages: list[str]
        _baseline_had_sandbox: bool
        _sandbox_lock: asyncio.Lock
        _shared_live_app: SharedVerifierAppSession | None
        _shared_live_app_attempted: bool
        _shared_live_app_lock: asyncio.Lock
        _resources: AsyncExitStack | None
        custom_rules: Any
        intelligence: Any
        board: AuditBlackboard
        repo_stats: dict[str, Any]
        status: str
        cancel: asyncio.Event
        gateway: AuditGateway
        audit_domain: str
        framework_truth: FrameworkTruthTable | None
        recon_model: dict[str, Any] | None
        _raw_route_matrix: dict[str, Any] | list[dict[str, Any]] | None
        _live_cfg_last: Any
        _live_sessions: Any
        _repro_llm: Any

        async def _warn(self, text: str) -> None: ...

        async def _event(self, kind: str, message: str, **payload: Any) -> None: ...

        def _refresh_live_confirmation_gate(
            self,
            findings: Sequence[Mapping[str, Any]],
            *,
            slices_completed: int | None = None,
        ) -> dict[str, Any]: ...

        async def _ensure_shared_live_app(
            self, sandbox: Any
        ) -> SharedVerifierAppSession | None: ...

        async def _stop_shared_live_app(self) -> None: ...

        def _sync_intelligence_sandbox(self, sandbox: Any) -> None: ...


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

_VERIFIER_BASE_ITERATIONS = 14

_VERIFIER_HIGH_MULTIHOP_ITERATIONS = 18

_VERIFIER_EXTENSION_ITERATIONS = 4

_C_CPP_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"})

_MAX_NATIVE_HARNESS_BYTES = 64 * 1024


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
        except Exception as exc:
            logger.debug("Fallback repro LLM lookup failed for role %s: %s", role, exc)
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
    extract_direct = _resolve_lv_attr(
        "extract_confirmed_authz_direct_pass", extract_confirmed_authz_direct_pass
    )
    records = extract_direct(probe_report, findings=eligible)
    indexed: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        for fid in rec.get("matched_finding_ids") or ():
            fid_str = str(fid)
            if fid_str and fid_str not in indexed:
                indexed[fid_str] = rec
    return indexed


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
            raise httpx.ConnectError(
                "Transport exposes neither probe_http nor request", request=request
            )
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


def _finding_text_blob(finding: Any) -> str:
    parts: list[str] = []
    for attr in ("vulnerability_type", "cwe_id", "title", "summary"):
        val = finding.get(attr) if isinstance(finding, Mapping) else getattr(finding, attr, None)
        if val:
            parts.append(str(val))
    return " ".join(parts).lower()


def _finding_file_path(finding: Any) -> str:
    val = (
        finding.get("file_path")
        if isinstance(finding, Mapping)
        else getattr(finding, "file_path", None)
    )
    return str(val or "").replace("\\", "/").strip()


def _read_bounded_repo_file(
    rel_path: str,
    project_root: Path | None,
    *,
    max_bytes: int = _MAX_NATIVE_HARNESS_BYTES,
) -> str | None:
    if (
        project_root is None
        or not rel_path
        or rel_path.startswith("/")
        or ".." in PurePosixPath(rel_path).parts
    ):
        return None
    root_res = Path(project_root).resolve()
    candidate = (root_res / rel_path).resolve()
    if not (candidate.is_relative_to(root_res) and candidate.is_file()):
        return None
    try:
        if candidate.stat().st_size <= max_bytes:
            return candidate.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return None


def _proof_to_dict(proof: Any) -> dict[str, Any]:
    if hasattr(proof, "to_dict"):
        raw = proof.to_dict()
        return dict(raw) if isinstance(raw, Mapping) else {}
    return dict(proof) if isinstance(proof, Mapping) else {}


def _record_live_proof_artifact(
    finding: CandidateFinding,
    *,
    proof_key: str,
    proof: Any,
    project_root: Path | None,
) -> dict[str, Any]:
    raw_proof = _proof_to_dict(proof)
    sanitized = _sanitize_ux_value(raw_proof, project_root)
    safe_proof: dict[str, Any] = dict(sanitized) if isinstance(sanitized, Mapping) else {}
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
    return safe_proof


async def _await_coroutine(awaitable: Awaitable[Any]) -> Any:
    return await awaitable
