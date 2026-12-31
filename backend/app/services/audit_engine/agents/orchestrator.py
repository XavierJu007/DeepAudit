"""Six-phase, task-local coordination of the v2 source audit."""

import asyncio
import hashlib
import inspect
import json
import logging
import os
import posixpath
import re
import shlex
import statistics
import urllib.parse
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextlib import AsyncExitStack, suppress
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime
from itertools import chain, islice
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Any, Literal

import httpx
from docker.errors import DockerException

from app.services.llm import LLMService
from app.services.llm.factory import LLMFactory
from app.services.llm.prompt_cache import build_stable_shared_prefix
from app.services.llm.types import FatalLLMError
from app.utils.async_utils import prepare_in_thread
from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

from ..attack_chain_composer import compose_attack_chains, is_chain_live_confirmed
from ..audit_domain import classify_finding_domain, normalize_audit_domain
from ..blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    DefensePrimitive,
    FunctionSummary,
    HardGateValidator,
    SastSignal,
    canonical_cwe,
)
from ..blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ..blackboard.store import blackboard_delta
from ..blind_reproducer import (
    BlindReproResult,
    ExternalStagingHttpTransport,
    ManagedStackHttpTransport,
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
    deserialize_live_verification_from_storage,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from ..business_logic_analyzer import (
    analyze_business_logic_anomalies,
    build_business_logic_slice_seeds,
)
from ..call_chain_engine import (
    CallSupergraph,
    CompositionalSummaryRecord,
    TracedCallChain,
    _merge_llm_summary,
)
from ..coverage_ledger import build_coverage_ledger
from ..ensemble import (
    EnsemblePassOutcome,
    merge_ensemble_pass_findings,
    order_slices_for_pass,
)
from ..evidence_prefetch import ToolResultMemo, build_slice_prefetch_packet
from ..extensions.pack_loader import (
    ExternalPack,
    load_external_pack,
    redact_checkpoint_history,
)
from ..framework_truth import (
    FrameworkTruthTable,
    extract_framework_truth,
    format_truth_prompt_digest,
)
from ..fullstack_analyzer import analyze_fullstack_gaps, build_fullstack_slice_seeds
from ..grounding import (
    RepoSymbolIndex,
    _line_is_entrypoint,
    _resolve_safe_path,
    anchor_finding_to_disk,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
    expand_diff_with_callers,
)
from ..impact_cone import compute_impact_cone
from ..intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from ..intelligence._detection import TEST_PATH
from ..intelligence.backends import ProjectTaintSpec, TaintBackendResult, create_taint_backend
from ..intelligence.hybrid_joern import run_hybrid_joern_enrichment
from ..live_authz_prober import (
    MultiRoleSessionJar,
    extract_confirmed_authz_direct_pass,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from ..patch_auto_verifier import (
    _prepare_poc_script,
    _resolve_unified_fix_diff,
    auto_verify_top_patches,
)
from ..pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    CheckpointSaver,
    Phase,
    StateSync,
    SteeringCheck,
    _compact_agent_checkpoint,
    _steering_callback_var,
    build_adaptive_tier_llms,
    build_ensemble_pass_llms,
    build_role_llm_overrides,
    select_adaptive_role_llm,
)
from ..poc_template_synthesizer import (
    build_verification_artifact,
    synthesize_static_verification_template,
)
from ..project_security_memory import ProjectSecurityMemory
from ..protocol_probes import (
    probe_graphql_live,
    probe_grpc_reflection_live,
    probe_mcp_sandbox_live,
    probe_websocket_live,
)
from ..reachable_sca import analyze_gadget_reachability
from ..recon_model import build_recon_model, format_recon_prompt_context
from ..review_batcher import (
    effective_finding_domain,
    group_findings_for_critic,
    should_use_adaptive_dual_critic,
)
from ..route_matrix import extract_route_matrix
from ..rule_distiller import distill_repro_failure_lessons, load_repro_lessons
from ..runtime import (
    AgentConfig,
    AgentRunner,
    ContextManager,
    ModelRole,
    RuntimeEvent,
    TaskEventBus,
)
from ..runtime.gateway import is_context_poisoning_error, is_recoverable_error
from ..runtime.loop import blackboard_arguments
from ..runtime.tool_protocol import BaseAuditTool, ToolExecutionResult
from ..sandbox import (
    ManagedLiveStack,
    PersistentSandbox,
    SandboxImageRouter,
    SandboxSpec,
    detect_stack_blueprint,
)
from ..sandbox.client import create_docker_client
from ..sast import BaselineSastRunner, CustomRuleRunner
from ..sast.local_fallback import is_host_sast_fallback_enabled, run_host_static_fallback
from ..second_order_bridge import build_second_order_bridges
from ..semantic_cache import SemanticCache
from ..tools import AuditToolContext
from ..tools._base import NonEmpty, ToolArgs
from ..tools.source import CodeSearchTool, ReadCodeTool, SymbolNavTool, TraceCallChainTool
from ..verifier_live_session import (
    SharedVerifierAppSession,
    build_burp_and_curl_evidence,
    detect_runnable_http_app,
)
from ..vuln_db.iac_secrets import redact_secret_text
from ..workspace_loader import DiffScope, resolve_git_diff_scope
from .assignments import _AssignedSubmission, assignment_tools
from .budget import AuditGateway, AuditTokenBudget
from .prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    QUICK_REVIEW_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
    apply_output_language_directive,
    apply_prompt_template_guidance,
    is_chinese_output,
    select_architect_prompt,
    select_critic_prompt,
    select_hunter_prompt,
)
from .slicer import MAX_VARIANT_SLICES, RiskWeightedSlicer

_FAILED_ATTEMPTS = {"failed", "max_iterations", "budget_exhausted", "cancelled"}
_FULL_SLICE_INTERVAL = 16
_MAX_ARBITRATIONS = 3
_MAX_DUAL_CRITIC_ARBITRATIONS = 6
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_STEP_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "info"}
_REACHABILITY_RANK = {
    "unreachable_or_guarded": 0,
    "internal_unproven": 1,
    "external_proven": 2,
}


def _project_repro_lessons_path(project_id: Any) -> Path:
    configured = (
        os.getenv("SHADOWLENS_PROJECT_MEMORY_DIR", "").strip()
        or os.getenv("SHADOWLENS_SEMANTIC_CACHE_DIR", "").strip()
    )
    base = Path(configured) if configured else (Path(__file__).resolve().parents[5] / "data")
    if project_id:
        safe_key = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(project_id))[:80].strip("._") or "default"
        return base / "repro_lessons" / f"{safe_key}.json"
    return base / "repro_lessons.json"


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


class _LoopBoundRepairLLM:
    """Thread-safe sync adapter bridging async LLMService calls into asyncio.to_thread."""

    def __init__(self, llm_service: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._llm = llm_service
        self._loop = loop

    def chat_completion(self, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
        call_fn = getattr(self._llm, "chat_completion", None) or getattr(
            self._llm, "chat_completion_raw", None
        )
        if not callable(call_fn):
            raise RuntimeError("Repair LLM does not expose chat_completion")
        result = call_fn(messages, **kwargs)
        if inspect.isawaitable(result):
            return asyncio.run_coroutine_threadsafe(result, self._loop).result(timeout=45)
        return result


class _LoopBoundSandboxProxy:
    """Thread-safe sync adapter bridging async sandbox.exec calls into asyncio.to_thread."""

    def __init__(self, sandbox: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._sandbox = sandbox
        self._loop = loop
        if callable(getattr(sandbox, "exec_detached", None)):
            self.exec_detached = self._exec_detached

    def exec(self, cmd: str, timeout: float = 15.0, **kwargs: Any) -> Any:
        result = self._sandbox.exec(cmd, timeout=timeout, **kwargs)
        if inspect.isawaitable(result):
            return asyncio.run_coroutine_threadsafe(result, self._loop).result(
                timeout=max(5.0, float(timeout) + 5.0)
            )
        return result

    def _exec_detached(
        self,
        cmd: list[str] | str,
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
    ) -> Any:
        result = self._sandbox.exec_detached(cmd, workdir=workdir, env=env)
        if inspect.isawaitable(result):
            return asyncio.run_coroutine_threadsafe(result, self._loop).result(timeout=15.0)
        return result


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
_VERIFIER_OUTPUT_LIMIT_GUARD = (
    "Once a sandbox_exec or sandbox_http call has already observed a live proof "
    "(e.g. HTTP status code or PoC output), stop investigating minor formatting "
    "or redaction quirks and call submit_artifact immediately."
)
_VERIFIER_OUTPUT_LIMIT_GUARD_ZH = (
    "一旦 sandbox_exec 或 sandbox_http 已观察到真实证据（如 HTTP 状态码或 PoC 输出），"
    "请立即停止深究次要格式化/脱敏细节并调用 submit_artifact 提交结果。"
)
_SCRIPT_RED_BLUE_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})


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
            _ManagedToHttpxTransport(transport)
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

    if has_ws and host_reachable and parsed.hostname:
        ws_scheme = "wss" if parsed.scheme == "https" else "ws"
        port = parsed.port or (443 if ws_scheme == "wss" else 80)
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

    if has_grpc and host_reachable and parsed.hostname and parsed.port:
        try:
            report["grpc"] = await probe_grpc_reflection_live(
                parsed.hostname, parsed.port, timeout_s=8.0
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
_STATIC_TIERS = frozenset({"tier_c_static", "unverified"})
_DYNAMIC_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})
_LIVE_CONFIRMED_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc"})
_HIGH_SEVERITIES = frozenset({"critical", "high"})
_AUTO_PATCH_SEVERITIES = frozenset({"critical", "high", "medium"})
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


def _merge_missing_roles(target_jar: Any, source_jar: Any) -> None:
    """Copy freshly authenticated roles from ``source_jar`` into ``target_jar`` without overwriting."""
    if not (
        callable(getattr(source_jar, "available_roles", None))
        and callable(getattr(source_jar, "get_session", None))
        and callable(getattr(target_jar, "available_roles", None))
        and callable(getattr(target_jar, "set_session", None))
    ):
        return
    existing_roles = set(target_jar.available_roles())
    add_secret = getattr(target_jar, "add_redaction_secret", None)
    if callable(add_secret) and callable(getattr(source_jar, "secret_values", None)):
        for sec in source_jar.secret_values() or ():
            add_secret(sec)
    for role in source_jar.available_roles():
        if role in existing_roles:
            continue
        sess = source_jar.get_session(role)
        if not sess:
            continue
        headers = sess.get("headers") or {}
        cookies = sess.get("cookies") or {}
        if not headers and not cookies:
            continue
        target_jar.set_session(
            role,
            headers=headers,
            cookies=cookies,
            user_id=sess.get("user_id"),
            username=sess.get("username"),
        )


_LOW_INFO_SEVERITIES = frozenset({"low", "info"})
_VERIFIER_BASE_ITERATIONS = 14
_VERIFIER_HIGH_MULTIHOP_ITERATIONS = 18
_VERIFIER_EXTENSION_ITERATIONS = 4
_STANDARD_EXTERNAL_HUNTER_ROLES = (
    "entrypoint_module",
    "sast_cluster",
    "sink_family",
    "variant_expansion",
)
_TRUTH_ANOMALY_AUTH_FRAMEWORKS = frozenset(
    {"shiro", "spring_security", "fastapi", "flask", "django"}
)
_PUBLIC_RULE_PREFIXES = (
    "/static",
    "/css",
    "/js",
    "/img",
    "/images",
    "/fonts",
    "/favicon",
    "/assets",
    "/public",
    "/health",
    "/login",
    "/logout",
    "/register",
    "/captcha",
)
_TERMINAL_VERIFICATION_STATUSES = frozenset(
    {
        "confirmed",
        "inconclusive",
        "needs_review",
        "static_reviewed",
        "live_confirmed",
        "unreproducible",
        "report_incomplete",
        "rejected_fp",
    }
)


def _is_verification_complete(finding: dict[str, Any]) -> bool:
    status = str(finding.get("verification_status") or "").strip().lower()
    return status in _TERMINAL_VERIFICATION_STATUSES


def _should_fast_path_low_info_verifier(finding: Mapping[str, Any]) -> bool:
    """Return True when a Critic-confirmed low/info finding can skip dynamic Verifier loops."""
    return (
        str(finding.get("severity") or "").strip().lower() in _LOW_INFO_SEVERITIES
        and finding.get("critic_verdict") in {"accepted", "downgraded"}
        and not _is_verification_complete(dict(finding))
    )


def _should_fast_path_verifier(
    finding: Mapping[str, Any], *, audit_domain: str = "security"
) -> bool:
    """Return True when a Critic-reviewed finding can skip dynamic Verifier execution."""
    if _should_fast_path_low_info_verifier(finding):
        return True
    return (
        effective_finding_domain(finding, audit_domain=audit_domain)
        in {"quality", "performance"}
        and finding.get("critic_verdict") in {"accepted", "downgraded"}
        and not _is_verification_complete(dict(finding))
    )


def _extract_truth_anomalies(truth_table: FrameworkTruthTable | None) -> list[str]:
    """Return repo-relative file paths for ground-truth anomalies to boost in slicing."""
    if truth_table is None:
        return []
    paths: set[str] = set()

    def _add(raw: Any) -> None:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        if norm:
            paths.add(norm)

    for site in truth_table.sql_binding_sites:
        if site.kind == "interpolated":
            _add(site.file_path)
    for info in truth_table.feature_flags.values():
        if isinstance(info, Mapping) and info.get("kind") == "feature" and info.get("enabled"):
            _add(info.get("file_path"))
    for rule in truth_table.filter_rules:
        if rule.auth_required or rule.framework not in _TRUTH_ANOMALY_AUTH_FRAMEWORKS:
            continue
        pattern = str(rule.pattern or "").strip().lower()
        if pattern in {"/**", "/*", "*"} or not pattern.startswith(_PUBLIC_RULE_PREFIXES):
            _add(rule.file_path)
    return sorted(paths)


def _evaluate_finding_confirmation(finding: Mapping[str, Any]) -> tuple[str, bool]:
    """Return (confirmation_state, is_verified) under the v14 zero-tolerance live gate."""
    if finding.get("critic_verdict") == "rejected_fp":
        return "rejected_fp", False
    tier = str(finding.get("verification_tier") or "unverified").strip().lower()
    v_status = str(finding.get("verification_status") or "").strip().lower()
    severity = str(finding.get("severity") or "").strip().lower()
    if tier == "unreproducible" or v_status in {"unreproducible", "report_incomplete"}:
        return "needs_review", False
    if severity in _HIGH_SEVERITIES and tier not in _LIVE_CONFIRMED_TIERS:
        return "needs_review", False
    if tier == "tier_a_live_verified" or v_status == "live_confirmed":
        return "confirmed", True
    if tier == "tier_a_poc":
        return (
            ("confirmed", True)
            if v_status in {"confirmed", "live_confirmed", ""}
            else ("needs_review", False)
        )
    if v_status == "confirmed":
        return "confirmed", True
    return "needs_review", False


def _finding_sink_file(finding: dict[str, Any]) -> str:
    chain = finding.get("evidence_chain") or ()
    if chain and isinstance(chain[-1], dict):
        return str(chain[-1].get("file_path") or "")
    return str(finding.get("file_path") or "")


def _collect_related_candidates(
    live_findings: list[dict[str, Any]],
    *,
    assigned_ids: list[str],
    files: set[str],
    assigned_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    assigned_set = set(assigned_ids)
    sink_files = {_finding_sink_file(f) for f in assigned_findings if _finding_sink_file(f)}
    cwes = {
        cwe
        for f in assigned_findings
        if (cwe := canonical_cwe(f.get("cwe_id"), f.get("title"))) is not None
    }
    related: list[dict[str, Any]] = []
    for candidate in live_findings:
        fid = candidate["finding_id"]
        if fid in assigned_set or candidate.get("critic_verdict") == "rejected_fp":
            continue
        cand_path = candidate.get("file_path") or ""
        cand_sink = _finding_sink_file(candidate)
        cand_cwe = canonical_cwe(candidate.get("cwe_id"), candidate.get("title"))
        if (
            cand_path in files
            or (cand_sink and cand_sink in sink_files)
            or (cand_cwe is not None and cand_cwe in cwes)
        ):
            related.append(
                {
                    "finding_id": fid,
                    "file_path": cand_path,
                    "line_start": candidate.get("line_start"),
                    "line_end": candidate.get("line_end"),
                    "symbol_name": candidate.get("symbol_name"),
                    "cwe_id": cand_cwe or candidate.get("cwe_id"),
                    "vulnerability_type": candidate.get("vulnerability_type"),
                    "title": candidate.get("title"),
                    "critic_verdict": candidate.get("critic_verdict"),
                }
            )
    return related


_TEST_FILENAME = re.compile(
    r"^(?:tests?|specs?)(?:[._-]|$)|[._-](?:tests?|specs?)$|(?:Tests?|Specs?)$"
)
_DEFAULT_PERSISTENT_SANDBOX = PersistentSandbox
_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT = run_hybrid_joern_enrichment


class TaskCompleteEvent(RuntimeEvent):
    event_type: Literal["task_complete"] = "task_complete"


class _ArbiterDecisionArgs(ToolArgs):
    decision: Literal["accept_override", "downgrade_override", "uphold_rejection"]
    reasoning: NonEmpty
    calibrated_severity: Literal["critical", "high", "medium", "low", "info"] | None = None


class _ArbiterDecisionTool(BaseAuditTool[_ArbiterDecisionArgs]):
    name = "submit_arbitration"
    description = "Submit the final arbitration decision for the disputed finding."
    args_model = _ArbiterDecisionArgs
    read_only = False

    async def execute(self, args: _ArbiterDecisionArgs) -> ToolExecutionResult:
        payload = {
            "artifact_type": "arbitration_decision",
            "decision": args.decision,
            "reasoning": args.reasoning,
            "calibrated_severity": args.calibrated_severity,
        }
        return ToolExecutionResult(
            content=json.dumps(payload, ensure_ascii=False),
            artifact=payload,
            terminal=True,
        )


_ARBITER_SYSTEM_PROMPT = (
    "You are a fresh-context security Arbiter resolving a single disputed finding where a Critic "
    "output rejected_fp or a severe severity downgrade despite strong deterministic call-chain "
    "or high/critical SAST evidence. Inspect ONLY the cited file lines and chain hops with "
    "read_code/trace_call_chain/symbol_nav (do NOT re-audit the repository). Zero-caller dead-code "
    "rejection applies ONLY to unexported/internal helpers — do NOT uphold rejection of exported "
    "HTTP/API/serverless request handlers (e.g. `(req, res)`, `http.ResponseWriter`, "
    "`handler(event, context)`, or framework controllers) merely because route registration lives "
    "outside the repository. Then call submit_arbitration with decision 'accept_override', "
    "'downgrade_override', or 'uphold_rejection' and concise reasoning."
)


def _extract_recon_routes(recon_model: object | None) -> list[dict] | None:
    if recon_model is None:
        return None
    routes: list[dict] = []
    seen: set[tuple[str, int, str, str]] = set()

    def _add(
        file_path: object,
        line: object,
        method: object,
        path: object,
        handler: object = None,
    ) -> None:
        fp = str(file_path or "").strip()
        p = str(path or "").strip()
        if not fp or not p:
            return
        m = str(method or "ANY").strip().upper() or "ANY"
        ln = int(line or 0)
        key = (fp, ln, m, p)
        if key in seen:
            return
        seen.add(key)
        entry: dict[str, object] = {"file_path": fp, "line": ln, "method": m, "path": p}
        if handler:
            entry["handler"] = str(handler)
        routes.append(entry)

    raw_routes = (
        recon_model.get("routes")
        if isinstance(recon_model, dict)
        else getattr(recon_model, "routes", None)
    )
    if isinstance(raw_routes, list):
        for route in raw_routes:
            if isinstance(route, dict):
                _add(
                    route.get("file_path"),
                    route.get("line"),
                    route.get("method"),
                    route.get("path"),
                    route.get("handler"),
                )

    if isinstance(recon_model, dict):
        for anomaly in recon_model.get("route_anomalies") or ():
            if isinstance(anomaly, dict):
                _add(
                    anomaly.get("file_path"),
                    anomaly.get("line"),
                    anomaly.get("method"),
                    anomaly.get("path"),
                )
        for ep in recon_model.get("entrypoints") or ():
            if not isinstance(ep, dict) or ep.get("kind") != "route":
                continue
            sym = str(ep.get("symbol") or "").strip()
            parts = sym.split(None, 1)
            if len(parts) == 2 and parts[1].startswith("/"):
                _add(ep.get("file_path"), ep.get("line"), parts[0], parts[1])
    return routes or None


def _build_index(root, database, *, exclude_patterns, target_files, cancel_check):
    # Build and close on the writer thread. The event loop opens its own SQLite connection.
    with CodeIndex(root, database) as writer:
        writer._db.set_progress_handler(cancel_check, 1000)
        return writer.build(exclude_patterns=exclude_patterns, target_files=target_files)


def _candidate_test_files(file_path: str | None, tests: list[PurePosixPath]) -> list[str]:
    """Prefer a test of the same file, then its module, breaking ties by directory distance."""
    if not file_path:
        return []
    source = PurePosixPath(file_path)
    stem, module = source.stem.casefold(), source.parent.name.casefold()
    matches = []
    for test in tests:
        path = test.as_posix()
        if (
            test.suffix not in {".py", ".js", ".cjs", ".mjs"}
            or not TEST_PATH.search(path)
            or "/components/debug/" in f"/{path.casefold()}"
        ):
            continue
        folders = {part.casefold() for part in test.parent.parts}
        if folders.isdisjoint(
            {"test", "tests", "spec", "specs", "__tests__"}
        ) and not _TEST_FILENAME.search(test.stem):
            continue
        name = re.sub(
            r"^(?:tests?|specs?)[_.-]|[_.-]?(?:tests?|specs?)$", "", test.stem, flags=re.I
        ).casefold()
        if name in (stem, f"test{stem}", f"spec{stem}"):
            rank = 0
        elif stem in folders or re.search(rf"(?:^|[_.-]){re.escape(stem)}(?:[_.-]|$)", name):
            rank = 1
        elif module and (module in folders or name == module):
            rank = 2
        else:
            continue
        common = PurePosixPath(posixpath.commonpath((source.parent, test.parent)))
        distance = len(source.parent.parts) + len(test.parent.parts) - 2 * len(common.parts)
        matches.append((rank, distance, path))
    return [path for _, _, path in sorted(matches)[:5]]


def _build_role_overrides(
    llm_service: LLMService, role_routing: dict[str, dict[str, str | None]] | None
) -> dict[ModelRole, LLMService]:
    if not role_routing:
        return {}
    overrides: dict[ModelRole, LLMService] = {}
    base_user_config = getattr(llm_service, "_user_config", None) or {}
    shared_scope = getattr(llm_service, "_masking_scope", None)
    adapter_factory = getattr(llm_service, "adapter_factory", None)
    for role_name in ("architect", "hunter", "critic", "verifier"):
        spec = role_routing.get(role_name)
        if not isinstance(spec, dict):
            continue
        model = (spec.get("model") or spec.get("llmModel") or "").strip()
        effort = (
            spec.get("reasoning_effort")
            or spec.get("reasoningEffort")
            or spec.get("llmReasoningEffort")
            or ""
        ).strip()
        if not model and not effort:
            continue
        cloned = deepcopy(base_user_config)
        llm_cfg = cloned.setdefault("llmConfig", {})
        if model:
            llm_cfg["llmModel"] = model
        if effort:
            llm_cfg["llmReasoningEffort"] = effort
        routed = LLMService(user_config=cloned, masking_scope=shared_scope)
        if adapter_factory is not None:
            routed.adapter_factory = adapter_factory
        overrides[ModelRole(role_name)] = routed
    return overrides


def _format_counter_evidence(items: list[dict]) -> list[str]:
    formatted: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            text = str(item).strip()
            if text:
                formatted.append(text)
            continue
        primary = str(
            item.get("evidence") or item.get("reason") or item.get("detail") or ""
        ).strip()
        loc = str(item.get("file_path") or "").strip()
        line = item.get("line_start") or item.get("line")
        if loc and line:
            prefix = f"{loc}:{line}"
            formatted.append(f"{prefix} {primary}".strip() if primary else prefix)
        elif primary:
            formatted.append(primary)
        else:
            formatted.append(json.dumps(item, ensure_ascii=False))
    return formatted


def _append_reasoning_notes(existing: str | None, notes: list[str]) -> str | None:
    clean_notes = [note.strip() for note in notes if note and note.strip()]
    if not clean_notes:
        return existing
    base = (existing or "").strip()
    missing = [note for note in clean_notes if note not in base]
    if not missing:
        return existing
    suffix = " | ".join(missing)
    return f"{base}\n[Balanced FP Gate] {suffix}" if base else f"[Balanced FP Gate] {suffix}"


def _sanitize_ux_string(text: str, root: Path | None) -> str:
    cleaned = redact_secret_text(redact_secrets(text))
    if root is not None:
        for candidate in (str(root), str(root.resolve(strict=False))):
            if candidate and candidate in cleaned:
                cleaned = cleaned.replace(candidate, "<repo>")
    return cleaned


def _sanitize_ux_value(value: Any, root: Path | None) -> Any:
    if isinstance(value, str):
        return _sanitize_ux_string(value, root)
    if isinstance(value, list):
        return [_sanitize_ux_value(item, root) for item in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_ux_value(v, root) for k, v in value.items()}
    return value


def _items_from_collection(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        values = raw.values()
    elif isinstance(raw, (list, tuple)):
        values = raw
    else:
        return []
    out: list[dict[str, Any]] = []
    for item in values:
        if isinstance(item, dict):
            out.append(item)
        elif hasattr(item, "model_dump"):
            out.append(item.model_dump())
    return out


def _compute_file_hashes(root: Path, rel_paths: Iterable[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for raw in rel_paths:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm in hashes:
            continue
        resolved, safe_rel, err = _resolve_safe_path(root, norm)
        if err or resolved is None or not resolved.is_file():
            continue
        try:
            digest = hashlib.sha256()
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    digest.update(chunk)
            hashes[safe_rel or norm] = digest.hexdigest()
        except OSError:
            continue
    return hashes


def _lower_severity(left: str, right: str) -> str:
    return left if _SEVERITY_RANK.get(left, 2) <= _SEVERITY_RANK.get(right, 2) else right


def _merge_counter_evidence(
    primary_items: list[dict[str, Any]], secondary_items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in (*primary_items, *secondary_items):
        key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


_SLICE_MEMORY_REVIEW_FIELDS = frozenset(
    {
        "critic_verdict",
        "critic_confidence",
        "critic_reasoning",
        "counter_evidence",
        "verification_tier",
        "verification_status",
        "poc_script",
        "poc_output",
        "reproduction_steps",
        "expected_observation",
        "verification_artifact",
        "blind_repro",
        "fingerprint",
    }
)


def _strip_review_fields_for_slice_memory(finding: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: deepcopy(v) for k, v in finding.items() if k not in _SLICE_MEMORY_REVIEW_FIELDS}
    cleaned["hard_gate_passed"] = bool(finding.get("hard_gate_passed", True))
    return cleaned


def _is_recoverable_ephemeral_sandbox_checkpoint(checkpoint: dict | None) -> bool:
    if not isinstance(checkpoint, dict):
        return False
    state = checkpoint.get("state")
    if not isinstance(state, dict):
        return False
    error_text = str(state.get("error") or "")
    if (
        "Unconfirmed outcome for sandbox_exec" in error_text
        or "Unconfirmed outcome for sandbox_http" in error_text
    ):
        return True
    in_flight = state.get("in_flight_write")
    pending = state.get("pending") or []
    if in_flight and pending and isinstance(pending[0], dict):
        call = pending[0]
        fn = call.get("function") or {}
        if call.get("id") == in_flight and fn.get("name") in {"sandbox_exec", "sandbox_http"}:
            return True
    return False


_MAX_POISONING_IN_NODE_RETRIES = 2
_MAX_POISONING_TOTAL_RETRIES = 3


def _is_recoverable_poisoning_checkpoint(checkpoint: dict | None) -> bool:
    if not isinstance(checkpoint, dict) or checkpoint.get("status") != "failed":
        return False
    state = checkpoint.get("state")
    if not isinstance(state, dict):
        return False
    if not state.get("retryable", True) or state.get("in_flight_write"):
        return False
    if state.get("submitted_artifacts"):
        return False
    if int(checkpoint.get("auto_retry_count") or 0) >= _MAX_POISONING_TOTAL_RETRIES:
        return False
    return is_context_poisoning_error(state.get("error"))


class AuditOrchestrator:
    def __init__(
        self,
        config: AuditPipelineConfig,
        llm_service: LLMService,
        *,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        on_state_sync: StateSync | None = None,
        on_checkpoint: CheckpointSaver | None = None,
        on_steering_check: SteeringCheck | None = None,
    ):
        self.config = config
        self.root = config.project_root.resolve(strict=True)
        self.external_pack: ExternalPack = load_external_pack()
        self.bus = event_bus if event_bus is not None else TaskEventBus(config.task_id)
        if self.bus.task_id != config.task_id:
            raise ValueError("Event bus and pipeline must belong to the same task")
        self.cancel = cancel_event if cancel_event is not None else asyncio.Event()
        self.on_state_sync = on_state_sync
        self.on_checkpoint = on_checkpoint
        if on_steering_check is None:
            bound = _steering_callback_var.get()
            if bound is not None and bound[0] == config.task_id:
                on_steering_check = bound[1]
        self.on_steering_check = on_steering_check
        self.steering_directives: list[str] = []
        self.engine_overrides: dict[str, str] = {}
        self._paused = False
        self._pause_poll_interval = 0.2
        self.checkpoint_lock = asyncio.Lock()
        self._last_checkpoint_board: dict | None = None
        self._checkpoint_warning_count = 0
        self.agent_checkpoints: dict[str, dict] = {}
        self.slice_checkpoints: dict[str, dict] = {}
        self.finding_checkpoints: dict[tuple[str, str], dict] = {}
        self.baseline_completed = False
        self.architect_completed = False
        role_overrides = _build_role_overrides(llm_service, config.role_routing)
        self._secondary_critic_llm = getattr(config, "secondary_critic_llm", None)
        if isinstance(getattr(config, "role_overrides", None), dict):
            for key, svc in config.role_overrides.items():
                role_key = key if isinstance(key, ModelRole) else ModelRole(str(key))
                role_overrides[role_key] = svc
        elif getattr(config, "role_models", None):
            extra_overrides, secondary_llm = build_role_llm_overrides(
                llm_service,
                role_models=config.role_models,
                legacy_role_routing=config.role_routing,
            )
            role_overrides.update(extra_overrides)
            if self._secondary_critic_llm is None and secondary_llm is not None:
                self._secondary_critic_llm = secondary_llm
        self.budget = AuditTokenBudget(
            config.token_budget or None,
            max_cost_usd=config.max_cost_usd,
        )
        self._role_overrides = role_overrides
        self._default_llm = llm_service
        self._tier_llms = build_adaptive_tier_llms(
            llm_service,
            role_models=getattr(config, "role_models", None),
            legacy_role_routing=getattr(config, "role_routing", None),
        )
        self.gateway = AuditGateway(
            llm_service,
            self.budget,
            role_overrides=role_overrides,
            cancel_event=self.cancel,
        )
        self.slots = asyncio.Semaphore(config.max_concurrency)
        self.audit_domain = normalize_audit_domain(getattr(config, "audit_domain", None))
        self.slicer = RiskWeightedSlicer(config.audit_profile, audit_domain=self.audit_domain)
        self.framework_truth: FrameworkTruthTable | None = None
        self.hard_gate = HardGateValidator(
            self.root,
            framework_truth=self.framework_truth,
            audit_domain=self.audit_domain,
        )
        self._second_order_seeds: list[dict[str, Any]] = []
        self._business_logic_seeds: list[dict[str, Any]] = []
        self._fullstack_seeds: list[dict[str, Any]] = []
        self._server_only_storage_facts: list[dict[str, Any]] = []
        self._triage_memory_digest: str = ""
        self._raw_route_matrix: dict[str, Any] | None = None
        self._live_cfg_last: Any = None
        self._live_sessions: Any = None
        self._repro_llm: Any = None
        self.root_node = AgentTreeNodeRecord(
            agent_id="orchestrator", role="orchestrator", name="Audit orchestrator"
        )
        self.nodes = {self.root_node.agent_id: self.root_node}
        self.phase: Phase = "baseline"
        self.status = "running"
        self.error: str | None = None
        self.warnings: list[str] = []
        self.repo_stats = {"commit_sha": config.commit_sha} if config.commit_sha else {}
        self._effective_target_files: list[str] | None = (
            list(config.target_files) if config.target_files is not None else None
        )
        self.in_scope_files: set[str] | None = None
        self.recon_model: dict | None = None
        self.sandbox = None
        self._owns_sandbox: bool = False
        self._owned_sandbox = None
        self._sandbox_languages: list[str] = []
        self._baseline_had_sandbox: bool = False
        self._sandbox_lock = asyncio.Lock()
        self._shared_live_app: SharedVerifierAppSession | None = None
        self._shared_live_app_attempted: bool = False
        self._shared_live_app_lock = asyncio.Lock()
        self._resources: AsyncExitStack | None = None
        self.custom_rules = None
        self.taint_backend = None
        self.taint_ready = False
        self.engine_selection: dict | None = None
        self.degraded = False
        self.degraded_reason: str | None = None
        self.p0_signals: set[str] = set()
        self.budget_limited = False
        self.partial = False
        self.started = False
        self._run_started: float | None = None
        self._prior_duration_ms = 0
        self.coverage_ledger = None
        self.call_supergraph: CallSupergraph | None = None
        self._diff_scope: DiffScope | None = None
        self.call_chains: list[TracedCallChain] = []
        self.compositional_summaries: dict[str, object] = {}
        self._hybrid_joern_flows_by_slice: dict[str, list[dict[str, Any]]] = {}
        self._hybrid_joern_flows: list[dict[str, Any]] = []
        self.tool_memo = ToolResultMemo()
        self.shared_context_prefix: str = ""
        self._arbitrations: list[dict] = []
        self._dual_critic_decisions: list[dict] = []
        self._dual_critic_arbitrations: int = 0
        self._scope_file_hashes: dict[str, str] = {}
        self._auth_config_fp: str | None = None
        self._streaming_critic_locks: dict[str, asyncio.Lock] = {}
        self._streaming_active = False
        self._used_streaming = False
        self._ensemble_state: dict[str, Any] = {}
        self._last_progress_signature: tuple | None = None
        self._last_progress_at: str = datetime.now(UTC).isoformat()

    def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str:
        effective = (
            apply_prompt_template_guidance(
                prompt,
                self.config.prompt_template_content,
                self.config.prompt_template_name,
                audit_domain=getattr(self, "audit_domain", "security"),
            )
            if include_template
            else prompt
        )
        return apply_output_language_directive(effective, self.config.output_language)

    def _prompt_template_meta(self) -> dict[str, str | None] | None:
        if not self.config.prompt_template_id and not self.config.prompt_template_name:
            return None
        return {
            "id": self.config.prompt_template_id,
            "name": self.config.prompt_template_name,
        }

    async def _event(self, kind, message, **payload):
        await self.bus.publish(
            RuntimeEvent(
                task_id=self.config.task_id,
                agent_id=self.root_node.agent_id,
                agent_role="orchestrator",
                phase=self.phase,
                event_type=kind,
                message=message,
                payload=payload,
            )
        )

    async def _warn(self, text):
        self.warnings.append(text)
        await self._event("warning", text)

    def _mark_superseded(self, slices: list[dict]) -> None:
        if not any(node.status in _FAILED_ATTEMPTS for node in self.nodes.values()):
            return
        completed_slices = {
            s["slice_id"]: s["assigned_agent_id"] for s in slices if s["status"] == "completed"
        }
        reviewed = {"critic": set(), "verifier": set()}
        # A later failed re-verification of an inconclusive result is still outstanding.
        for node in reversed(self.nodes.values()):
            if node.role in reviewed and node.status == "completed":
                reviewed[node.role].update(node.checkpoint_state.get("finding_ids", ()))
            if node.status not in _FAILED_ATTEMPTS:
                continue
            if node.role == "hunter":
                covered = (
                    node.slice_id in completed_slices
                    and completed_slices[node.slice_id] != node.agent_id
                )
            else:
                ids = node.checkpoint_state.get("finding_ids", ())
                covered = node.role in reviewed and ids and reviewed[node.role].issuperset(ids)
            if covered:
                node.status = "superseded"
                node.checkpoint_state = _compact_agent_checkpoint(
                    node.checkpoint_state, node.status
                )

    def _has_unrecovered_partial_work(self, board_snap: dict) -> bool:
        slices = list(board_snap.get("slices", {}).values())
        self._mark_superseded(slices)
        if any(s.get("status") not in {"completed", "skipped_scope"} for s in slices):
            return True
        if any(
            node.role != "orchestrator" and node.status in _FAILED_ATTEMPTS
            for node in self.nodes.values()
        ):
            return True
        if self.config.audit_profile != "quick" and any(
            bool(f.get("hard_gate_passed")) and f.get("critic_verdict") is None
            for f in board_snap.get("findings", {}).values()
        ):
            return True
        return False

    def _sync_phase0_ux_stats(self) -> None:
        if not isinstance(self.recon_model, dict):
            return
        scan_breakdown = self.recon_model.get("scan_breakdown")
        if isinstance(scan_breakdown, dict) and not isinstance(
            self.repo_stats.get("scan_breakdown"), dict
        ):
            self.repo_stats["scan_breakdown"] = deepcopy(scan_breakdown)
        baseline_map = self.recon_model.get("baseline_project_map")
        if isinstance(baseline_map, dict) and not isinstance(
            self.repo_stats.get("project_map"), dict
        ):
            self.repo_stats["project_map"] = deepcopy(baseline_map)
        summary = self.recon_model.get("summary")
        if isinstance(summary, dict) and "poisoning_alerts_count" in summary:
            raw_count = summary.get("poisoning_alerts_count")
            if isinstance(raw_count, int) and not isinstance(raw_count, bool):
                self.repo_stats["poisoning_alerts_count"] = raw_count

    def _apply_architecture_plan_artifacts(self, plan_artifact: dict[str, Any]) -> None:
        if not isinstance(plan_artifact, dict):
            return
        root = getattr(self, "root", None)
        raw_recon = plan_artifact.get("entrypoint_reconciliation")
        if isinstance(raw_recon, dict):
            added_items = [
                _sanitize_ux_string(str(item), root).strip()
                for item in (raw_recon.get("added_items") or ())
                if str(item).strip()
            ]
            removed_items = [
                _sanitize_ux_string(str(item), root).strip()
                for item in (raw_recon.get("removed_items") or ())
                if str(item).strip()
            ]
            self.repo_stats["entrypoint_reconciliation"] = {
                "scanned_count": int(raw_recon.get("scanned_count") or 0),
                "added_from_code": int(raw_recon.get("added_from_code") or 0),
                "removed_non_entrypoints": int(raw_recon.get("removed_non_entrypoints") or 0),
                "final_audit_count": int(raw_recon.get("final_audit_count") or 0),
                "added_items": added_items,
                "removed_items": removed_items,
            }

        raw_flows = plan_artifact.get("high_risk_flows")
        if isinstance(raw_flows, list):
            flows = [
                _sanitize_ux_string(str(flow), root).strip()
                for flow in raw_flows
                if str(flow).strip()
            ]
            if flows:
                self.repo_stats["high_risk_flows"] = flows

        raw_map = plan_artifact.get("project_map")
        if isinstance(raw_map, dict):
            baseline = (
                deepcopy(self.recon_model["baseline_project_map"])
                if isinstance(self.recon_model, dict)
                and isinstance(self.recon_model.get("baseline_project_map"), dict)
                else deepcopy(self.repo_stats.get("project_map"))
                if isinstance(self.repo_stats.get("project_map"), dict)
                else {}
            )
            arch_cj = (
                raw_map.get("crown_jewels") if isinstance(raw_map.get("crown_jewels"), dict) else {}
            )
            base_cj = (
                baseline.get("crown_jewels")
                if isinstance(baseline.get("crown_jewels"), dict)
                else {}
            )
            merged_controls = (
                raw_map.get("security_controls")
                if isinstance(raw_map.get("security_controls"), list)
                and raw_map.get("security_controls")
                else baseline.get("security_controls")
                if isinstance(baseline.get("security_controls"), list)
                and baseline.get("security_controls")
                else [
                    {
                        "name": str(d.get("name") or d.get("category") or "control"),
                        "category": str(d.get("category") or "other"),
                        "scope": str(d.get("scope") or ""),
                        "file_path": str(d.get("file_path") or ""),
                        "line": int(d["line_start"]) if d.get("line_start") else None,
                        "status": "verified",
                    }
                    for d in (plan_artifact.get("defense_primitives") or ())
                    if isinstance(d, dict)
                ]
            )
            merged = {
                "source": str(raw_map.get("source") or "architect"),
                "system_overview": (
                    str(raw_map.get("system_overview") or "").strip()
                    or str(baseline.get("system_overview") or "")
                ),
                "modules": (
                    raw_map["modules"]
                    if isinstance(raw_map.get("modules"), list) and raw_map["modules"]
                    else baseline.get("modules") or []
                ),
                "roles_and_identities": (
                    raw_map["roles_and_identities"]
                    if isinstance(raw_map.get("roles_and_identities"), list)
                    and raw_map["roles_and_identities"]
                    else baseline.get("roles_and_identities") or []
                ),
                "trust_boundaries": (
                    raw_map["trust_boundaries"]
                    if isinstance(raw_map.get("trust_boundaries"), list)
                    and raw_map["trust_boundaries"]
                    else baseline.get("trust_boundaries") or []
                ),
                "crown_jewels": {
                    "data_and_storage": (
                        arch_cj["data_and_storage"]
                        if isinstance(arch_cj.get("data_and_storage"), list)
                        and arch_cj["data_and_storage"]
                        else base_cj.get("data_and_storage") or []
                    ),
                    "credentials_and_secrets": (
                        arch_cj["credentials_and_secrets"]
                        if isinstance(arch_cj.get("credentials_and_secrets"), list)
                        and arch_cj["credentials_and_secrets"]
                        else base_cj.get("credentials_and_secrets") or []
                    ),
                },
                "security_controls": merged_controls,
            }
            self.repo_stats["project_map"] = _sanitize_ux_value(merged, root)

    def _gateway_for_adaptive_role(
        self,
        role: ModelRole,
        *,
        slice_priority: str = "P1",
        slice_type: str = "",
        hop_count: int = 0,
        severity: str = "",
        critic_disagreement: bool = False,
    ) -> AuditGateway:
        base_gateway = self.gateway
        overrides = getattr(base_gateway, "_overrides", getattr(self, "_role_overrides", {}))
        default_llm = getattr(self, "_default_llm", base_gateway.service)
        selected = select_adaptive_role_llm(
            role,
            overrides,
            default_llm,
            tier_llms=getattr(self, "_tier_llms", None),
            slice_priority=slice_priority,
            slice_type=slice_type,
            hop_count=hop_count,
            severity=severity,
            critic_disagreement=critic_disagreement,
        )
        if selected is base_gateway.for_role(role):
            return base_gateway
        return AuditGateway(
            selected,
            self.budget,
            role_overrides={role: selected},
            cancel_event=self.cancel,
        )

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
            state, is_verified = _evaluate_finding_confirmation(finding)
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
                and _evaluate_finding_confirmation(f)[1]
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

    def _server_only_facts_for_prompt(
        self,
        files: Sequence[str] | set[str],
        *,
        texts: Iterable[str] = (),
        limit: int = 16,
    ) -> list[dict[str, Any]]:
        raw_facts = list(getattr(self, "_server_only_storage_facts", ()) or ())
        if not raw_facts:
            bridges = self.repo_stats.get("second_order_bridges")
            if isinstance(bridges, Mapping):
                raw_facts = list(bridges.get("server_only_storage_facts") or ())
        if not raw_facts and isinstance(self.recon_model, Mapping):
            raw_facts = list(self.recon_model.get("server_only_storage_facts") or ())
        if not raw_facts:
            return []
        file_set = {str(p).replace("\\", "/").lstrip("./") for p in files if p}
        blob = " ".join(str(t or "").lower() for t in texts)
        matched: list[dict[str, Any]] = []
        others: list[dict[str, Any]] = []
        for fact in raw_facts:
            if not isinstance(fact, Mapping):
                continue
            item = dict(fact)
            writers = {
                str(w).replace("\\", "/").lstrip("./") for w in (item.get("writer_files") or ())
            }
            target_name = str(item.get("target_name") or "").lower()
            columns = [str(c).lower() for c in (item.get("columns") or ())]
            is_hit = (
                bool(file_set and writers.intersection(file_set))
                or (bool(target_name) and target_name in blob)
                or any(col and col in blob for col in columns)
            )
            (matched if is_hit else others).append(item)
        return [*matched, *others][:limit]

    def _live_guarded_routes_for_prompt(
        self,
        files: Sequence[str] | set[str],
        *,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        probe = self.repo_stats.get("live_authz_probe")
        if not isinstance(probe, Mapping):
            return []
        raw_guarded = probe.get("guarded_routes") or ()
        if not raw_guarded:
            return []
        file_set = {str(p).replace("\\", "/").lstrip("./") for p in files if p}
        matched: list[dict[str, Any]] = []
        others: list[dict[str, Any]] = []
        for entry in raw_guarded:
            if not isinstance(entry, Mapping):
                continue
            item = {
                "method": entry.get("method"),
                "path": entry.get("path"),
                "verdict": entry.get("verdict"),
                "reason": entry.get("reason"),
            }
            if entry.get("file_path"):
                item["file_path"] = entry.get("file_path")
            if entry.get("status_code") is not None:
                item["status_code"] = entry.get("status_code")
            norm_file = str(entry.get("file_path") or "").replace("\\", "/").lstrip("./")
            (matched if (norm_file and norm_file in file_set) else others).append(item)
        return [*matched, *others][:limit]

    async def _annotate_triage_memory_matches(
        self,
        findings: Sequence[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        project_id = getattr(self.config, "project_id", None)
        if (
            not project_id
            or not findings
            or not getattr(self.config, "enable_project_security_memory", True)
        ):
            return list(findings)

        def _match_all() -> dict[str, dict[str, Any]]:
            mem = ProjectSecurityMemory()
            matches: dict[str, dict[str, Any]] = {}
            for item in findings:
                fid = str(item.get("finding_id") or "")
                if not fid:
                    continue
                hit = mem.match_triage_memory(str(project_id), item)
                if isinstance(hit, dict) and hit.get("verdict") == "false_positive":
                    matches[fid] = hit
            return matches

        try:
            matches = await asyncio.to_thread(_match_all)
        except Exception:
            return list(findings)
        if not matches:
            return list(findings)

        updated_list: list[dict[str, Any]] = []
        board_updates: dict[str, tuple[list[dict[str, Any]], str | None]] = {}
        for item in findings:
            fid = str(item.get("finding_id") or "")
            hit = matches.get(fid)
            if hit is None:
                updated_list.append(item)
                continue
            match_kind = str(hit.get("match_kind") or "memory")
            reason = str(hit.get("triage_reason") or "").strip()
            note_text = str(hit.get("note") or "").strip()
            msg = f"Prior human-confirmed false_positive ({match_kind})"
            if reason:
                msg += f": {reason}"
            if note_text:
                msg += f" ({note_text})"
            copied = dict(item)
            counter = list(copied.get("counter_evidence") or ())
            if not any(
                isinstance(e, Mapping)
                and e.get("source") == "project_triage_memory"
                and e.get("evidence") == msg
                for e in counter
            ):
                counter.append({"source": "project_triage_memory", "evidence": msg})
            copied["counter_evidence"] = counter
            copied["critic_reasoning"] = _append_reasoning_notes(
                copied.get("critic_reasoning"), [f"[project_triage_memory] {msg}"]
            )
            board_updates[fid] = (counter, copied["critic_reasoning"])
            updated_list.append(copied)

        if board_updates and hasattr(self, "board"):
            async with self.board._lock:
                for fid, (counter, reasoning) in board_updates.items():
                    cand = self.board._state.findings.get(fid)
                    if cand is not None:
                        cand.counter_evidence = counter
                        cand.critic_reasoning = reasoning
        return updated_list

    async def _run_wave14b_analyzers(
        self,
        raw_route_matrix: dict[str, Any] | None = None,
    ) -> None:
        """Run deterministic Wave 14B analyzers off the event loop without double-scanning."""
        route_matrix = raw_route_matrix
        if route_matrix is None:
            route_matrix = await asyncio.to_thread(extract_route_matrix, self.root)
        raw_routes = (
            route_matrix.get("routes") if isinstance(route_matrix, Mapping) else route_matrix
        )

        def _norm_rel(value: Any) -> str:
            text = str(value or "").replace("\\", "/").strip()
            while text.startswith("./"):
                text = text[2:]
            return text

        scoped_routes = [
            r
            for r in (raw_routes or ())
            if isinstance(r, Mapping)
            and (
                self.in_scope_files is None or _norm_rel(r.get("file_path")) in self.in_scope_files
            )
        ]
        scoped_matrix: dict[str, Any] = (
            {**route_matrix, "routes": scoped_routes}
            if isinstance(route_matrix, Mapping)
            else {"routes": scoped_routes}
        )

        # 1. Storage-mediated second-order bridges & server-only storage counter-evidence.
        so_report = await asyncio.to_thread(
            build_second_order_bridges,
            self.root,
            route_matrix=scoped_matrix,
            call_supergraph=self.call_supergraph,
        )
        so_dict = so_report.to_dict()
        server_only_facts = _sanitize_ux_value(
            list(so_dict.get("server_only_storage_facts") or ())[:60], self.root
        )
        self._server_only_storage_facts = server_only_facts
        self._second_order_seeds = _sanitize_ux_value(so_report.to_slice_seeds()[:40], self.root)
        self.repo_stats["second_order_bridges"] = _sanitize_ux_value(
            {
                "summary": dict(so_dict.get("summary") or {}),
                "second_order_chains": list(so_dict.get("second_order_chains") or ())[:60],
                "server_only_storage_facts": server_only_facts,
                "notes": list(so_dict.get("notes") or ())[:20],
            },
            self.root,
        )
        if isinstance(self.recon_model, dict) and server_only_facts:
            self.recon_model["server_only_storage_facts"] = list(server_only_facts)

        # 2. Business logic hypotheses (reuse recon_model output when already computed).
        if isinstance(self.recon_model, dict) and "business_logic_anomalies" in self.recon_model:
            bl_anomalies = list(self.recon_model.get("business_logic_anomalies") or ())
        else:
            bl_anomalies = await asyncio.to_thread(
                analyze_business_logic_anomalies, self.root, scoped_routes
            )
            if self.in_scope_files is not None:
                bl_anomalies = [
                    a
                    for a in bl_anomalies
                    if isinstance(a, Mapping)
                    and _norm_rel(a.get("file_path")) in self.in_scope_files
                ]
        bl_seeds = build_business_logic_slice_seeds({"business_logic_anomalies": bl_anomalies})
        by_kind: dict[str, int] = defaultdict(int)
        for item in bl_anomalies:
            if isinstance(item, Mapping):
                by_kind[str(item.get("kind") or "unknown")] += 1
        self._business_logic_seeds = _sanitize_ux_value(bl_seeds[:40], self.root)
        self.repo_stats["business_logic_hypotheses"] = _sanitize_ux_value(
            {
                "summary": {
                    "anomalies_count": len(bl_anomalies),
                    "seeds_count": len(bl_seeds),
                    "by_kind": dict(sorted(by_kind.items())),
                },
                "anomalies": bl_anomalies[:40],
                "slice_seeds": self._business_logic_seeds,
            },
            self.root,
        )

        # 3. Gadget-chain reachable SCA.
        sast_signals: list[Any] = []
        if hasattr(self, "board"):
            board_snap = await self.board.to_snapshot()
            sast_signals = list((board_snap.get("signals") or {}).values())
        gadget_report = await asyncio.to_thread(
            analyze_gadget_reachability,
            self.root,
            call_supergraph=self.call_supergraph,
            sast_signals=sast_signals,
        )
        self.repo_stats["gadget_reachability"] = _sanitize_ux_value(
            {
                "summary": dict(gadget_report.get("summary") or {}),
                "gadgets": list(gadget_report.get("gadgets") or ())[:60],
                "dependencies_count": len(gadget_report.get("dependencies_scanned") or ()),
            },
            self.root,
        )

        # 4. Fullstack frontend <-> backend gaps.
        fs_report = await asyncio.to_thread(
            analyze_fullstack_gaps, self.root, route_matrix=scoped_matrix
        )
        fs_seeds = build_fullstack_slice_seeds(fs_report)
        self._fullstack_seeds = _sanitize_ux_value(fs_seeds[:40], self.root)
        self.repo_stats["fullstack_gaps"] = _sanitize_ux_value(
            {
                "summary": dict(fs_report.get("summary") or {}),
                "frontend_only_authz_gaps": list(fs_report.get("frontend_only_authz_gaps") or ())[
                    :40
                ],
                "stored_dom_xss_candidates": list(fs_report.get("stored_dom_xss_candidates") or ())[
                    :40
                ],
                "client_sinks": list(fs_report.get("client_sinks") or ())[:40],
                "slice_seeds": self._fullstack_seeds,
            },
            self.root,
        )

    def _refresh_stage_telemetry(self, snapshot: dict[str, Any] | None = None) -> None:
        if snapshot is not None:
            slices = _items_from_collection(snapshot.get("slices"))
            signals = _items_from_collection(snapshot.get("signals"))
            findings = _items_from_collection(snapshot.get("findings"))
        elif hasattr(self, "board") and hasattr(self.board, "_state"):
            state = self.board._state
            slices = _items_from_collection(state.slices)
            signals = _items_from_collection(state.signals)
            findings = _items_from_collection(state.findings)
        else:
            slices, signals, findings = [], [], []

        root = getattr(self, "root", None)
        if signals:
            scan_breakdown = self.repo_stats.get("scan_breakdown")
            if not isinstance(scan_breakdown, dict):
                scan_breakdown = {
                    "files_scanned": int(self.repo_stats.get("indexed_files") or 0),
                    "entrypoints_total": 0,
                    "entrypoint_dir_count": 0,
                    "entrypoint_dirs": [],
                    "dangerous_ops_total": 0,
                    "dangerous_op_categories": 0,
                    "dangerous_ops": [],
                    "signal_rules": [],
                }
                self.repo_stats["scan_breakdown"] = scan_breakdown
            known_labels: dict[str, str] = {}
            for src_rules in (
                (self.recon_model or {}).get("scan_breakdown", {}).get("signal_rules")
                if isinstance(self.recon_model, dict)
                else (),
                scan_breakdown.get("signal_rules") or (),
            ):
                if isinstance(src_rules, list):
                    for row in src_rules:
                        if isinstance(row, dict) and row.get("rule_id") and row.get("label"):
                            known_labels.setdefault(str(row["rule_id"]), str(row["label"]))

            rule_files: dict[str, set[str]] = defaultdict(set)
            rule_hits: dict[str, int] = defaultdict(int)
            rule_triaged: dict[str, int] = defaultdict(int)
            rule_labels: dict[str, str] = {}
            for sig in signals:
                rid = str(sig.get("rule_id") or sig.get("cwe_id") or "signal")
                rule_hits[rid] += 1
                fp = str(sig.get("file_path") or "").strip()
                if fp:
                    rule_files[rid].add(fp)
                if str(sig.get("triage_status") or "pending") != "pending":
                    rule_triaged[rid] += 1
                if rid not in rule_labels:
                    if rid in known_labels:
                        rule_labels[rid] = known_labels[rid]
                    else:
                        first_line = str(sig.get("message") or "").splitlines()[0:1]
                        raw_label = first_line[0].strip() if first_line else rid
                        rule_labels[rid] = _sanitize_ux_string(raw_label or rid, root)[:120]

            scan_breakdown["signal_rules"] = [
                {
                    "rule_id": rid,
                    "label": rule_labels.get(rid) or rid,
                    "files_count": len(rule_files[rid]),
                    "hits": hits,
                    "triaged": rule_triaged[rid],
                }
                for rid, hits in sorted(rule_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:50]
            ]

        completed_durations = [
            int(s.get("duration_ms") or 0)
            for s in slices
            if s.get("status") == "completed" and int(s.get("duration_ms") or 0) > 0
        ]
        remaining_count = sum(1 for s in slices if s.get("status") in {"pending", "running"})
        concurrency = max(1, int(getattr(self.config, "max_concurrency", 1) or 1))
        if self.status != "running" or remaining_count == 0 or not completed_durations:
            eta_seconds: int | None = None
        else:
            median_ms = statistics.median(completed_durations[-20:])
            eta_seconds = int(round((median_ms / 1000.0) * remaining_count / concurrency))

        arbitrations = self._arbitrations or self.repo_stats.get("arbitrations") or ()
        nodes = getattr(self, "nodes", {}) or {}
        progress_sig = (
            self.phase,
            self.status,
            sum(1 for s in slices if s.get("status") == "completed"),
            sum(1 for s in slices if s.get("status") == "running"),
            sum(1 for sig in signals if str(sig.get("triage_status") or "pending") != "pending"),
            len(findings),
            sum(1 for f in findings if f.get("critic_verdict") is not None),
            sum(1 for f in findings if f.get("verification_status") is not None),
            sum(getattr(n, "iterations", 0) for n in nodes.values()),
            sum(getattr(n, "tool_calls", 0) for n in nodes.values()),
            len(arbitrations),
        )
        if progress_sig != getattr(self, "_last_progress_signature", None):
            self._last_progress_signature = progress_sig
            self._last_progress_at = datetime.now(UTC).isoformat()

        critic_funnel = {
            "candidates": len(findings),
            "hard_gate_passed": sum(1 for f in findings if bool(f.get("hard_gate_passed"))),
            "accepted": sum(1 for f in findings if f.get("critic_verdict") == "accepted"),
            "downgraded": sum(1 for f in findings if f.get("critic_verdict") == "downgraded"),
            "rejected_fp": sum(1 for f in findings if f.get("critic_verdict") == "rejected_fp"),
            "arbitrated": len(arbitrations),
        }

        tier_a_live_verified = 0
        tier_a_poc = 0
        tier_b_script = 0
        tier_c_static = 0
        unreproducible = 0
        unverified = 0
        for finding in findings:
            if finding.get("critic_verdict") == "rejected_fp":
                continue
            tier = str(finding.get("verification_tier") or "unverified")
            if tier == "tier_a_live_verified":
                tier_a_live_verified += 1
            elif tier == "tier_a_poc":
                tier_a_poc += 1
            elif tier == "tier_b_script":
                tier_b_script += 1
            elif tier == "tier_c_static":
                tier_c_static += 1
            elif tier == "unreproducible":
                unreproducible += 1
            else:
                unverified += 1

        dual_proof_summary = self.repo_stats.get("dual_proof_summary")
        dual_proof_verified = (
            int(dual_proof_summary.get("verified_fix") or 0)
            if isinstance(dual_proof_summary, dict)
            else 0
        )

        verification_breakdown: dict[str, int] = {
            "tier_a_poc": tier_a_poc,
            "tier_b_script": tier_b_script,
            "tier_c_static": tier_c_static,
            "unverified": unverified,
            "dual_proof_verified": dual_proof_verified,
        }
        raw_live_cfg = getattr(getattr(self, "config", None), "live_verification", None)
        live_mode_active = (
            isinstance(raw_live_cfg, dict)
            and str(raw_live_cfg.get("mode") or "disabled") != "disabled"
        )
        if (
            tier_a_live_verified > 0
            or unreproducible > 0
            or live_mode_active
            or "blind_live_reproduction" in self.repo_stats
        ):
            verification_breakdown["tier_a_live_verified"] = tier_a_live_verified
            verification_breakdown["unreproducible"] = unreproducible

        slices_completed = sum(s.get("status") == "completed" for s in slices)
        gate_summary = self._refresh_live_confirmation_gate(
            findings, slices_completed=slices_completed
        )
        self.repo_stats["stage_telemetry"] = {
            "eta_seconds": eta_seconds,
            "last_progress_at": self._last_progress_at,
            "critic_funnel": critic_funnel,
            "verification_breakdown": verification_breakdown,
            "live_confirmation_gate": gate_summary,
        }

    async def _snapshot(self, board: dict | None = None) -> AuditPipelineResult:
        board = board.copy() if board is not None else await self.board.to_snapshot()
        slices = list(board.pop("slices").values())
        self._mark_superseded(slices)
        if self._run_started is not None:
            self.root_node.duration_ms = self._prior_duration_ms + round(
                (monotonic() - self._run_started) * 1000
            )
        signals = list(board.pop("signals").values())
        findings = list(board.pop("findings").values())
        self._refresh_stage_telemetry({"slices": slices, "signals": signals, "findings": findings})
        self.repo_stats["slices_skipped_scope"] = sum(
            s["status"] == "skipped_scope" for s in slices
        )
        coverage = AuditCoverage(
            slices_total=len(slices),
            slices_completed=sum(s["status"] == "completed" for s in slices),
            slices_skipped_budget=sum(s["status"] == "skipped_budget" for s in slices),
            signals_total=len(signals),
            signals_triaged=sum(s["triage_status"] != "pending" for s in signals),
            findings_confirmed=sum(
                f.get("verification_status") in {"confirmed", "live_confirmed"}
                and f.get("verification_tier") != "unreproducible"
                for f in findings
            ),
            findings_rejected_fp=sum(f["critic_verdict"] == "rejected_fp" for f in findings),
            degraded=self.degraded,
            degraded_reason=self.degraded_reason,
            engine_selection=deepcopy(self.engine_selection),
        )
        accepted = [f for f in findings if f["critic_verdict"] in {"accepted", "downgraded"}]
        deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        score = None
        if self.status == "completed" and coverage.slices_completed:
            score = max(0, 100 - sum(deductions.get(f["severity"].lower(), 3) for f in accepted))
        self.root_node.findings_count = len(accepted)
        self.root_node.checkpoint_state = {"phase": self.phase, "status": self.status}
        if self.status != "running":
            self.root_node.result_summary = self.error or (
                f"{coverage.slices_completed}/{coverage.slices_total} slices completed, "
                f"{len(accepted)} findings accepted, {coverage.findings_rejected_fp} rejected."
            )
        usage = self.budget.usage.model_dump()
        if not self.budget.cost_known and not self.budget.has_observed_cost:
            usage["cost_usd"] = None
        if self.steering_directives:
            board["steering_directives"] = list(self.steering_directives)
        if self.engine_overrides:
            board["engine_overrides"] = dict(self.engine_overrides)
        return AuditPipelineResult(
            task_id=self.config.task_id,
            phase=self.phase,
            status=self.status,
            repo_stats=deepcopy(self.repo_stats),
            blackboard_notes=board,
            slices=slices,
            signals=signals,
            findings=findings,
            coverage=coverage,
            security_score=score,
            usage=usage,
            agent_nodes=[
                node.model_copy(
                    update={"checkpoint_state": _compact_agent_checkpoint(node.checkpoint_state)}
                )
                if node.status == "completed" and node is not self.root_node
                else node.model_copy(deep=True)
                for node in self.nodes.values()
            ],
            warnings=self.warnings,
            error=self.error,
        )

    async def _sync(self, board: dict | None = None):
        if self.on_state_sync or self.on_checkpoint:
            result = await self._snapshot(board)
            if self.on_state_sync:
                await self.on_state_sync(result)
            return result

    async def _save_orchestrator_checkpoint(self, checkpoint_type: str, checkpoint_name: str):
        async with self.checkpoint_lock:
            board = await self.board.to_snapshot() if self.on_checkpoint else None
            result = await self._sync(board)
            if self.on_checkpoint is None:
                return result
            state = {
                "version": 2,
                "phase": self.phase,
                "status": self.status,
                "repo_stats": deepcopy(self.repo_stats),
                "blackboard": board,
                "p0_signals": sorted(self.p0_signals),
                "warnings": list(self.warnings),
                "budget": self.budget.snapshot(),
                "nodes": {n.agent_id: n.orchestrator_checkpoint() for n in result.agent_nodes},
                "slice_checkpoints": {
                    key: ckpt
                    for key, ckpt in self.slice_checkpoints.items()
                    if board["slices"].get(key, {}).get("status") != "completed"
                    and (self.status != "running" or ckpt.get("status") != "running")
                },
                "architect_completed": self.architect_completed,
                "baseline_completed": self.baseline_completed,
                **(
                    {"ensemble_state": deepcopy(self._ensemble_state)}
                    if self._ensemble_state
                    else {}
                ),
            }
            await self.on_checkpoint(
                {
                    "agent_id": "orchestrator",
                    "agent_name": self.root_node.name,
                    "agent_type": "orchestrator",
                    "parent_agent_id": None,
                    "iteration": sum(n.iterations for n in self.nodes.values()),
                    "status": self.status,
                    "total_tokens": self.budget.usage.total_tokens,
                    "tool_calls": sum(n.tool_calls for n in self.nodes.values()),
                    "findings_count": len(board["findings"]),
                    "checkpoint_type": checkpoint_type,
                    "checkpoint_name": checkpoint_name,
                    "state_data": state,
                }
            )
            self._last_checkpoint_board = {**board, "slices": board["slices"].copy()}
            self._checkpoint_warning_count = len(state["warnings"])
            return result

    async def _restore(self, state: dict):
        if state["blackboard"]["task_id"] != self.config.task_id:
            raise ValueError("Checkpoint belongs to another task")
        self.board = await AuditBlackboard.from_snapshot(state["blackboard"], self.task_dir)
        self._last_checkpoint_board = deepcopy(state["blackboard"])
        self.repo_stats = deepcopy(state.get("repo_stats", {}))
        saved_recon = self.repo_stats.get("recon_model")
        if isinstance(saved_recon, dict):
            self.recon_model = saved_recon
            self._sync_phase0_ux_stats()
        saved_hj = self.repo_stats.get("hybrid_joern")
        if isinstance(saved_hj, dict):
            raw_by_slice = saved_hj.get("flows_by_slice")
            if isinstance(raw_by_slice, dict):
                self._hybrid_joern_flows_by_slice = {
                    str(k): list(v) for k, v in raw_by_slice.items() if isinstance(v, list)
                }
            raw_flows = saved_hj.get("cpg_taint_flows")
            if isinstance(raw_flows, list):
                self._hybrid_joern_flows = [item for item in raw_flows if isinstance(item, dict)]
        saved_arbs = self.repo_stats.get("arbitrations")
        if isinstance(saved_arbs, list):
            self._arbitrations = list(saved_arbs)
            self._dual_critic_arbitrations = sum(
                1
                for item in saved_arbs
                if isinstance(item, dict) and item.get("dual_critic_dispute")
            )
        saved_dual = self.repo_stats.get("dual_critic_decisions")
        if isinstance(saved_dual, list):
            self._dual_critic_decisions = list(saved_dual)
            self._dual_critic_arbitrations = max(
                self._dual_critic_arbitrations,
                sum(
                    1
                    for item in saved_dual
                    if isinstance(item, dict) and item.get("escalated_to_arbiter")
                ),
            )
        saved_tel = self.repo_stats.get("stage_telemetry")
        if isinstance(saved_tel, dict) and isinstance(saved_tel.get("last_progress_at"), str):
            self._last_progress_at = saved_tel["last_progress_at"]
        self.p0_signals = set(state.get("p0_signals", []))
        self.warnings = list(state.get("warnings", []))
        self.nodes.update(
            {
                aid: AgentTreeNodeRecord.model_validate(n)
                for aid, n in state.get("nodes", {}).items()
            }
        )
        self.root_node = self.nodes["orchestrator"]
        self.root_node.status, self.root_node.result_summary = "running", ""
        self.baseline_completed = bool(state.get("baseline_completed"))
        self.architect_completed = bool(state.get("architect_completed"))
        raw_ens_state = state.get("ensemble_state")
        self._ensemble_state = deepcopy(raw_ens_state) if isinstance(raw_ens_state, dict) else {}
        if state.get("budget"):
            self.budget.restore(state["budget"], allow_cap_increase=True)
        self.slice_checkpoints = {
            key: ckpt
            for key, ckpt in state.get("slice_checkpoints", {}).items()
            if ckpt.get("state") and ckpt.get("status") != "completed"
        }
        for aid, node in self.nodes.items():
            ckpt = node.checkpoint_state
            if node.slice_id and not ckpt.get("state"):
                saved = self.slice_checkpoints.get(node.slice_id)
                if saved and saved.get("agent_id") == aid:
                    ckpt = node.checkpoint_state = saved
            if node is self.root_node:
                continue
            if ckpt.get("budget"):
                self.budget.restore(ckpt["budget"], allow_cap_increase=True)
            if node.status in {"completed", "superseded"}:
                node.checkpoint_state = _compact_agent_checkpoint(ckpt, node.status)
                continue
            if ckpt.get("version") == 1 and ckpt.get("state"):
                self.agent_checkpoints[aid] = ckpt
                for fid in ckpt.get("finding_ids", []):
                    self.finding_checkpoints[node.role, fid] = ckpt
        self.budget.account_interrupted_calls()

    async def _save_slice_state(self, item: AuditSlice):
        async with self.checkpoint_lock:
            value = item.model_dump()
            elapsed = self._prior_duration_ms + round((monotonic() - self._run_started) * 1000)
            await self.on_checkpoint(
                {
                    "agent_id": "orchestrator",
                    "agent_name": self.root_node.name,
                    "agent_type": "orchestrator",
                    "status": self.status,
                    "checkpoint_type": "slice_state",
                    "checkpoint_name": f"slice:{item.slice_id}",
                    "state_data": {"version": 2, "phase": self.phase, "slice_id": item.slice_id},
                    "metadata": {
                        "active_duration_ms": elapsed,
                        "blackboard_delta": {"slices": {item.slice_id: value}},
                    },
                }
            )
            if self._last_checkpoint_board is not None:
                self._last_checkpoint_board["slices"][item.slice_id] = value

    def _sync_intelligence_sandbox(self, sandbox: Any) -> None:
        intelligence = getattr(self, "intelligence", None)
        if intelligence is None:
            return
        if hasattr(intelligence, "search") and intelligence.search is not None:
            intelligence.search.sandbox = sandbox
        if hasattr(intelligence, "lsp") and intelligence.lsp is not None:
            intelligence.lsp.sandbox = sandbox

    async def _stop_shared_live_app(self) -> None:
        session = self._shared_live_app
        if session is None:
            return
        self._shared_live_app = None
        try:
            await asyncio.to_thread(session.stop)
        except Exception as exc:
            await self._warn(redact_secrets(f"Failed to stop shared verifier app: {exc}")[:200])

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
                spec = await asyncio.to_thread(detect_runnable_http_app, self.root)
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
            proxy = _LoopBoundSandboxProxy(sandbox, asyncio.get_running_loop())
            session = SharedVerifierAppSession(proxy, spec)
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
                            SandboxImageRouter().route, languages, self.config.engine_mode
                        )
                        sandbox = PersistentSandbox(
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

    async def _baseline(self, stack: AsyncExitStack, scratch: Path):
        self._resources = stack
        database = scratch / "index.sqlite"
        repo = await prepare_in_thread(
            _build_index,
            self.root,
            database,
            exclude_patterns=self.config.exclude_patterns,
            target_files=self._effective_target_files,
        )
        self.repo_stats.update(asdict(repo))
        try:
            from app.services.code_stats import compute_code_stats
        except ModuleNotFoundError as exc:
            if exc.name not in {"app.services.code_stats", "app.services", "app"}:
                raise
            compute_code_stats = None
        if compute_code_stats is not None:
            self.repo_stats["code_stats"] = await asyncio.to_thread(compute_code_stats, self.root)
        self.index = stack.enter_context(CodeIndex(self.root, database))
        if self._effective_target_files is not None or self.config.exclude_patterns:
            self.in_scope_files = self.index.file_paths()
        languages = sorted(repo.languages, key=lambda lang: (-repo.languages[lang], lang))
        self._sandbox_languages = list(languages)
        is_non_security = self.audit_domain in {"quality", "performance"}
        if is_non_security:
            self.repo_stats["baseline_sast"] = {
                "tools_executed": [],
                "skipped_reason": f"Skipped security SAST for {self.audit_domain} domain",
            }
        else:
            if self.sandbox is not None:
                # Caller/test injected an external sandbox; do not overwrite or close it.
                self._owns_sandbox = False
                self._baseline_had_sandbox = True
            elif self.config.use_sandbox:
                try:
                    selection = await asyncio.to_thread(
                        SandboxImageRouter().route, languages, self.config.engine_mode
                    )
                    requested = selection.requested_profile or selection.profile
                    actual = selection.actual_profile or selection.profile
                    self.engine_selection = {
                        "requested_profile": requested.value,
                        "actual_profile": actual.value,
                        "selected_image": selection.image,
                        "build_command": selection.build_command,
                        "degraded": bool(selection.degraded),
                        "degraded_reason": selection.degraded_reason,
                    }
                    self.degraded = bool(selection.degraded)
                    self.degraded_reason = selection.degraded_reason
                    if selection.degraded:
                        notice = (
                            selection.fallback_notice
                            or selection.degraded_reason
                            or f"Sandbox degraded from {requested.value} to {actual.value}."
                        )
                        await self._warn(notice)
                        if self.config.require_engine:
                            raise RuntimeError(
                                f"Required engine profile '{requested.value}' is unavailable "
                                f"({selection.degraded_reason or notice})"
                            )
                    elif selection.fallback_notice:
                        await self._warn(selection.fallback_notice)
                    sandbox = PersistentSandbox(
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
                    stack.push_async_callback(sandbox.close)
                    await sandbox.start(self.root)
                    self.sandbox = sandbox
                    self._owned_sandbox = sandbox
                    self._owns_sandbox = True
                    self._baseline_had_sandbox = True
                except (DockerException, OSError, RuntimeError) as exc:
                    if self.config.require_engine and self.degraded:
                        raise
                    await self._warn(
                        f"Sandbox unavailable. Continuing with the source index. {exc}"
                    )
            try:
                if self.sandbox is not None:
                    self.custom_rules = CustomRuleRunner(self.sandbox)
                if self.baseline_completed:
                    # Deep analysis databases are sandbox-local, even when the baseline signals are durable.
                    if self.sandbox is not None and not self._taint_engine_skipped():
                        await self._prepare_taint(languages)
                elif self.sandbox is None:
                    if (
                        not self._is_engine_skipped("baseline", "sast", "baseline_sast")
                        and is_host_sast_fallback_enabled()
                    ):
                        fallback = await run_host_static_fallback(
                            self.root,
                            languages=languages,
                            exclude_patterns=self.config.exclude_patterns,
                            external_rules=self.external_pack.external_rules(),
                        )
                        self.repo_stats["baseline_scan_source"] = fallback.source
                        self.repo_stats["baseline_sast"] = {
                            "source": fallback.source,
                            "tools_executed": fallback.tools_executed,
                            "tools_skipped": fallback.tools_skipped,
                            "errors": fallback.errors,
                            "duration_ms": fallback.duration_ms,
                        }
                        for signal in fallback.signals:
                            if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                                await self.board.add_signal(signal)
                        await self._warn(
                            "Docker sandbox unavailable; ran opt-in read-only host static SAST fallback "
                            "(dynamic sandbox verification remains disabled)."
                        )
                        for warning in fallback.errors:
                            await self._warn(warning)
                    else:
                        self.repo_stats["baseline_sast"] = {
                            "tools_executed": [],
                            "skipped_reason": "No task sandbox",
                        }
                elif self._is_engine_skipped("baseline", "sast", "baseline_sast"):
                    self.repo_stats["baseline_sast"] = {
                        "tools_executed": [],
                        "skipped_reason": "Skipped by steering control",
                    }
                else:
                    await self._baseline_scans(languages)
            finally:
                if self._owns_sandbox and not self.taint_ready:
                    await self._release_owned_sandbox()
        lsp = LSPBridge(self.sandbox, primary_languages=languages if self.sandbox else [])
        stack.push_async_callback(lsp.close)
        self.intelligence = CodeIntelligenceService(
            self.index, self.sandbox, lsp=lsp, exclude_patterns=self.config.exclude_patterns
        )
        self.coverage_ledger = await asyncio.to_thread(
            build_coverage_ledger,
            self.root,
            self.index.file_paths(),
            explicit_targets=self._effective_target_files,
        )
        self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
        self.call_supergraph = await self.index.read_in_thread(CallSupergraph.from_code_index)
        raw_route_matrix = await asyncio.to_thread(extract_route_matrix, self.root)
        self._raw_route_matrix = raw_route_matrix
        if (
            self.config.use_offline_vuln_db or self.audit_domain != "security"
        ) and self.recon_model is None:

            def _run_recon(index):
                return build_recon_model(
                    self.root,
                    exclude_patterns=self.config.exclude_patterns,
                    target_files=self._effective_target_files,
                    code_index=index,
                    call_supergraph=self.call_supergraph,
                    route_matrix=raw_route_matrix,
                    audit_domain=self.audit_domain,
                )

            self.recon_model = await self.index.read_in_thread(_run_recon)
            self.repo_stats["recon_model"] = self.recon_model
            for hk in ("quality_hotspots", "performance_hotspots"):
                if isinstance(self.recon_model, Mapping) and self.recon_model.get(hk):
                    self.repo_stats[hk] = self.recon_model[hk]
        self._sync_phase0_ux_stats()
        if is_non_security:
            self.framework_truth = None
            self.hard_gate = HardGateValidator(
                self.root,
                framework_truth=None,
                audit_domain=self.audit_domain,
            )
            await self._hydrate_project_security_memory()
        else:
            self.framework_truth = await asyncio.to_thread(extract_framework_truth, self.root)
            self.repo_stats["framework_truth"] = self.framework_truth.to_public_dict()
            try:
                from ..framework_truth import emit_truth_sast_signals
            except ImportError:
                emit_truth_sast_signals = None  # type: ignore[assignment]
            if callable(emit_truth_sast_signals):
                for sig in emit_truth_sast_signals(self.framework_truth):
                    if self.in_scope_files is not None and sig.file_path not in self.in_scope_files:
                        continue
                    await self.board.add_signal(sig)
                    if str(sig.severity or "").strip().lower() in _HIGH_SEVERITIES:
                        self.p0_signals.add(sig.signal_id)
            self.hard_gate = HardGateValidator(
                self.root,
                framework_truth=self.framework_truth,
                audit_domain=self.audit_domain,
            )
            await self._run_wave14b_analyzers(raw_route_matrix)
            await self._hydrate_project_security_memory()
            await self._refresh_call_chains_and_summaries(
                allow_llm_summaries=not self.baseline_completed
            )
        if self.config.diff_base and self.call_supergraph is not None:
            diff_scope = self._diff_scope
            if diff_scope is None and (self.root / ".git").exists():
                diff_scope = await asyncio.to_thread(
                    resolve_git_diff_scope, self.root, self.config.diff_base
                )
                self._diff_scope = diff_scope
            if diff_scope is not None and diff_scope.changed_files:
                total_indexed = self.repo_stats.get("indexed_files") or len(self.index.file_paths())
                impact_cone = await asyncio.to_thread(
                    compute_impact_cone,
                    diff_scope,
                    self.call_supergraph,
                    total_indexed_files=total_indexed,
                    chains=self.call_chains,
                )
                self.repo_stats["impact_cone"] = impact_cone.to_dict()
                if self.in_scope_files is not None and self.config.target_files is None:
                    self.in_scope_files.update(impact_cone.impacted_files)
        self.shared_context_prefix = build_stable_shared_prefix(
            repo_overview={
                "languages": self.repo_stats.get("languages", {}),
                "frameworks": self.repo_stats.get("frameworks", []),
                "indexed_files": self.repo_stats.get("indexed_files", 0),
            },
            recon_summary=(self.recon_model or {}).get("summary"),
            defenses=[
                {
                    "name": d.get("name"),
                    "category": d.get("category"),
                    "file_path": d.get("file_path"),
                    "scope": d.get("scope"),
                }
                for d in (self.recon_model or {}).get("defenses") or ()
            ][:20],
            vuln_cards=[
                {
                    "id": c.get("id"),
                    "cwe_id": c.get("cwe_id"),
                    "title": c.get("title"),
                }
                for c in (self.recon_model or {}).get("matched_knowledge_cards") or ()
            ][:12],
        )
        self.baseline_completed = True
        await self._save_orchestrator_checkpoint("phase", "baseline_complete")

    async def _hydrate_project_security_memory(self) -> None:
        if not getattr(self.config, "enable_project_security_memory", True):
            return
        project_id = getattr(self.config, "project_id", None)
        if not project_id:
            return
        self.repo_stats["memory_cache_hits"] = 0
        self.repo_stats["memory_reused_files"] = 0
        self.repo_stats["slices_skipped_memory"] = 0
        try:
            self._triage_memory_digest = await asyncio.to_thread(
                ProjectSecurityMemory().format_triage_memory_digest,
                str(project_id),
            )
        except Exception as exc:
            self._triage_memory_digest = ""
            await self._warn(f"Project triage memory digest unavailable: {exc}")
        if getattr(self.config, "force_full_reaudit", False):
            return
        scope_files: Iterable[str] = (
            self.in_scope_files
            if self.in_scope_files is not None
            else (self.index.file_paths() if getattr(self, "index", None) is not None else ())
        )
        try:
            file_hashes = await asyncio.to_thread(_compute_file_hashes, self.root, scope_files)
            self._scope_file_hashes = file_hashes
            if not file_hashes:
                return
            cached = await asyncio.to_thread(
                ProjectSecurityMemory().lookup_reusable_summaries,
                str(project_id),
                file_hashes,
            )
        except Exception as exc:
            await self._warn(f"Project security memory lookup unavailable: {exc}")
            return
        if not cached:
            return
        hits = 0
        reused_files: set[str] = set()
        for symbol_key, row in cached.items():
            if not isinstance(row, dict):
                continue
            summary_data = row.get("function_summary")
            if not isinstance(summary_data, dict):
                continue
            file_path = str(row.get("file_path") or summary_data.get("file_path") or "").strip()
            if not file_path:
                continue
            signature = str(
                row.get("signature") or summary_data.get("signature") or symbol_key
            ).strip()
            sanitizers = list(summary_data.get("sanitizers") or summary_data.get("sanitizes") or ())
            sinks_reached = list(summary_data.get("sinks_reached") or ())
            auth_checks = list(summary_data.get("auth_checks") or ())
            rec = CompositionalSummaryRecord(
                symbol_key=str(symbol_key),
                file_path=file_path,
                line_start=max(1, int(summary_data.get("line_start") or 1)),
                line_end=max(1, int(summary_data.get("line_end") or 1)),
                signature=signature or str(symbol_key),
                content_sha256=str(
                    summary_data.get("content_sha256") or row.get("file_sha256") or ""
                ),
                callee_summary_sha256=str(summary_data.get("callee_summary_sha256") or ""),
                tainted_params_to_sink=list(summary_data.get("tainted_params_to_sink") or ()),
                tainted_params_to_return=list(summary_data.get("tainted_params_to_return") or ()),
                sanitizers=[str(x) for x in sanitizers if str(x).strip()],
                auth_checks=[str(x) for x in auth_checks if str(x).strip()],
                sinks_reached=[str(x) for x in sinks_reached if str(x).strip()],
                tier=str(summary_data.get("tier") or "memory"),
                is_ambiguous_bridge=False,
            )
            self.compositional_summaries[str(symbol_key)] = rec
            taint_prop = str(summary_data.get("taint_propagation") or "").strip()
            if taint_prop:
                bb_summary = FunctionSummary(
                    symbol_key=str(symbol_key),
                    file_path=file_path,
                    signature=signature or str(symbol_key),
                    taint_propagation=taint_prop[:300],
                    sanitizes=list(rec.sanitizers)[:10],
                    sinks_reached=list(rec.sinks_reached)[:10],
                    auth_checks=list(rec.auth_checks)[:10],
                    author_agent_id="project-security-memory",
                )
            else:
                bb_summary = rec.to_blackboard_summary(author_agent_id="project-security-memory")
            await self.board.put_function_summary(bb_summary)
            raw_defenses = row.get("defenses")
            if isinstance(raw_defenses, list):
                for raw_def in raw_defenses:
                    if not isinstance(raw_def, dict):
                        continue
                    try:
                        await self.board.add_defense_primitive(
                            DefensePrimitive.model_validate(raw_def)
                        )
                    except Exception:
                        continue
            hits += 1
            reused_files.add(file_path)
        self.repo_stats["memory_cache_hits"] = hits
        self.repo_stats["memory_reused_files"] = len(reused_files)

    async def _persist_project_security_memory(self) -> None:
        if (
            not getattr(self.config, "enable_project_security_memory", True)
            or not getattr(self.config, "project_id", None)
            or not hasattr(self, "board")
            or self.status not in {"completed", "partial"}
        ):
            return
        project_id = str(self.config.project_id)
        try:
            snapshot = await self.board.to_snapshot()
        except Exception as exc:
            await self._warn(f"Project security memory snapshot unavailable: {exc}")
            return

        incomplete_files: set[str] = set()
        for sl in (snapshot.get("slices") or {}).values():
            if isinstance(sl, dict) and sl.get("status") in {"failed", "running", "pending"}:
                for rel in sl.get("target_files") or ():
                    incomplete_files.add(str(rel).replace("\\", "/").lstrip("./"))

        defenses_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for defense in (snapshot.get("defense_primitives") or {}).values():
            if isinstance(defense, dict):
                fp = str(defense.get("file_path") or "").replace("\\", "/").lstrip("./")
                if fp:
                    defenses_by_file[fp].append(defense)

        bb_summaries: dict[str, dict[str, Any]] = snapshot.get("function_summaries") or {}
        comp_summaries: dict[str, Any] = getattr(self, "compositional_summaries", None) or {}
        all_keys = sorted(set(bb_summaries) | set(comp_summaries))
        if not all_keys:
            return

        candidate_files: set[str] = set()
        for key in all_keys:
            comp = comp_summaries.get(key)
            bb = bb_summaries.get(key)
            fp = (
                getattr(comp, "file_path", None)
                if comp is not None
                else (bb.get("file_path") if isinstance(bb, dict) else None)
            )
            norm_fp = str(fp or "").replace("\\", "/").lstrip("./")
            if norm_fp and norm_fp not in incomplete_files:
                candidate_files.add(norm_fp)
        if not candidate_files:
            return

        file_hashes = dict(getattr(self, "_scope_file_hashes", None) or {})
        missing_files = [fp for fp in sorted(candidate_files) if fp not in file_hashes]
        if missing_files:
            try:
                file_hashes.update(
                    await asyncio.to_thread(_compute_file_hashes, self.root, missing_files)
                )
            except Exception as exc:
                await self._warn(f"Project security memory hashing unavailable: {exc}")
                return

        entries: list[dict[str, Any]] = []
        for key in all_keys:
            comp = comp_summaries.get(key)
            bb = bb_summaries.get(key) if isinstance(bb_summaries.get(key), dict) else None
            if comp is not None and hasattr(comp, "to_dict"):
                summary_payload = dict(comp.to_dict())
                if bb and bb.get("taint_propagation"):
                    summary_payload["taint_propagation"] = bb["taint_propagation"]
                file_path = (
                    str(summary_payload.get("file_path") or "").replace("\\", "/").lstrip("./")
                )
                signature = str(summary_payload.get("signature") or key)
            elif bb is not None:
                summary_payload = dict(bb)
                file_path = (
                    str(summary_payload.get("file_path") or "").replace("\\", "/").lstrip("./")
                )
                signature = str(summary_payload.get("signature") or key)
            else:
                continue
            if not file_path or file_path in incomplete_files:
                continue
            file_sha256 = file_hashes.get(file_path)
            if not file_sha256:
                continue
            entries.append(
                {
                    "file_sha256": file_sha256,
                    "symbol_key": key,
                    "file_path": file_path,
                    "signature": signature,
                    "function_summary": summary_payload,
                    "defenses": defenses_by_file.get(file_path, []),
                }
            )
        if not entries:
            return
        try:
            written = await asyncio.to_thread(
                ProjectSecurityMemory().record_verified_summaries,
                project_id,
                entries,
                core_version="v11",
            )
            self.repo_stats["memory_persisted_entries"] = written
        except Exception as exc:
            await self._warn(f"Project security memory persistence unavailable: {exc}")

    async def _ensure_slice_memory_context(self) -> tuple[Any | None, str | None]:
        if not getattr(self.config, "enable_project_security_memory", True):
            return None, None
        if not getattr(self.config, "project_id", None):
            return None, None
        try:
            from .. import slice_memory
        except Exception as exc:
            await self._warn(f"Slice memory unavailable: {exc}")
            return None, None
        if not self._scope_file_hashes and getattr(self, "index", None) is not None:
            scope_files: Iterable[str] = (
                self.in_scope_files if self.in_scope_files is not None else self.index.file_paths()
            )
            try:
                self._scope_file_hashes = await asyncio.to_thread(
                    _compute_file_hashes, self.root, scope_files
                )
            except Exception as exc:
                await self._warn(f"Slice memory file hashing unavailable: {exc}")
                return None, None
        if self._auth_config_fp is None:
            try:
                self._auth_config_fp = await asyncio.to_thread(
                    slice_memory.compute_auth_route_config_fingerprint,
                    self.root,
                    self.recon_model,
                    self._scope_file_hashes,
                    rule_version="v12",
                    audit_profile=self.config.audit_profile,
                    audit_domain=getattr(self, "audit_domain", "security"),
                )
            except Exception as exc:
                await self._warn(f"Slice memory fingerprint unavailable: {exc}")
                return None, None
        return slice_memory, self._auth_config_fp

    async def _compute_slice_memory_fingerprint(
        self, slice_: AuditSlice
    ) -> tuple[Any | None, str | None]:
        if not slice_.target_files:
            return None, None
        slice_memory, auth_config_fp = await self._ensure_slice_memory_context()
        if slice_memory is None or not auth_config_fp:
            return None, None
        norm_targets: list[str] = []
        for raw_rel in slice_.target_files:
            norm = str(raw_rel or "").replace("\\", "/").strip()
            while norm.startswith("./"):
                norm = norm[2:]
            if norm:
                norm_targets.append(norm)
        if not norm_targets:
            return None, None
        missing = [rel for rel in norm_targets if rel not in self._scope_file_hashes]
        if missing:
            try:
                self._scope_file_hashes.update(
                    await asyncio.to_thread(_compute_file_hashes, self.root, missing)
                )
            except Exception as exc:
                await self._warn(f"Slice memory target hashing unavailable: {exc}")
                return None, None
        if any(rel not in self._scope_file_hashes for rel in norm_targets):
            return None, None
        try:
            slice_fp = await asyncio.to_thread(
                slice_memory.compute_slice_fingerprint,
                norm_targets,
                self._scope_file_hashes,
                self.compositional_summaries,
                auth_config_fp,
                rule_version="v12",
                audit_domain=getattr(self, "audit_domain", "security"),
            )
        except Exception as exc:
            await self._warn(f"Slice memory fingerprint computation failed: {exc}")
            return None, None
        return slice_memory, slice_fp

    async def _try_reuse_slice_from_memory(self, slice_: AuditSlice) -> bool:
        if self.config.audit_profile == "ensemble":
            return False
        project_id = getattr(self.config, "project_id", None)
        if (
            not getattr(self.config, "enable_project_security_memory", True)
            or not project_id
            or getattr(self.config, "force_full_reaudit", False)
            or slice_.slice_id in self.slice_checkpoints
            or not slice_.target_files
        ):
            return False
        slice_memory, slice_fp = await self._compute_slice_memory_fingerprint(slice_)
        if slice_memory is None or not slice_fp:
            return False
        try:
            cached = await asyncio.to_thread(
                ProjectSecurityMemory().lookup_reusable_slice,
                str(project_id),
                slice_.slice_id,
                slice_fp,
            )
        except Exception as exc:
            await self._warn(f"Slice memory lookup unavailable: {exc}")
            return False
        if not isinstance(cached, dict):
            return False
        raw_findings = cached.get("findings") or []
        if not isinstance(raw_findings, list):
            return False
        valid_findings = slice_memory.validate_cached_slice_findings(raw_findings)
        if raw_findings and len(valid_findings) != len(raw_findings):
            await self._warn(
                f"Slice memory entry for {slice_.slice_id} failed finding validation; re-auditing."
            )
            return False
        restored: list[CandidateFinding] = []
        for raw in valid_findings:
            cleaned = _strip_review_fields_for_slice_memory(raw)
            cleaned["slice_id"] = slice_.slice_id
            cleaned.setdefault("author_agent_id", "project-security-memory")
            try:
                restored.append(CandidateFinding.model_validate(cleaned))
            except Exception as exc:
                await self._warn(
                    f"Slice memory finding for {slice_.slice_id} could not be validated ({exc}); re-auditing."
                )
                return False
        restored_count = 0
        for cand in restored:
            try:
                await self.board.add_finding(cand)
                restored_count += 1
            except ValueError:
                continue
        reuse_summary = (
            str(cached.get("summary") or "").strip()
            or f"Reused verified slice findings from project security memory ({restored_count} findings)."
        )
        slice_.status = "completed"
        slice_.assigned_agent_id = "project-security-memory"
        slice_.findings_count = restored_count
        slice_.duration_ms = 0
        await self.board.add_slice(slice_)
        await self._event(
            "slice_update",
            slice_.title,
            **slice_.model_dump(),
            memory_reused=True,
            summary=reuse_summary,
        )
        self.repo_stats["slices_skipped_memory"] = (
            int(self.repo_stats.get("slices_skipped_memory") or 0) + 1
        )
        if self.coverage_ledger is not None:
            for rel_path in slice_.target_files:
                self.coverage_ledger.mark_analyzed(rel_path)
        return True

    async def _record_slice_to_memory(self, slice_: AuditSlice) -> None:
        if self.config.audit_profile == "ensemble":
            return
        project_id = getattr(self.config, "project_id", None)
        if (
            slice_.status != "completed"
            or self.cancel.is_set()
            or self.budget_limited
            or not getattr(self.config, "enable_project_security_memory", True)
            or not project_id
            or not slice_.target_files
        ):
            return
        agent_node = self.nodes.get(slice_.assigned_agent_id) if slice_.assigned_agent_id else None
        if agent_node is not None and agent_node.status != "completed":
            return
        slice_memory, slice_fp = await self._compute_slice_memory_fingerprint(slice_)
        if slice_memory is None or not slice_fp:
            return
        try:
            snapshot = await self.board.to_snapshot()
            slice_findings = [
                _strip_review_fields_for_slice_memory(raw)
                for raw in (snapshot.get("findings") or {}).values()
                if isinstance(raw, dict)
                and raw.get("slice_id") == slice_.slice_id
                and bool(raw.get("hard_gate_passed"))
            ]
            validated_findings = slice_memory.validate_cached_slice_findings(slice_findings)
            if len(validated_findings) != len(slice_findings):
                await self._warn(
                    f"Skipping slice memory write for {slice_.slice_id}: "
                    f"validation dropped {len(slice_findings) - len(validated_findings)} of "
                    f"{len(slice_findings)} findings"
                )
                return
            summary = (agent_node.result_summary if agent_node is not None else "") or ""
            await asyncio.to_thread(
                ProjectSecurityMemory().record_verified_slice,
                str(project_id),
                slice_.slice_id,
                slice_fp,
                target_files=list(slice_.target_files),
                findings=validated_findings,
                summary=summary,
                core_version="v12",
            )
        except Exception as exc:
            await self._warn(f"Slice memory persistence unavailable: {exc}")

    async def _seed_offline_signals(self, builtin_sinks: Sequence[dict]) -> int:
        if self.baseline_completed or not self.config.use_offline_vuln_db:
            return 0
        has_sandbox = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        # In sandboxed runs, avoid duplicating real SAST signals with generic builtin_sinks,
        # but still surface offline rules covering patterns Semgrep misses (templates / file:// denylists).
        sandbox_supplemental_rules = frozenset(
            {
                "template-xss-safe-filter",
                "incomplete-file-uri-denylist",
                "headless-browser-unvalidated-url-scheme",
            }
        )
        existing_signals = (await self.board.to_snapshot()).get("signals") or {}
        seen_locs = {
            (
                str(s.get("file_path") or "").replace("\\", "/"),
                int(s.get("line_start") or 0),
                str(s.get("cwe_id") or s.get("rule_id") or ""),
            )
            for s in existing_signals.values()
        }
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        candidates: list[dict] = []
        for hit in (self.recon_model or {}).get("offline_hits") or ():
            pattern_id = str(hit.get("pattern_id") or "offline_pattern")
            if has_sandbox and pattern_id not in sandbox_supplemental_rules:
                continue
            file_path = str(hit.get("file_path") or "").replace("\\", "/")
            if not file_path or TEST_PATH.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            candidates.append(
                {
                    "tool_name": "offline_vuln_db",
                    "rule_id": pattern_id,
                    "cwe_id": hit.get("cwe_id"),
                    "severity": str(hit.get("severity") or "medium").lower(),
                    "file_path": file_path,
                    "line": max(1, int(hit.get("line") or 1)),
                    "message": str(hit.get("title") or pattern_id or "Offline vulnerability match"),
                    "snippet": str(hit.get("snippet") or "")[:240],
                }
            )
        if has_sandbox and not candidates:
            return 0
        for bs in () if has_sandbox else builtin_sinks:
            file_path = str(bs.get("file_path") or "").replace("\\", "/")
            if not file_path or TEST_PATH.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            rule_id = str(bs.get("pattern_id") or "builtin_sink")
            candidates.append(
                {
                    "tool_name": "builtin_sink",
                    "rule_id": rule_id,
                    "cwe_id": bs.get("cwe_id"),
                    "severity": str(bs.get("severity") or "high").lower(),
                    "file_path": file_path,
                    "line": max(1, int(bs.get("line") or 1)),
                    "message": str(bs.get("title") or rule_id or "Built-in dangerous sink"),
                    "snippet": str(bs.get("snippet") or "")[:240],
                }
            )
        candidates.sort(
            key=lambda item: (
                -sev_rank.get(item["severity"], 0),
                0 if item["tool_name"] == "offline_vuln_db" else 1,
                item["file_path"],
                item["line"],
                item["rule_id"],
            )
        )
        added = 0
        tools_used: set[str] = set()
        for item in candidates:
            if added >= 120:
                break
            loc_key = (item["file_path"], item["line"], str(item["cwe_id"] or item["rule_id"]))
            if loc_key in seen_locs:
                continue
            digest = hashlib.sha256(
                f"{item['tool_name']}:{item['rule_id']}:{item['file_path']}:{item['line']}".encode()
            ).hexdigest()[:16]
            signal_id = f"off-{digest}"
            if signal_id in existing_signals:
                continue
            seen_locs.add(loc_key)
            existing_signals[signal_id] = item
            sig = SastSignal(
                signal_id=signal_id,
                tool_name=item["tool_name"],
                rule_id=item["rule_id"],
                cwe_id=item["cwe_id"],
                severity=item["severity"],
                file_path=item["file_path"],
                line_start=item["line"],
                line_end=item["line"],
                message=item["message"],
                snippet=item["snippet"],
                cluster_key=f"{item['cwe_id'] or item['rule_id']}:{item['file_path']}",
            )
            await self.board.add_signal(sig)
            tools_used.add(item["tool_name"])
            added += 1
        if added > 0 and self.repo_stats.get("baseline_scan_source") != "host_static_fallback":
            if has_sandbox:
                baseline_stats = dict(self.repo_stats.get("baseline_sast") or {})
                tools_executed = list(baseline_stats.get("tools_executed") or ())
                if "offline_vuln_db" not in tools_executed:
                    tools_executed.append("offline_vuln_db")
                baseline_stats["tools_executed"] = tools_executed
                self.repo_stats["baseline_sast"] = baseline_stats
            else:
                self.repo_stats["baseline_sast"] = {
                    "tools_executed": sorted(tools_used),
                    "skipped_reason": "No task sandbox (offline fallback signals seeded)",
                }
        return added

    async def _refresh_call_chains_and_summaries(self, *, allow_llm_summaries: bool = True) -> None:
        if self.call_supergraph is None:
            return
        max_hops = (
            6
            if self.config.audit_profile == "quick"
            else 10
            if self.config.audit_profile in {"deep", "ensemble"}
            else 8
        )
        entrypoints = list((self.recon_model or {}).get("entrypoints") or ())
        sinks: list[dict] = list((self.recon_model or {}).get("offline_hits") or ())
        snapshot = await self.board.to_snapshot()
        for sig in snapshot.get("signals", {}).values():
            sinks.append(
                {
                    "file_path": sig["file_path"],
                    "line": sig["line_start"],
                    "pattern_id": sig["rule_id"],
                    "cwe_id": sig.get("cwe_id"),
                    "severity": sig.get("severity", "high"),
                }
            )
        seen_sink_locs = {
            (str(s.get("file_path") or "").replace("\\", "/"), int(s.get("line") or 0))
            for s in sinks
        }
        builtin_sinks = await asyncio.to_thread(self.call_supergraph.discover_builtin_sinks)
        for bs in builtin_sinks:
            loc = (bs["file_path"], bs["line"])
            if loc not in seen_sink_locs:
                sinks.append(bs)
                seen_sink_locs.add(loc)
        await self._seed_offline_signals(builtin_sinks)
        new_chains = await asyncio.to_thread(
            self.call_supergraph.trace_multi_hop_chains,
            entrypoints,
            sinks,
            max_hops=max_hops,
            max_chains=60,
        )
        existing_ids = {c.chain_id for c in self.call_chains}
        for chain_item in new_chains:
            if chain_item.chain_id not in existing_ids:
                self.call_chains.append(chain_item)
                existing_ids.add(chain_item.chain_id)
        self.repo_stats["call_chains"] = [c.to_dict() for c in self.call_chains[:60]]
        if not self.call_chains:
            return
        cache = SemanticCache()
        project_key = self.root.name
        hydrated_summaries = dict(self.compositional_summaries)
        summaries = await asyncio.to_thread(
            self.call_supergraph.compute_compositional_summaries,
            self.call_chains,
            semantic_cache=cache,
            project_key=project_key,
        )
        for sym_key, mem_rec in hydrated_summaries.items():
            fresh = summaries.get(sym_key)
            if fresh is None:
                summaries[sym_key] = mem_rec
                continue
            if (
                getattr(fresh, "tier", None) != "llm"
                and getattr(mem_rec, "content_sha256", "") == getattr(fresh, "content_sha256", "")
                and getattr(mem_rec, "callee_summary_sha256", "")
                == getattr(fresh, "callee_summary_sha256", "")
            ):
                summaries[sym_key] = mem_rec
        if (
            allow_llm_summaries
            and self.config.enable_llm_summaries
            and self.config.audit_profile != "quick"
            and any(c.hop_count >= 2 for c in self.call_chains)
            and not self.budget_limited
            and not self.cancel.is_set()
        ):
            ambiguous = [
                rec for rec in summaries.values() if rec.is_ambiguous_bridge and rec.tier != "llm"
            ][:8]
            sem = asyncio.Semaphore(max(1, min(self.config.max_concurrency, 4)))

            async def _run_summary(idx: int, rec):
                if self.budget_limited or self.cancel.is_set():
                    return
                async with sem:
                    if self.budget_limited or self.cancel.is_set():
                        return
                    llm_out = await self._summarize_ambiguous_symbol(idx, rec)
                    if llm_out is not None:
                        merged = _merge_llm_summary(rec, llm_out)
                        summaries[rec.symbol_key] = merged
                        await asyncio.to_thread(
                            cache.put_summary,
                            merged.symbol_key,
                            merged.content_sha256,
                            merged.to_dict(),
                            merged.callee_summary_sha256,
                            project_key=project_key,
                            tier="llm",
                        )

            await asyncio.gather(*(_run_summary(idx, rec) for idx, rec in enumerate(ambiguous)))
        self.compositional_summaries = summaries
        for key, rec in summaries.items():
            hydrated_rec = hydrated_summaries.get(key)
            if (
                hydrated_rec is not None
                and getattr(hydrated_rec, "content_sha256", "")
                == getattr(rec, "content_sha256", "")
                and getattr(hydrated_rec, "callee_summary_sha256", "")
                == getattr(rec, "callee_summary_sha256", "")
                and await self.board.get_function_summary(key) is not None
            ):
                continue
            await self.board.put_function_summary(rec.to_blackboard_summary())

    async def _summarize_ambiguous_symbol(self, idx: int, rec) -> dict | None:
        if self.call_supergraph is None:
            return None
        lines = self.call_supergraph._read_lines(rec.file_path)
        body = "\n".join(lines[max(0, rec.line_start - 1) : min(len(lines), rec.line_end)])[:4000]
        messages = [
            {
                "role": "system",
                "content": (
                    "Summarize dataflow for this ambiguous bridge symbol as compact JSON with keys: "
                    "tainted_params_to_sink (list[str]), tainted_params_to_return (list[str]), "
                    "sanitizers (list[str]), auth_checks (list[str]), sinks_reached (list[str])."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "symbol_key": rec.symbol_key,
                        "signature": rec.signature,
                        "source": body,
                    },
                    ensure_ascii=False,
                ),
            },
        ]
        try:
            content = ""
            async for chunk in self.gateway.stream(
                ModelRole.ARCHITECT,
                f"summarizer-{idx}",
                messages,
                temperature=self.config.audit_temperature,
                max_tokens=1200,
            ):
                if chunk.get("type") == "done":
                    content = str(chunk.get("content") or "")
            if not content:
                return None
            stripped = content.strip()
            if stripped.startswith("```"):
                stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", stripped, flags=re.S).strip()
            try:
                parsed = json.loads(stripped)
            except ValueError:
                start = stripped.find("{")
                end = stripped.rfind("}")
                if start == -1 or end <= start:
                    return None
                parsed = json.loads(stripped[start : end + 1])
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, RuntimeError):
            return None

    async def _baseline_scans(self, languages):
        external_rules = self.external_pack.external_rules()
        sast_runner = (
            BaselineSastRunner(self.sandbox, external_rules=external_rules)
            if external_rules
            else BaselineSastRunner(self.sandbox)
        )
        baseline = await sast_runner.run(languages)
        self.repo_stats["baseline_sast"] = {
            "tools_executed": baseline.tools_executed,
            "tools_skipped": baseline.tools_skipped,
            "errors": baseline.errors,
            "duration_ms": baseline.duration_ms,
        }
        for signal in baseline.signals:
            if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                await self.board.add_signal(signal)
        for warning in baseline.errors:
            await self._warn(warning)
        if self._taint_engine_skipped():
            return
        await self._prepare_taint(languages)
        if self.taint_ready:
            await self._ingest_taint(await self.taint_backend.run_taint_analysis(self.sandbox))

    async def _prepare_taint(self, languages):
        if self._taint_engine_skipped():
            return
        self.taint_backend = create_taint_backend(self.config.engine_mode)
        if self.taint_backend is not None:
            build = await self.taint_backend.build(self.sandbox, languages)
            self.taint_ready = build.available and build.built
            for warning in [*build.warnings, *build.errors]:
                await self._warn(warning)

    async def _ingest_taint(self, result: TaintBackendResult, *, custom=False):
        for warning in [*result.warnings, *result.errors]:
            await self._warn(warning)
        paths = defaultdict(set)
        lifted = 0
        existing_chain_ids = {c.chain_id for c in self.call_chains}
        for flow in result.flows:
            locations = " -> ".join(
                f"{s['file_path']}:{s['line']} {s['symbol']}" for s in flow.steps
            )
            paths[flow.rule_id, flow.sink_file, flow.sink_line].add(locations)
            flow_files = list(dict.fromkeys(s["file_path"] for s in flow.steps))
            if len(flow.steps) >= 2 and len(flow_files) >= 2:
                chain_id = f"taint-{flow.backend}-{flow.rule_id}-{flow.sink_file}:{flow.sink_line}"
                if chain_id not in existing_chain_ids:
                    hops = [
                        {
                            "symbol_id": f"{s['file_path']}:{s['line']}:{s['symbol']}",
                            "symbol": s["symbol"],
                            "file_path": s["file_path"],
                            "line": s["line"],
                            "line_start": s["line"],
                            "line_end": s["line"],
                            "edge_kind": "entrypoint" if idx == 0 else "direct",
                        }
                        for idx, s in enumerate(flow.steps)
                    ]
                    self.call_chains.insert(
                        0,
                        TracedCallChain(
                            chain_id=chain_id,
                            entrypoint_id=hops[0]["symbol_id"],
                            entrypoint_label=flow.source_symbol,
                            entrypoint_file=flow.source_file,
                            sink_id=hops[-1]["symbol_id"],
                            sink_label=f"{flow.sink_file}:{flow.sink_line} {flow.rule_id}",
                            sink_file=flow.sink_file,
                            sink_line=flow.sink_line,
                            hops=hops,
                            files=flow_files,
                            edge_kinds=["direct"] * (len(hops) - 1),
                            guards_along_chain=[],
                            hop_count=len(hops),
                            cwe_id=flow.cwe_id,
                            pattern_id=flow.rule_id,
                            severity=(flow.severity or "high").lower(),
                        ),
                    )
                    existing_chain_ids.add(chain_id)
                    lifted += 1
        if lifted:
            self.repo_stats["call_chains"] = [c.to_dict() for c in self.call_chains[:60]]
        known = (await self.board.to_snapshot())["signals"]
        for signal in result.signals:
            if self.in_scope_files is not None and signal.file_path not in self.in_scope_files:
                continue
            evidence = paths[signal.rule_id, signal.file_path, signal.line_start]
            prior = known.get(signal.signal_id)
            previous = prior["message"].splitlines() if prior else []
            if custom and evidence.difference(previous):
                self.p0_signals.add(signal.signal_id)
            if previous or evidence:
                lines = dict.fromkeys([*previous, *signal.message.splitlines(), *sorted(evidence)])
                signal = signal.model_copy(update={"message": "\n".join(lines)})
            await self.board.add_signal(signal)

    async def _agent(
        self,
        role: ModelRole,
        name,
        system_prompt,
        task,
        *,
        parent="orchestrator",
        slice_: AuditSlice | None = None,
        finding_ids=(),
        iterations=50,
        max_extension_iterations: int = 0,
        resume_checkpoint: dict | None = None,
        is_external_prompt: bool = False,
        gateway_override: AuditGateway | None = None,
        board_override: AuditBlackboard | None = None,
        temperature_override: float | None = None,
        tool_memo_override: ToolResultMemo | None = None,
        agent_id_prefix: str | None = None,
        track_slice_checkpoint: bool = True,
    ):
        active_gateway = gateway_override if gateway_override is not None else self.gateway
        active_board = board_override if board_override is not None else self.board
        active_memo = tool_memo_override if tool_memo_override is not None else self.tool_memo
        active_temp = (
            temperature_override
            if temperature_override is not None
            else self.config.audit_temperature
        )
        is_isolated_board = board_override is not None
        if self.gateway.fatal_error is not None:
            raise self.gateway.fatal_error
        if active_gateway.fatal_error is not None:
            self.gateway.fatal_error = active_gateway.fatal_error
            raise active_gateway.fatal_error
        if self.budget_limited or self.cancel.is_set():
            return
        if resume_checkpoint:
            agent_id = resume_checkpoint["agent_id"]
        else:
            prefix = agent_id_prefix or role.value
            serial = len(self.nodes)
            while f"{prefix}-{serial}" in self.nodes:
                serial += 1
            agent_id = f"{prefix}-{serial}"
        previous = self.nodes.get(agent_id)
        if previous and previous.parent_agent_id in self.nodes:
            parent = previous.parent_agent_id
        ephemeral_sandbox_resume = _is_recoverable_ephemeral_sandbox_checkpoint(resume_checkpoint)
        poisoning_auto_resume = (
            self.config.max_auto_retries >= 1
            and _is_recoverable_poisoning_checkpoint(resume_checkpoint)
        )
        if resume_checkpoint and self.config.automatic_resume:
            prior_status = resume_checkpoint.get("status")
            if prior_status == "budget_exhausted":
                self.budget_limited = True
                return
            if (
                not ephemeral_sandbox_resume
                and not poisoning_auto_resume
                and prior_status in {"failed", "max_iterations"}
                and (
                    resume_checkpoint.get("auto_retry_count")
                    or not resume_checkpoint["state"].get("retryable", True)
                )
            ):
                self.partial = True
                prior_state = resume_checkpoint.get("state") or {}
                prior_error = str(prior_state.get("error") or "").strip()
                prior_iters = int(prior_state.get("iterations") or 0)
                if prior_status == "max_iterations" and not prior_error:
                    prior_error = (
                        f"达到最大迭代轮数上限（{prior_iters} 轮），未在限定轮数内提交终态结果"
                        if is_chinese_output(self.config.output_language)
                        else f"Reached max iterations ({prior_iters}) without submitting terminal result"
                    )
                if (
                    previous is not None
                    and not (previous.result_summary or "").strip()
                    and prior_error
                ):
                    previous.result_summary = prior_error
                warn_msg = f"{name}: {prior_error or prior_status}"
                if warn_msg not in self.warnings:
                    await self._warn(warn_msg)
                if slice_:
                    slice_.status = "failed"
                    await self.board.add_slice(slice_)
                return
        node = AgentTreeNodeRecord(
            agent_id=agent_id,
            role=role.value,
            name=name,
            parent_agent_id=parent,
            depth=self.nodes[parent].depth + 1,
            slice_id=slice_.slice_id if slice_ else None,
        )
        if previous:
            # A resumed ID represents the latest attempt for supersession ordering.
            del self.nodes[agent_id]
        self.nodes[agent_id] = node
        ctx = AuditToolContext(
            tool_timeout_seconds=self.config.tool_timeout_seconds,
            task_id=self.config.task_id,
            agent_id=agent_id,
            role=role.value,
            project_root=self.root,
            intelligence=self.intelligence,
            blackboard=active_board,
            hard_gate=self.hard_gate,
            sandbox=self.sandbox,
            custom_rule_runner=self.custom_rules,
            taint_backend=self.taint_backend,
            taint_backend_ready=self.taint_ready,
            event_bus=self.bus,
            in_scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            tool_memo=active_memo,
        )
        context = ContextManager(
            system_prompt,
            json.dumps(task, ensure_ascii=False),
            max_context_tokens=48_000,
            recent_turns=3 if role == ModelRole.HUNTER else 4,
            max_inline_chars=MAX_INLINE_CHARS,
            max_inline_lines=MAX_INLINE_LINES,
        )
        tools = assignment_tools(
            ctx, slice_, list(finding_ids), self.config.verification_level == "sandbox", context
        )
        attempt = 0
        if resume_checkpoint and self.config.automatic_resume:
            if poisoning_auto_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count") or 0)
            elif not ephemeral_sandbox_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count", 0))
                if resume_checkpoint.get("status") in {"failed", "max_iterations"}:
                    attempt = 1
        last_point = None
        write_action = None

        async def save(ckpt: dict, *, final: bool = False):
            nonlocal last_point, write_action
            # The runner can finish with text alone. Validate the required submission
            # before replacing the last resumable conversation with a completion marker.
            status = ckpt.get("status", "running")
            if status == "completed" and not final:
                return
            async with self.checkpoint_lock:
                ckpt = redact_checkpoint_history(ckpt, is_external_prompt)
                state = ckpt["state"]
                point = (
                    state["iterations"],
                    state["tool_calls"],
                    state["in_flight_write"],
                    status,
                    attempt,
                    len(state["pending"]),
                    state["error"],
                )
                if point == last_point:
                    return
                wrote = last_point is not None and last_point[2] and not state["in_flight_write"]
                if state["in_flight_write"] and state["pending"]:
                    write_action = blackboard_arguments(state["pending"][0]).get("action")
                ckpt.update(
                    status=status,
                    slice_id=node.slice_id,
                    finding_ids=list(finding_ids),
                    auto_retry_count=attempt,
                )
                if status == "completed":
                    ckpt = _compact_agent_checkpoint(ckpt)
                elif shared := self.board.artifacts.referenced_outputs(ckpt["context"]):
                    ckpt["shared_artifacts"] = shared
                node.iterations, node.tool_calls = state["iterations"], state["tool_calls"]
                node.status, node.duration_ms = status, state["duration_ms"]
                node.tokens_used = self.budget.usage_for(agent_id).total_tokens
                node.findings_count = len(
                    {a["finding_id"] for a in state["submitted_artifacts"] if "finding_id" in a}
                )
                node.checkpoint_state = ckpt
                if status == "completed":
                    self.agent_checkpoints.pop(agent_id, None)
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints.pop(slice_.slice_id, None)
                    for fid in finding_ids:
                        self.finding_checkpoints.pop((role.value, fid), None)
                else:
                    self.agent_checkpoints[agent_id] = ckpt
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints[slice_.slice_id] = ckpt
                    for fid in finding_ids:
                        self.finding_checkpoints[role.value, fid] = ckpt
                if self.on_checkpoint and not is_isolated_board:
                    if last_point is None and status == "running":
                        kind = "start"
                    elif status in {"failed", "max_iterations"}:
                        kind = "error"
                    elif status != "running":
                        kind = status
                    elif state["in_flight_write"]:
                        kind = "write_intent"
                    elif wrote:
                        kind = "write_result"
                    else:
                        kind = (
                            "turn"
                            if not last_point or node.iterations != last_point[0]
                            else "tool_result"
                        )
                    metadata = {"slice_id": node.slice_id, "depth": node.depth}
                    if status == "completed":
                        metadata.update(
                            duration_ms=node.duration_ms, result_summary=node.result_summary
                        )
                    if wrote:
                        if role == ModelRole.ARCHITECT:
                            for art in state.get("submitted_artifacts") or ():
                                if art.get("artifact_type") == "architecture_plan":
                                    self._apply_architecture_plan_artifacts(art)
                        board = await self.board.to_snapshot()
                        if self._last_checkpoint_board is not None:
                            metadata["blackboard_delta"] = blackboard_delta(
                                self._last_checkpoint_board, board
                            )
                        else:
                            metadata["blackboard"] = board
                        await self._sync(board)
                    await self.on_checkpoint(
                        {
                            "agent_id": agent_id,
                            "agent_name": name,
                            "agent_type": role.value,
                            "parent_agent_id": parent,
                            "iteration": node.iterations,
                            "status": status,
                            "total_tokens": node.tokens_used,
                            "tool_calls": node.tool_calls,
                            "task_usage": self.budget.usage.model_dump(),
                            "findings_count": node.findings_count,
                            "checkpoint_type": kind,
                            "checkpoint_name": f"{role.value}:{node.iterations}",
                            "state_data": ckpt,
                            "metadata": metadata,
                        }
                    )
                    if wrote:
                        self._last_checkpoint_board = {**board, "slices": board["slices"].copy()}
                last_point = point

        runner = AgentRunner(
            AgentConfig(
                agent_id=agent_id,
                task_id=self.config.task_id,
                role=role,
                name=name,
                system_prompt=system_prompt,
                max_iterations=iterations,
                max_extension_iterations=max_extension_iterations,
                timeout_seconds=self.config.agent_timeout_seconds,
                require_terminal_tool=True,
                temperature=active_temp,
                tool_memo=active_memo,
            ),
            active_gateway,
            self.bus,
            tools,
            context=context,
            cancel_event=self.cancel,
            phase=self.phase,
            on_checkpoint=save,
        )

        async def execute(checkpoint, *, manual_resume=False):
            if not checkpoint:
                return await runner.run()
            saved = checkpoint["state"]
            if (
                checkpoint.get("shared_artifacts")
                and self.board.artifacts.checkpoint_outputs is not None
            ):
                self.board.artifacts.checkpoint_outputs.update(checkpoint["shared_artifacts"])
            wrap_up = (
                checkpoint.get("status") == "max_iterations" or saved["iterations"] >= iterations
            )
            runner.config.max_iterations = (
                max(iterations, saved["iterations"] + 4) if wrap_up else iterations
            )
            runner.config.timeout_seconds = (
                self.config.agent_timeout_seconds + saved.get("duration_ms", 0) / 1000
                if self.config.agent_timeout_seconds is not None
                else None
            )
            if "stalled" in str(saved.get("error") or "").lower():
                base_temp = active_temp if active_temp is not None else 0.1
                runner.config.temperature = round(min(0.6, base_temp + 0.15), 2)
            # Keep the saved evidence and tool-call history, using this worker's
            # role instructions and the test inventory of the restored workspace.
            history = checkpoint["context"]["messages"]
            initial = history[1]
            if role == ModelRole.VERIFIER:
                assignment = json.loads(initial["content"])
                assignment.update(
                    candidate_test_files=task["candidate_test_files"],
                    sandbox_available=task["sandbox_available"],
                    sandbox_tests_available=task["sandbox_tests_available"],
                )
                if "auth_bootstrap" in task:
                    assignment["auth_bootstrap"] = task["auth_bootstrap"]
                for key in ("SHARED_TARGET_URL", "shared_live_app", "verifier_output_limit_guard"):
                    if key in task:
                        assignment[key] = task[key]
                initial = {**initial, "content": json.dumps(assignment, ensure_ascii=False)}
            checkpoint = {
                **checkpoint,
                "context": {
                    **checkpoint["context"],
                    "messages": [
                        {**history[0], "content": system_prompt},
                        initial,
                        *history[2:],
                    ],
                },
            }
            legacy_tools = ()
            if role == ModelRole.HUNTER and any(
                c["function"]["name"] == "submit_artifact" for c in saved.get("pending", ())
            ):
                legacy_tools = (_AssignedSubmission(ctx, slice_, [], None),)
            return await runner.resume_from_checkpoint(
                checkpoint,
                allow_cap_increase=True,
                wrap_up=wrap_up,
                skip_interrupted_write=manual_resume,
                pending_tools=legacy_tools,
            )

        async def execute_fresh_depoisoned(prior_error: str, *, retry_step: int = 1):
            nonlocal runner
            fresh_context = ContextManager(
                system_prompt,
                json.dumps(task, ensure_ascii=False),
                max_context_tokens=48_000,
                recent_turns=3 if role == ModelRole.HUNTER else 4,
                max_inline_chars=MAX_INLINE_CHARS,
                max_inline_lines=MAX_INLINE_LINES,
            )
            recovery_notice = (
                "[系统恢复提示] 上一次尝试因模型推理循环或推理耗尽空回复被中止，"
                "已清空历史对话并重置上下文。请聚焦最核心的证据行，保持简短直白的推理"
                "（严禁重复列举），尽快调用终态工具提交结论。"
                if is_chinese_output(self.config.output_language)
                else "[RECOVERY NOTICE] The previous attempt aborted due to repetitive reasoning "
                "or an empty reasoning-exhausted reply; conversation context has been reset. "
                "Inspect only essential evidence lines, keep reasoning brief without repetition, "
                "and submit your terminal artifact promptly."
            )
            if role == ModelRole.VERIFIER:
                recovery_notice = (
                    f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD_ZH}"
                    if is_chinese_output(self.config.output_language)
                    else f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD}"
                )
            fresh_context.messages.append({"role": "user", "content": recovery_notice})
            fresh_tools = assignment_tools(
                ctx,
                slice_,
                list(finding_ids),
                self.config.verification_level == "sandbox",
                fresh_context,
            )
            base_temp = active_temp if active_temp is not None else 0.1
            retry_temp = round(min(0.7, base_temp + 0.15 * max(1, retry_step)), 2)
            runner = AgentRunner(
                AgentConfig(
                    agent_id=agent_id,
                    task_id=self.config.task_id,
                    role=role,
                    name=name,
                    system_prompt=system_prompt,
                    max_iterations=iterations,
                    max_extension_iterations=max_extension_iterations,
                    timeout_seconds=self.config.agent_timeout_seconds,
                    require_terminal_tool=True,
                    temperature=retry_temp,
                    reasoning_effort="low",
                    tool_memo=active_memo,
                ),
                active_gateway,
                self.bus,
                fresh_tools,
                context=fresh_context,
                cancel_event=self.cancel,
                phase=self.phase,
                on_checkpoint=save,
            )
            return await runner.run()

        try:
            if slice_:
                slice_.status, slice_.assigned_agent_id = "running", agent_id
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())
            resume_state = (resume_checkpoint or {}).get("state") or {}
            resume_error = str(resume_state.get("error") or "")
            if (
                resume_checkpoint
                and resume_checkpoint.get("status") == "failed"
                and is_context_poisoning_error(resume_error)
                and not resume_state.get("in_flight_write")
                and not resume_state.get("submitted_artifacts")
            ):
                if self.config.automatic_resume and poisoning_auto_resume:
                    attempt = min(_MAX_POISONING_TOTAL_RETRIES, attempt + 1)
                    retry_step = max(1, attempt)
                else:
                    retry_step = 1
                await self._warn(
                    f"{name}: 检测到上次检查点因推理循环/空回复中断，已丢弃脏上下文并微调温度干净重跑"
                    if is_chinese_output(self.config.output_language)
                    else f"{name}: Previous checkpoint failed with reasoning loop/empty reply; resetting context with bumped temperature"
                )
                result = await execute_fresh_depoisoned(resume_error, retry_step=retry_step)
            else:
                result = await execute(
                    resume_checkpoint, manual_resume=not self.config.automatic_resume
                )
            checkpoint = result.checkpoint
            await save(checkpoint)
            state = checkpoint["state"]
            if (
                self.config.automatic_resume
                and resume_checkpoint
                and resume_checkpoint.get("status") in {"failed", "max_iterations"}
                and not poisoning_auto_resume
            ):
                attempt = 0
            while (
                result.status in {"failed", "max_iterations"}
                and self.config.max_auto_retries >= 1
                and not self.cancel.is_set()
                and self.gateway.fatal_error is None
                and active_gateway.fatal_error is None
                and not self.budget_limited
                and not state["in_flight_write"]
                and state.get("retryable", True)
                and is_recoverable_error(result.error or "")
            ):
                depoison_retry = (
                    result.status == "failed"
                    and is_context_poisoning_error(result.error)
                    and not state.get("submitted_artifacts")
                )
                retry_limit = _MAX_POISONING_IN_NODE_RETRIES if depoison_retry else 1
                if attempt >= retry_limit:
                    break
                attempt += 1
                await save({**checkpoint, "auto_retry_count": attempt})
                await self._warn(
                    (
                        f"{name}: 检测到模型推理循环/空回复 ({result.error})，正在清空脏上下文并切换低推理模式+微调温度重试 ({attempt}/{retry_limit})"
                        if is_chinese_output(self.config.output_language)
                        else f"{name}: Repetitive reasoning/empty reply ({result.error}); resetting context with low reasoning effort and bumped temperature ({attempt}/{retry_limit})"
                    )
                    if depoison_retry
                    else f"{name}: 执行中断 ({result.error or result.status})，正在从检查点自动断点重试 ({attempt}/{retry_limit})"
                )
                if (
                    self.config.auto_retry_backoff_seconds > 0
                    and "PYTEST_CURRENT_TEST" not in os.environ
                ):
                    try:
                        await asyncio.wait_for(
                            self.cancel.wait(), timeout=self.config.auto_retry_backoff_seconds
                        )
                    except TimeoutError:
                        pass
                if self.cancel.is_set():
                    node.status, node.result_summary = "cancelled", "Interrupted"
                    raise asyncio.CancelledError
                result = (
                    await execute_fresh_depoisoned(result.error or "", retry_step=attempt)
                    if depoison_retry
                    else await execute(checkpoint)
                )
                checkpoint = result.checkpoint
                await save(checkpoint)
                state = checkpoint["state"]
            node.status = result.status
            node.result_summary = result.error or result.final_text
            if node.status == "max_iterations" and not (node.result_summary or "").strip():
                node.result_summary = (
                    f"达到最大迭代轮数上限（{node.iterations}/{runner.config.max_iterations} 轮），未在限定轮数内提交终态结果"
                    if is_chinese_output(self.config.output_language)
                    else f"Reached max iterations ({node.iterations}/{runner.config.max_iterations}) without submitting terminal result"
                )
            if active_gateway.fatal_error is not None:
                self.gateway.fatal_error = self.gateway.fatal_error or active_gateway.fatal_error
            if result.status == "failed" and self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error
            artifacts = result.submitted_artifacts
            required = {
                "architect": "architecture_plan",
                "hunter": "slice_complete",
                "critic": "critic_review",
                "verifier": "verification_record",
            }[role.value]
            submitted = [a for a in artifacts if a["artifact_type"] == required]
            if node.status == "completed" and len(submitted) < (len(finding_ids) or 1):
                node.status, node.result_summary = (
                    "failed",
                    f"Missing required {required} submission",
                )
            if submitted and node.status == "completed":
                node.result_summary = submitted[-1].get("summary", node.result_summary)
                if role == ModelRole.ARCHITECT:
                    self._apply_architecture_plan_artifacts(submitted[-1])
            if node.status == "budget_exhausted":
                self.budget_limited = True
            elif node.status not in {"completed", "cancelled"}:
                self.partial = True
                await self._warn(f"{name}: {node.result_summary or node.status}")
        except asyncio.CancelledError:
            node.status, node.result_summary = "cancelled", "Interrupted"
            raise
        except Exception as exc:
            node.status, node.result_summary = "failed", str(exc)
            raise
        finally:
            checkpoint = runner.checkpoint
            checkpoint["status"] = node.status
            await save(checkpoint, final=True)
            state = checkpoint["state"]
            artifacts = state["submitted_artifacts"]
            if slice_:
                completed = next(
                    (a for a in artifacts if a["artifact_type"] == "slice_complete"), None
                )
                if completed is None:
                    # Cancellation can land after the board write but before AgentRunner journals
                    # the tool result. Preserve committed work and its real finding count.
                    snapshot = await active_board.to_snapshot()
                    stored = snapshot["slices"][slice_.slice_id]
                    if stored["status"] == "completed":
                        completed = stored
                    slice_.findings_count = sum(
                        f["slice_id"] == slice_.slice_id for f in snapshot["findings"].values()
                    )
                if completed is not None:
                    slice_.status, slice_.findings_count = "completed", completed["findings_count"]
                else:
                    slice_.status = {
                        "budget_exhausted": "skipped_budget",
                        "cancelled": "pending",
                    }.get(node.status, "failed")
                slice_.duration_ms = node.duration_ms
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())

    async def _restore_resume_slices(self, snapshot: dict) -> None:
        self.slices = sorted(
            (AuditSlice.model_validate(s) for s in snapshot["slices"].values()),
            key=lambda s: s.priority,
        )
        skipped_statuses = {"skipped_budget", "skipped_scope"}
        active = sum(s.status not in skipped_statuses for s in self.slices)
        active_variants = sum(
            s.status not in skipped_statuses and s.slice_type == "variant_expansion"
            for s in self.slices
        )
        for item in self.slices:
            if item.status == "skipped_scope":
                # Intentional profile exclusion: never auto-promote back to pending on resume.
                await self.board.add_slice(item)
                continue
            if item.status in {"failed", "running"}:
                item.status = "pending"
            elif (
                item.status == "skipped_budget"
                and (self.slicer.cap is None or active < self.slicer.cap)
                and (item.slice_type != "variant_expansion" or active_variants < MAX_VARIANT_SLICES)
            ):
                item.status = "pending"
                active += 1
                active_variants += item.slice_type == "variant_expansion"
            await self.board.add_slice(item)
        self.repo_stats["slices_skipped_scope"] = sum(
            s.status == "skipped_scope" for s in self.slices
        )

    async def _plan_slices(self, snapshot: dict) -> None:
        self.slices = await self.index.read_in_thread(
            self.slicer.plan,
            (SastSignal.model_validate(s) for s in snapshot["signals"].values()),
            (AuditSlice.model_validate(s) for s in snapshot["slices"].values()),
            p0_signals=self.p0_signals,
            target_files=self.in_scope_files if self._effective_target_files is not None else None,
            recon_model=self.recon_model,
            call_chains=self.call_chains,
            coverage_ledger=self.coverage_ledger,
            truth_anomalies=_extract_truth_anomalies(getattr(self, "framework_truth", None)),
            second_order_seeds=getattr(self, "_second_order_seeds", ()),
            business_logic_seeds=getattr(self, "_business_logic_seeds", ()),
            fullstack_seeds=getattr(self, "_fullstack_seeds", ()),
            audit_domain=self.audit_domain,
        )
        if self.budget_limited:
            for item in self.slices:
                if item.status == "skipped_scope":
                    continue
                item.status = "skipped_budget"
                if self.coverage_ledger is not None:
                    for rel_path in item.target_files:
                        self.coverage_ledger.mark_deferred(rel_path, "DEFERRED_BY_BUDGET")
            if self.coverage_ledger is not None:
                self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
        self.repo_stats["slices_skipped_scope"] = sum(
            s.status == "skipped_scope" for s in self.slices
        )
        # Replace the proposal set atomically between phases. Merged/renamed proposals must
        # not survive as phantom pending work. Artifact handles remain in the same task directory.
        snapshot["slices"] = {s.slice_id: s.model_dump() for s in self.slices}
        artifacts = self.board.artifacts
        self.board = await AuditBlackboard.from_snapshot(snapshot, self.task_dir)
        self.board.artifacts = artifacts

    async def _architect(self):
        snapshot = await self.board.to_snapshot()
        if self.architect_completed and snapshot["slices"]:
            await self._restore_resume_slices(snapshot)
            await self._save_orchestrator_checkpoint("phase", "architect_complete")
            return
        resolved = self.external_pack.resolve_prompt(
            "architect", select_architect_prompt(self.audit_domain)
        )
        indexed_files = len(self.index.file_paths())
        if (
            self.audit_domain in {"quality", "performance"}
            and indexed_files <= 6
            and not resolved.is_external
            and not self.architect_completed
        ):
            self.repo_stats["architect_fast_path"] = {
                "reason": "micro_repo_non_security",
                "indexed_files": indexed_files,
            }
            await self._plan_slices(snapshot)
            self.architect_completed = not self.budget_limited and not self.cancel.is_set()
            await self._save_orchestrator_checkpoint("phase", "architect_complete")
            return
        architect = next(
            (c for c in self.agent_checkpoints.values() if c["role"] == "architect"), None
        )
        architect_task_text = {
            "quality": (
                "Map this repository's module structure, maintainability and complexity hotspots, "
                "duplication, error handling, and resource lifecycles, then propose focused "
                "code-quality review slices."
            ),
            "performance": (
                "Map this repository's hot paths, IO/network/DB loops, unbounded queries, blocking "
                "async calls, and caching/lifecycle modules, then propose focused performance "
                "review slices."
            ),
            "all": (
                "Map this repository's external inputs, defenses, code-quality hotspots, and "
                "performance hotspots, then propose comprehensive review slices."
            ),
        }.get(
            self.audit_domain,
            "Map this repository's external inputs and defenses, then propose review slices.",
        )
        task = {
            "task": architect_task_text,
            "languages": self.repo_stats["languages"],
            "sandbox_available": self.sandbox is not None,
        }
        if self.recon_model:
            recon_context = format_recon_prompt_context(self.recon_model, max_chars=4500)
            if recon_context:
                task["recon_context"] = recon_context
        truth_digest = format_truth_prompt_digest(
            getattr(self, "framework_truth", None),
            target_files=self._effective_target_files,
            max_chars=2500,
        )
        if truth_digest:
            task["framework_truth_digest"] = truth_digest
        if self.config.target_vulnerabilities:
            task["target_vulnerabilities"] = self.config.target_vulnerabilities
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        if not any(n.role == "architect" and n.status == "completed" for n in self.nodes.values()):
            await self._agent(
                ModelRole.ARCHITECT,
                "Architect",
                self._localize_prompt(resolved.content),
                task,
                iterations=30,
                resume_checkpoint=architect,
                is_external_prompt=resolved.is_external,
            )
        snapshot = await self.board.to_snapshot()
        custom = CustomTaintSpec.model_validate(snapshot["taint_spec"])
        validated_taint_spec: ProjectTaintSpec | None = None
        if custom.sources or custom.sinks or custom.sanitizers:
            try:
                validated_taint_spec = ProjectTaintSpec.model_validate(custom)
            except ValueError as exc:
                if self.taint_ready:
                    await self._warn(f"Unusable custom taint specification: {exc}")
            else:
                if self.taint_ready:
                    await self._ingest_taint(
                        await self.taint_backend.run_taint_analysis(
                            self.sandbox, validated_taint_spec
                        ),
                        custom=True,
                    )
                    snapshot = await self.board.to_snapshot()
        await self._plan_slices(snapshot)
        await self._maybe_run_hybrid_joern(validated_taint_spec)
        # The deterministic planner also produces a usable plan when an Architect falls back.
        self.architect_completed = not self.budget_limited and not self.cancel.is_set()
        await self._save_orchestrator_checkpoint("phase", "architect_complete")

    @staticmethod
    def _norm_rel_path(raw: Any) -> str:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        return norm

    async def _maybe_run_hybrid_joern(
        self, custom_taint_spec: ProjectTaintSpec | None = None
    ) -> None:
        if (
            self.audit_domain in {"quality", "performance"}
            or self.config.audit_profile == "quick"
            or not self.config.use_sandbox
            or not self.config.enable_hybrid_joern
            or self.config.engine_mode != "standard"
            or self.cancel.is_set()
            or self.budget_limited
            or self._taint_engine_skipped()
        ):
            return
        top_n = int(getattr(self.config, "hybrid_joern_top_n", 3))
        if top_n <= 0:
            self.repo_stats["hybrid_joern"] = {
                "enabled": False,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "disabled_by_config",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        using_default_runner = run_hybrid_joern_enrichment is _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT
        mocked_sandbox = PersistentSandbox is not _DEFAULT_PERSISTENT_SANDBOX or (
            self.sandbox is not None
            and not self._owns_sandbox
            and not isinstance(self.sandbox, _DEFAULT_PERSISTENT_SANDBOX)
        )
        if using_default_runner and mocked_sandbox:
            self.repo_stats["hybrid_joern"] = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "mocked_sandbox",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        try:
            kwargs: dict[str, Any] = {
                "task_id": self.config.task_id,
                "max_slices": top_n,
                "exclude_patterns": tuple(self.config.exclude_patterns),
            }
            if using_default_runner and custom_taint_spec is not None:
                kwargs["taint_spec"] = custom_taint_spec
            summary = await run_hybrid_joern_enrichment(
                self.root,
                self.slices,
                **kwargs,
            )
        except Exception as exc:
            await self._warn(f"Hybrid Joern enrichment skipped: {exc}")
            summary = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": str(exc)[:200] or type(exc).__name__,
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
        if isinstance(summary, dict):
            sanitized = _sanitize_ux_value(summary, self.root)
            self.repo_stats["hybrid_joern"] = sanitized
            raw_by_slice = sanitized.get("flows_by_slice")
            if isinstance(raw_by_slice, dict):
                self._hybrid_joern_flows_by_slice = {
                    str(k): list(v) for k, v in raw_by_slice.items() if isinstance(v, list)
                }
            raw_flows = sanitized.get("cpg_taint_flows")
            if isinstance(raw_flows, list):
                self._hybrid_joern_flows = [item for item in raw_flows if isinstance(item, dict)]

    def _match_hybrid_joern_flows_for_slice(self, slice_: AuditSlice) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(item: Any) -> None:
            if not isinstance(item, dict):
                return
            key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
            if key not in seen:
                seen.add(key)
                matched.append(item)

        by_slice = getattr(self, "_hybrid_joern_flows_by_slice", None) or {}
        all_flows = getattr(self, "_hybrid_joern_flows", None) or []
        if not by_slice and not all_flows:
            repo_stats = getattr(self, "repo_stats", None)
            hj_stats = repo_stats.get("hybrid_joern") if isinstance(repo_stats, dict) else None
            if isinstance(hj_stats, dict):
                raw_by_slice = hj_stats.get("flows_by_slice")
                if isinstance(raw_by_slice, dict):
                    by_slice = raw_by_slice
                raw_flows = hj_stats.get("cpg_taint_flows")
                if isinstance(raw_flows, list):
                    all_flows = raw_flows

        for item in by_slice.get(slice_.slice_id) or ():
            _add(item)

        target_files = {
            norm for raw in (slice_.target_files or ()) if (norm := self._norm_rel_path(raw))
        }
        if target_files and all_flows:
            for flow in all_flows:
                if not isinstance(flow, dict):
                    continue
                flow_files = {
                    norm
                    for fp in (
                        flow.get("source_file"),
                        flow.get("sink_file"),
                        *(flow.get("files") or ()),
                    )
                    if isinstance(fp, str) and (norm := self._norm_rel_path(fp))
                }
                if target_files.intersection(flow_files):
                    _add(flow)
        return matched[:10]

    async def _detect_auth_bootstrap(self, finding: dict) -> dict[str, Any] | None:
        try:
            from ..auth_poc_harness import detect_auth_bootstrap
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

    async def _pool(self, items: Iterable, work: Callable[..., Awaitable[None]]):
        queue = iter(items)

        async def bounded(first):
            async with self.slots:
                for item in chain((first,), queue):
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        return
                    await work(item)

        try:
            async with asyncio.TaskGroup() as group:
                for item in islice(queue, self.config.max_concurrency):
                    group.create_task(bounded(item))
        except ExceptionGroup:
            # TaskGroup has cancelled and joined the siblings. Report the first provider failure.
            if self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error from None
            raise

    async def _packet(self, items, *, max_inline_chars: int = 0):
        """Keep large assignments accessible through the existing paginated artifact tool."""
        if max_inline_chars > 0:
            compact = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
            if len(compact) <= max_inline_chars:
                return items
        saved = await self.board.artifacts.store_output(
            json.dumps(items, ensure_ascii=False, indent=2)
        )
        if saved.artifact_id:
            return {
                "artifact_id": saved.artifact_id,
                "total_lines": saved.total_lines,
                "preview": saved.preview,
            }
        return items

    def _should_arbitrate(self, finding: dict, snapshot: dict) -> tuple[bool, str]:
        std_arbs = sum(1 for item in self._arbitrations if not item.get("dual_critic_dispute"))
        if (
            not self.config.enable_arbitration
            or not finding.get("hard_gate_passed")
            or std_arbs >= _MAX_ARBITRATIONS
        ):
            return False, ""
        verdict = finding.get("critic_verdict")
        if verdict not in {"rejected_fp", "downgraded"}:
            return False, ""
        fpath = finding.get("file_path") or ""
        line = int(finding.get("line_start") or 0)
        if verdict == "downgraded":
            orig_sev = str(finding.get("original_severity") or "").strip().lower()
            curr_sev = str(finding.get("severity") or "").strip().lower()
            if (
                orig_sev not in {"critical", "high"}
                or curr_sev not in _SEVERITY_RANK
                or _SEVERITY_RANK[orig_sev] - _SEVERITY_RANK[curr_sev] < 2
            ):
                return False, ""
            for chain_item in self.call_chains:
                if (
                    fpath == chain_item.sink_file
                    and abs(line - chain_item.sink_line) <= 3
                    and all(
                        k != "ambiguous_candidate" for k in (chain_item.edge_kinds or ["direct"])
                    )
                ):
                    return (
                        True,
                        f"Severe downgrade ({orig_sev} -> {curr_sev}) despite unbroken traced call "
                        f"chain {chain_item.chain_id} ({chain_item.hop_count} hops)",
                    )
            return False, ""
        reasoning_lc = str(finding.get("critic_reasoning") or "").lower()
        if "duplicate" in reasoning_lc:
            return False, ""
        for chain_item in self.call_chains:
            if (
                fpath == chain_item.sink_file
                and abs(line - chain_item.sink_line) <= 3
                and any(k != "ambiguous_candidate" for k in (chain_item.edge_kinds or ["direct"]))
            ):
                return (
                    True,
                    f"Overlaps traced call chain {chain_item.chain_id} ({chain_item.hop_count} hops)",
                )
        sig_id = finding.get("signal_id")
        signals = snapshot.get("signals") or {}
        if sig_id and sig_id in signals:
            sev = str(signals[sig_id].get("severity") or "").lower()
            if sev in {"high", "critical"}:
                return True, f"Matches {sev} signal {sig_id} ({signals[sig_id].get('rule_id')})"
        for sig in signals.values():
            sev = str(sig.get("severity") or "").lower()
            if (
                sev in {"high", "critical"}
                and sig.get("file_path") == fpath
                and abs(int(sig.get("line_start") or 0) - line) <= 3
            ):
                return (
                    True,
                    f"Overlaps {sev} signal {sig.get('rule_id')} at {fpath}:{sig.get('line_start')}",
                )
        return False, ""

    async def _arbitrate_finding(
        self,
        finding: dict,
        support_reason: str,
        *,
        dual_critic_dispute: bool = False,
    ) -> dict:
        if self.cancel.is_set() or self.budget_limited:
            return finding
        dual_arbs = getattr(self, "_dual_critic_arbitrations", 0)
        if dual_critic_dispute:
            if dual_arbs >= _MAX_DUAL_CRITIC_ARBITRATIONS:
                return finding
        else:
            std_arbs = sum(1 for item in self._arbitrations if not item.get("dual_critic_dispute"))
            if std_arbs >= _MAX_ARBITRATIONS:
                return finding
        fid = finding["finding_id"]
        agent_id = f"arbiter-{fid}"
        serial = 1
        while agent_id in self.nodes:
            serial += 1
            agent_id = f"arbiter-{fid}-{serial}"
        node = AgentTreeNodeRecord(
            agent_id=agent_id,
            role="critic",
            name=f"Arbiter {fid}",
            parent_agent_id=self.root_node.agent_id,
            depth=self.root_node.depth + 1,
        )
        self.nodes[agent_id] = node
        ctx = AuditToolContext(
            tool_timeout_seconds=self.config.tool_timeout_seconds,
            task_id=self.config.task_id,
            agent_id=agent_id,
            role="critic",
            project_root=self.root,
            intelligence=self.intelligence,
            blackboard=self.board,
            hard_gate=self.hard_gate,
            sandbox=self.sandbox,
            custom_rule_runner=self.custom_rules,
            taint_backend=self.taint_backend,
            taint_backend_ready=self.taint_ready,
            event_bus=self.bus,
            in_scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            tool_memo=self.tool_memo,
        )
        tools = [
            ReadCodeTool(ctx),
            SymbolNavTool(ctx),
            TraceCallChainTool(ctx),
            CodeSearchTool(ctx),
            _ArbiterDecisionTool(),
        ]
        task_payload = {
            "finding_id": fid,
            "deterministic_support": support_reason,
            "finding": finding,
            "critic_reasoning": finding.get("critic_reasoning"),
            "counter_evidence": finding.get("counter_evidence"),
        }
        if self.config.output_language:
            task_payload["output_language"] = self.config.output_language
        arbiter_prompt = self._localize_prompt(_ARBITER_SYSTEM_PROMPT, include_template=False)
        arbiter_gateway = self._gateway_for_adaptive_role(
            ModelRole.CRITIC,
            severity=str(finding.get("severity") or ""),
            critic_disagreement=True,
        )
        runner = AgentRunner(
            AgentConfig(
                agent_id=agent_id,
                task_id=self.config.task_id,
                role=ModelRole.CRITIC,
                name=f"Arbiter {fid}",
                system_prompt=arbiter_prompt,
                max_iterations=6,
                timeout_seconds=self.config.agent_timeout_seconds,
                require_terminal_tool=True,
                temperature=self.config.audit_temperature,
                tool_memo=self.tool_memo,
            ),
            arbiter_gateway,
            self.bus,
            tools,
            context=ContextManager(
                arbiter_prompt,
                json.dumps(task_payload, ensure_ascii=False),
                max_context_tokens=64_000,
                max_inline_chars=MAX_INLINE_CHARS,
                max_inline_lines=MAX_INLINE_LINES,
            ),
            cancel_event=self.cancel,
            phase=self.phase,
        )
        result = await runner.run()
        if arbiter_gateway.fatal_error is not None:
            self.gateway.fatal_error = self.gateway.fatal_error or arbiter_gateway.fatal_error
            raise self.gateway.fatal_error
        node.status = result.status
        node.iterations = result.iterations
        node.tool_calls = result.tool_calls
        node.duration_ms = result.duration_ms
        node.result_summary = result.error or result.final_text
        if result.status == "budget_exhausted":
            self.budget_limited = True
        arb = next(
            (
                a
                for a in result.submitted_artifacts
                if a.get("artifact_type") == "arbitration_decision"
            ),
            None,
        )
        if not arb:
            return finding
        decision = arb["decision"]
        reason = str(arb.get("reasoning") or "").strip()
        calibrated = arb.get("calibrated_severity")
        record = {
            "finding_id": fid,
            "decision": decision,
            "support_reason": support_reason,
            "reasoning": reason,
            "calibrated_severity": calibrated,
            **({"dual_critic_dispute": True} if dual_critic_dispute else {}),
        }
        self._arbitrations.append(record)
        if dual_critic_dispute:
            self._dual_critic_arbitrations = getattr(self, "_dual_critic_arbitrations", 0) + 1
        self.repo_stats["arbitrations"] = list(self._arbitrations)
        stored = await self.board.get_finding(fid)
        if stored is not None:
            note = (
                f"[仲裁裁决: {decision}] {reason}"
                if is_chinese_output(self.config.output_language)
                else f"[Arbitration: {decision}] {reason}"
            )
            stored.critic_reasoning = (
                f"{stored.critic_reasoning}\n{note}" if stored.critic_reasoning else note
            )
            if decision == "accept_override":
                stored.critic_verdict = "accepted"
                if calibrated:
                    stored.severity = calibrated
                elif stored.original_severity:
                    stored.severity = stored.original_severity
            elif decision == "downgrade_override":
                stored.critic_verdict = "downgraded"
                if calibrated:
                    stored.original_severity = stored.original_severity or stored.severity
                    stored.severity = calibrated
            elif decision == "uphold_rejection" and dual_critic_dispute:
                stored.critic_verdict = "rejected_fp"
            updated = await self.board.add_finding(stored)
            return updated.model_dump()
        return finding

    async def _build_hunter_task(
        self,
        snapshot: dict,
        slice_: AuditSlice,
        *,
        board_override: AuditBlackboard | None = None,
        perspective_hint: str | None = None,
    ) -> tuple[dict, int, int]:
        is_quick = self.config.audit_profile == "quick"
        target_board = board_override if board_override is not None else self.board
        digest = await target_board.render_prompt_digest(relevant_files=slice_.target_files)
        signals = [snapshot["signals"][s] for s in slice_.signal_ids if s in snapshot["signals"]]
        task = {
            "blackboard_digest": digest,
            "slice": slice_.model_dump(
                include={"slice_id", "slice_type", "title", "priority", "target_files"}
            ),
            "entry_points": await self._packet(slice_.entry_points),
            "signals": await self._packet(signals),
        }
        if len(slice_.target_files) >= 5 or any(
            str(ep).startswith("Focus (") for ep in slice_.entry_points
        ):
            task["coalesced_coverage_instruction"] = (
                "This coalesced slice covers multiple files and Architect focus hypotheses. "
                "Systematically inspect EVERY file in slice.target_files and evaluate EVERY "
                "'Focus (...)' item in entry_points (including medium-severity "
                "redirect/parser-differential/validation bypasses and frontend/API helpers) "
                "before calling slice_complete."
            )
        if perspective_hint:
            task["ensemble_perspective"] = perspective_hint
        if self.shared_context_prefix:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.recon_model:
            recon_context = format_recon_prompt_context(
                self.recon_model,
                target_files=slice_.target_files,
                max_chars=2000,
            )
            if recon_context:
                task["recon_context"] = recon_context
        prefetch = build_slice_prefetch_packet(
            slice_,
            self.call_supergraph,
            self.call_chains,
            self.compositional_summaries,
            signals=signals,
            recon_model=self.recon_model,
            framework_truth=getattr(self, "framework_truth", None),
            route_matrix=_extract_recon_routes(self.recon_model),
            repo_root=getattr(self, "root", None),
        )
        matched_cpg_flows = self._match_hybrid_joern_flows_for_slice(slice_)
        if matched_cpg_flows:
            prefetch = (
                dict(prefetch)
                if prefetch
                else {
                    "call_chain_packets": [],
                    "compositional_summaries": {},
                    "signal_hints": [],
                }
            )
            prefetch["cpg_taint_flows"] = matched_cpg_flows
        if prefetch:
            task["prefetch_packet"] = prefetch
        if self.config.target_vulnerabilities:
            task["target_vulnerabilities"] = self.config.target_vulnerabilities
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        slice_targets = set(slice_.target_files)
        n_files = len(slice_.target_files)
        n_signals = len(slice_.signal_ids)
        n_chains = sum(1 for c in self.call_chains if slice_targets.intersection(c.files))
        has_multihop = any(
            c.hop_count >= 3 and slice_targets.intersection(c.files) for c in self.call_chains
        )
        adaptive_bump = min(4, max(0, n_files - 3) // 2 + n_chains // 2)
        if self.config.max_hunter_iterations is not None:
            iterations = self.config.max_hunter_iterations
            ext_iterations = 0
        elif is_quick:
            iterations = 4
            ext_iterations = 0
        elif self.config.audit_profile == "standard":
            base = (
                14
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 10
            )
            iterations = min(18, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        else:
            base = (
                18
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 15
            )
            iterations = min(22, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        return task, iterations, ext_iterations

    def _should_use_dual_critic(self, finding: dict) -> bool:
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        default_dom = cur_domain if cur_domain != "all" else "security"
        enriched = dict(finding)
        has_anchor = (
            bool(enriched.get("sast_signal_ids"))
            or bool(str(enriched.get("signal_id") or "").strip())
            or bool(str(enriched.get("call_chain_id") or "").strip())
        )
        if not has_anchor:
            finding_file = self._norm_rel_path(enriched.get("file_path"))
            finding_cwe = str(enriched.get("cwe_id") or "").strip().upper()
            if finding_file:
                for call_chain in getattr(self, "call_chains", None) or ():
                    if isinstance(call_chain, Mapping):
                        sink_file = self._norm_rel_path(call_chain.get("sink_file"))
                        chain_files = {
                            self._norm_rel_path(p) for p in (call_chain.get("files") or ())
                        }
                        chain_cwe = str(call_chain.get("cwe_id") or "").strip().upper()
                        chain_id = call_chain.get("chain_id")
                    else:
                        sink_file = self._norm_rel_path(getattr(call_chain, "sink_file", None))
                        chain_files = {
                            self._norm_rel_path(p)
                            for p in (getattr(call_chain, "files", None) or ())
                        }
                        chain_cwe = str(getattr(call_chain, "cwe_id", "") or "").strip().upper()
                        chain_id = getattr(call_chain, "chain_id", None)
                    if (finding_file == sink_file or finding_file in chain_files) and (
                        not finding_cwe or chain_cwe == finding_cwe
                    ):
                        enriched["call_chain_id"] = str(
                            chain_id or f"cc:{finding_file}:{finding_cwe}"
                        )
                        break
                if not str(enriched.get("call_chain_id") or "").strip():
                    offline_hits = (
                        (getattr(self, "recon_model", None) or {}).get("offline_hits") or ()
                    )
                    for hit in offline_hits:
                        if not isinstance(hit, Mapping):
                            continue
                        hit_file = self._norm_rel_path(hit.get("file_path"))
                        hit_cwe = str(hit.get("cwe_id") or "").strip().upper()
                        if hit_file == finding_file and (
                            not finding_cwe or hit_cwe == finding_cwe
                        ):
                            enriched["sast_signal_ids"] = [
                                f"offline:{finding_file}:{finding_cwe}"
                            ]
                            break
        return should_use_adaptive_dual_critic(
            enriched,
            dual_critic_high_severity=bool(
                getattr(self.config, "dual_critic_high_severity", False)
            ),
            audit_domain=default_dom,
        )

    def _is_small_security_repo(self) -> bool:
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_domain != "security":
            return False
        repo_stats = getattr(self, "repo_stats", None) or {}
        for key in ("indexed_files", "total_files"):
            raw = repo_stats.get(key)
            if raw is not None:
                try:
                    return int(raw) <= 12
                except (TypeError, ValueError):
                    pass
        slices = getattr(self, "slices", None) or ()
        return 0 < len(slices) <= 2

    @staticmethod
    def _extract_shared_live_http_candidates(
        poc_script: str,
        poc_output: str,
        verification_artifact: Mapping[str, Any] | None,
        *,
        port: int,
        base_url: str,
    ) -> list[tuple[str, str, dict[str, str], str | None]]:
        url_re = re.compile(rf"https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*]*")
        provenance_cmd_re = re.compile(
            rf"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*]*)",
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
            norm_url = raw_url.rstrip(".,;]")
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
                or parsed_url.port != port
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

    def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str):
        resolved = self.external_pack.resolve_prompt(f"hunter.{slice_type}", base_prompt)
        if not resolved.is_external and slice_type not in _STANDARD_EXTERNAL_HUNTER_ROLES:
            # Inherit a configured standard hunter override when a Wave 14A/14B role key is
            # omitted from the pack so prompt application and checkpoint redaction stay consistent.
            for fallback_type in _STANDARD_EXTERNAL_HUNTER_ROLES:
                fallback = self.external_pack.resolve_prompt(f"hunter.{fallback_type}", base_prompt)
                if fallback.is_external:
                    return fallback
        return resolved

    def _critic_iteration_budget(self, finding_ids: Sequence[str]) -> int:
        if self.audit_domain in {"quality", "performance"}:
            return max(12, 4 * len(finding_ids))
        return max(30, 15 * len(finding_ids))

    async def _apply_low_info_static_fast_path(self, finding_id: str) -> dict | None:
        async with self.board._lock:
            cand = self.board._state.findings.get(finding_id)
            if cand is None:
                return None
            dump = cand.model_dump()
            if not _should_fast_path_verifier(dump, audit_domain=self.audit_domain):
                return dump
            eff_domain = effective_finding_domain(dump, audit_domain=self.audit_domain)
            cand.verification_tier = "tier_c_static"
            if eff_domain in {"quality", "performance"}:
                cand.verification_status = "static_reviewed"
                if not (cand.expected_observation or "").strip():
                    cand.expected_observation = (
                        f"已完成 {eff_domain} 静态评审；无需启动动态安全沙箱验证。"
                        if is_chinese_output(self.config.output_language)
                        else f"Static review completed for {eff_domain} finding; dynamic security sandbox verification skipped."
                    )
            else:
                cand.verification_status = "confirmed"
            cand.poc_output = None
            self.finding_checkpoints.pop(("verifier", finding_id), None)
            return cand.model_dump()

    async def _run_dual_critic(
        self,
        finding: dict,
        task: dict,
        live_board: dict,
        base_prompt: str,
    ) -> dict | None:
        if self.gateway.fatal_error is not None:
            raise self.gateway.fatal_error
        if self.budget_limited or self.cancel.is_set():
            return None

        fid = finding["finding_id"]
        orig_sev = str(finding.get("severity") or "high").strip().lower()
        primary_prompt = self._localize_prompt(base_prompt)
        secondary_prompt = self._localize_prompt(
            f"{base_prompt.rstrip()}\n\n{CRITIC_SKEPTIC_ADDENDUM}"
        )
        primary_gateway = self._gateway_for_adaptive_role(
            ModelRole.CRITIC,
            severity=orig_sev,
        )
        secondary_llm = getattr(self.config, "secondary_critic_llm", None) or getattr(
            self, "_secondary_critic_llm", None
        )
        secondary_gateway = (
            AuditGateway(secondary_llm, self.budget, cancel_event=self.cancel)
            if secondary_llm is not None
            else primary_gateway
        )

        primary_board = await AuditBlackboard.from_snapshot(live_board, self.task_dir)
        primary_board.artifacts = self.board.artifacts
        secondary_board = await AuditBlackboard.from_snapshot(live_board, self.task_dir)
        secondary_board.artifacts = self.board.artifacts

        def _alloc_node(prefix: str, display_name: str) -> AgentTreeNodeRecord:
            serial = len(self.nodes)
            while f"{prefix}-{serial}" in self.nodes:
                serial += 1
            aid = f"{prefix}-{serial}"
            node = AgentTreeNodeRecord(
                agent_id=aid,
                role="critic",
                name=display_name,
                parent_agent_id=self.root_node.agent_id,
                depth=self.root_node.depth + 1,
            )
            self.nodes[aid] = node
            return node

        primary_node = _alloc_node("critic", f"Review {fid} (Primary)")
        secondary_node = _alloc_node("critic-skeptic", f"Review {fid} (Skeptic)")

        async def _run_side(
            node: AgentTreeNodeRecord,
            system_prompt: str,
            gateway: AuditGateway,
            shadow_board: AuditBlackboard,
        ) -> tuple[dict | None, CandidateFinding | None, str]:
            ctx = AuditToolContext(
                tool_timeout_seconds=self.config.tool_timeout_seconds,
                task_id=self.config.task_id,
                agent_id=node.agent_id,
                role="critic",
                project_root=self.root,
                intelligence=self.intelligence,
                blackboard=shadow_board,
                hard_gate=self.hard_gate,
                sandbox=self.sandbox,
                custom_rule_runner=self.custom_rules,
                taint_backend=self.taint_backend,
                taint_backend_ready=self.taint_ready,
                event_bus=self.bus,
                in_scope_files=self.in_scope_files,
                call_supergraph=self.call_supergraph,
                tool_memo=self.tool_memo,
            )
            context = ContextManager(
                system_prompt,
                json.dumps(task, ensure_ascii=False),
                max_context_tokens=48_000,
                recent_turns=4,
                max_inline_chars=MAX_INLINE_CHARS,
                max_inline_lines=MAX_INLINE_LINES,
            )
            tools = assignment_tools(ctx, None, [fid], False, context)
            runner = AgentRunner(
                AgentConfig(
                    agent_id=node.agent_id,
                    task_id=self.config.task_id,
                    role=ModelRole.CRITIC,
                    name=node.name,
                    system_prompt=system_prompt,
                    max_iterations=30,
                    timeout_seconds=self.config.agent_timeout_seconds,
                    require_terminal_tool=True,
                    temperature=self.config.audit_temperature,
                    tool_memo=self.tool_memo,
                ),
                gateway,
                self.bus,
                tools,
                context=context,
                cancel_event=self.cancel,
                phase=self.phase,
            )
            result = await runner.run()
            if gateway.fatal_error is not None:
                self.gateway.fatal_error = self.gateway.fatal_error or gateway.fatal_error
                raise self.gateway.fatal_error
            node.status = result.status
            node.iterations = result.iterations
            node.tool_calls = result.tool_calls
            node.duration_ms = result.duration_ms
            node.tokens_used = self.budget.usage_for(node.agent_id).total_tokens
            node.result_summary = result.error or result.final_text
            if result.status == "budget_exhausted":
                self.budget_limited = True
            review_art = next(
                (
                    a
                    for a in result.submitted_artifacts
                    if a.get("artifact_type") == "critic_review"
                ),
                None,
            )
            if node.status == "completed" and review_art is None:
                node.status = "failed"
                node.result_summary = "Missing required critic_review submission"
            node.findings_count = 1 if review_art is not None else 0
            node.checkpoint_state = _compact_agent_checkpoint(
                {
                    "version": 1,
                    "task_id": self.config.task_id,
                    "agent_id": node.agent_id,
                    "role": "critic",
                    "finding_ids": [fid],
                },
                node.status,
            )
            shadow_finding = await shadow_board.get_finding(fid) if review_art is not None else None
            return review_art, shadow_finding, node.status

        (p_art, p_finding, p_status), (s_art, s_finding, s_status) = await asyncio.gather(
            _run_side(primary_node, primary_prompt, primary_gateway, primary_board),
            _run_side(secondary_node, secondary_prompt, secondary_gateway, secondary_board),
        )

        if not hasattr(self, "_dual_critic_decisions"):
            self._dual_critic_decisions = []
        if not hasattr(self, "_dual_critic_arbitrations"):
            self._dual_critic_arbitrations = 0

        p_verdict = (
            p_finding.critic_verdict if (p_art is not None and p_finding is not None) else None
        )
        s_verdict = (
            s_finding.critic_verdict if (s_art is not None and s_finding is not None) else None
        )
        p_sev = (
            str(p_finding.severity or orig_sev).strip().lower()
            if (p_art is not None and p_finding is not None)
            else None
        )
        s_sev = (
            str(s_finding.severity or orig_sev).strip().lower()
            if (s_art is not None and s_finding is not None)
            else None
        )

        retry_succeeded = False
        if p_verdict is None and s_verdict is None:
            init_statuses = f"{p_status}/{s_status}"
            if self.budget_limited or self.cancel.is_set():
                return None
            retry_node = _alloc_node("critic-retry", f"Review {fid} (Retry)")
            retry_board = await AuditBlackboard.from_snapshot(live_board, self.task_dir)
            retry_board.artifacts = self.board.artifacts
            r_art, r_finding, r_status = await _run_side(
                retry_node, primary_prompt, primary_gateway, retry_board
            )
            if r_art is not None and r_finding is not None and r_finding.critic_verdict is not None:
                p_art, p_finding, p_status = r_art, r_finding, r_status
                p_verdict = r_finding.critic_verdict
                p_sev = str(r_finding.severity or orig_sev).strip().lower()
                retry_succeeded = True
            else:
                if not self.budget_limited and not self.cancel.is_set():
                    self.partial = True
                    await self._warn(
                        f"Dual-Critic {fid}: both critics and retry failed without verdict "
                        f"({init_statuses}/{r_status})"
                    )
                return None

        stored = await self.board.get_finding(fid)
        if stored is None:
            return None

        if p_verdict is None or s_verdict is None:
            winner = p_finding if p_verdict is not None else s_finding
            missing_side = "secondary" if s_verdict is None else "primary"
            missing_status = s_status if s_verdict is None else p_status
            if not self.budget_limited and not self.cancel.is_set():
                await self._warn(
                    f"Dual-Critic {fid}: {missing_side} critic did not submit ({missing_status}); "
                    "using surviving critic verdict"
                )
            assert winner is not None
            stored.original_severity = stored.original_severity or stored.severity
            stored.critic_verdict = winner.critic_verdict
            stored.severity = winner.severity
            stored.critic_confidence = winner.critic_confidence
            stored.caller_checked = winner.caller_checked
            stored.defense_checked = winner.defense_checked
            stored.reachability = winner.reachability
            stored.counter_evidence = list(winner.counter_evidence)
            if winner.remediation_guide is not None:
                stored.remediation_guide = winner.remediation_guide
            if winner.fix_diff is not None:
                stored.fix_diff = winner.fix_diff
            if winner.attack_preconditions:
                stored.attack_preconditions = winner.attack_preconditions
            fallback_note = (
                f"[Dual-Critic Partial] primary={p_verdict}({p_sev}) vs "
                f"secondary={s_verdict}({s_sev})"
            )
            stored.critic_reasoning = (
                f"{fallback_note}\n{winner.critic_reasoning}"
                if winner.critic_reasoning
                else fallback_note
            )
            updated = (await self.board.add_finding(stored)).model_dump()
            # Concurrent Dual-Critic siblings share no temporal order in self.nodes, so mark
            # covered failed sibling(s) superseded here once the surviving/retry verdict lands.
            covered_nodes = (
                (primary_node, secondary_node)
                if retry_succeeded
                else (secondary_node if s_verdict is None else primary_node,)
            )
            for failed_node in covered_nodes:
                if failed_node.status in _FAILED_ATTEMPTS:
                    failed_node.status = "superseded"
                    failed_node.checkpoint_state = _compact_agent_checkpoint(
                        failed_node.checkpoint_state, "superseded"
                    )
            post_snapshot = await self.board.to_snapshot()
            should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
            escalated = False
            if should_arb:
                escalated = True
                updated = await self._arbitrate_finding(updated, support_reason)
            self._dual_critic_decisions.append(
                {
                    "finding_id": fid,
                    "primary_verdict": p_verdict,
                    "secondary_verdict": s_verdict,
                    "primary_severity": p_sev,
                    "secondary_severity": s_sev,
                    "consensus": False,
                    "escalated_to_arbiter": escalated,
                }
            )
            self.repo_stats["dual_critic_decisions"] = list(self._dual_critic_decisions)
            return updated

        assert p_finding is not None and s_finding is not None
        assert p_sev is not None and s_sev is not None
        sev_diff = abs(_SEVERITY_RANK.get(p_sev, 2) - _SEVERITY_RANK.get(s_sev, 2))
        disagreement_reason = ""
        if p_verdict == "rejected_fp" and s_verdict == "rejected_fp":
            consensus = True
            final_verdict: Literal["accepted", "downgraded", "rejected_fp"] = "rejected_fp"
            final_severity = _lower_severity(p_sev, s_sev)
        elif p_verdict == "accepted" and s_verdict == "accepted" and sev_diff < 2:
            consensus = True
            final_verdict = "accepted"
            final_severity = _lower_severity(p_sev, s_sev)
        elif p_verdict == "downgraded" and s_verdict == "downgraded" and sev_diff < 2:
            consensus = True
            final_verdict = "downgraded"
            final_severity = _lower_severity(p_sev, s_sev)
        else:
            consensus = False
            final_verdict = "downgraded"
            if sev_diff >= 2 or "downgraded" in {p_verdict, s_verdict}:
                final_severity = _lower_severity(p_sev, s_sev)
            else:
                final_severity = _SEVERITY_STEP_DOWN.get(orig_sev, orig_sev)
            if p_verdict != s_verdict:
                disagreement_reason = (
                    f"Dual-Critic verdict disagreement: primary={p_verdict}({p_sev}) "
                    f"vs secondary={s_verdict}({s_sev})"
                )
            else:
                disagreement_reason = (
                    f"Dual-Critic severity split ({p_sev} vs {s_sev}, >=2 tiers) under {p_verdict}"
                )

        stored.original_severity = stored.original_severity or stored.severity
        stored.critic_verdict = final_verdict
        stored.severity = final_severity
        confs = [
            c for c in (p_finding.critic_confidence, s_finding.critic_confidence) if c is not None
        ]
        if confs:
            stored.critic_confidence = (
                round(sum(confs) / len(confs), 3) if consensus else round(min(confs), 3)
            )
        stored.caller_checked = bool(p_finding.caller_checked or s_finding.caller_checked)
        stored.defense_checked = bool(p_finding.defense_checked or s_finding.defense_checked)
        reach_candidates = [
            r for r in (p_finding.reachability, s_finding.reachability) if r is not None
        ]
        if reach_candidates:
            stored.reachability = (
                max(reach_candidates, key=lambda r: _REACHABILITY_RANK.get(r, 1))
                if consensus and final_verdict == "accepted"
                else min(reach_candidates, key=lambda r: _REACHABILITY_RANK.get(r, 1))
            )
        stored.counter_evidence = _merge_counter_evidence(
            list(p_finding.counter_evidence), list(s_finding.counter_evidence)
        )
        if p_finding.remediation_guide or s_finding.remediation_guide:
            stored.remediation_guide = p_finding.remediation_guide or s_finding.remediation_guide
        if p_finding.fix_diff or s_finding.fix_diff:
            stored.fix_diff = p_finding.fix_diff or s_finding.fix_diff
        if p_finding.attack_preconditions or s_finding.attack_preconditions:
            stored.attack_preconditions = (
                p_finding.attack_preconditions or s_finding.attack_preconditions
            )

        dual_summary = (
            f"[Dual-Critic {'Consensus' if consensus else 'Disagreement'}] "
            f"primary={p_verdict}({p_sev}) vs secondary={s_verdict}({s_sev})"
        )
        reasoning_parts = [dual_summary]
        if p_finding.critic_reasoning:
            reasoning_parts.append(f"[Primary Critic] {p_finding.critic_reasoning.strip()}")
        if s_finding.critic_reasoning:
            reasoning_parts.append(f"[Skeptic Critic] {s_finding.critic_reasoning.strip()}")
        stored.critic_reasoning = "\n".join(reasoning_parts)

        updated = (await self.board.add_finding(stored)).model_dump()
        escalated = False
        if (
            not consensus
            and not self.cancel.is_set()
            and not self.budget_limited
            and self._dual_critic_arbitrations < _MAX_DUAL_CRITIC_ARBITRATIONS
        ):
            escalated = True
            updated = await self._arbitrate_finding(
                updated,
                disagreement_reason,
                dual_critic_dispute=True,
            )

        self._dual_critic_decisions.append(
            {
                "finding_id": fid,
                "primary_verdict": p_verdict,
                "secondary_verdict": s_verdict,
                "primary_severity": p_sev,
                "secondary_severity": s_sev,
                "consensus": consensus,
                "escalated_to_arbiter": escalated,
            }
        )
        self.repo_stats["dual_critic_decisions"] = list(self._dual_critic_decisions)
        return updated

    async def _review_one(
        self,
        finding: dict,
        *,
        verify: bool,
        candidate_tests: dict[str, list[str]],
    ) -> dict | None:
        ids = [finding["finding_id"]]
        role = "verifier" if verify else "critic"
        if verify and _should_fast_path_verifier(finding, audit_domain=self.audit_domain):
            return await self._apply_low_info_static_fast_path(ids[0])
        checkpoint = self.finding_checkpoints.get((role, ids[0]))
        if checkpoint:
            submitted = {a.get("finding_id") for a in checkpoint["state"]["submitted_artifacts"]}
            if set(checkpoint["finding_ids"]) - submitted != set(ids):
                checkpoint = None
        files = {step["file_path"] for step in finding["evidence_chain"]}
        digest = await self.board.render_prompt_digest(relevant_files=files)
        prompt_findings = [finding]
        if not verify:
            prompt_findings = await self._annotate_triage_memory_matches([finding])
            finding = prompt_findings[0]
        task = {
            "finding_ids": ids,
            "blackboard_digest": digest,
            "findings": await self._packet(prompt_findings),
        }
        if self.shared_context_prefix and not verify:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if not verify and (template_meta := self._prompt_template_meta()):
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        if verify:
            sandbox_dynamic = (
                self.sandbox is not None and self.config.verification_level == "sandbox"
            )
            task["candidate_test_files"] = candidate_tests.get(finding["file_path"], [])
            task["sandbox_available"] = sandbox_dynamic
            task["sandbox_tests_available"] = sandbox_dynamic
            auth_bootstrap = await self._detect_auth_bootstrap(finding)
            if auth_bootstrap is not None:
                task["auth_bootstrap"] = auth_bootstrap
            shared_app = self._shared_live_app
            if shared_app is not None and shared_app.ready:
                task["SHARED_TARGET_URL"] = shared_app.base_url
                task["shared_live_app"] = {
                    "SHARED_TARGET_URL": shared_app.base_url,
                    "framework": shared_app.framework,
                    "routes_hint": list(shared_app.routes_hint[:20]),
                    "instruction": (
                        f"A live {shared_app.framework} target is already running at "
                        f"{shared_app.base_url}. Issue real HTTP requests against "
                        "SHARED_TARGET_URL (do not launch duplicate servers) and record "
                        "method, URL, headers/body, HTTP status, and response excerpt."
                    ),
                }
            task["verifier_output_limit_guard"] = (
                _VERIFIER_OUTPUT_LIMIT_GUARD_ZH
                if is_chinese_output(self.config.output_language)
                else _VERIFIER_OUTPUT_LIMIT_GUARD
            )
            verifier_iters, verifier_ext_iters = self._verifier_iteration_budget(finding)
            resolved = self.external_pack.resolve_prompt("verifier", VERIFIER_SYSTEM_PROMPT)
            await self._agent(
                ModelRole.VERIFIER,
                "Verify " + ids[0],
                self._localize_prompt(resolved.content, include_template=False),
                task,
                finding_ids=ids,
                iterations=verifier_iters,
                max_extension_iterations=verifier_ext_iters,
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
            )
            if shared_app is not None and shared_app.ready:
                promoted = await self._promote_shared_live_http_finding(ids[0], shared_app)
                if promoted is not None:
                    return promoted
        else:
            live_board = await self.board.to_snapshot()
            live_candidates = sorted(
                (f for f in live_board["findings"].values() if f["hard_gate_passed"]),
                key=lambda f: f["finding_id"],
            )
            task["related_candidates"] = await self._packet(
                _collect_related_candidates(
                    live_candidates,
                    assigned_ids=ids,
                    files=files,
                    assigned_findings=[finding],
                )
            )
            truth_digest = format_truth_prompt_digest(
                getattr(self, "framework_truth", None),
                target_files=files,
                max_chars=2000,
            )
            if truth_digest:
                task["framework_truth_digest"] = truth_digest
            server_only_facts = self._server_only_facts_for_prompt(
                files,
                texts=(str(finding.get("title") or ""), str(finding.get("summary") or "")),
            )
            if server_only_facts:
                task["server_only_storage_facts"] = server_only_facts
            if triage_digest := getattr(self, "_triage_memory_digest", ""):
                task["triage_memory_digest"] = triage_digest
            if guarded_routes := self._live_guarded_routes_for_prompt(files):
                task["live_guarded_routes"] = guarded_routes
            if isinstance(finding.get("ensemble_meta"), dict):
                task["ensemble_consensus"] = finding["ensemble_meta"]
                task["ensemble_review_note"] = (
                    "This finding was consolidated from multiple memory-isolated blind passes. "
                    "Do NOT dismiss single_pass (1/N) findings as false positives solely for low vote count — "
                    "they often represent rare/deep chains caught by one model lens; "
                    "likewise, unanimous (N/N) findings still require strict code-grounded guard/sanitizer verification."
                )
            resolved = self.external_pack.resolve_prompt(
            "critic", select_critic_prompt(getattr(self, "audit_domain", "security"))
        )
            if self._should_use_dual_critic(finding):
                return await self._run_dual_critic(
                    finding,
                    task,
                    live_board,
                    resolved.content,
                )
            critic_gateway = self._gateway_for_adaptive_role(
                ModelRole.CRITIC,
                severity=str(finding.get("severity") or ""),
            )
            await self._agent(
                ModelRole.CRITIC,
                "Review " + ", ".join(ids),
                self._localize_prompt(resolved.content),
                task,
                finding_ids=ids,
                iterations=self._critic_iteration_budget(ids),
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
                gateway_override=critic_gateway,
            )
        post_snapshot = await self.board.to_snapshot()
        updated = post_snapshot["findings"].get(ids[0])
        if not verify and updated is not None:
            should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
            if should_arb:
                updated = await self._arbitrate_finding(updated, support_reason)
        return updated

    async def _review_critic_batch(
        self,
        batch: list[dict],
        *,
        candidate_tests: dict[str, list[str]],
    ) -> list[dict]:
        if len(batch) == 1 or any(self._should_use_dual_critic(f) for f in batch):
            results: list[dict] = []
            for finding in batch:
                updated = await self._review_one(
                    finding, verify=False, candidate_tests=candidate_tests
                )
                if updated is not None:
                    results.append(updated)
            return results

        ids = [finding["finding_id"] for finding in batch]
        checkpoint = self.finding_checkpoints.get(("critic", ids[0]))
        if checkpoint:
            submitted = {a.get("finding_id") for a in checkpoint["state"]["submitted_artifacts"]}
            if set(checkpoint["finding_ids"]) - submitted != set(ids):
                checkpoint = None
        files = {
            step["file_path"]
            for finding in batch
            for step in (finding.get("evidence_chain") or ())
            if step.get("file_path")
        } | {finding["file_path"] for finding in batch if finding.get("file_path")}
        batch = await self._annotate_triage_memory_matches(batch)
        digest = await self.board.render_prompt_digest(relevant_files=files)
        task: dict[str, Any] = {
            "finding_ids": ids,
            "blackboard_digest": digest,
            "findings": await self._packet(batch, max_inline_chars=24000),
        }
        if self.shared_context_prefix:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)

        live_board = await self.board.to_snapshot()
        live_candidates = sorted(
            (f for f in live_board["findings"].values() if f["hard_gate_passed"]),
            key=lambda f: f["finding_id"],
        )
        task["related_candidates"] = await self._packet(
            _collect_related_candidates(
                live_candidates,
                assigned_ids=ids,
                files=files,
                assigned_findings=batch,
            )
        )
        truth_digest = format_truth_prompt_digest(
            getattr(self, "framework_truth", None),
            target_files=files,
            max_chars=2000,
        )
        if truth_digest:
            task["framework_truth_digest"] = truth_digest
        server_only_facts = self._server_only_facts_for_prompt(
            files,
            texts=(
                f"{finding.get('title') or ''} {finding.get('summary') or ''}" for finding in batch
            ),
        )
        if server_only_facts:
            task["server_only_storage_facts"] = server_only_facts
        if triage_digest := getattr(self, "_triage_memory_digest", ""):
            task["triage_memory_digest"] = triage_digest
        if guarded_routes := self._live_guarded_routes_for_prompt(files):
            task["live_guarded_routes"] = guarded_routes
        batch_consensus = {
            f["finding_id"]: f["ensemble_meta"]
            for f in batch
            if isinstance(f.get("ensemble_meta"), dict)
        }
        if batch_consensus:
            task["ensemble_consensus_by_finding"] = batch_consensus
            task["ensemble_review_note"] = (
                "Findings were consolidated from multiple memory-isolated blind passes. "
                "Do NOT dismiss single_pass (1/N) findings solely for low vote count, "
                "and still verify guards/sanitizers in code for unanimous (N/N) findings."
            )
        top_sev = max(
            (str(f.get("severity") or "").strip().lower() for f in batch),
            key=lambda s: _SEVERITY_RANK.get(s, -1),
            default="",
        )
        critic_gateway = self._gateway_for_adaptive_role(
            ModelRole.CRITIC,
            severity=top_sev,
        )
        resolved = self.external_pack.resolve_prompt(
            "critic", select_critic_prompt(getattr(self, "audit_domain", "security"))
        )
        nodes_before = set(self.nodes)
        batch_error: Exception | None = None
        try:
            await self._agent(
                ModelRole.CRITIC,
                "Review " + ", ".join(ids),
                self._localize_prompt(resolved.content),
                task,
                finding_ids=ids,
                iterations=self._critic_iteration_budget(ids),
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
                gateway_override=critic_gateway,
            )
        except Exception as exc:
            if isinstance(exc, (asyncio.CancelledError, FatalLLMError)) or (
                not isinstance(exc, TimeoutError) and not is_recoverable_error(exc)
            ):
                raise
            batch_error = exc
            await self._warn(
                f"Batched Critic failed for {', '.join(ids)} ({exc}); "
                "falling back to per-finding review."
            )
        post_snapshot = await self.board.to_snapshot()
        batch_nodes = [self.nodes[nid] for nid in self.nodes if nid not in nodes_before]
        batch_failed = batch_error is not None or any(
            n.status in {"failed", "max_iterations"} for n in batch_nodes
        )
        unreviewed_ids = [
            fid
            for fid in ids
            if (updated := post_snapshot["findings"].get(fid)) is not None
            and updated.get("critic_verdict") is None
        ]
        fallback_reviewed: dict[str, dict] = {}
        if (
            unreviewed_ids
            and not self.cancel.is_set()
            and not self.budget_limited
            and self.gateway.fatal_error is None
            and (batch_failed or len(unreviewed_ids) < len(ids))
        ):
            findings_by_id = {f["finding_id"]: f for f in batch}
            for fid in unreviewed_ids:
                if (
                    self.cancel.is_set()
                    or self.budget_limited
                    or self.gateway.fatal_error is not None
                ):
                    break
                fallback_src = post_snapshot["findings"].get(fid) or findings_by_id[fid]
                updated = await self._review_one(
                    fallback_src, verify=False, candidate_tests=candidate_tests
                )
                if updated is not None:
                    fallback_reviewed[fid] = updated
            post_snapshot = await self.board.to_snapshot()
        reviewed: list[dict] = []
        for fid in ids:
            if fid in fallback_reviewed:
                reviewed.append(fallback_reviewed[fid])
                continue
            updated = post_snapshot["findings"].get(fid)
            if updated is not None:
                should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
                if should_arb:
                    updated = await self._arbitrate_finding(updated, support_reason)
                reviewed.append(updated)
        return reviewed

    async def _hunters(self, *, streaming: bool | None = None):
        snapshot = await self.board.to_snapshot()
        is_quick = self.config.audit_profile == "quick"
        streaming = self._streaming_active if streaming is None else streaming
        self._streaming_active = streaming

        critic_queue: asyncio.Queue[list[dict] | None] = asyncio.Queue()
        verifier_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        queued_critic: set[str] = set()
        queued_verifier: set[str] = set()
        tests_cache: list[PurePosixPath] = (
            [PurePosixPath(p) for p in self.index.file_paths() if TEST_PATH.search(p)]
            if streaming and self.config.enable_verifier
            else []
        )
        candidate_tests: dict[str, list[str]] = {}
        stream_workers = max(1, min(self.config.max_concurrency, 2)) if streaming else 0
        critic_tasks: list[asyncio.Task] = []
        verifier_tasks: list[asyncio.Task] = []

        async def _enqueue_ready_findings(slice_id: str | None = None):
            live = await self.board.to_snapshot()
            ready = [
                live["findings"][fid]
                for fid in sorted(live["findings"])
                if live["findings"][fid]["hard_gate_passed"]
                and live["findings"][fid]["critic_verdict"] is None
                and fid not in queued_critic
                and (slice_id is None or live["findings"][fid].get("slice_id") == slice_id)
            ]
            if not ready:
                return
            for batch in group_findings_for_critic(
                ready,
                dual_critic_high_severity=bool(
                    getattr(self.config, "dual_critic_high_severity", False)
                ),
                max_batch_size=6,
                audit_domain=self.audit_domain,
                batch_across_slices=self._is_small_security_repo(),
            ):
                if not batch:
                    continue
                for f in batch:
                    queued_critic.add(f["finding_id"])
                await critic_queue.put(batch)

        async def _critic_worker():
            while True:
                batch = await critic_queue.get()
                try:
                    if batch is None:
                        return
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        continue
                    lock_key = str(batch[0].get("slice_id") or batch[0].get("file_path") or "")
                    lock = self._streaming_critic_locks.setdefault(lock_key, asyncio.Lock())
                    async with lock, self.slots:
                        try:
                            if len(batch) > 1:
                                reviewed = await self._review_critic_batch(
                                    batch, candidate_tests=candidate_tests
                                )
                            else:
                                one = await self._review_one(
                                    batch[0], verify=False, candidate_tests=candidate_tests
                                )
                                reviewed = [one] if one is not None else []
                        finally:
                            await self._save_orchestrator_checkpoint("review", "critic_batch")
                    if not self.config.enable_verifier:
                        continue
                    fast_pathed = False
                    for updated in reviewed:
                        fid = updated["finding_id"]
                        if (
                            updated.get("critic_verdict") in {"accepted", "downgraded"}
                            and not _is_verification_complete(updated)
                            and fid not in queued_verifier
                        ):
                            if _should_fast_path_verifier(
                                updated, audit_domain=self.audit_domain
                            ):
                                if await self._apply_low_info_static_fast_path(fid) is not None:
                                    fast_pathed = True
                            else:
                                f_path = updated.get("file_path") or ""
                                if f_path not in candidate_tests:
                                    candidate_tests[f_path] = _candidate_test_files(
                                        f_path, tests_cache
                                    )
                                queued_verifier.add(fid)
                                await verifier_queue.put(updated)
                    if fast_pathed:
                        await self._save_orchestrator_checkpoint("review", "verify_finding")
                finally:
                    critic_queue.task_done()

        async def _verifier_worker():
            while True:
                item = await verifier_queue.get()
                try:
                    if item is None:
                        return
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        continue
                    async with self.slots:
                        await self._ensure_verification_sandbox()
                        try:
                            await self._review_one(
                                item, verify=True, candidate_tests=candidate_tests
                            )
                        finally:
                            await self._save_orchestrator_checkpoint("review", "verify_finding")
                finally:
                    verifier_queue.task_done()

        async def hunt(item):
            parent, slice_ = item
            if await self._try_reuse_slice_from_memory(slice_):
                return
            task, hunter_iters, ext_iters = await self._build_hunter_task(snapshot, slice_)
            cur_domain = getattr(self, "audit_domain", "security")
            base_prompt = (
                QUICK_REVIEW_SYSTEM_PROMPT
                if is_quick and cur_domain == "security"
                else select_hunter_prompt(cur_domain, slice_.slice_type)
            )
            resolved = self._resolve_hunter_prompt(slice_.slice_type, base_prompt)
            slice_targets = set(slice_.target_files)
            hop_count = max(
                (c.hop_count for c in self.call_chains if slice_targets.intersection(c.files)),
                default=0,
            )
            hunter_gateway = self._gateway_for_adaptive_role(
                ModelRole.HUNTER,
                slice_priority=slice_.priority,
                slice_type=slice_.slice_type,
                hop_count=hop_count,
            )
            await self._agent(
                ModelRole.HUNTER,
                slice_.title,
                self._localize_prompt(resolved.content),
                task,
                parent=parent,
                slice_=slice_,
                iterations=hunter_iters,
                max_extension_iterations=ext_iters,
                resume_checkpoint=self.slice_checkpoints.get(slice_.slice_id),
                is_external_prompt=resolved.is_external,
                gateway_override=hunter_gateway,
            )
            if slice_.status == "completed" and self.coverage_ledger is not None:
                for rel_path in slice_.target_files:
                    self.coverage_ledger.mark_analyzed(rel_path)
            await self._record_slice_to_memory(slice_)

        async def hunt_group(assignments):
            completed = 0

            async def hunt_and_save(item):
                nonlocal completed
                try:
                    await hunt(item)
                    if streaming and item[1].status == "completed":
                        await _enqueue_ready_findings(item[1].slice_id)
                finally:
                    completed += 1
                    if (
                        not self.on_checkpoint
                        or item[1].status != "completed"
                        or len(self.warnings) != self._checkpoint_warning_count
                        or completed in (1, len(assignments))
                        or completed % _FULL_SLICE_INTERVAL == 0
                    ):
                        await self._save_orchestrator_checkpoint(
                            "slice", f"slice:{item[1].slice_id}"
                        )
                    else:
                        await self._save_slice_state(item[1])

            await self._pool(assignments, hunt_and_save)

        if streaming:
            critic_tasks = [asyncio.create_task(_critic_worker()) for _ in range(stream_workers)]
            if self.config.enable_verifier:
                verifier_tasks = [
                    asyncio.create_task(_verifier_worker()) for _ in range(stream_workers)
                ]
        try:
            await hunt_group([("orchestrator", s) for s in self.slices if s.status == "pending"])
            if self.config.audit_profile == "deep":
                snapshot = await self.board.to_snapshot()
                variants = await asyncio.to_thread(self.slicer.variants, snapshot, self.slices)
                for _, item in variants:
                    await self.board.add_slice(item)
                await hunt_group([(p, s) for p, s in variants if s.status == "pending"])
            if streaming:
                await _enqueue_ready_findings()
                for _ in critic_tasks:
                    await critic_queue.put(None)
                await asyncio.gather(*critic_tasks)
                critic_tasks = []
                for _ in verifier_tasks:
                    await verifier_queue.put(None)
                await asyncio.gather(*verifier_tasks)
                verifier_tasks = []
        finally:
            for t in [*critic_tasks, *verifier_tasks]:
                t.cancel()
            if critic_tasks or verifier_tasks:
                await asyncio.gather(*critic_tasks, *verifier_tasks, return_exceptions=True)
            self._streaming_active = False
            if streaming and self._owns_sandbox and not self.taint_ready:
                await self._release_owned_sandbox()
            elif streaming:
                await self._stop_shared_live_app()

    async def _run_ensemble_hunters(self) -> None:
        """Run 3–5 strictly memory-isolated Hunter passes, then merge before Critic/Verifier."""
        ens_state = self._ensemble_state if isinstance(self._ensemble_state, dict) else {}
        if ens_state.get("merged"):
            return
        completed_map: dict[str, dict[str, Any]] = dict(ens_state.get("completed_passes") or {})
        self._ensemble_state = {"completed_passes": completed_map, "merged": False}

        base_snapshot = await self.board.to_snapshot()
        # Guarantee zero cross-pass finding leakage in the frozen pass baseline snapshot.
        base_snapshot["findings"] = {}
        base_slices = [s.model_copy(deep=True) for s in self.slices]

        pass_entries = list(self.config.ensemble_pass_llms or ())
        if not pass_entries:
            pass_entries = build_ensemble_pass_llms(
                self.gateway.llm_service,
                self.config.ensemble_config,
                role_models=self.config.role_models,
                base_temperature=self.config.audit_temperature,
                output_language=self.config.output_language,
            )
        execution_mode = str(
            (self.config.ensemble_config or {}).get("execution_mode") or "sequential"
        ).strip().lower()
        if execution_mode not in {"sequential", "parallel"}:
            execution_mode = "sequential"

        total_passes = len(pass_entries)
        lock = asyncio.Lock()

        async def _run_single_pass(entry: dict[str, Any]) -> None:
            p_idx = int(entry["pass_index"])
            p_key = str(p_idx)
            prior_rec = completed_map.get(p_key)
            if isinstance(prior_rec, dict) and prior_rec.get("status") == "completed":
                return
            p_label = str(entry.get("label") or entry.get("model") or f"pass-{p_idx}")
            p_provider = str(entry.get("provider") or "default")
            p_model = str(entry.get("model") or "default")
            p_temp = float(entry.get("temperature") or 0.0)
            p_hint = str(entry.get("perspective_hint") or "")
            p_llm = entry.get("llm_service") or self.gateway.llm_service

            await self._event(
                "progress",
                f"Ensemble Pass {p_idx}/{total_passes} · {p_label}",
                pass_index=p_idx,
                total_passes=total_passes,
                model=p_model,
                provider=p_provider,
                temperature=p_temp,
            )

            pass_board = await AuditBlackboard.from_snapshot(
                deepcopy(base_snapshot), self.task_dir
            )
            pass_board.artifacts = self.board.artifacts
            pass_memo = ToolResultMemo()
            pass_gateway = AuditGateway(p_llm, self.budget, cancel_event=self.cancel)
            pass_slices = order_slices_for_pass(base_slices, p_idx)
            for s in pass_slices:
                await pass_board.add_slice(s)

            started = monotonic()
            pass_agent_prefix = f"hunter-p{p_idx}-"
            pass_slice_statuses: dict[str, str] = {}

            async def _hunt_pass_slice(item: tuple[str, AuditSlice]) -> None:
                parent, slice_ = item
                if self.cancel.is_set() or self.budget_limited:
                    return
                task, hunter_iters, ext_iters = await self._build_hunter_task(
                    base_snapshot,
                    slice_,
                    board_override=pass_board,
                    perspective_hint=p_hint,
                )
                resolved = self._resolve_hunter_prompt(
                    slice_.slice_type,
                    select_hunter_prompt(
                        getattr(self, "audit_domain", "security"), slice_.slice_type
                    ),
                )
                await self._agent(
                    ModelRole.HUNTER,
                    f"[P{p_idx}/{total_passes} · {p_label}] {slice_.title}",
                    self._localize_prompt(resolved.content),
                    task,
                    parent=parent,
                    slice_=slice_,
                    iterations=hunter_iters,
                    max_extension_iterations=ext_iters,
                    is_external_prompt=resolved.is_external,
                    gateway_override=pass_gateway,
                    board_override=pass_board,
                    temperature_override=p_temp,
                    tool_memo_override=pass_memo,
                    agent_id_prefix=f"hunter-p{p_idx}",
                    track_slice_checkpoint=False,
                )
                pass_slice_statuses[slice_.slice_id] = slice_.status

            await self._pool([("orchestrator", s) for s in pass_slices], _hunt_pass_slice)
            if not self.cancel.is_set() and not self.budget_limited:
                pass_snap = await pass_board.to_snapshot()
                variants = await asyncio.to_thread(
                    self.slicer.variants, pass_snap, pass_slices
                )
                for _, v_slice in variants:
                    await pass_board.add_slice(v_slice)
                if variants:
                    await self._pool(
                        [(parent, s) for parent, s in variants if s.status == "pending"],
                        _hunt_pass_slice,
                    )

            pass_snap = await pass_board.to_snapshot()
            raw_findings = list((pass_snap.get("findings") or {}).values())
            slices_completed = sum(1 for st in pass_slice_statuses.values() if st == "completed")
            pass_failed = any(
                st not in {"completed", "skipped_budget", "cancelled"}
                for st in pass_slice_statuses.values()
            )
            if pass_failed:
                async with lock:
                    self.partial = True
            pass_status = (
                "cancelled"
                if self.cancel.is_set()
                else "budget_exhausted"
                if self.budget_limited
                else "partial"
                if pass_failed
                else "completed"
            )
            duration_ms = round((monotonic() - started) * 1000)
            tokens_used = sum(
                self.budget.usage_for(aid).total_tokens
                for aid in list(self.nodes)
                if aid.startswith(pass_agent_prefix)
            )
            merged_raw_findings = raw_findings
            if (
                not merged_raw_findings
                and isinstance(prior_rec, dict)
                and isinstance(prior_rec.get("findings"), list)
                and pass_status != "completed"
            ):
                merged_raw_findings = list(prior_rec["findings"])
            record = {
                "pass_index": p_idx,
                "model_label": p_label,
                "provider": p_provider,
                "model": p_model,
                "temperature": p_temp,
                "status": pass_status,
                "slices_completed": slices_completed,
                "duration_ms": duration_ms,
                "tokens_used": tokens_used,
                "raw_findings_count": len(merged_raw_findings),
                "slice_statuses": pass_slice_statuses,
                "findings": merged_raw_findings,
            }
            async with lock:
                if pass_status == "completed" or merged_raw_findings:
                    completed_map[p_key] = record
                self._ensemble_state = {"completed_passes": completed_map, "merged": False}
                self.repo_stats["ensemble_summary"] = {
                    "pass_count": total_passes,
                    "completed_passes": sum(
                        1 for rec in completed_map.values() if rec.get("status") == "completed"
                    ),
                    "execution_mode": execution_mode,
                    "passes": [
                        {
                            "pass_index": rec["pass_index"],
                            "label": rec["model_label"],
                            "provider": rec["provider"],
                            "model": rec["model"],
                            "temperature": rec["temperature"],
                            "status": rec["status"],
                            "slices_completed": rec["slices_completed"],
                            "raw_findings": rec["raw_findings_count"],
                            "duration_ms": rec["duration_ms"],
                            "tokens_used": rec["tokens_used"],
                        }
                        for rec in sorted(completed_map.values(), key=lambda r: r["pass_index"])
                    ],
                }
                if self.on_checkpoint and not self.cancel.is_set():
                    await self._save_orchestrator_checkpoint("phase", f"ensemble_pass_{p_idx}")

        if execution_mode == "parallel" and total_passes > 1:
            pass_tasks = [asyncio.create_task(_run_single_pass(entry)) for entry in pass_entries]
            try:
                await asyncio.gather(*pass_tasks)
            except BaseException:
                for task in pass_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*pass_tasks, return_exceptions=True)
                raise
        else:
            for entry in pass_entries:
                if self.cancel.is_set() or self.budget_limited:
                    break
                await _run_single_pass(entry)

        if self.cancel.is_set():
            self.status = "cancelled"
            return

        # Strict barrier: merge ALL completed passes into the main blackboard only AFTER hunting finishes.
        outcomes: list[EnsemblePassOutcome] = []
        for rec in sorted(completed_map.values(), key=lambda r: int(r["pass_index"])):
            parsed_findings: list[CandidateFinding] = []
            for raw in rec.get("findings") or ():
                try:
                    parsed_findings.append(CandidateFinding.model_validate(raw))
                except Exception:
                    continue
            outcomes.append(
                EnsemblePassOutcome(
                    pass_index=int(rec["pass_index"]),
                    model_label=str(rec["model_label"]),
                    provider=str(rec["provider"]),
                    model=str(rec["model"]),
                    temperature=float(rec["temperature"]),
                    status=str(rec["status"]),
                    slices_completed=int(rec["slices_completed"]),
                    duration_ms=int(rec["duration_ms"]),
                    tokens_used=int(rec["tokens_used"]),
                    findings=parsed_findings,
                    raw_findings_count=int(rec.get("raw_findings_count") or len(parsed_findings)),
                )
            )

        merged_findings, ensemble_summary = merge_ensemble_pass_findings(
            outcomes,
            total_passes=total_passes,
            execution_mode=execution_mode,
        )
        findings_per_slice: dict[str, int] = defaultdict(int)
        for cand in merged_findings:
            stored = await self.board.add_finding(cand)
            if stored.slice_id:
                findings_per_slice[stored.slice_id] += 1

        for s in self.slices:
            per_pass_statuses = [
                str((rec.get("slice_statuses") or {}).get(s.slice_id) or "")
                for rec in completed_map.values()
            ]
            if any(st == "completed" for st in per_pass_statuses):
                s.status = "completed"
                if self.coverage_ledger is not None:
                    for rel_path in s.target_files:
                        self.coverage_ledger.mark_analyzed(rel_path)
            elif per_pass_statuses and all(st == "skipped_budget" for st in per_pass_statuses):
                s.status = "skipped_budget"
            elif per_pass_statuses:
                s.status = "failed"
            s.findings_count = findings_per_slice.get(s.slice_id, 0)
            await self.board.add_slice(s)

        self.repo_stats["ensemble_summary"] = ensemble_summary
        all_passes_completed = (
            len(completed_map) >= total_passes
            and all(
                (completed_map.get(str(int(e["pass_index"]))) or {}).get("status") == "completed"
                for e in pass_entries
            )
        )
        self._ensemble_state = {
            "completed_passes": completed_map,
            "merged": all_passes_completed,
        }
        await self._event(
            "progress",
            (
                f"Ensemble merge complete: {ensemble_summary['raw_candidates_total']} raw -> "
                f"{ensemble_summary['merged_candidates_total']} unique "
                f"(unanimous={ensemble_summary['unanimous_count']}, "
                f"majority={ensemble_summary['majority_count']}, "
                f"single_pass={ensemble_summary['single_pass_count']})"
            ),
            **ensemble_summary,
        )
        if self.on_checkpoint:
            await self._save_orchestrator_checkpoint("phase", "ensemble_merged")

    async def _review(self, *, verify: bool):
        if verify and not self.config.enable_verifier:
            return
        snapshot = await self.board.to_snapshot()
        findings = sorted(
            (f for f in snapshot["findings"].values() if f["hard_gate_passed"]),
            key=lambda f: (
                -int((f.get("ensemble_meta") or {}).get("votes") or 0),
                -_SEVERITY_RANK.get(str(f.get("severity") or "").strip().lower(), 0),
                f["finding_id"],
            ),
        )
        size = 1
        if verify:
            pending = [
                f
                for f in findings
                if f["critic_verdict"] in {"accepted", "downgraded"}
                and not _is_verification_complete(f)
            ]
            fast_pathed = False
            findings = []
            for f in pending:
                if _should_fast_path_verifier(f, audit_domain=self.audit_domain):
                    if await self._apply_low_info_static_fast_path(f["finding_id"]) is not None:
                        fast_pathed = True
                else:
                    findings.append(f)
            if fast_pathed:
                await self._save_orchestrator_checkpoint("review", "verify_finding")
        else:
            findings = [f for f in findings if f["critic_verdict"] is None]
        candidate_tests = {}
        if verify and findings:
            tests = [
                PurePosixPath(path) for path in self.index.file_paths() if TEST_PATH.search(path)
            ]
            candidate_tests = {
                path: _candidate_test_files(path, tests)
                for path in {f["file_path"] for f in findings}
            }

        async def review(batch):
            if verify:
                await self._review_one(batch[0], verify=True, candidate_tests=candidate_tests)
            elif len(batch) == 1:
                await self._review_one(batch[0], verify=False, candidate_tests=candidate_tests)
            else:
                await self._review_critic_batch(batch, candidate_tests=candidate_tests)

        async def review_and_save(batch):
            try:
                await review(batch)
            finally:
                await self._save_orchestrator_checkpoint(
                    "review", "verify_finding" if verify else "critic_batch"
                )

        if verify:
            if not findings:
                if self._owns_sandbox:
                    await self._release_owned_sandbox()
                return
            await self._ensure_verification_sandbox()
            try:
                await self._pool(
                    (findings[i : i + size] for i in range(0, len(findings), size)),
                    review_and_save,
                )
            finally:
                if self._owns_sandbox:
                    await self._release_owned_sandbox()
                else:
                    await self._stop_shared_live_app()
        else:
            # Batch same-file Medium/Low/Info findings while isolating High/Critical for
            # Dual-Critic consensus, and serialize same-file batches to prevent mutual FP rejection.
            batches = group_findings_for_critic(
                findings,
                dual_critic_high_severity=bool(
                    getattr(self.config, "dual_critic_high_severity", False)
                ),
                max_batch_size=6,
                audit_domain=self.audit_domain,
                batch_across_slices=self._is_small_security_repo(),
            )
            batches_by_file: dict[str, list[list[dict]]] = defaultdict(list)
            for batch in batches:
                if not batch:
                    continue
                file_key = str(batch[0].get("slice_id") or batch[0].get("file_path") or "")
                batches_by_file[file_key].append(batch)

            async def review_file_batches(file_batches: list[list[dict]]):
                for batch in file_batches:
                    if self.cancel.is_set() or self.budget_limited:
                        return
                    await review_and_save(batch)

            await self._pool(
                (batches_by_file[path] for path in sorted(batches_by_file)),
                review_file_batches,
            )

    def _is_engine_skipped(self, *names: str) -> bool:
        if not self.engine_overrides:
            return False
        return any(self.engine_overrides.get(name.lower()) == "SKIP_ENGINE" for name in names)

    def _taint_engine_skipped(self) -> bool:
        return self._is_engine_skipped("taint", "deep", "joern", "codeql", self.config.engine_mode)

    async def _poll_steering(self, phase: Phase) -> None:
        if self.on_steering_check is None:
            return
        while True:
            events = await self.on_steering_check(phase)
            for event in events or ():
                if not isinstance(event, dict):
                    continue
                action = str(event.get("action") or "").strip().upper()
                payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
                if action == "PAUSE":
                    self._paused = True
                    await self._event("note_recorded", "Audit paused by operator", action="PAUSE")
                elif action == "RESUME":
                    if self._paused:
                        self._paused = False
                        await self._event(
                            "note_recorded", "Audit resumed by operator", action="RESUME"
                        )
                elif action == "STEER":
                    directive = str(payload.get("directive") or payload.get("reason") or "").strip()
                    if directive:
                        directive = redact_secrets(directive)[:2000]
                        self.steering_directives.append(directive)
                        await self._event(
                            "note_recorded",
                            f"Steering directive: {directive[:120]}",
                            action="STEER",
                            directive=directive,
                        )
                elif action in {"RUN_ENGINE", "SKIP_ENGINE"}:
                    engine = str(payload.get("engine") or "").strip().lower()
                    if engine:
                        self.engine_overrides[engine] = action
                        await self._event(
                            "note_recorded",
                            f"Engine override {action}: {engine}",
                            action=action,
                            engine=engine,
                        )
                elif action == "CANCEL":
                    self._paused = False
                    self.cancel.set()
                    await self._event(
                        "note_recorded", "Audit cancelled by operator", action="CANCEL"
                    )
                    return
            if not self._paused or self.cancel.is_set():
                return
            await asyncio.sleep(self._pause_poll_interval)

    async def _phases(self, stack, scratch):
        if not self.cancel.is_set():
            for warning in self.external_pack.warnings:
                if warning not in self.warnings:
                    await self._warn(warning)
        phases: tuple[Phase, ...] = (
            ("baseline", "hunting")
            if self.config.audit_profile == "quick"
            else ("baseline", "architect", "hunting", "critic", "verification")
        )
        for phase in phases:
            if self.cancel.is_set():
                self.status = "cancelled"
                return
            self.phase = phase
            await self._poll_steering(phase)
            if self.cancel.is_set():
                self.status = "cancelled"
                return
            await self._event("progress", phase)
            if phase == "baseline":
                await self._baseline(stack, scratch)
            elif phase == "architect":
                await self._architect()
            elif phase == "hunting":
                if self.config.audit_profile == "quick":
                    snapshot = await self.board.to_snapshot()
                    if snapshot["slices"]:
                        await self._restore_resume_slices(snapshot)
                    else:
                        await self._plan_slices(snapshot)
                pending_count = sum(s.status == "pending" for s in self.slices)
                if self.config.audit_profile == "ensemble":
                    self._streaming_active = False
                    self._used_streaming = False
                    await self._run_ensemble_hunters()
                else:
                    use_streaming = (
                        self.config.streaming_pipeline
                        and self.config.audit_profile != "quick"
                        and pending_count >= 2
                    )
                    self._streaming_active = use_streaming
                    self._used_streaming = use_streaming
                    await self._hunters()
            else:
                await self._review(verify=phase == "verification")
                if self.on_state_sync and self._used_streaming:
                    await self._sync()
            if self.on_checkpoint and phase in {"hunting", "critic", "verification"}:
                await self._save_orchestrator_checkpoint("phase", f"{phase}_complete")
        if self.partial and not self.budget_limited and not self.cancel.is_set():
            final_board = await self.board.to_snapshot()
            ensemble_incomplete = (
                self.config.audit_profile == "ensemble"
                and not bool((self._ensemble_state or {}).get("merged"))
            )
            if not ensemble_incomplete and not self._has_unrecovered_partial_work(final_board):
                self.partial = False
        self.status = (
            "budget_exhausted"
            if self.budget_limited
            else "partial"
            if self.partial
            else "completed"
        )

    async def _drive(self, stack, scratch):
        if self.cancel.is_set():
            self.status = "cancelled"
            return
        work = asyncio.create_task(self._phases(stack, scratch))
        stop = asyncio.create_task(self.cancel.wait())
        try:
            done, _ = await asyncio.wait(
                (work, stop),
                timeout=self.config.timeout_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if work in done:
                work.result()
            if self.cancel.is_set():
                self.status = "cancelled"
            elif not done:
                self.status, self.error = "timed_out", "Task time limit exceeded"
        finally:
            work.cancel()
            stop.cancel()
            await asyncio.gather(work, stop, return_exceptions=True)

    async def _apply_diff_scope(self) -> None:
        if not self.config.diff_base:
            return
        explicit = (
            [p.replace("\\", "/").lstrip("./") for p in self.config.target_files]
            if self.config.target_files is not None
            else None
        )
        saved_scope = self.repo_stats.get("diff_scope")
        if self.config.resume_state and isinstance(saved_scope, dict):
            expanded = saved_scope.get("expanded_files")
            saved_changed = saved_scope.get("changed_files")
            if isinstance(saved_changed, list) and saved_changed:
                saved_lines = saved_scope.get("changed_lines")
                parsed_lines: dict[str, list[tuple[int, int]]] = {}
                if isinstance(saved_lines, dict):
                    for k, pairs in saved_lines.items():
                        if isinstance(pairs, list):
                            parsed_lines[str(k)] = [
                                (int(p[0]), int(p[1]))
                                for p in pairs
                                if isinstance(p, (list, tuple)) and len(p) >= 2
                            ]
                self._diff_scope = DiffScope(
                    diff_base=str(saved_scope.get("diff_base") or self.config.diff_base),
                    commit_sha=saved_scope.get("commit_sha"),
                    changed_files=[str(p) for p in saved_changed],
                    changed_lines=parsed_lines,
                    warning=saved_scope.get("warning"),
                )
            if isinstance(expanded, list) and (
                not saved_scope.get("warning") or saved_scope.get("changed_files")
            ):
                self._effective_target_files = (
                    [p for p in expanded if p in set(explicit)]
                    if explicit is not None
                    else list(expanded)
                )
            return

        diff_scope = await asyncio.to_thread(
            resolve_git_diff_scope, self.root, self.config.diff_base
        )
        self._diff_scope = diff_scope
        expanded = await asyncio.to_thread(
            expand_diff_with_callers, self.root, diff_scope.changed_files
        )
        if diff_scope.commit_sha and "commit_sha" not in self.repo_stats:
            self.repo_stats["commit_sha"] = diff_scope.commit_sha
        self.repo_stats["diff_scope"] = {
            "diff_base": diff_scope.diff_base,
            "commit_sha": diff_scope.commit_sha,
            "changed_files": diff_scope.changed_files,
            "expanded_files": expanded,
            "changed_lines": {
                k: [list(pair) for pair in v] for k, v in diff_scope.changed_lines.items()
            },
            "warning": diff_scope.warning,
        }
        if diff_scope.warning:
            await self._warn(diff_scope.warning)
        if diff_scope.warning and not diff_scope.changed_files:
            return
        if explicit is not None:
            explicit_set = set(explicit)
            self._effective_target_files = [p for p in expanded if p in explicit_set]
        else:
            self._effective_target_files = expanded

    async def _postprocess_findings(self) -> None:
        if not hasattr(self, "board"):
            return
        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        if not raw_findings:
            return

        repo_index = await asyncio.to_thread(lambda: RepoSymbolIndex(self.root).build())
        updated: dict[str, CandidateFinding] = {}
        active_findings: list[CandidateFinding] = []
        route_matrix = _extract_recon_routes(getattr(self, "recon_model", None))

        def _read_source(file_path: str | None) -> str:
            if not file_path:
                return ""
            resolved, _, err = _resolve_safe_path(self.root, file_path)
            if err or resolved is None:
                return ""
            try:
                return resolved.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""

        for fid, raw in raw_findings.items():
            cand = CandidateFinding.model_validate(raw)
            primary_snippet = cand.evidence_chain[-1].code_snippet if cand.evidence_chain else None
            grounded = await asyncio.to_thread(
                anchor_finding_to_disk,
                self.root,
                cand.file_path or "",
                cand.line_start,
                cand.line_end,
                primary_snippet,
                cand.symbol_name,
            )
            if cand.file_path:
                cand.line_start = grounded.line_start
                cand.line_end = grounded.line_end
            cand.code_context = grounded.code_context
            cand.grounding_status = grounded.grounding_status
            if cand.evidence_chain and grounded.code_snippet:
                if (
                    not cand.evidence_chain[-1].code_snippet
                    or grounded.grounding_status == "reanchored"
                ):
                    cand.evidence_chain[-1].code_snippet = grounded.code_snippet

            if (
                cand.critic_verdict is not None
                or self.status == "completed"
                or (self.config.audit_profile == "quick" and cand.hard_gate_passed)
            ):
                target_path = grounded.file_path or cand.file_path or ""
                source_text = await asyncio.to_thread(_read_source, target_path)
                cross_file_ctx = repo_index.lookup_file_context(target_path, source_text)

                effective_reachability = cand.reachability
                if effective_reachability is None and cand.evidence_chain:
                    for step in cand.evidence_chain:
                        if step.role != "source":
                            continue
                        _, step_rel, step_err = _resolve_safe_path(self.root, step.file_path)
                        indexed = (
                            repo_index.files.get(step_rel) if not step_err and step_rel else None
                        )
                        if indexed is not None and _line_is_entrypoint(indexed, step.line_start):
                            effective_reachability = "external_proven"
                            cand.reachability = "external_proven"
                            break

                cur_audit_domain = normalize_audit_domain(
                    getattr(self, "audit_domain", None)
                    or getattr(getattr(self, "config", None), "audit_domain", None)
                )
                default_issue_domain = (
                    cur_audit_domain if cur_audit_domain != "all" else "security"
                )
                cand.issue_domain = classify_finding_domain(
                    cand, default_domain=default_issue_domain
                )
                existing_evidence_strs = _format_counter_evidence(list(cand.counter_evidence))
                decision = evaluate_balanced_fp_gate(
                    file_path=cand.file_path or target_path,
                    severity=cand.severity,
                    reachability=effective_reachability,
                    counter_evidence=existing_evidence_strs,
                    grounding_status=cand.grounding_status,
                    cross_file_ctx=cross_file_ctx,
                    critic_verdict=cand.critic_verdict,
                    caller_checked=cand.caller_checked,
                    defense_checked=cand.defense_checked,
                    issue_type=cand.issue_domain,
                    output_language=self.config.output_language,
                )
                if decision.verdict == "rejected_fp":
                    cand.critic_verdict = "rejected_fp"
                    seen_ev = set(existing_evidence_strs)
                    for item in decision.counter_evidence:
                        if item not in seen_ev:
                            cand.counter_evidence.append(
                                {"source": "balanced_fp_gate", "evidence": item}
                            )
                            seen_ev.add(item)
                    cand.critic_reasoning = _append_reasoning_notes(
                        cand.critic_reasoning, decision.notes
                    )
                    if cand.verification_status == "confirmed":
                        cand.verification_status = "rejected_fp"
                elif decision.verdict == "needs_review":
                    cand.critic_verdict = "downgraded"
                    cand.original_severity = cand.original_severity or cand.severity
                    cand.severity = decision.severity
                    if cand.verification_status == "confirmed":
                        cand.verification_status = "needs_review"
                    cand.critic_reasoning = _append_reasoning_notes(
                        cand.critic_reasoning, decision.notes
                    )

            if (
                self.config.audit_profile == "quick"
                and cand.hard_gate_passed
                and cand.critic_verdict != "rejected_fp"
            ):
                if cand.critic_verdict is None:
                    cand.critic_verdict = "accepted"
                cand.verification_tier = "tier_c_static"
                if not cand.verification_status or cand.verification_status == "unverified":
                    cand.verification_status = "static_reviewed"

            if cand.critic_verdict != "rejected_fp":
                snippet = grounded.code_snippet or (
                    cand.evidence_chain[-1].code_snippet if cand.evidence_chain else None
                )
                remediation, fix_diff = ensure_remediation_and_diff(
                    cand.file_path or grounded.file_path or "unknown",
                    cand.line_start,
                    cand.line_end,
                    snippet,
                    cand.remediation_guide,
                    cand.fix_diff,
                    cand.vulnerability_type,
                    output_language=self.config.output_language,
                )
                cand.remediation_guide = remediation
                cand.fix_diff = fix_diff

                is_static_tier = cand.verification_tier in _STATIC_TIERS
                has_poc = bool((cand.poc_script or "").strip())
                has_steps = bool(cand.reproduction_steps)
                if is_static_tier and not has_poc and not has_steps:
                    poc_script, repro_steps, expected_obs, artifact = await asyncio.to_thread(
                        synthesize_static_verification_template,
                        cand,
                        route_matrix=route_matrix,
                        output_language=self.config.output_language,
                        project_root=getattr(self, "root", None),
                        recon_model=getattr(self, "recon_model", None),
                    )
                    if poc_script:
                        cand.poc_script = poc_script
                    if repro_steps:
                        cand.reproduction_steps = repro_steps
                    if expected_obs and not (cand.expected_observation or "").strip():
                        cand.expected_observation = expected_obs
                    cand.verification_artifact = artifact
                    cand.poc_output = None
                elif (has_poc or has_steps) and cand.verification_artifact is None:
                    cand.verification_artifact = build_verification_artifact(
                        cand,
                        not_executed=is_static_tier,
                    )
                active_findings.append(cand)

            if cand.model_dump() != raw:
                updated[fid] = cand

        if updated:
            async with self.board._lock:
                for fid, cand in updated.items():
                    if fid in self.board._state.findings:
                        cand.fingerprint = self.board._state.findings[fid].fingerprint
                        self.board._state.findings[fid] = cand

        self.repo_stats["composed_attack_chains"] = compose_attack_chains(
            active_findings,
            route_matrix=route_matrix,
            output_language=self.config.output_language,
        )
        all_findings = [
            updated[fid].model_dump() if fid in updated else raw
            for fid, raw in raw_findings.items()
        ]
        self._refresh_live_confirmation_gate(all_findings)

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
            live_cfg = deserialize_live_verification_from_storage(raw_live)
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
                    if _is_http_reproducible_medium(cand):
                        medium_candidates.append(cand)
                else:
                    high_and_other.append(cand)

        medium_candidates.sort(
            key=lambda c: (0 if _is_login_first_candidate(c) else 1, c.finding_id)
        )
        eligible = high_and_other + medium_candidates[:_MAX_MEDIUM_BLIND_REPRO_FINDINGS]
        eligible.sort(
            key=lambda c: (-_SEVERITY_RANK.get((c.severity or "").lower(), 0), c.finding_id)
        )
        eligible.sort(key=lambda c: 0 if _is_login_first_candidate(c) else 1)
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
        fallback_repro_llm = _resolve_fallback_repro_llm(
            self.config, getattr(self, "gateway", None), primary_llm=repro_llm
        )
        lessons_path = _project_repro_lessons_path(getattr(self.config, "project_id", None))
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

        async def _execute_against_transport(
            transport: Any,
            *,
            runtime_credentials: dict[str, str] | None = None,
            runtime_notes: str | None = None,
            sessions: Any = None,
            direct_pass_by_id: Mapping[str, Mapping[str, Any]] | None = None,
        ) -> None:
            effective_notes = _append_repro_lesson_hints(runtime_notes, prior_lessons)
            for cand in eligible:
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
                    res = await run_blind_reproduction_for_finding(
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
                        updated_chain = await run_composite_chain_live_verification(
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
                    detect_stack_blueprint, self.root, framework_truth=framework_truth
                )
            else:
                blueprint = await asyncio.to_thread(detect_stack_blueprint, self.root)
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
            stack = ManagedLiveStack(blueprint, self.root, **stack_kwargs)
            try:
                await stack.start()
                transport = ManagedStackHttpTransport(stack)
                raw_route_matrix = getattr(
                    self, "_raw_route_matrix", None
                ) or _extract_recon_routes(getattr(self, "recon_model", None))
                if raw_route_matrix is None:
                    raw_route_matrix = await asyncio.to_thread(extract_route_matrix, self.root)
                    self._raw_route_matrix = raw_route_matrix
                sessions: Any = None
                prov_kwargs: dict[str, Any] = {}
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    prov_kwargs["role_credentials"] = role_creds
                try:
                    sessions = await asyncio.to_thread(
                        provision_multirole_sessions,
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
                            probe_live_authz_matrix,
                            raw_route_matrix,
                            transport,
                            sessions,
                            allow_mutations=True,
                        )
                        self.repo_stats["live_authz_probe"] = probe_report
                        direct_pass_by_id = _index_direct_pass_evidence(probe_report, eligible)
                    except Exception as exc:
                        await self._warn(redact_secrets(f"Live authz probe skipped: {exc}"))
                try:
                    proto_report = await _run_modern_protocol_live_probes(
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
                transport = ExternalStagingHttpTransport(
                    live_cfg.staging_url or "",
                    allow_private_staging=live_cfg.allow_private_staging,
                )
            except Exception as exc:
                await _record_env_error_for_all(f"Invalid external_staging target: {exc}")
                return
            async with transport:
                raw_route_matrix = getattr(
                    self, "_raw_route_matrix", None
                ) or _extract_recon_routes(getattr(self, "recon_model", None))
                self._raw_route_matrix = raw_route_matrix
                sessions = MultiRoleSessionJar()
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    adapter = _LoopBoundStackAdapter(transport, asyncio.get_running_loop())
                    try:
                        provisioned = await asyncio.to_thread(
                            provision_multirole_sessions,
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
                    proto_report = await _run_modern_protocol_live_probes(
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
        sandbox_available = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        if not self.config.auto_dual_proof or not sandbox_available or not hasattr(self, "board"):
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

    async def _record_patch_verification_outcomes(self, outcomes: Mapping[str, Any]) -> None:
        if not outcomes:
            return
        serialized = {
            str(fid): (out.to_dict() if hasattr(out, "to_dict") else dict(out))
            for fid, out in outcomes.items()
        }
        self.repo_stats["patch_verification"] = serialized
        persisted_diffs = {
            str(fid): out.applied_diff
            for fid, out in outcomes.items()
            if getattr(out, "applied_diff", None)
            and (
                getattr(out, "patch_status", "") == "patch_verified"
                or (
                    not getattr(out, "repaired", False)
                    and getattr(out, "patch_status", "") != "patch_apply_error"
                )
            )
        }
        async with self.board._lock:
            for fid, entry in serialized.items():
                cand = self.board._state.findings.get(fid)
                if cand is None:
                    continue
                if fid in persisted_diffs:
                    cand.fix_diff = persisted_diffs[fid]
                artifact = (
                    dict(cand.verification_artifact)
                    if isinstance(cand.verification_artifact, dict)
                    else {}
                )
                patch_status = str(entry.get("patch_status") or "").strip()
                if patch_status:
                    artifact["patch_status"] = patch_status
                patch_summary = entry.get("summary_excerpt")
                if isinstance(patch_summary, str) and patch_summary.strip():
                    artifact["patch_summary"] = patch_summary.strip()
                artifact["patch_repaired"] = bool(entry.get("repaired", False))
                applied_diff_sha256 = entry.get("applied_diff_sha256")
                if isinstance(applied_diff_sha256, str) and applied_diff_sha256.strip():
                    artifact["applied_diff_sha256"] = applied_diff_sha256.strip()
                artifact["patch_verification"] = entry
                cand.verification_artifact = artifact
                self.board._state.findings[fid] = cand
        patch_failures = [
            {
                "finding_id": str(fid),
                "verdict": getattr(out, "patch_status", ""),
                "error": getattr(out, "summary_excerpt", ""),
            }
            for fid, out in outcomes.items()
            if getattr(out, "patch_status", "") in {"patch_apply_error", "patch_failed"}
        ]
        if patch_failures:
            try:
                distill_repro_failure_lessons(
                    patch_failures,
                    storage_path=_project_repro_lessons_path(
                        getattr(self.config, "project_id", None)
                    ),
                )
            except Exception as exc:
                await self._warn(redact_secrets(f"Patch failure distillation skipped: {exc}"))

    def _resolve_patch_repair_llm(self) -> Any:
        return (
            getattr(self, "_repro_llm", None)
            or getattr(self.config, "reproducer_llm", None)
            or (
                self.gateway.for_role(ModelRole.VERIFIER)
                if getattr(self, "gateway", None) is not None
                else getattr(self, "_default_llm", None)
            )
        )

    async def _run_script_red_blue_patch_verification(
        self,
        raw_findings: Mapping[str, Any],
        cur_audit_domain: str,
    ) -> None:
        script_eligible = [
            raw
            for raw in raw_findings.values()
            if isinstance(raw, Mapping)
            and raw.get("critic_verdict") != "rejected_fp"
            and (
                cur_audit_domain != "all"
                or classify_finding_domain(raw, default_domain="security") == "security"
            )
            and str(raw.get("severity") or "").strip().lower() in _AUTO_PATCH_SEVERITIES
            and str(raw.get("verification_tier") or "").strip().lower() in _SCRIPT_RED_BLUE_TIERS
            and _resolve_unified_fix_diff(raw) is not None
            and _prepare_poc_script(raw.get("poc_script")) is not None
        ]
        if not script_eligible:
            return
        if not (
            getattr(self.config, "use_sandbox", False)
            and getattr(self.config, "verification_level", "") == "sandbox"
        ):
            return
        patch_kwargs: dict[str, Any] = {
            "max_auto": 3,
            "allow_script_red_blue": True,
            "docker_client_factory": create_docker_client,
            "max_repair_rounds": 1,
        }
        repair_llm = self._resolve_patch_repair_llm()
        if repair_llm is not None:
            if callable(getattr(repair_llm, "chat_completion", None)) or callable(
                getattr(repair_llm, "chat_completion_raw", None)
            ):
                patch_kwargs["llm_service"] = _LoopBoundRepairLLM(
                    repair_llm, asyncio.get_running_loop()
                )
            else:
                patch_kwargs["llm_service"] = repair_llm
        try:
            outcomes = await asyncio.to_thread(
                auto_verify_top_patches,
                script_eligible,
                self.root,
                **patch_kwargs,
            )
        except Exception as exc:
            await self._warn(redact_secrets(f"Red+Blue patch verification skipped: {exc}"))
            return
        await self._record_patch_verification_outcomes(outcomes)

    async def _run_auto_patch_verification(self) -> None:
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
            return
        raw_findings = (await self.board.to_snapshot()).get("findings") or {}
        if not raw_findings:
            return

        blind_summary = self.repo_stats.get("blind_live_reproduction")
        live_cfg = getattr(self, "_live_cfg_last", None)
        if live_cfg is None:
            raw_live = getattr(self.config, "live_verification", None)
            if raw_live:
                try:
                    live_cfg = deserialize_live_verification_from_storage(raw_live)
                except Exception:
                    live_cfg = None
        sandbox_available = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        can_run_managed_stack = (
            isinstance(blind_summary, Mapping)
            and blind_summary.get("mode") not in (None, "", "disabled")
            and (
                int(blind_summary.get("attempted") or 0) > 0
                or int(blind_summary.get("live_reproduced") or 0) > 0
            )
            and sandbox_available
            and live_cfg is not None
            and live_cfg.mode == "managed_stack"
        )
        if not can_run_managed_stack:
            await self._run_script_red_blue_patch_verification(raw_findings, cur_audit_domain)
            return

        eligible_dicts = [
            raw
            for raw in raw_findings.values()
            if isinstance(raw, Mapping)
            and raw.get("critic_verdict") != "rejected_fp"
            and (
                cur_audit_domain != "all"
                or classify_finding_domain(raw, default_domain="security") == "security"
            )
            and str(raw.get("severity") or "").strip().lower() in _AUTO_PATCH_SEVERITIES
            and str(raw.get("verification_tier") or "").strip().lower() in _LIVE_CONFIRMED_TIERS
            and _resolve_unified_fix_diff(raw) is not None
        ]
        if not eligible_dicts:
            await self._run_script_red_blue_patch_verification(raw_findings, cur_audit_domain)
            return

        framework_truth = getattr(self, "framework_truth", None)
        raw_route_matrix = getattr(self, "_raw_route_matrix", None)
        prior_sessions = getattr(self, "_live_sessions", None)
        repro_llm = (
            getattr(self, "_repro_llm", None)
            or getattr(self.config, "reproducer_llm", None)
            or (
                self.gateway.for_role(ModelRole.VERIFIER)
                if getattr(self, "gateway", None) is not None
                else getattr(self, "_default_llm", None)
            )
        )
        clamped_cfg = live_cfg.model_copy(
            update={
                "max_steps_per_finding": min(int(live_cfg.max_steps_per_finding), 6),
                "enable_enrichment_retry": False,
            }
        )
        role_creds = getattr(live_cfg, "role_credentials", None)

        def _poc_runner_factory(finding_dict: Mapping[str, Any]) -> Callable[..., bool]:
            raw_fid = str(finding_dict.get("finding_id") or finding_dict.get("id") or "unknown")
            fid_slug = re.sub(r"[^a-z0-9-]+", "-", raw_fid.lower()).strip("-")[:24] or "finding"

            def _poc_runner(patched_copy: Path, phase: str = "after", **_kw: Any) -> bool:
                async def _run_on_patched_stack() -> bool:
                    if framework_truth is not None:
                        blueprint = detect_stack_blueprint(
                            patched_copy, framework_truth=framework_truth
                        )
                    else:
                        blueprint = detect_stack_blueprint(patched_copy)
                    if blueprint is None:
                        raise RuntimeError(
                            f"Could not detect runnable stack blueprint for patched copy ({fid_slug})"
                        )
                    task_suffix = fid_slug if phase == "after" else f"{fid_slug}-{phase}"
                    stack_kwargs: dict[str, Any] = {
                        "task_id": f"{self.config.task_id}-pv-{task_suffix}",
                        "allow_dependency_cache": live_cfg.allow_dependency_cache,
                    }
                    if framework_truth is not None:
                        stack_kwargs["framework_truth"] = framework_truth
                    stack = ManagedLiveStack(blueprint, patched_copy, **stack_kwargs)
                    worker_adapters: dict[str, Any] = {}
                    try:
                        await stack.start()
                        transport = ManagedStackHttpTransport(stack)
                        prov_kwargs: dict[str, Any] = {"project_root": patched_copy}
                        if role_creds is not None:
                            prov_kwargs["role_credentials"] = role_creds
                        fresh_sessions: Any = None
                        try:
                            fresh_sessions = await asyncio.to_thread(
                                provision_multirole_sessions,
                                stack,
                                framework_truth,
                                raw_route_matrix,
                                **prov_kwargs,
                            )
                        except Exception as exc:
                            fresh_sessions = MultiRoleSessionJar()
                            fresh_sessions.notes.append(
                                redact_secrets(f"Patched stack session provisioning skipped: {exc}")
                            )
                        if fresh_sessions is None:
                            fresh_sessions = MultiRoleSessionJar()

                        if prior_sessions is not None and callable(
                            getattr(prior_sessions, "replay_login_recipes", None)
                        ):
                            try:
                                replayed = await asyncio.to_thread(
                                    prior_sessions.replay_login_recipes, stack
                                )
                            except Exception as exc:
                                fresh_sessions.notes.append(
                                    redact_secrets(f"Login recipe replay skipped: {exc}")
                                )
                                replayed = None
                            if replayed is not None:
                                _merge_missing_roles(fresh_sessions, replayed)

                        worker_llm = repro_llm
                        if isinstance(repro_llm, LLMService):
                            repro_cfg = repro_llm.config

                            def _worker_adapter_factory(cfg: Any) -> Any:
                                key = LLMFactory._get_cache_key(cfg)
                                adapter = worker_adapters.get(key)
                                if adapter is None:
                                    adapter = LLMFactory.create_adapter(cfg, use_cache=False)
                                    worker_adapters[key] = adapter
                                return adapter

                            worker_llm = LLMService(
                                user_config=getattr(repro_llm, "_user_config", None),
                                masking_scope=getattr(repro_llm, "_masking_scope", None),
                            )
                            worker_llm._config = repro_cfg
                            worker_llm.adapter_factory = _worker_adapter_factory

                        repro_kwargs: dict[str, Any] = {
                            "transport": transport,
                            "llm_service": worker_llm,
                            "config": clamped_cfg,
                            "project_root": patched_copy,
                            "runtime_credentials": stack.runtime_credentials,
                            "runtime_notes": stack.runtime_notes,
                            "output_language": self.config.output_language,
                            "sessions": fresh_sessions,
                        }
                        if (
                            "patch_verify_mode"
                            in inspect.signature(run_blind_reproduction_for_finding).parameters
                        ):
                            repro_kwargs["patch_verify_mode"] = True
                        res = await run_blind_reproduction_for_finding(
                            finding_dict,
                            **repro_kwargs,
                        )
                        verdict = getattr(res, "verdict", None)
                        if verdict == "live_reproduced":
                            return True
                        if verdict == "unreproducible_likely_fp":
                            transcript = getattr(res, "http_transcript", None) or []
                            statuses = [
                                int(step.get("status_code") or 0)
                                for step in transcript
                                if isinstance(step, Mapping)
                            ]
                            if statuses and all(
                                code in {401, 404, 429} or code >= 500 for code in statuses
                            ):
                                raise RuntimeError(
                                    "Patched blind repro inconclusive: all recorded HTTP responses returned 401/404/429/5xx"
                                )
                            return False
                        detail = (
                            getattr(res, "error", None)
                            or getattr(res, "evidence_summary", None)
                            or ""
                        )[:160]
                        raise RuntimeError(f"Patched blind repro inconclusive: {verdict}: {detail}")
                    finally:

                        async def _cleanup() -> None:
                            try:
                                await stack.close()
                            finally:
                                for adapter in list(worker_adapters.values()):
                                    close = getattr(adapter, "close", None)
                                    if close is not None:
                                        with suppress(Exception):
                                            await close()

                        cleanup = asyncio.create_task(_cleanup())
                        try:
                            await asyncio.shield(cleanup)
                        finally:
                            await cleanup

                return asyncio.run(_run_on_patched_stack())

            return _poc_runner

        patch_kwargs: dict[str, Any] = {
            "max_auto": 3,
            "poc_runner_factory": _poc_runner_factory,
            "known_live_confirmed": True,
            "max_repair_rounds": 1,
        }
        if prior_sessions is not None:
            patch_kwargs["sessions"] = prior_sessions
        if repro_llm is not None:
            if callable(getattr(repro_llm, "chat_completion", None)) or callable(
                getattr(repro_llm, "chat_completion_raw", None)
            ):
                patch_kwargs["llm_service"] = _LoopBoundRepairLLM(
                    repro_llm, asyncio.get_running_loop()
                )
            else:
                patch_kwargs["llm_service"] = repro_llm
        try:
            outcomes = await asyncio.to_thread(
                auto_verify_top_patches,
                eligible_dicts,
                self.root,
                **patch_kwargs,
            )
        except Exception as exc:
            await self._warn(redact_secrets(f"Auto patch verification skipped: {exc}"))
            return
        await self._record_patch_verification_outcomes(outcomes)

    async def run(self) -> AuditPipelineResult:
        if self.started:
            raise RuntimeError("An audit orchestrator owns a single task run")
        self.started = True
        self._run_started = monotonic()
        with TemporaryDirectory(prefix="deepaudit-pipeline-") as temp:
            scratch = Path(temp)
            self.task_dir = self.config.task_dir or scratch
            self.board = AuditBlackboard(self.config.task_id, self.task_dir)
            if self.config.resume_state:
                await self._restore(self.config.resume_state)
            if self.config.commit_sha and "commit_sha" not in self.repo_stats:
                self.repo_stats["commit_sha"] = self.config.commit_sha
            await self._apply_diff_scope()
            self._prior_duration_ms = self.root_node.duration_ms
            if self.on_checkpoint or self.config.resume_state:
                self.board.artifacts.checkpoint_outputs = {}
            resources = AsyncExitStack()
            try:
                try:
                    await self._drive(resources, scratch)
                finally:
                    cleanup = asyncio.create_task(resources.aclose())
                    try:
                        await asyncio.shield(cleanup)
                    finally:
                        await cleanup
            except asyncio.CancelledError:
                self.status = "cancelled"
                raise
            except Exception as exc:
                self.status, self.error = "failed", str(exc) or type(exc).__name__
                if not (self.config.raise_on_error and isinstance(exc, FatalLLMError)):
                    await self._event("error", self.error)
                if self.config.raise_on_error:
                    raise
            finally:
                if self.budget_limited:
                    snapshot = await self.board.to_snapshot()
                    for item in snapshot["slices"].values():
                        if item["status"] == "pending":
                            await self.board.add_slice(
                                AuditSlice.model_validate({**item, "status": "skipped_budget"})
                            )
                            if self.coverage_ledger is not None:
                                for rel_path in item.get("target_files", ()):
                                    self.coverage_ledger.mark_deferred(
                                        rel_path, "DEFERRED_BY_BUDGET"
                                    )
                if self.coverage_ledger is not None:
                    self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
                await self._postprocess_findings()
                await self._run_blind_live_reproduction()
                self.phase = "reporting"
                await self._persist_project_security_memory()
                await self._run_auto_dual_proof()
                await self._run_auto_patch_verification()
                self.root_node.status = self.status
                self.root_node.duration_ms = self._prior_duration_ms + round(
                    (monotonic() - self._run_started) * 1000
                )
                self._run_started = None
                kind = {
                    "failed": "error",
                    "partial": "error",
                    "timed_out": "error",
                    "budget_exhausted": "budget_exhausted",
                    "cancelled": "cancelled",
                }.get(self.status, "final")
                result = (
                    await self._save_orchestrator_checkpoint(kind, self.status)
                    or await self._snapshot()
                )
                if self.status != "failed" or not self.config.raise_on_error:
                    await self.bus.publish(
                        TaskCompleteEvent(
                            task_id=self.config.task_id,
                            agent_id=self.root_node.agent_id,
                            agent_role="orchestrator",
                            phase=self.phase,
                            message=self.root_node.result_summary,
                            payload={
                                "status": self.status,
                                "coverage": result.coverage.model_dump(),
                                "usage": result.usage.model_dump(),
                                "security_score": result.security_score,
                            },
                        )
                    )
        return result
