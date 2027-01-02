"""Shared stage helpers and monkeypatch-safe orchestrator attribute resolver.

Stage modules import shared constants/helpers from this package root and NEVER
import ``orchestrator.py`` or sibling stage modules at module import time,
keeping the dependency graph strictly acyclic.
"""

from __future__ import annotations

import asyncio
import inspect
import os
import posixpath
import re
import sys
from collections.abc import Awaitable, Coroutine, Iterable, Mapping
from copy import deepcopy
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.llm import LLMService
from app.utils.redaction import redact_secrets

from ...blackboard import canonical_cwe
from ...framework_truth import FrameworkTruthTable
from ...intelligence._detection import TEST_PATH
from ...review_batcher import effective_finding_domain
from ...runtime import ModelRole
from ...runtime.gateway import is_context_poisoning_error
from ...sandbox import PersistentSandbox
from ...vuln_db.iac_secrets import redact_secret_text

_ORCH_MODULE_NAME = "app.services.audit_engine.agents.orchestrator"

_STAGE_EXPORTS: dict[str, tuple[str, str]] = {
    "Phase0ReconMixin": ("phase0_recon", "Phase0ReconMixin"),
    "MemoryCheckpointMixin": ("memory_checkpoint", "MemoryCheckpointMixin"),
    "HunterStageMixin": ("hunter_stage", "HunterStageMixin"),
    "CriticStageMixin": ("critic_stage", "CriticStageMixin"),
    "LiveVerifyStageMixin": ("live_verify_stage", "LiveVerifyStageMixin"),
    "PatchStageMixin": ("patch_stage", "PatchStageMixin"),
}


def _orch_attr(name: str, default: Any) -> Any:
    """Resolve ``name`` from the live ``orchestrator`` module if loaded (monkeypatch-safe)."""
    mod = sys.modules.get(_ORCH_MODULE_NAME)
    if mod is not None:
        return getattr(mod, name, default)
    return default


def __getattr__(name: str) -> Any:
    import importlib

    target = _STAGE_EXPORTS.get(name)
    if target is not None:
        submod, attr = target
        return getattr(importlib.import_module(f"{__name__}.{submod}"), attr)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_FAILED_ATTEMPTS = {"failed", "max_iterations", "budget_exhausted", "cancelled"}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEVERITY_STEP_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "info"}

_REACHABILITY_RANK = {
    "unreachable_or_guarded": 0,
    "internal_unproven": 1,
    "external_proven": 2,
}

_STATIC_TIERS = frozenset({"tier_c_static", "unverified"})

_DYNAMIC_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})

_LIVE_CONFIRMED_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc"})

_HIGH_SEVERITIES = frozenset({"critical", "high"})

_AUTO_PATCH_SEVERITIES = frozenset({"critical", "high", "medium"})

_LOW_INFO_SEVERITIES = frozenset({"low", "info"})

_VERIFIER_OUTPUT_LIMIT_GUARD = (
    "Once a sandbox_exec or sandbox_http call has already observed a live proof "
    "(e.g. HTTP status code or PoC output), stop investigating minor formatting "
    "or redaction quirks and call submit_artifact immediately."
)

_VERIFIER_OUTPUT_LIMIT_GUARD_ZH = (
    "一旦 sandbox_exec 或 sandbox_http 已观察到真实证据（如 HTTP 状态码或 PoC 输出），"
    "请立即停止深究次要格式化/脱敏细节并调用 submit_artifact 提交结果。"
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

_TEST_FILENAME = re.compile(
    r"^(?:tests?|specs?)(?:[._-]|$)|[._-](?:tests?|specs?)$|(?:Tests?|Specs?)$"
)

_DEFAULT_PERSISTENT_SANDBOX = PersistentSandbox

_MAX_POISONING_IN_NODE_RETRIES = 2

_MAX_POISONING_TOTAL_RETRIES = 3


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


async def _await_value(awaitable: Awaitable[Any]) -> Any:
    return await awaitable


def _run_awaitable_threadsafe(
    value: Awaitable[Any], loop: asyncio.AbstractEventLoop, *, timeout: float
) -> Any:
    coro: Coroutine[Any, Any, Any] = value if inspect.iscoroutine(value) else _await_value(value)
    return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=timeout)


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
            return _run_awaitable_threadsafe(result, self._loop, timeout=45)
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
            return _run_awaitable_threadsafe(
                result, self._loop, timeout=max(5.0, float(timeout) + 5.0)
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
            return _run_awaitable_threadsafe(result, self._loop, timeout=15.0)
        return result


def _is_verification_complete(finding: dict[str, Any]) -> bool:
    status = str(finding.get("verification_status") or "").strip().lower()
    return status in _orch_attr("_TERMINAL_VERIFICATION_STATUSES", _TERMINAL_VERIFICATION_STATUSES)


def _should_fast_path_low_info_verifier(finding: Mapping[str, Any]) -> bool:
    """Return True when a Critic-confirmed low/info finding can skip dynamic Verifier loops."""
    return (
        str(finding.get("severity") or "").strip().lower() in _LOW_INFO_SEVERITIES
        and finding.get("critic_verdict") in {"accepted", "downgraded"}
        and not _orch_attr("_is_verification_complete", _is_verification_complete)(dict(finding))
    )


def _should_fast_path_verifier(
    finding: Mapping[str, Any], *, audit_domain: str = "security"
) -> bool:
    """Return True when a Critic-reviewed finding can skip dynamic Verifier execution."""
    if _orch_attr("_should_fast_path_low_info_verifier", _should_fast_path_low_info_verifier)(
        finding
    ):
        return True
    return (
        effective_finding_domain(finding, audit_domain=audit_domain) in {"quality", "performance"}
        and finding.get("critic_verdict") in {"accepted", "downgraded"}
        and not _orch_attr("_is_verification_complete", _is_verification_complete)(dict(finding))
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


def _extract_recon_routes(recon_model: object | None) -> list[dict[str, Any]] | None:
    if recon_model is None:
        return None
    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()

    def _add(
        file_path: Any,
        line: Any,
        method: Any,
        path: Any,
        handler: Any = None,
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
        entry: dict[str, Any] = {"file_path": fp, "line": ln, "method": m, "path": p}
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
    values: Iterable[Any]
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


def _is_recoverable_ephemeral_sandbox_checkpoint(checkpoint: dict[str, Any] | None) -> bool:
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


def _is_recoverable_poisoning_checkpoint(checkpoint: dict[str, Any] | None) -> bool:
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


async def _add_reused_finding(
    board: Any,
    cand: Any,
    slice_id: str,
) -> Any | None:
    """Persist a reused finding onto ``board``, disambiguating generic ``finding_id`` collisions."""
    try:
        return await board.add_finding(cand)
    except ValueError:
        base_id = str(getattr(cand, "finding_id", "") or "finding")
        suffix = re.sub(r"[^A-Za-z0-9_-]", "", str(slice_id or ""))[:8] or "reused"
        for idx in range(32):
            tail = suffix if idx == 0 else f"{suffix}-{idx}"
            candidate_id = f"{base_id}-{tail}"
            rekeyed = cand.model_copy(update={"finding_id": candidate_id})
            try:
                return await board.add_finding(rekeyed)
            except ValueError:
                continue
        return None
