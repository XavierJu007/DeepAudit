"""Zero-migration observability telemetry analytics for AgentAudit tasks.

Aggregates existing ``AgentTask``, ``AgentTreeNode``, ``AuditSlice``,
``AgentEvent``, and ``AgentFinding`` rows into a compact, secret- and
host-path-sanitized telemetry heatmap payload:
- Task-level duration and token totals
- Stage-level and role-level duration/token breakdowns
- Top token-burn slice heatmap (with Wave 12A memory reuse detection)
- Slow-tool latency/error/timeout diagnostics (avg / p95 / max ms)
- Efficiency KPIs (tokens per active finding, cache hit ratio, memory savings)
"""

from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import (
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTreeNode,
    AuditSlice,
    CriticVerdict,
)
from app.utils.redaction import redact_secrets

MAX_SLICE_HEATMAP_ITEMS = 50
MAX_SLOW_TOOLS = 30
DEFAULT_ESTIMATED_TOKENS_PER_SKIPPED_SLICE = 6000
DEFAULT_ESTIMATED_TOKENS_PER_MEMORY_HIT = 350

_STAGE_ORDER: tuple[str, ...] = (
    "baseline",
    "planning",
    "indexing",
    "reconnaissance",
    "architect",
    "analysis",
    "hunting",
    "critic",
    "verification",
    "reporting",
)
_STAGE_RANK: dict[str, int] = {stage: idx for idx, stage in enumerate(_STAGE_ORDER)}

_ROLE_TO_STAGE: dict[str, str] = {
    "baseline": "baseline",
    "recon": "baseline",
    "reconnaissance": "reconnaissance",
    "planner": "planning",
    "planning": "planning",
    "indexer": "indexing",
    "indexing": "indexing",
    "architect": "architect",
    "analyzer": "analysis",
    "analysis": "analysis",
    "hunter": "hunting",
    "hunting": "hunting",
    "critic": "critic",
    "critic_secondary": "critic",
    "arbiter": "critic",
    "verifier": "verification",
    "verification": "verification",
    "reporter": "reporting",
    "reporting": "reporting",
}

_RESULT_EVENT_TYPES = frozenset({"tool_result", "tool_error", "sandbox_result", "sandbox_error"})
_ERROR_EVENT_TYPES = frozenset({"tool_error", "sandbox_error"})
_PHASE_NAMES = frozenset(_STAGE_ORDER)

_SOCKET_URI_RE = re.compile(r"(?:unix|npipe|http\+docker)://[^\s'\"(),<>]+", re.I)
_UNIX_HOST_PATH_RE = re.compile(
    r"(?:^|(?<=[\s(\['\"`=:,])|(?<=file://))"
    r"(?:/Users|/home|/root|/private/var/folders|/var/folders|/run/user/\d+)/[^\s'\"(),<>]+"
)
_WIN_HOST_PATH_RE = re.compile(
    r"[A-Za-z]:\\(?:Users|Windows|Program Files)\\[^\s'\"(),<>]+",
    re.I,
)
_TIMEOUT_TEXT_RE = re.compile(r"\b(?:timed[_\s-]?out|timeout|deadline\s+exceeded)\b", re.I)


def sanitize_telemetry_text(value: Any, *, max_len: int = 200) -> str:
    """Strip credentials, socket URIs, and host-identifying paths from text."""
    text = str(value or "").replace("\x00", "").strip()
    if not text:
        return ""
    cleaned = redact_secrets(text)
    home_str = str(Path.home())
    if len(home_str) > 1:
        cleaned = cleaned.replace(home_str, "[HOST_PATH]")
    cleaned = _SOCKET_URI_RE.sub("[SOCKET]", cleaned)
    cleaned = _UNIX_HOST_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _WIN_HOST_PATH_RE.sub("[HOST_PATH]", cleaned)
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def _safe_nonneg_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return max(0, int(round(value)))
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            try:
                return max(0, int(round(float(stripped))))
            except ValueError:
                return 0
    return 0


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _nearest_rank_percentile(sorted_values: Sequence[int | float], pct: float) -> int:
    if not sorted_values:
        return 0
    idx = max(0, min(len(sorted_values) - 1, math.ceil(pct * len(sorted_values)) - 1))
    return int(round(sorted_values[idx]))


def _extract_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                return {}
    return {}


def _extract_node_token_parts(
    node: AgentTreeNode,
    event_usage_by_agent: dict[str, dict[str, int]],
) -> tuple[int, int, int, int, bool]:
    """Return ``(total, prompt, completion, cached, has_explicit_breakdown)`` for a tree node."""
    total = _safe_nonneg_int(node.tokens_used)
    ckpt = node.checkpoint_state if isinstance(node.checkpoint_state, dict) else {}
    usage_dict = ckpt.get("usage") if isinstance(ckpt.get("usage"), dict) else {}
    raw_state = ckpt.get("state")
    state_dict = raw_state if isinstance(raw_state, dict) else {}
    raw_state_usage = state_dict.get("usage")
    state_usage = raw_state_usage if isinstance(raw_state_usage, dict) else {}

    prompt = 0
    completion = 0
    cached = 0
    has_explicit = False

    for source in (ckpt, usage_dict, state_dict, state_usage):
        if not isinstance(source, dict):
            continue
        p = _safe_nonneg_int(source.get("tokens_prompt") or source.get("prompt_tokens"))
        c = _safe_nonneg_int(source.get("tokens_completion") or source.get("completion_tokens"))
        k = _safe_nonneg_int(source.get("tokens_cached") or source.get("cached_tokens"))
        if p or c or k:
            prompt, completion, cached = p, c, k
            has_explicit = True
            if total == 0:
                total = _safe_nonneg_int(
                    source.get("tokens_total")
                    or source.get("total_tokens")
                    or (prompt + completion)
                )
            break

    if not has_explicit and node.agent_id in event_usage_by_agent:
        ev = event_usage_by_agent[node.agent_id]
        if ev["prompt"] or ev["completion"] or ev["cached"]:
            prompt = ev["prompt"]
            completion = ev["completion"]
            cached = ev["cached"]
            has_explicit = True
            if total == 0:
                total = ev["total"] or (prompt + completion)

    return total, prompt, completion, cached, has_explicit


def _normalize_role(node: AgentTreeNode) -> str:
    raw = str(node.role or node.agent_type or "").strip().lower()
    if not raw:
        return "unknown"
    return sanitize_telemetry_text(raw, max_len=64) or "unknown"


def _resolve_node_stage(node: AgentTreeNode, role: str) -> str | None:
    ckpt = node.checkpoint_state if isinstance(node.checkpoint_state, dict) else {}
    explicit_stage = str(ckpt.get("stage") or ckpt.get("phase") or "").strip().lower()
    if explicit_stage and explicit_stage != "orchestrator":
        return sanitize_telemetry_text(explicit_stage, max_len=64) or None
    if role == "orchestrator" or (node.agent_id or "").strip().lower() == "orchestrator":
        return None
    return _ROLE_TO_STAGE.get(role, role)


def _resolve_task_duration_ms(
    task: AgentTask,
    nodes: Sequence[AgentTreeNode],
    stage_durations_ms: int,
) -> int:
    audit_plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    active_ms = _safe_nonneg_int(audit_plan.get("active_duration_ms"))
    if active_ms > 0:
        return active_ms

    for node in nodes:
        if (node.agent_id or "").strip().lower() == "orchestrator":
            orch_ms = _safe_nonneg_int(node.duration_ms)
            if orch_ms > 0:
                return orch_ms

    started = _to_utc(task.started_at)
    completed = _to_utc(task.completed_at)
    if started is not None and completed is not None:
        delta_ms = int(round((completed - started).total_seconds() * 1000))
        if delta_ms > 0:
            return delta_ms

    return max(0, stage_durations_ms)


def _collect_event_signals(
    events: Sequence[AgentEvent],
) -> tuple[
    dict[str, dict[str, int]],
    dict[str, int],
    dict[str, int],
    set[str],
    list[dict[str, Any]],
]:
    """Single pass over task events extracting per-agent usage, phase spans, memory slices, and tools."""
    ordered = sorted(
        events,
        key=lambda e: (
            int(e.sequence or 0),
            _to_utc(e.created_at) or datetime.min.replace(tzinfo=UTC),
        ),
    )

    event_usage_by_agent: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "prompt": 0, "completion": 0, "cached": 0}
    )
    phase_event_tokens: dict[str, int] = defaultdict(int)
    phase_timestamps: dict[str, list[datetime]] = defaultdict(list)
    phase_transitions: list[tuple[str, datetime]] = []
    memory_reused_slice_refs: set[str] = set()

    # Slow tool accumulation
    tool_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "durations": [],
            "call_count": 0,
            "timeout_count": 0,
            "error_count": 0,
            "result_call_ids": set(),
            "orphan_call_events": [],
        }
    )

    for ev in ordered:
        ev_type = str(ev.event_type or "").strip().lower()
        phase = str(ev.phase or "").strip().lower()
        msg = str(ev.message or "")
        meta = _extract_dict(ev.event_metadata)
        payload = _extract_dict(ev.payload)
        ts = _to_utc(ev.created_at)

        # Phase tracking
        if ev_type == "phase_start" or (
            ev_type == "progress" and msg.strip().lower() in _PHASE_NAMES
        ):
            started_phase = phase or msg.strip().lower()
            if started_phase and ts is not None:
                phase_transitions.append((started_phase, ts))
                phase_timestamps[started_phase].append(ts)
        elif phase and ts is not None:
            phase_timestamps[phase].append(ts)

        # Memory reuse markers recorded on slice_update / metadata events by Wave 12A
        if (
            ev_type in {"slice_update", "slice_complete", "info", "progress"}
            or payload.get("memory_reused") is True
            or meta.get("memory_reused") is True
        ):
            combined_summary = " ".join(
                str(x)
                for x in (
                    payload.get("summary"),
                    meta.get("summary"),
                    msg,
                )
                if x
            ).lower()
            is_memory_event = (
                payload.get("memory_reused") is True
                or meta.get("memory_reused") is True
                or str(payload.get("status") or meta.get("status") or "").strip().lower()
                == "skipped_memory"
                or str(payload.get("assigned_agent_id") or meta.get("assigned_agent_id") or "")
                .strip()
                .lower()
                == "project-security-memory"
                or "project security memory" in combined_summary
                or "reused verified slice" in combined_summary
            )
            if is_memory_event:
                for ref_key in ("slice_id", "slice_key", "id"):
                    for src in (payload, meta):
                        ref_val = src.get(ref_key)
                        if isinstance(ref_val, str) and ref_val.strip():
                            memory_reused_slice_refs.add(ref_val.strip())

        # Event-level token usage (if present)
        ev_tokens = _safe_nonneg_int(ev.tokens_used)
        if phase and ev_tokens > 0:
            phase_event_tokens[phase] += ev_tokens
        if ev.agent_id:
            for src in (payload, meta):
                usage_obj = src.get("usage") if isinstance(src.get("usage"), dict) else src
                if not isinstance(usage_obj, dict):
                    continue
                p = _safe_nonneg_int(
                    usage_obj.get("tokens_prompt") or usage_obj.get("prompt_tokens")
                )
                c = _safe_nonneg_int(
                    usage_obj.get("tokens_completion") or usage_obj.get("completion_tokens")
                )
                k = _safe_nonneg_int(
                    usage_obj.get("tokens_cached") or usage_obj.get("cached_tokens")
                )
                t = _safe_nonneg_int(usage_obj.get("tokens_total") or usage_obj.get("total_tokens"))
                if p or c or k:
                    # Only record per-turn deltas, avoid overwriting with task-wide usage objects
                    if src.get("task_usage") is usage_obj:
                        continue
                    bucket = event_usage_by_agent[ev.agent_id]
                    bucket["prompt"] = max(bucket["prompt"], p)
                    bucket["completion"] = max(bucket["completion"], c)
                    bucket["cached"] = max(bucket["cached"], k)
                    bucket["total"] = max(bucket["total"], t or (p + c))

        # Tool latency & error/timeout extraction
        raw_tool_name = str(
            ev.tool_name or payload.get("tool_name") or meta.get("tool_name") or ""
        ).strip()
        if not raw_tool_name:
            continue
        tool_name = sanitize_telemetry_text(raw_tool_name, max_len=100)
        if not tool_name:
            continue

        tool_bucket = tool_stats[tool_name]
        call_id = str(payload.get("call_id") or meta.get("call_id") or "").strip()
        is_result_ev = ev_type in _RESULT_EVENT_TYPES or ev.tool_duration_ms is not None

        if is_result_ev:
            tool_bucket["call_count"] += 1
            if call_id:
                tool_bucket["result_call_ids"].add(call_id)
            raw_dur = ev.tool_duration_ms
            if raw_dur is None:
                raw_dur = payload.get("duration_ms")
            if raw_dur is None:
                raw_dur = meta.get("duration_ms")
            if raw_dur is not None:
                tool_bucket["durations"].append(_safe_nonneg_int(raw_dur))

            out_dict = _extract_dict(ev.tool_output)
            payload_out_dict = _extract_dict(payload.get("output"))
            meta_out_dict = _extract_dict(meta.get("output"))

            is_error = (
                ev_type in _ERROR_EVENT_TYPES
                or bool(payload.get("is_error"))
                or bool(meta.get("is_error"))
                or bool(out_dict.get("is_error"))
                or bool(payload.get("error"))
                or bool(meta.get("error"))
                or bool(out_dict.get("error"))
            )
            structured_timeout = (
                payload.get("timed_out") is True
                or meta.get("timed_out") is True
                or out_dict.get("timed_out") is True
                or payload_out_dict.get("timed_out") is True
                or meta_out_dict.get("timed_out") is True
                or str(payload.get("error") or "").strip().lower() == "timeout"
                or str(meta.get("error") or "").strip().lower() == "timeout"
                or str(out_dict.get("error") or "").strip().lower() == "timeout"
                or str(payload_out_dict.get("error") or "").strip().lower() == "timeout"
                or str(meta_out_dict.get("error") or "").strip().lower() == "timeout"
            )
            text_timeout = False
            if is_error and not structured_timeout:
                candidate_text = " ".join(
                    str(part)
                    for part in (
                        msg,
                        ev.tool_output if isinstance(ev.tool_output, str) else "",
                        payload.get("output") if isinstance(payload.get("output"), str) else "",
                        meta.get("output") if isinstance(meta.get("output"), str) else "",
                    )
                    if part
                )
                text_timeout = bool(_TIMEOUT_TEXT_RE.search(candidate_text))

            is_timeout = structured_timeout or text_timeout
            if is_timeout:
                tool_bucket["timeout_count"] += 1
            if is_error or is_timeout:
                tool_bucket["error_count"] += 1
        elif ev_type == "tool_call":
            tool_bucket["orphan_call_events"].append(call_id)

    # Derive phase durations from event timestamps for stages without AgentTreeNode timings
    phase_event_durations: dict[str, int] = defaultdict(int)
    if phase_transitions:
        last_ts = max(
            (ts for ts_list in phase_timestamps.values() for ts in ts_list),
            default=None,
        )
        for idx, (ph, start_ts) in enumerate(phase_transitions):
            end_ts: datetime | None
            if idx + 1 < len(phase_transitions):
                end_ts = phase_transitions[idx + 1][1]
            else:
                ph_list = phase_timestamps.get(ph) or []
                end_ts = max(ph_list) if ph_list else last_ts
            if end_ts is not None and end_ts >= start_ts:
                delta_ms = int(round((end_ts - start_ts).total_seconds() * 1000))
                phase_event_durations[ph] += max(0, delta_ms)
    for ph, ts_list in phase_timestamps.items():
        if phase_event_durations.get(ph, 0) == 0 and len(ts_list) >= 2:
            span_ms = int(round((max(ts_list) - min(ts_list)).total_seconds() * 1000))
            phase_event_durations[ph] = max(0, span_ms)
        else:
            phase_event_durations.setdefault(ph, 0)

    # Finalize slow_tools list
    slow_tools: list[dict[str, Any]] = []
    for tool_name, stats in tool_stats.items():
        call_count = int(stats["call_count"])
        result_ids = stats["result_call_ids"]
        orphan_calls: list[str] = stats["orphan_call_events"]
        if call_count == 0:
            call_count = len(orphan_calls)
        elif orphan_calls:
            call_count += sum(1 for cid in orphan_calls if cid and cid not in result_ids)
        if call_count <= 0:
            continue

        durations = sorted(stats["durations"])
        if durations:
            avg_ms = round(sum(durations) / len(durations), 1)
            p95_ms = _nearest_rank_percentile(durations, 0.95)
            max_ms = int(durations[-1])
        else:
            avg_ms = 0.0
            p95_ms = 0
            max_ms = 0

        slow_tools.append(
            {
                "tool_name": tool_name,
                "call_count": call_count,
                "avg_ms": avg_ms,
                "p95_ms": p95_ms,
                "max_ms": max_ms,
                "timeout_count": int(stats["timeout_count"]),
                "error_count": int(stats["error_count"]),
            }
        )

    slow_tools.sort(
        key=lambda row: (-row["p95_ms"], -row["avg_ms"], -row["call_count"], row["tool_name"])
    )
    return (
        event_usage_by_agent,
        dict(phase_event_durations),
        dict(phase_event_tokens),
        memory_reused_slice_refs,
        slow_tools[:MAX_SLOW_TOOLS],
    )


def build_telemetry_heatmap_from_records(
    task: AgentTask,
    *,
    tree_nodes: Sequence[AgentTreeNode],
    slices: Sequence[AuditSlice],
    events: Sequence[AgentEvent],
    findings: Sequence[AgentFinding],
) -> dict[str, Any]:
    """Compute a sanitized observability telemetry heatmap dict from loaded ORM records."""
    (
        event_usage_by_agent,
        phase_event_durations,
        phase_event_tokens,
        memory_reused_slice_refs,
        slow_tools,
    ) = _collect_event_signals(events)

    non_orch_nodes = [
        n
        for n in tree_nodes
        if _normalize_role(n) != "orchestrator"
        and (n.agent_id or "").strip().lower() != "orchestrator"
    ]
    effective_nodes = list(non_orch_nodes)
    # Include orchestrator in role_breakdown only if it directly consumed tokens or has no child nodes.
    orch_nodes = [n for n in tree_nodes if n not in non_orch_nodes]
    for onode in orch_nodes:
        if _safe_nonneg_int(onode.tokens_used) > 0 or not non_orch_nodes:
            effective_nodes.append(onode)

    task_tokens_prompt = _safe_nonneg_int(task.tokens_prompt)
    task_tokens_completion = _safe_nonneg_int(task.tokens_completion)
    task_tokens_cached = _safe_nonneg_int(task.tokens_cached)
    task_tokens_used = _safe_nonneg_int(task.tokens_used)
    if task_tokens_used == 0 and (task_tokens_prompt + task_tokens_completion) > 0:
        task_tokens_used = task_tokens_prompt + task_tokens_completion
    if task_tokens_used == 0 and effective_nodes:
        task_tokens_used = sum(_safe_nonneg_int(n.tokens_used) for n in effective_nodes)

    prompt_ratio = (
        task_tokens_prompt / (task_tokens_prompt + task_tokens_completion)
        if (task_tokens_prompt + task_tokens_completion) > 0
        else 0.0
    )
    cached_ratio = (
        min(1.0, task_tokens_cached / task_tokens_prompt) if task_tokens_prompt > 0 else 0.0
    )

    role_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "duration_ms": 0,
            "tokens_total": 0,
            "tokens_prompt": 0,
            "tokens_completion": 0,
            "tokens_cached": 0,
            "node_count": 0,
        }
    )
    stage_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "duration_ms": 0,
            "tokens_total": 0,
            "tokens_prompt": 0,
            "tokens_completion": 0,
            "tokens_cached": 0,
            "node_count": 0,
        }
    )

    node_token_totals: dict[str, int] = {}
    for node in effective_nodes:
        role = _normalize_role(node)
        dur = _safe_nonneg_int(node.duration_ms)
        total, prompt, completion, cached, has_explicit = _extract_node_token_parts(
            node, event_usage_by_agent
        )
        if not has_explicit and total > 0 and (task_tokens_prompt + task_tokens_completion) > 0:
            prompt = int(round(total * prompt_ratio))
            completion = max(0, total - prompt)
            cached = min(prompt, int(round(prompt * cached_ratio)))

        node_token_totals[node.id] = total

        rb = role_buckets[role]
        rb["duration_ms"] += dur
        rb["tokens_total"] += total
        rb["tokens_prompt"] += prompt
        rb["tokens_completion"] += completion
        rb["tokens_cached"] += cached
        rb["node_count"] += 1

        stage = _resolve_node_stage(node, role)
        if stage:
            sb = stage_buckets[stage]
            sb["duration_ms"] += dur
            sb["tokens_total"] += total
            sb["tokens_prompt"] += prompt
            sb["tokens_completion"] += completion
            sb["tokens_cached"] += cached
            sb["node_count"] += 1

    # Merge event-only stage timings/tokens (e.g., baseline & reporting phases without worker nodes)
    for ph, dur_ms in phase_event_durations.items():
        clean_ph = sanitize_telemetry_text(ph, max_len=64)
        if not clean_ph:
            continue
        sb = stage_buckets[clean_ph]
        if sb["duration_ms"] == 0 and dur_ms > 0:
            sb["duration_ms"] = dur_ms
        ev_tok = phase_event_tokens.get(ph, 0)
        if sb["tokens_total"] == 0 and ev_tok > 0:
            sb["tokens_total"] = ev_tok
            if (task_tokens_prompt + task_tokens_completion) > 0:
                p = int(round(ev_tok * prompt_ratio))
                c = max(0, ev_tok - p)
                k = min(p, int(round(p * cached_ratio)))
                sb["tokens_prompt"] = p
                sb["tokens_completion"] = c
                sb["tokens_cached"] = k

    stage_breakdown: list[dict[str, Any]] = [
        {
            "stage": stage,
            "duration_ms": bucket["duration_ms"],
            "tokens_total": bucket["tokens_total"],
            "tokens_prompt": bucket["tokens_prompt"],
            "tokens_completion": bucket["tokens_completion"],
            "tokens_cached": bucket["tokens_cached"],
            "node_count": bucket["node_count"],
        }
        for stage, bucket in sorted(
            stage_buckets.items(),
            key=lambda kv: (_STAGE_RANK.get(kv[0], len(_STAGE_ORDER)), kv[0]),
        )
        if bucket["node_count"] > 0
        or bucket["duration_ms"] > 0
        or bucket["tokens_total"] > 0
        or stage in phase_event_durations
    ]

    role_breakdown = [
        {
            "role": role,
            "duration_ms": bucket["duration_ms"],
            "tokens_total": bucket["tokens_total"],
            "tokens_prompt": bucket["tokens_prompt"],
            "tokens_completion": bucket["tokens_completion"],
            "tokens_cached": bucket["tokens_cached"],
            "node_count": bucket["node_count"],
        }
        for role, bucket in sorted(
            role_buckets.items(),
            key=lambda kv: (-kv[1]["tokens_total"], -kv[1]["duration_ms"], kv[0]),
        )
    ]

    # Map findings and tree nodes to AuditSlice rows for slice_heatmap
    active_findings_by_slice: dict[str, int] = defaultdict(int)
    memory_slice_ids_from_findings: set[str] = set()
    active_findings_count = 0
    for finding in findings:
        is_rejected_fp = (finding.critic_verdict or "").strip().lower() == CriticVerdict.REJECTED_FP
        if not is_rejected_fp:
            active_findings_count += 1
            if finding.slice_id:
                active_findings_by_slice[finding.slice_id] += 1
        fmeta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        if finding.slice_id and (
            fmeta.get("memory_reused") is True
            or str(fmeta.get("author_agent_id") or "").strip().lower() == "project-security-memory"
        ):
            memory_slice_ids_from_findings.add(finding.slice_id)

    if not findings:
        active_findings_count = max(
            0, _safe_nonneg_int(task.findings_count) - _safe_nonneg_int(task.findings_rejected_fp)
        )

    slice_by_id = {s.id: s for s in slices}
    slice_by_key = {s.slice_key: s for s in slices if s.slice_key}
    slice_by_agent = {
        s.assigned_agent_id: s
        for s in slices
        if s.assigned_agent_id and s.assigned_agent_id != "project-security-memory"
    }

    slice_node_tokens: dict[str, int] = defaultdict(int)
    slice_node_durations: dict[str, int] = defaultdict(int)
    for node in non_orch_nodes:
        matched_slice: AuditSlice | None = None
        if node.slice_id:
            matched_slice = slice_by_id.get(node.slice_id) or slice_by_key.get(node.slice_id)
        if matched_slice is None and isinstance(node.checkpoint_state, dict):
            ckpt_slice_ref = node.checkpoint_state.get("slice_id")
            if isinstance(ckpt_slice_ref, str) and ckpt_slice_ref:
                matched_slice = slice_by_id.get(ckpt_slice_ref) or slice_by_key.get(ckpt_slice_ref)
        if matched_slice is None and node.agent_id:
            matched_slice = slice_by_agent.get(node.agent_id)
        if matched_slice is not None:
            slice_node_tokens[matched_slice.id] += node_token_totals.get(
                node.id, _safe_nonneg_int(node.tokens_used)
            )
            slice_node_durations[matched_slice.id] += _safe_nonneg_int(node.duration_ms)

    all_slice_rows: list[dict[str, Any]] = []
    for sl in slices:
        status_clean = sanitize_telemetry_text(sl.status or "pending", max_len=32).lower()
        assigned_clean = str(sl.assigned_agent_id or "").strip().lower()
        reused_memory = (
            status_clean == "skipped_memory"
            or assigned_clean == "project-security-memory"
            or sl.id in memory_reused_slice_refs
            or sl.slice_key in memory_reused_slice_refs
            or sl.id in memory_slice_ids_from_findings
        )
        sl_duration = _safe_nonneg_int(sl.duration_ms)
        if sl_duration == 0 and not reused_memory:
            sl_duration = slice_node_durations.get(sl.id, 0)
        sl_tokens = 0 if reused_memory else slice_node_tokens.get(sl.id, 0)
        sl_findings = _safe_nonneg_int(sl.findings_count)
        if sl_findings == 0:
            sl_findings = active_findings_by_slice.get(sl.id, 0)

        all_slice_rows.append(
            {
                "slice_id": str(sl.id),
                "slice_key": sanitize_telemetry_text(sl.slice_key or sl.id, max_len=160),
                "title": sanitize_telemetry_text(sl.title or sl.slice_key or sl.id, max_len=200),
                "status": status_clean or "pending",
                "priority": sanitize_telemetry_text(sl.priority or "P1", max_len=8).upper(),
                "duration_ms": sl_duration,
                "tokens_total": sl_tokens,
                "findings_count": sl_findings,
                "reused_memory": bool(reused_memory),
            }
        )

    all_slice_rows.sort(
        key=lambda row: (
            -row["tokens_total"],
            -row["duration_ms"],
            -row["findings_count"],
            row["slice_key"],
        )
    )
    slice_heatmap = all_slice_rows[:MAX_SLICE_HEATMAP_ITEMS]

    # Efficiency KPIs
    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    reused_slice_count = sum(1 for row in all_slice_rows if row["reused_memory"])
    slices_skipped_memory = max(
        _safe_nonneg_int(repo_stats.get("slices_skipped_memory")),
        reused_slice_count,
    )
    memory_cache_hits = _safe_nonneg_int(repo_stats.get("memory_cache_hits"))
    memory_reused_files = _safe_nonneg_int(repo_stats.get("memory_reused_files"))

    executed_slice_tokens = [
        row["tokens_total"]
        for row in all_slice_rows
        if not row["reused_memory"] and row["tokens_total"] > 0
    ]
    explicit_saved = _safe_nonneg_int(repo_stats.get("estimated_tokens_saved"))
    if explicit_saved > 0:
        estimated_tokens_saved = explicit_saved
    elif slices_skipped_memory > 0:
        avg_slice_tokens = (
            sum(executed_slice_tokens) / len(executed_slice_tokens)
            if executed_slice_tokens
            else float(DEFAULT_ESTIMATED_TOKENS_PER_SKIPPED_SLICE)
        )
        estimated_tokens_saved = int(round(slices_skipped_memory * avg_slice_tokens))
    elif memory_cache_hits > 0:
        estimated_tokens_saved = memory_cache_hits * DEFAULT_ESTIMATED_TOKENS_PER_MEMORY_HIT
    else:
        estimated_tokens_saved = 0

    if task_tokens_prompt > 0:
        cache_hit_ratio = round(min(1.0, task_tokens_cached / task_tokens_prompt), 4)
    elif task_tokens_used > 0 and task_tokens_cached > 0:
        cache_hit_ratio = round(min(1.0, task_tokens_cached / task_tokens_used), 4)
    else:
        cache_hit_ratio = 0.0

    tokens_per_active_finding = (
        round(task_tokens_used / active_findings_count, 1) if active_findings_count > 0 else None
    )

    total_stage_dur = sum(item["duration_ms"] for item in stage_breakdown)
    duration_ms = _resolve_task_duration_ms(task, tree_nodes, total_stage_dur)

    return {
        "task_id": str(task.id),
        "status": sanitize_telemetry_text(task.status or "unknown", max_len=32).lower(),
        "duration_ms": duration_ms,
        "tokens_used": task_tokens_used,
        "tokens_prompt": task_tokens_prompt,
        "tokens_completion": task_tokens_completion,
        "tokens_cached": task_tokens_cached,
        "stage_breakdown": stage_breakdown,
        "role_breakdown": role_breakdown,
        "slice_heatmap": slice_heatmap,
        "slow_tools": slow_tools,
        "efficiency": {
            "tokens_per_active_finding": tokens_per_active_finding,
            "cache_hit_ratio": cache_hit_ratio,
            "slices_skipped_memory": slices_skipped_memory,
            "estimated_tokens_saved": estimated_tokens_saved,
            "memory_cache_hits": memory_cache_hits,
            "memory_reused_files": memory_reused_files,
        },
    }


async def build_task_telemetry_heatmap(db: AsyncSession, task: AgentTask) -> dict[str, Any]:
    """Load related telemetry rows for an authorized ``AgentTask`` and compute its heatmap."""
    task_id = task.id
    tree_nodes = (
        await db.scalars(select(AgentTreeNode).where(AgentTreeNode.task_id == task_id))
    ).all()
    slices = (await db.scalars(select(AuditSlice).where(AuditSlice.task_id == task_id))).all()
    events = (
        await db.scalars(
            select(AgentEvent)
            .where(AgentEvent.task_id == task_id)
            .order_by(AgentEvent.sequence.asc(), AgentEvent.created_at.asc())
        )
    ).all()
    findings = (await db.scalars(select(AgentFinding).where(AgentFinding.task_id == task_id))).all()

    return build_telemetry_heatmap_from_records(
        task,
        tree_nodes=tree_nodes,
        slices=slices,
        events=events,
        findings=findings,
    )


__all__ = [
    "DEFAULT_ESTIMATED_TOKENS_PER_MEMORY_HIT",
    "DEFAULT_ESTIMATED_TOKENS_PER_SKIPPED_SLICE",
    "MAX_SLICE_HEATMAP_ITEMS",
    "MAX_SLOW_TOOLS",
    "build_task_telemetry_heatmap",
    "build_telemetry_heatmap_from_records",
    "sanitize_telemetry_text",
]
