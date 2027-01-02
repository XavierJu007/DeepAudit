"""Phase-scoped Hybrid Joern CPG auto-escalation for standard-mode audits."""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from contextlib import suppress
from pathlib import Path, PurePosixPath
from typing import Any

from docker.errors import DockerException, ImageNotFound  # type: ignore[import-untyped]

from ..sandbox import PersistentSandbox, SandboxProfile, SandboxProtocol, SandboxSpec
from ..sandbox.client import create_docker_client
from .backends.base import ProjectTaintSpec, TaintFlowPath, language_name
from .backends.joern import _FRONTENDS, JoernBackend
from .languages import LANGUAGE_BY_SUFFIX

logger = logging.getLogger(__name__)

DEEP_SANDBOX_IMAGE = SandboxProfile.DEEP.image
HYBRID_JOERN_LANGUAGES: frozenset[str] = frozenset(
    {"java", "python", "go", "javascript", "typescript", "c", "cpp"}
)

_AVAILABILITY_LOCK = threading.Lock()
_AVAILABILITY_CACHE: dict[tuple[str, str, int], tuple[bool, float]] = {}
_AVAILABILITY_POSITIVE_TTL_S = 60.0
_AVAILABILITY_NEGATIVE_TTL_S = 30.0

_SLICE_TYPE_WEIGHT: dict[str, int] = {
    "call_chain": 4,
    "sast_cluster": 3,
    "entrypoint_module": 2,
    "sink_family": 1,
    "variant_expansion": 1,
}
_INACTIVE_SLICE_STATUSES = frozenset({"completed", "skipped_scope", "skipped_budget"})
_MAX_TOTAL_FLOWS = 50
_MAX_FLOWS_PER_SLICE = 20
_MAX_STEPS_PER_FLOW = 12


def clear_deep_sandbox_availability_cache() -> None:
    """Clear the cached deep-sandbox image availability probe results."""
    with _AVAILABILITY_LOCK:
        _AVAILABILITY_CACHE.clear()


def is_deep_sandbox_available(client: Any = None) -> bool:
    """Fast cached check for local ``deepaudit/sandbox-deep:latest`` without raising."""
    image = SandboxProfile.DEEP.image
    if client is not None:
        try:
            client.images.get(image)
            return True
        except (ImageNotFound, DockerException, OSError, RuntimeError, Exception):
            return False

    cache_key = (os.environ.get("DOCKER_HOST", ""), image, id(create_docker_client))
    now = time.monotonic()
    with _AVAILABILITY_LOCK:
        cached = _AVAILABILITY_CACHE.get(cache_key)
        if cached is not None and now < cached[1]:
            return cached[0]

    available = False
    engine = None
    try:
        engine = create_docker_client(timeout=3)
        engine.images.get(image)
        available = True
    except (ImageNotFound, DockerException, OSError, RuntimeError, Exception):
        available = False
    finally:
        if engine is not None:
            with suppress(Exception):
                engine.close()

    ttl = _AVAILABILITY_POSITIVE_TTL_S if available else _AVAILABILITY_NEGATIVE_TTL_S
    with _AVAILABILITY_LOCK:
        _AVAILABILITY_CACHE[cache_key] = (available, time.monotonic() + ttl)
    return available


def _slice_attr(slice_obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(slice_obj, dict):
        return slice_obj.get(name, default)
    return getattr(slice_obj, name, default)


def _normalize_rel_path(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/"):
        return None
    parts = PurePosixPath(norm).parts
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _slice_supported_files_and_languages(slice_obj: Any) -> tuple[list[str], list[str], list[str]]:
    raw_files = _slice_attr(slice_obj, "target_files", ()) or ()
    norm_files: list[str] = []
    supported_files: list[str] = []
    langs: list[str] = []
    seen_files: set[str] = set()
    seen_langs: set[str] = set()
    for raw in raw_files:
        norm = _normalize_rel_path(raw)
        if not norm or norm in seen_files:
            continue
        seen_files.add(norm)
        norm_files.append(norm)
        lang = LANGUAGE_BY_SUFFIX.get(PurePosixPath(norm).suffix.lower())
        if lang in HYBRID_JOERN_LANGUAGES:
            supported_files.append(norm)
            if lang not in seen_langs:
                seen_langs.add(lang)
                langs.append(lang)
    return norm_files, supported_files, langs


def select_hybrid_joern_slices(slices: Iterable[Any], *, max_slices: int = 3) -> list[Any]:
    """Rank Top-N P0 complex multi-hop candidate slices across Joern-supported languages."""
    if max_slices <= 0:
        return []

    scored: list[tuple[tuple[Any, ...], Any]] = []
    for idx, slice_obj in enumerate(slices):
        status = str(_slice_attr(slice_obj, "status", "pending") or "pending").strip().lower()
        if status in _INACTIVE_SLICE_STATUSES:
            continue
        priority = str(_slice_attr(slice_obj, "priority", "") or "").strip().upper()
        if priority != "P0":
            continue
        norm_files, supported_files, langs = _slice_supported_files_and_languages(slice_obj)
        if not supported_files or not langs:
            continue

        slice_type = str(_slice_attr(slice_obj, "slice_type", "") or "").strip().lower()
        slice_id = str(_slice_attr(slice_obj, "slice_id", f"slice-{idx}") or f"slice-{idx}")
        signal_ids = _slice_attr(slice_obj, "signal_ids", ()) or ()
        entry_points = _slice_attr(slice_obj, "entry_points", ()) or ()

        rank_key = (
            0 if slice_type == "call_chain" else 1,
            0 if len(supported_files) >= 2 else 1,
            -_SLICE_TYPE_WEIGHT.get(slice_type, 0),
            -len(signal_ids),
            -len(supported_files),
            -len(entry_points),
            -len(norm_files),
            slice_id,
        )
        scored.append((rank_key, slice_obj))

    scored.sort(key=lambda pair: pair[0])
    return [item for _, item in scored[:max_slices]]


def _serialize_taint_flow(flow: TaintFlowPath) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    for step in (flow.steps or ())[:_MAX_STEPS_PER_FLOW]:
        file_path = _normalize_rel_path(step.get("file_path")) or str(step.get("file_path") or "")
        steps.append(
            {
                "file_path": file_path,
                "line": int(step.get("line") or 0),
                "symbol": str(step.get("symbol") or ""),
                "code": str(step.get("code") or "")[:240],
            }
        )
    source_file = _normalize_rel_path(flow.source_file) or flow.source_file
    sink_file = _normalize_rel_path(flow.sink_file) or flow.sink_file
    files = list(
        dict.fromkeys(
            fp
            for fp in (source_file, *(s["file_path"] for s in steps), sink_file)
            if isinstance(fp, str) and fp
        )
    )
    return {
        "engine": "joern_cpg",
        "backend": flow.backend,
        "rule_id": flow.rule_id,
        "cwe_id": flow.cwe_id,
        "severity": flow.severity,
        "source_file": source_file,
        "source_line": int(flow.source_line),
        "source_symbol": flow.source_symbol,
        "sink_file": sink_file,
        "sink_line": int(flow.sink_line),
        "sink_symbol": flow.sink_symbol,
        "files": files,
        "hop_count": len(flow.steps or ()),
        "steps": steps,
        "message": str(flow.message or "")[:240],
    }


def _make_result(
    *,
    enabled: bool,
    triggered: bool,
    image: str | None,
    slices_analyzed: int,
    started: float,
    fallback_reason: str | None = None,
    flows_by_slice: dict[str, list[dict[str, Any]]] | None = None,
    cpg_taint_flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    flows = list(cpg_taint_flows or ())
    by_slice = dict(flows_by_slice or {})
    return {
        "enabled": enabled,
        "triggered": triggered,
        "image": image,
        "slices_analyzed": slices_analyzed,
        "flows_found": len(flows),
        "duration_ms": max(0, round((time.monotonic() - started) * 1000)),
        "fallback_reason": fallback_reason,
        "flows_by_slice": by_slice,
        "cpg_taint_flows": flows,
    }


async def run_hybrid_joern_enrichment(
    project_root: Path | str,
    slices: Sequence[Any],
    *,
    task_id: str,
    max_slices: int = 3,
    exclude_patterns: Sequence[str] = (),
    timeout_seconds: float = 90.0,
    sandbox_factory: Callable[[SandboxSpec], SandboxProtocol] | None = None,
    client: Any = None,
    taint_spec: ProjectTaintSpec | None = None,
) -> dict[str, Any]:
    """Run phase-scoped offline Joern CPG taint enrichment for Top-N P0 slices.

    Always tears down its ``--network none`` deep sandbox in ``finally`` and gracefully
    falls back without raising when Docker, the deep image, or Joern analysis fails/times out.
    """
    started = time.monotonic()
    if max_slices <= 0:
        return _make_result(
            enabled=False,
            triggered=False,
            image=None,
            slices_analyzed=0,
            started=started,
            fallback_reason="disabled_by_config",
        )
    if timeout_seconds <= 0:
        return _make_result(
            enabled=True,
            triggered=False,
            image=None,
            slices_analyzed=0,
            started=started,
            fallback_reason="timeout",
        )

    selected = select_hybrid_joern_slices(slices, max_slices=max_slices)
    if not selected:
        return _make_result(
            enabled=True,
            triggered=False,
            image=None,
            slices_analyzed=0,
            started=started,
            fallback_reason="no_eligible_p0_slices",
        )

    image = SandboxProfile.DEEP.image
    if sandbox_factory is None:
        available = await asyncio.to_thread(is_deep_sandbox_available, client)
        if not available:
            return _make_result(
                enabled=True,
                triggered=False,
                image=None,
                slices_analyzed=0,
                started=started,
                fallback_reason="deep_sandbox_image_unavailable",
            )

    try:
        root = Path(project_root).resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)
    except OSError as exc:
        return _make_result(
            enabled=True,
            triggered=False,
            image=None,
            slices_analyzed=0,
            started=started,
            fallback_reason=f"invalid_project_root: {exc}",
        )

    frontend_groups: list[tuple[str, list[str]]] = []
    group_langs_by_frontend: dict[str, list[str]] = {}
    for sl in selected:
        _, _, langs = _slice_supported_files_and_languages(sl)
        for lang in langs:
            frontend = _FRONTENDS.get(language_name(lang))
            if not frontend:
                continue
            if frontend not in group_langs_by_frontend:
                group_langs_by_frontend[frontend] = []
                frontend_groups.append((frontend, group_langs_by_frontend[frontend]))
            if lang not in group_langs_by_frontend[frontend]:
                group_langs_by_frontend[frontend].append(lang)

    if not frontend_groups:
        return _make_result(
            enabled=True,
            triggered=False,
            image=None,
            slices_analyzed=0,
            started=started,
            fallback_reason="no_supported_languages",
        )

    spec = SandboxSpec(
        task_id=f"{task_id}-hj-{uuid.uuid4().hex[:8]}",
        profile=SandboxProfile.DEEP,
        image=image,
        network_mode="none",
        exclude_patterns=list(exclude_patterns),
        labels={
            "deepaudit.phase": "hybrid_joern",
            "deepaudit.parent_task_id": str(task_id),
        },
    )

    sandbox: SandboxProtocol | None = None
    completed_frontends = 0
    timed_out = False
    errors: list[str] = []
    raw_flows: list[TaintFlowPath] = []
    try:
        async with asyncio.timeout(float(timeout_seconds)):
            sandbox = (
                sandbox_factory(spec)
                if sandbox_factory is not None
                else PersistentSandbox(spec, client=client)
            )
            await sandbox.start(root)
            backend = JoernBackend()
            deadline = time.monotonic() + float(timeout_seconds)
            total_groups = len(frontend_groups)
            for idx, (_frontend, group_langs) in enumerate(frontend_groups):
                remaining = deadline - time.monotonic()
                if remaining <= 2.0:
                    timed_out = True
                    break
                if idx > 0:
                    await sandbox.exec(
                        ["rm", "-f", "/work/.joern/cpg.bin", "/work/.joern/building"],
                        workdir="/work",
                        timeout=min(10.0, remaining),
                    )
                    remaining = deadline - time.monotonic()
                    if remaining <= 2.0:
                        timed_out = True
                        break

                group_budget = remaining / max(1, total_groups - idx)
                group_deadline = time.monotonic() + group_budget
                build_timeout = max(1.0, min(remaining - 0.5, group_budget * 0.55))
                build_res = await backend.build(sandbox, group_langs, timeout=build_timeout)
                if not build_res.available:
                    errors.append("joern_unavailable_in_sandbox")
                    break
                if not build_res.built or build_res.errors:
                    if any("timed out" in err.lower() for err in build_res.errors):
                        timed_out = True
                    else:
                        errors.extend(build_res.errors or ["joern_build_failed"])
                    continue

                remaining = deadline - time.monotonic()
                if remaining <= 1.0:
                    timed_out = True
                    break
                query_timeout = max(
                    1.0,
                    min(remaining, max(group_deadline - time.monotonic(), remaining * 0.5)),
                )
                taint_res = await backend.run_taint_analysis(
                    sandbox,
                    spec=taint_spec,
                    timeout=query_timeout,
                )
                if taint_res.errors:
                    if any("timed out" in err.lower() for err in taint_res.errors):
                        timed_out = True
                    else:
                        errors.extend(taint_res.errors)
                    continue
                completed_frontends += 1
                raw_flows.extend(taint_res.flows)
    except TimeoutError:
        timed_out = True
    except (DockerException, OSError, RuntimeError) as exc:
        errors.append(str(exc) or type(exc).__name__)
    except Exception as exc:
        errors.append(str(exc) or type(exc).__name__)
    finally:
        if sandbox is not None:
            try:
                await sandbox.close()
            except Exception as exc:
                logger.warning("Failed to tear down hybrid Joern sandbox: %s", exc)

    if completed_frontends == 0:
        if timed_out:
            reason = "timeout"
        elif "joern_unavailable_in_sandbox" in errors:
            reason = "joern_unavailable_in_sandbox"
        elif errors:
            reason = errors[0][:200]
        else:
            reason = "joern_no_completed_analysis"
        return _make_result(
            enabled=True,
            triggered=False,
            image=image,
            slices_analyzed=0,
            started=started,
            fallback_reason=reason,
        )

    deduped_flows: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, ...]] = set()
    for flow in raw_flows:
        item = _serialize_taint_flow(flow)
        key = (
            item["rule_id"],
            item["cwe_id"],
            item["source_file"],
            item["source_line"],
            item["sink_file"],
            item["sink_line"],
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped_flows.append(item)
        if len(deduped_flows) >= _MAX_TOTAL_FLOWS:
            break

    flows_by_slice: dict[str, list[dict[str, Any]]] = {}
    for sl in selected:
        slice_id = str(_slice_attr(sl, "slice_id", "") or "")
        if not slice_id:
            continue
        target_files = {
            norm
            for raw_path in (_slice_attr(sl, "target_files", ()) or ())
            if (norm := _normalize_rel_path(raw_path))
        }
        if not target_files:
            continue
        matched = [
            flow
            for flow in deduped_flows
            if target_files.intersection(
                {flow["source_file"], flow["sink_file"], *flow.get("files", ())}
            )
        ]
        if matched:
            flows_by_slice[slice_id] = matched[:_MAX_FLOWS_PER_SLICE]

    return _make_result(
        enabled=True,
        triggered=True,
        image=image,
        slices_analyzed=len(selected),
        started=started,
        fallback_reason="partial_timeout" if timed_out else None,
        flows_by_slice=flows_by_slice,
        cpg_taint_flows=deduped_flows,
    )


__all__ = [
    "DEEP_SANDBOX_IMAGE",
    "HYBRID_JOERN_LANGUAGES",
    "clear_deep_sandbox_availability_cache",
    "is_deep_sandbox_available",
    "run_hybrid_joern_enrichment",
    "select_hybrid_joern_slices",
]
