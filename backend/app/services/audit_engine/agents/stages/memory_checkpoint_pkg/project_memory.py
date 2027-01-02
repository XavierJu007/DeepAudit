"""Cross-run project security memory hydration, persistence, and triage annotations."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from ....blackboard import DefensePrimitive, FunctionSummary
from ....call_chain_engine import CompositionalSummaryRecord
from ....project_security_memory import ProjectSecurityMemory
from .. import _append_reasoning_notes
from . import _resolve_mc_attr
from .contracts import _MemoryCheckpointHostMixin
from .helpers import _compute_file_hashes

logger = logging.getLogger(__name__)


class ProjectMemoryMixin(_MemoryCheckpointHostMixin):
    """Project-level security memory hydration, persistence, and triage false-positive matching."""

    async def _hydrate_project_security_memory(self) -> None:
        if not getattr(self.config, "enable_project_security_memory", True):
            return
        project_id = getattr(self.config, "project_id", None)
        if not project_id:
            return
        self.repo_stats["memory_cache_hits"] = 0
        self.repo_stats["memory_reused_files"] = 0
        self.repo_stats["slices_skipped_memory"] = 0
        mem_cls = _resolve_mc_attr("ProjectSecurityMemory", ProjectSecurityMemory)
        hash_fn = _resolve_mc_attr("_compute_file_hashes", _compute_file_hashes)
        comp_cls = _resolve_mc_attr("CompositionalSummaryRecord", CompositionalSummaryRecord)
        fn_sum_cls = _resolve_mc_attr("FunctionSummary", FunctionSummary)
        def_cls = _resolve_mc_attr("DefensePrimitive", DefensePrimitive)
        active_logger = _resolve_mc_attr("logger", logger)
        try:
            self._triage_memory_digest = await asyncio.to_thread(
                mem_cls().format_triage_memory_digest,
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
            file_hashes = await asyncio.to_thread(hash_fn, self.root, scope_files)
            self._scope_file_hashes = file_hashes
            if not file_hashes:
                return
            cached = await asyncio.to_thread(
                mem_cls().lookup_reusable_summaries,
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
            rec = comp_cls(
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
                bb_summary = fn_sum_cls(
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
                        await self.board.add_defense_primitive(def_cls.model_validate(raw_def))
                    except Exception as exc:
                        active_logger.debug(
                            "Skipping invalid cached defense primitive for %s: %s",
                            symbol_key,
                            exc,
                        )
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
            raw_fp = (
                getattr(comp, "file_path", None)
                if comp is not None
                else (bb.get("file_path") if isinstance(bb, dict) else None)
            )
            norm_fp = str(raw_fp or "").replace("\\", "/").lstrip("./")
            if norm_fp and norm_fp not in incomplete_files:
                candidate_files.add(norm_fp)
        if not candidate_files:
            return

        hash_fn = _resolve_mc_attr("_compute_file_hashes", _compute_file_hashes)
        mem_cls = _resolve_mc_attr("ProjectSecurityMemory", ProjectSecurityMemory)
        file_hashes = dict(getattr(self, "_scope_file_hashes", None) or {})
        missing_files = [fp for fp in sorted(candidate_files) if fp not in file_hashes]
        if missing_files:
            try:
                file_hashes.update(
                    await asyncio.to_thread(
                        hash_fn,
                        self.root,
                        missing_files,
                    )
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
                mem_cls().record_verified_summaries,
                project_id,
                entries,
                core_version="v11",
            )
            self.repo_stats["memory_persisted_entries"] = written
        except Exception as exc:
            await self._warn(f"Project security memory persistence unavailable: {exc}")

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

        mem_cls = _resolve_mc_attr("ProjectSecurityMemory", ProjectSecurityMemory)
        append_notes_fn = _resolve_mc_attr("_append_reasoning_notes", _append_reasoning_notes)

        def _match_all() -> dict[str, dict[str, Any]]:
            mem = mem_cls()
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
            copied["critic_reasoning"] = append_notes_fn(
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


__all__ = ["ProjectMemoryMixin"]
