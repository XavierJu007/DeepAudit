"""Slice-level security memory fingerprinting, reuse, and verified-slice recording."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any

from ....blackboard import AuditSlice, CandidateFinding
from ....project_security_memory import ProjectSecurityMemory
from .. import _add_reused_finding
from . import _resolve_mc_attr
from .contracts import _MemoryCheckpointHostMixin
from .helpers import _compute_file_hashes, _strip_review_fields_for_slice_memory


class SliceMemoryMixin(_MemoryCheckpointHostMixin):
    """Slice memory context setup, fingerprinting, finding reuse, and verified persistence."""

    async def _ensure_slice_memory_context(self) -> tuple[Any | None, str | None]:
        if not getattr(self.config, "enable_project_security_memory", True):
            return None, None
        if not getattr(self.config, "project_id", None):
            return None, None
        try:
            from .... import slice_memory
        except Exception as exc:
            await self._warn(f"Slice memory unavailable: {exc}")
            return None, None
        hash_fn = _resolve_mc_attr("_compute_file_hashes", _compute_file_hashes)
        if not self._scope_file_hashes and getattr(self, "index", None) is not None:
            scope_files: Iterable[str] = (
                self.in_scope_files if self.in_scope_files is not None else self.index.file_paths()
            )
            try:
                self._scope_file_hashes = await asyncio.to_thread(hash_fn, self.root, scope_files)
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
        hash_fn = _resolve_mc_attr("_compute_file_hashes", _compute_file_hashes)
        missing = [rel for rel in norm_targets if rel not in self._scope_file_hashes]
        if missing:
            try:
                self._scope_file_hashes.update(await asyncio.to_thread(hash_fn, self.root, missing))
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
        mem_cls = _resolve_mc_attr("ProjectSecurityMemory", ProjectSecurityMemory)
        strip_fn = _resolve_mc_attr(
            "_strip_review_fields_for_slice_memory", _strip_review_fields_for_slice_memory
        )
        cand_cls = _resolve_mc_attr("CandidateFinding", CandidateFinding)
        add_reused_fn = _resolve_mc_attr("_add_reused_finding", _add_reused_finding)
        try:
            cached = await asyncio.to_thread(
                mem_cls().lookup_reusable_slice,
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
            cleaned = strip_fn(raw)
            cleaned["slice_id"] = slice_.slice_id
            cleaned.setdefault("author_agent_id", "project-security-memory")
            try:
                restored.append(cand_cls.model_validate(cleaned))
            except Exception as exc:
                await self._warn(
                    f"Slice memory finding for {slice_.slice_id} could not be validated ({exc}); re-auditing."
                )
                return False
        restored_count = 0
        for cand in restored:
            if await add_reused_fn(self.board, cand, slice_.slice_id) is not None:
                restored_count += 1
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
        mem_cls = _resolve_mc_attr("ProjectSecurityMemory", ProjectSecurityMemory)
        strip_fn = _resolve_mc_attr(
            "_strip_review_fields_for_slice_memory", _strip_review_fields_for_slice_memory
        )
        try:
            snapshot = await self.board.to_snapshot()
            slice_findings = [
                strip_fn(raw)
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
                mem_cls().record_verified_slice,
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


__all__ = ["SliceMemoryMixin"]
