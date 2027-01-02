"""AST-canonical slice semantic cache integration for the hunter stage."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from ....blackboard import AuditSlice, CandidateFinding
from .. import _add_reused_finding
from . import _hs_attr
from .contracts import (
    _MAX_SEMANTIC_CACHE_FILE_BYTES,
    _HunterHostMixin,
    _resolve_slice_semantic_cache_path,
)


class SliceSemanticCacheMixin(_HunterHostMixin):
    """Cross-run AST-normalized slice semantic cache lookup, reuse, and storage."""

    async def _init_slice_semantic_cache(self) -> tuple[Any | None, bool, bool]:
        """Lazily open SliceSemanticCache when enabled; returns (cache, enabled, owned)."""
        injected = getattr(self, "_slice_semantic_cache", None)
        resolve_path = _hs_attr(
            "_resolve_slice_semantic_cache_path", _resolve_slice_semantic_cache_path
        )
        cache_path, enabled = resolve_path()
        if not enabled:
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        if injected is not None:
            self._record_slice_semantic_cache_stats(injected, enabled=True)
            return injected, True, False
        try:
            from ....slice_semantic_cache import SliceSemanticCache
        except ImportError:
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        try:
            cache = await asyncio.to_thread(SliceSemanticCache, db_path=cache_path)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache unavailable; continuing without cache. {exc}")
            self._record_slice_semantic_cache_stats(None, enabled=False)
            return None, False, False
        self._record_slice_semantic_cache_stats(cache, enabled=True)
        return cache, True, True

    def _record_slice_semantic_cache_stats(
        self,
        cache: Any | None,
        *,
        enabled: bool,
    ) -> dict[str, Any]:
        if cache is None or not enabled:
            stats: dict[str, Any] = {
                "hits": 0,
                "misses": 0,
                "hit_ratio": 0.0,
                "enabled": False,
            }
        else:
            raw = cache.stats()
            stats = {
                "hits": int(raw.get("hits", 0)),
                "misses": int(raw.get("misses", 0)),
                "hit_ratio": float(raw.get("hit_ratio", 0.0)),
                "enabled": True,
            }
        self.repo_stats["slice_semantic_cache"] = stats
        return stats

    def _build_slice_semantic_key(
        self,
        slice_: AuditSlice,
        snapshot: Mapping[str, Any],
        *,
        model_id: str,
        prompt_digest: str,
    ) -> str | None:
        root_dir = getattr(self, "root", None)
        if root_dir is None or not slice_.target_files:
            return None
        try:
            from ....slice_semantic_cache import compute_slice_semantic_key
        except ImportError:
            return None
        max_bytes = int(
            _hs_attr("_MAX_SEMANTIC_CACHE_FILE_BYTES", _MAX_SEMANTIC_CACHE_FILE_BYTES)
        )
        resolved_root = Path(root_dir).resolve()
        file_texts: dict[str, str] = {}
        for raw_rel in slice_.target_files:
            norm = str(raw_rel or "").replace("\\", "/").lstrip("./")
            if not norm or norm.startswith("/") or ".." in PurePosixPath(norm).parts:
                continue
            cand = resolved_root / norm
            try:
                if cand.is_symlink():
                    continue
                resolved = cand.resolve(strict=True)
                if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                    continue
                if resolved.stat().st_size > max_bytes:
                    continue
                file_texts[norm] = resolved.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        if not file_texts:
            return None
        signals_map = snapshot.get("signals") if isinstance(snapshot, Mapping) else None
        rule_tokens: list[str] = []
        if isinstance(signals_map, Mapping):
            for sid in slice_.signal_ids or ():
                sig = signals_map.get(sid)
                if isinstance(sig, Mapping):
                    rule_tokens.append(
                        f"{sig.get('rule_id') or ''}:{sig.get('cwe_id') or ''}:{sig.get('severity') or ''}"
                    )
        ruleset_digest = (
            hashlib.sha256("\n".join(sorted(rule_tokens)).encode("utf-8")).hexdigest()[:16]
            if rule_tokens
            else ""
        )
        summaries = getattr(self, "compositional_summaries", None)
        callee_parts: list[str] = []
        if isinstance(summaries, Mapping):
            target_set = set(file_texts)
            for rec in summaries.values():
                rec_file = str(getattr(rec, "file_path", "") or "").replace("\\", "/").lstrip("./")
                if rec_file in target_set:
                    callee_parts.append(
                        f"{getattr(rec, 'symbol_key', '')}:{getattr(rec, 'callee_summary_sha256', '')}"
                    )
        callee_signatures = "\n".join(sorted(callee_parts))
        project_scope = str(getattr(self.config, "project_id", None) or resolved_root)
        return compute_slice_semantic_key(
            slice_.target_files,
            file_texts,
            callee_signatures=callee_signatures,
            ruleset_digest=ruleset_digest,
            model_id=model_id,
            prompt_digest=prompt_digest,
            project_scope=project_scope,
        )

    async def _try_reuse_slice_from_semantic_cache(
        self,
        cache: Any,
        cache_key: str,
        slice_: AuditSlice,
    ) -> bool:
        try:
            cached = await asyncio.to_thread(cache.get, cache_key)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache read skipped for {slice_.slice_id}: {exc}")
            self._record_slice_semantic_cache_stats(cache, enabled=True)
            return False
        self._record_slice_semantic_cache_stats(cache, enabled=True)
        if cached is None:
            return False
        validated: list[CandidateFinding] = []
        for raw_item in cached:
            if not isinstance(raw_item, Mapping):
                return False
            cand_dict: dict[str, Any] = dict(raw_item)
            cand_dict["slice_id"] = slice_.slice_id
            cand_dict.setdefault("author_agent_id", "slice-semantic-cache")
            raw_art = cand_dict.get("verification_artifact")
            art: dict[str, Any] = dict(raw_art) if isinstance(raw_art, Mapping) else {}
            art["slice_semantic_cache_hit"] = True
            cand_dict["verification_artifact"] = art
            try:
                validated.append(CandidateFinding.model_validate(cand_dict))
            except Exception:
                return False
        add_reused = _hs_attr("_add_reused_finding", _add_reused_finding)
        restored = 0
        for cand in validated:
            if await add_reused(self.board, cand, slice_.slice_id) is not None:
                restored += 1
        slice_.status = "completed"
        slice_.assigned_agent_id = "slice-semantic-cache"
        slice_.findings_count = restored
        slice_.duration_ms = 0
        await self.board.add_slice(slice_)
        await self._event(
            "slice_update",
            slice_.title,
            **slice_.model_dump(),
            semantic_cache_hit=True,
        )
        if self.coverage_ledger is not None:
            for rel_path in slice_.target_files:
                self.coverage_ledger.mark_analyzed(rel_path)
        return True

    async def _store_slice_to_semantic_cache(
        self,
        cache: Any,
        cache_key: str,
        slice_: AuditSlice,
    ) -> None:
        if slice_.status != "completed" or self.cancel.is_set() or self.budget_limited:
            return
        try:
            live = await self.board.to_snapshot()
            slice_findings = [
                dict(f)
                for f in (live.get("findings") or {}).values()
                if isinstance(f, Mapping) and f.get("slice_id") == slice_.slice_id
            ]
            await asyncio.to_thread(
                cache.put,
                cache_key,
                slice_findings,
                metadata={"slice_type": slice_.slice_type},
            )
            self._record_slice_semantic_cache_stats(cache, enabled=True)
        except Exception as exc:
            await self._warn(f"SliceSemanticCache write skipped for {slice_.slice_id}: {exc}")


__all__ = ["SliceSemanticCacheMixin"]
