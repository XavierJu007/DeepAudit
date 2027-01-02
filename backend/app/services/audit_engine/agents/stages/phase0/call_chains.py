"""Phase 0 multi-hop call chain tracing and compositional LLM symbol summarization."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from ....call_chain_engine import _merge_llm_summary
from ....runtime import ModelRole
from ....semantic_cache import SemanticCache
from . import _resolve_phase0_attr
from .contracts import _Phase0HostMixin


class Phase0CallChainsMixin(_Phase0HostMixin):
    """Call-chain supergraph tracing and compositional function summary caching."""

    async def _refresh_call_chains_and_summaries(
        self, *, allow_llm_summaries: bool = True
    ) -> None:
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
        sinks: list[dict[str, Any]] = list((self.recon_model or {}).get("offline_hits") or ())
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
        cache_cls = _resolve_phase0_attr("SemanticCache", SemanticCache)
        merge_summary_fn = _resolve_phase0_attr("_merge_llm_summary", _merge_llm_summary)
        cache = cache_cls()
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

            async def _run_summary(idx: int, rec: Any) -> None:
                if self.budget_limited or self.cancel.is_set():
                    return
                async with sem:
                    if self.budget_limited or self.cancel.is_set():
                        return
                    llm_out = await self._summarize_ambiguous_symbol(idx, rec)
                    if llm_out is not None:
                        merged = merge_summary_fn(rec, llm_out)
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

    async def _summarize_ambiguous_symbol(self, idx: int, rec: Any) -> dict[str, Any] | None:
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
        model_role_enum = _resolve_phase0_attr("ModelRole", ModelRole)
        try:
            content = ""
            async for chunk in self.gateway.stream(
                model_role_enum.ARCHITECT,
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


__all__ = ["Phase0CallChainsMixin"]
