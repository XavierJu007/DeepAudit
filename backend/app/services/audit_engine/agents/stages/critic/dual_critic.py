"""Adaptive Dual-Critic routing, parallel primary/skeptic execution, and consensus."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from typing import Any, Literal

from ....audit_domain import normalize_audit_domain
from ....blackboard import AuditBlackboard, CandidateFinding
from ....blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ....pipeline import AgentTreeNodeRecord, _compact_agent_checkpoint
from ....review_batcher import should_use_adaptive_dual_critic
from ....runtime import AgentConfig, AgentRunner, ContextManager, ModelRole
from ....tools import AuditToolContext
from ...assignments import assignment_tools
from ...budget import AuditGateway
from ...prompts import CRITIC_SKEPTIC_ADDENDUM
from .. import (
    _FAILED_ATTEMPTS,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    _SEVERITY_STEP_DOWN,
)
from . import _resolve_critic_attr
from .contracts import (
    _MAX_DUAL_CRITIC_ARBITRATIONS,
    _CriticHostMixin,
    _lower_severity,
    _merge_counter_evidence,
)


class DualCriticMixin(_CriticHostMixin):
    """Adaptive Dual-Critic eligibility check and parallel primary/skeptic reconciliation."""

    def _should_use_dual_critic(self, finding: dict) -> bool:
        norm_domain = _resolve_critic_attr("normalize_audit_domain", normalize_audit_domain)
        adaptive_dual = _resolve_critic_attr(
            "should_use_adaptive_dual_critic", should_use_adaptive_dual_critic
        )
        cur_domain = norm_domain(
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
        return adaptive_dual(
            enriched,
            dual_critic_high_severity=bool(
                getattr(self.config, "dual_critic_high_severity", False)
            ),
            audit_domain=default_dom,
        )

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

        skeptic_addendum = _resolve_critic_attr(
            "CRITIC_SKEPTIC_ADDENDUM", CRITIC_SKEPTIC_ADDENDUM
        )
        model_role = _resolve_critic_attr("ModelRole", ModelRole)
        gateway_cls = _resolve_critic_attr("AuditGateway", AuditGateway)
        board_cls = _resolve_critic_attr("AuditBlackboard", AuditBlackboard)
        node_cls = _resolve_critic_attr("AgentTreeNodeRecord", AgentTreeNodeRecord)
        ctx_cls = _resolve_critic_attr("AuditToolContext", AuditToolContext)
        ctx_mgr_cls = _resolve_critic_attr("ContextManager", ContextManager)
        assign_tools_fn = _resolve_critic_attr("assignment_tools", assignment_tools)
        runner_cls = _resolve_critic_attr("AgentRunner", AgentRunner)
        agent_cfg_cls = _resolve_critic_attr("AgentConfig", AgentConfig)
        compact_ckpt = _resolve_critic_attr(
            "_compact_agent_checkpoint", _compact_agent_checkpoint
        )
        failed_attempts = _resolve_critic_attr("_FAILED_ATTEMPTS", _FAILED_ATTEMPTS)
        sev_rank = _resolve_critic_attr("_SEVERITY_RANK", _SEVERITY_RANK)
        sev_step_down = _resolve_critic_attr("_SEVERITY_STEP_DOWN", _SEVERITY_STEP_DOWN)
        reach_rank = _resolve_critic_attr("_REACHABILITY_RANK", _REACHABILITY_RANK)
        lower_sev = _resolve_critic_attr("_lower_severity", _lower_severity)
        merge_ev = _resolve_critic_attr("_merge_counter_evidence", _merge_counter_evidence)
        max_dual_arbs = int(
            _resolve_critic_attr("_MAX_DUAL_CRITIC_ARBITRATIONS", _MAX_DUAL_CRITIC_ARBITRATIONS)
        )
        max_inline_chars = int(_resolve_critic_attr("MAX_INLINE_CHARS", MAX_INLINE_CHARS))
        max_inline_lines = int(_resolve_critic_attr("MAX_INLINE_LINES", MAX_INLINE_LINES))

        fid = finding["finding_id"]
        orig_sev = str(finding.get("severity") or "high").strip().lower()
        primary_prompt = self._localize_prompt(base_prompt)
        secondary_prompt = self._localize_prompt(
            f"{base_prompt.rstrip()}\n\n{skeptic_addendum}"
        )
        primary_gateway = self._gateway_for_adaptive_role(
            model_role.CRITIC,
            severity=orig_sev,
        )
        secondary_llm = getattr(self.config, "secondary_critic_llm", None) or getattr(
            self, "_secondary_critic_llm", None
        )
        secondary_gateway = (
            gateway_cls(secondary_llm, self.budget, cancel_event=self.cancel)
            if secondary_llm is not None
            else primary_gateway
        )

        primary_board = await board_cls.from_snapshot(live_board, self.task_dir)
        primary_board.artifacts = self.board.artifacts
        secondary_board = await board_cls.from_snapshot(live_board, self.task_dir)
        secondary_board.artifacts = self.board.artifacts

        def _alloc_node(prefix: str, display_name: str) -> AgentTreeNodeRecord:
            serial = len(self.nodes)
            while f"{prefix}-{serial}" in self.nodes:
                serial += 1
            aid = f"{prefix}-{serial}"
            node = node_cls(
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
            ctx = ctx_cls(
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
            context = ctx_mgr_cls(
                system_prompt,
                json.dumps(task, ensure_ascii=False),
                max_context_tokens=48_000,
                recent_turns=4,
                max_inline_chars=max_inline_chars,
                max_inline_lines=max_inline_lines,
            )
            tools = assign_tools_fn(ctx, None, [fid], False, context)
            runner = runner_cls(
                agent_cfg_cls(
                    agent_id=node.agent_id,
                    task_id=self.config.task_id,
                    role=model_role.CRITIC,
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
            node.checkpoint_state = compact_ckpt(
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
            retry_board = await board_cls.from_snapshot(live_board, self.task_dir)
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
            updated: dict[str, Any] = (await self.board.add_finding(stored)).model_dump()
            updated = await self._apply_sanitizer_proof(updated)
            # Concurrent Dual-Critic siblings share no temporal order in self.nodes, so mark
            # covered failed sibling(s) superseded here once the surviving/retry verdict lands.
            covered_nodes = (
                (primary_node, secondary_node)
                if retry_succeeded
                else (secondary_node if s_verdict is None else primary_node,)
            )
            for failed_node in covered_nodes:
                if failed_node.status in failed_attempts:
                    failed_node.status = "superseded"
                    failed_node.checkpoint_state = compact_ckpt(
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
        sev_diff = abs(sev_rank.get(p_sev, 2) - sev_rank.get(s_sev, 2))
        disagreement_reason = ""
        if p_verdict == "rejected_fp" and s_verdict == "rejected_fp":
            consensus = True
            final_verdict: Literal["accepted", "downgraded", "rejected_fp"] = "rejected_fp"
            final_severity = lower_sev(p_sev, s_sev)
        elif p_verdict == "accepted" and s_verdict == "accepted" and sev_diff < 2:
            consensus = True
            final_verdict = "accepted"
            final_severity = lower_sev(p_sev, s_sev)
        elif p_verdict == "downgraded" and s_verdict == "downgraded" and sev_diff < 2:
            consensus = True
            final_verdict = "downgraded"
            final_severity = lower_sev(p_sev, s_sev)
        else:
            consensus = False
            final_verdict = "downgraded"
            if sev_diff >= 2 or "downgraded" in {p_verdict, s_verdict}:
                final_severity = lower_sev(p_sev, s_sev)
            else:
                final_severity = sev_step_down.get(orig_sev, orig_sev)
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
                max(reach_candidates, key=lambda r: reach_rank.get(r, 1))
                if consensus and final_verdict == "accepted"
                else min(reach_candidates, key=lambda r: reach_rank.get(r, 1))
            )
        stored.counter_evidence = merge_ev(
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

        updated_dual: dict[str, Any] = (await self.board.add_finding(stored)).model_dump()
        updated_dual = await self._apply_sanitizer_proof(updated_dual)
        escalated = False
        if (
            not consensus
            and not self.cancel.is_set()
            and not self.budget_limited
            and self._dual_critic_arbitrations < max_dual_arbs
        ):
            escalated = True
            updated_dual = await self._arbitrate_finding(
                updated_dual,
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
        return updated_dual


__all__ = ["DualCriticMixin"]
