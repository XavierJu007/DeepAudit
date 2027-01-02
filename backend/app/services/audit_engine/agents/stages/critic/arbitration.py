"""Arbitration gating and fresh-context Arbiter execution for disputed Critic verdicts."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from ....blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ....pipeline import AgentTreeNodeRecord
from ....runtime import AgentConfig, AgentRunner, ContextManager, ModelRole
from ....runtime.tool_protocol import BaseAuditTool
from ....tools import AuditToolContext
from ....tools.source import CodeSearchTool, ReadCodeTool, SymbolNavTool, TraceCallChainTool
from ...prompts import is_chinese_output
from .. import _SEVERITY_RANK
from . import _resolve_critic_attr
from .contracts import (
    _ARBITER_SYSTEM_PROMPT,
    _MAX_ARBITRATIONS,
    _MAX_DUAL_CRITIC_ARBITRATIONS,
    _ArbiterDecisionTool,
    _CriticHostMixin,
)


class CriticArbitrationMixin(_CriticHostMixin):
    """Arbitration eligibility evaluation and fresh-context Arbiter agent runner."""

    def _should_arbitrate(
        self, finding: dict[str, Any], snapshot: dict[str, Any]
    ) -> tuple[bool, str]:
        max_arbs = int(_resolve_critic_attr("_MAX_ARBITRATIONS", _MAX_ARBITRATIONS))
        sev_rank = _resolve_critic_attr("_SEVERITY_RANK", _SEVERITY_RANK)
        std_arbs = sum(1 for item in self._arbitrations if not item.get("dual_critic_dispute"))
        if (
            not self.config.enable_arbitration
            or not finding.get("hard_gate_passed")
            or std_arbs >= max_arbs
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
                or curr_sev not in sev_rank
                or sev_rank[orig_sev] - sev_rank[curr_sev] < 2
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
        artifact = finding.get("verification_artifact")
        if isinstance(artifact, Mapping):
            proof = artifact.get("sanitizer_proof")
            if (
                isinstance(proof, Mapping)
                and str(proof.get("verdict") or "").lower() == "bypassable"
            ):
                return (
                    True,
                    "Claimed sanitizer was proven concretely bypassable by deterministic sanitizer_bypass_prover",
                )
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
        finding: dict[str, Any],
        support_reason: str,
        *,
        dual_critic_dispute: bool = False,
    ) -> dict[str, Any]:
        if self.cancel.is_set() or self.budget_limited:
            return finding
        max_dual_arbs = int(
            _resolve_critic_attr("_MAX_DUAL_CRITIC_ARBITRATIONS", _MAX_DUAL_CRITIC_ARBITRATIONS)
        )
        max_arbs = int(_resolve_critic_attr("_MAX_ARBITRATIONS", _MAX_ARBITRATIONS))
        dual_arbs = getattr(self, "_dual_critic_arbitrations", 0)
        if dual_critic_dispute:
            if dual_arbs >= max_dual_arbs:
                return finding
        else:
            std_arbs = sum(1 for item in self._arbitrations if not item.get("dual_critic_dispute"))
            if std_arbs >= max_arbs:
                return finding

        node_cls = _resolve_critic_attr("AgentTreeNodeRecord", AgentTreeNodeRecord)
        ctx_cls = _resolve_critic_attr("AuditToolContext", AuditToolContext)
        read_tool_cls = _resolve_critic_attr("ReadCodeTool", ReadCodeTool)
        sym_tool_cls = _resolve_critic_attr("SymbolNavTool", SymbolNavTool)
        trace_tool_cls = _resolve_critic_attr("TraceCallChainTool", TraceCallChainTool)
        search_tool_cls = _resolve_critic_attr("CodeSearchTool", CodeSearchTool)
        arb_tool_cls = _resolve_critic_attr("_ArbiterDecisionTool", _ArbiterDecisionTool)
        arb_prompt_tpl = _resolve_critic_attr("_ARBITER_SYSTEM_PROMPT", _ARBITER_SYSTEM_PROMPT)
        model_role = _resolve_critic_attr("ModelRole", ModelRole)
        runner_cls = _resolve_critic_attr("AgentRunner", AgentRunner)
        agent_cfg_cls = _resolve_critic_attr("AgentConfig", AgentConfig)
        ctx_mgr_cls = _resolve_critic_attr("ContextManager", ContextManager)
        max_inline_chars = int(_resolve_critic_attr("MAX_INLINE_CHARS", MAX_INLINE_CHARS))
        max_inline_lines = int(_resolve_critic_attr("MAX_INLINE_LINES", MAX_INLINE_LINES))
        is_zh = _resolve_critic_attr("is_chinese_output", is_chinese_output)

        fid = finding["finding_id"]
        agent_id = f"arbiter-{fid}"
        serial = 1
        while agent_id in self.nodes:
            serial += 1
            agent_id = f"arbiter-{fid}-{serial}"
        node = node_cls(
            agent_id=agent_id,
            role="critic",
            name=f"Arbiter {fid}",
            parent_agent_id=self.root_node.agent_id,
            depth=self.root_node.depth + 1,
        )
        self.nodes[agent_id] = node
        ctx = ctx_cls(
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
        tools: list[BaseAuditTool[Any]] = [
            read_tool_cls(ctx),
            sym_tool_cls(ctx),
            trace_tool_cls(ctx),
            search_tool_cls(ctx),
            arb_tool_cls(),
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
        arbiter_prompt = self._localize_prompt(arb_prompt_tpl, include_template=False)
        arbiter_gateway = self._gateway_for_adaptive_role(
            model_role.CRITIC,
            severity=str(finding.get("severity") or ""),
            critic_disagreement=True,
        )
        runner = runner_cls(
            agent_cfg_cls(
                agent_id=agent_id,
                task_id=self.config.task_id,
                role=model_role.CRITIC,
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
            context=ctx_mgr_cls(
                arbiter_prompt,
                json.dumps(task_payload, ensure_ascii=False),
                max_context_tokens=64_000,
                max_inline_chars=max_inline_chars,
                max_inline_lines=max_inline_lines,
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
                if is_zh(self.config.output_language)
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
            dumped: dict[str, Any] = updated.model_dump()
            return dumped
        return finding


__all__ = ["CriticArbitrationMixin"]
