"""Critic review, batching, adaptive dual-critic execution, and arbitration."""

from __future__ import annotations

import asyncio
import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any, Literal

from app.services.llm.types import FatalLLMError
from app.utils.redaction import redact_secrets

from ...audit_domain import normalize_audit_domain
from ...blackboard import AuditBlackboard, CandidateFinding
from ...blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ...framework_truth import format_truth_prompt_digest
from ...intelligence._detection import TEST_PATH
from ...pipeline import AgentTreeNodeRecord, _compact_agent_checkpoint
from ...review_batcher import (
    effective_finding_domain,
    group_findings_for_critic,
    should_use_adaptive_dual_critic,
)
from ...runtime import AgentConfig, AgentRunner, ContextManager, ModelRole
from ...runtime.gateway import is_recoverable_error
from ...runtime.tool_protocol import BaseAuditTool, ToolExecutionResult
from ...tools import AuditToolContext
from ...tools._base import NonEmpty, ToolArgs
from ...tools.source import CodeSearchTool, ReadCodeTool, SymbolNavTool, TraceCallChainTool
from ..assignments import assignment_tools
from ..budget import AuditGateway
from ..prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    VERIFIER_SYSTEM_PROMPT,
    is_chinese_output,
    select_critic_prompt,
)
from . import (
    _FAILED_ATTEMPTS,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    _SEVERITY_STEP_DOWN,
    _VERIFIER_OUTPUT_LIMIT_GUARD,
    _VERIFIER_OUTPUT_LIMIT_GUARD_ZH,
    _candidate_test_files,
    _collect_related_candidates,
    _is_verification_complete,
    _orch_attr,
    _sanitize_ux_value,
    _should_fast_path_verifier,
)
from .contracts import _StageHostMixin

_MAX_ARBITRATIONS = 3

_MAX_DUAL_CRITIC_ARBITRATIONS = 6

_SANITIZER_CLAIM_RE = re.compile(
    r"\b(?:sanitiz\w*|escap\w*|validat\w*|guard\w*|allowlist\w*|whitelist\w*|"
    r"denylist\w*|blacklist\w*|blocklist\w*|filter\w*|regex|encod\w*|normaliz\w*|"
    r"prepared\s+statement|parameteriz\w*|strip\w*|replace\w*)\b",
    re.IGNORECASE,
)
_SANITIZER_CLAIM_ZH_RE = re.compile(
    r"(?:过滤|转义|校验|白名单|黑名单|净化|正则|参数化|防注入|清洗)"
)
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".go": "go",
    ".java": "java",
}


def _references_sanitizer_claim(finding: Mapping[str, Any]) -> bool:
    texts: list[str] = [str(finding.get("critic_reasoning") or "")]
    for item in finding.get("counter_evidence") or ():
        if isinstance(item, Mapping):
            texts.append(
                " ".join(
                    str(item.get(k) or "")
                    for k in ("evidence", "reason", "detail", "summary", "explanation")
                )
            )
        else:
            texts.append(str(item or ""))
    blob = "\n".join(texts)
    return bool(_SANITIZER_CLAIM_RE.search(blob) or _SANITIZER_CLAIM_ZH_RE.search(blob))


def _extract_sanitizer_proof_inputs(
    finding: Mapping[str, Any],
) -> tuple[str, str, str | None, str, str, int] | None:
    snippet = str(finding.get("code_context") or "").strip()
    if not snippet:
        parts: list[str] = []
        for step in finding.get("evidence_chain") or ():
            if isinstance(step, Mapping) and step.get("code_snippet"):
                parts.append(str(step["code_snippet"]))
        snippet = "\n".join(parts).strip()
    if not snippet:
        return None
    snippet = snippet[:4000]

    file_path = str(finding.get("file_path") or "")
    if not file_path:
        chain = finding.get("evidence_chain") or ()
        if chain and isinstance(chain[-1], Mapping):
            file_path = str(chain[-1].get("file_path") or "")
    suffix = PurePosixPath(file_path).suffix.lower() if file_path else ""
    lang = _EXT_TO_LANG.get(suffix)
    function_name = str(finding.get("symbol_name") or "")
    line = int(finding.get("line_start") or 0)

    hint = " ".join(
        str(finding.get(k) or "") for k in ("cwe_id", "vulnerability_type", "title")
    ).lower()
    if "cwe-89" in hint or "sql" in hint:
        sink_kind = "sqli"
    elif "cwe-79" in hint or "xss" in hint:
        sink_kind = "xss"
    elif "cwe-78" in hint or "cmd" in hint or "command" in hint:
        sink_kind = "cmdi"
    elif "cwe-22" in hint or "path" in hint or "traversal" in hint:
        sink_kind = "path_traversal"
    elif "cwe-918" in hint or "ssrf" in hint:
        sink_kind = "ssrf"
    elif "cwe-94" in hint or "eval" in hint or "code injection" in hint:
        sink_kind = "code_eval"
    elif "cwe-502" in hint or "deserial" in hint:
        sink_kind = "deserialization"
    elif "cwe-611" in hint or "xxe" in hint:
        sink_kind = "xxe"
    else:
        sink_kind = str(finding.get("vulnerability_type") or "generic").strip().lower() or "generic"
    return snippet, sink_kind, lang, function_name, file_path, line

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


class CriticStageMixin(_StageHostMixin):
    """Single/batch Critic review, dual-critic consensus, arbitration, and prompt guards."""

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
                    max_extension_iterations=0,
                    max_tool_concurrency=6,
                    timeout_seconds=self.config.agent_timeout_seconds,
                    stall_limit=3,
                    require_terminal_tool=True,
                    temperature=self.config.audit_temperature,
                    max_tokens=None,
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
            final_severity = _orch_attr("_lower_severity", _lower_severity)(p_sev, s_sev)
        elif p_verdict == "accepted" and s_verdict == "accepted" and sev_diff < 2:
            consensus = True
            final_verdict = "accepted"
            final_severity = _orch_attr("_lower_severity", _lower_severity)(p_sev, s_sev)
        elif p_verdict == "downgraded" and s_verdict == "downgraded" and sev_diff < 2:
            consensus = True
            final_verdict = "downgraded"
            final_severity = _orch_attr("_lower_severity", _lower_severity)(p_sev, s_sev)
        else:
            consensus = False
            final_verdict = "downgraded"
            if sev_diff >= 2 or "downgraded" in {p_verdict, s_verdict}:
                final_severity = _orch_attr("_lower_severity", _lower_severity)(p_sev, s_sev)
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
        stored.counter_evidence = _orch_attr("_merge_counter_evidence", _merge_counter_evidence)(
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
            and self._dual_critic_arbitrations < _MAX_DUAL_CRITIC_ARBITRATIONS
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

    async def _review_one(
        self,
        finding: dict,
        *,
        verify: bool,
        candidate_tests: dict[str, list[str]],
    ) -> dict | None:
        ids = [finding["finding_id"]]
        role = "verifier" if verify else "critic"
        if verify and _orch_attr("_should_fast_path_verifier", _should_fast_path_verifier)(finding, audit_domain=self.audit_domain):
            fast_res = await self._apply_low_info_static_fast_path(ids[0])
            return fast_res if isinstance(fast_res, dict) else None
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
                _orch_attr("_collect_related_candidates", _collect_related_candidates)(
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
        raw_updated = post_snapshot["findings"].get(ids[0])
        updated: dict[str, Any] | None = raw_updated if isinstance(raw_updated, dict) else None
        if not verify and updated is not None:
            updated = await self._apply_sanitizer_proof(updated)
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
            _orch_attr("_collect_related_candidates", _collect_related_candidates)(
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
                checkpoints = getattr(self, "finding_checkpoints", None)
                if isinstance(checkpoints, dict):
                    checkpoints.pop(("critic", fid), None)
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
                updated = await self._apply_sanitizer_proof(updated)
                should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
                if should_arb:
                    updated = await self._arbitrate_finding(updated, support_reason)
                reviewed.append(updated)
        return reviewed

    async def _review(self, *, verify: bool) -> None:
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
                and not _orch_attr("_is_verification_complete", _is_verification_complete)(f)
            ]
            fast_pathed = False
            findings = []
            for f in pending:
                if _orch_attr("_should_fast_path_verifier", _should_fast_path_verifier)(f, audit_domain=self.audit_domain):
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
                path: _orch_attr("_candidate_test_files", _candidate_test_files)(path, tests)
                for path in {f["file_path"] for f in findings}
            }

        async def review(batch: list[dict[str, Any]]) -> None:
            if verify:
                await self._review_one(batch[0], verify=True, candidate_tests=candidate_tests)
            elif len(batch) == 1:
                await self._review_one(batch[0], verify=False, candidate_tests=candidate_tests)
            else:
                await self._review_critic_batch(batch, candidate_tests=candidate_tests)

        async def review_and_save(batch: list[dict[str, Any]]) -> None:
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

            async def review_file_batches(file_batches: list[list[dict[str, Any]]]) -> None:
                for batch in file_batches:
                    if self.cancel.is_set() or self.budget_limited:
                        return
                    await review_and_save(batch)

            await self._pool(
                (batches_by_file[path] for path in sorted(batches_by_file)),
                review_file_batches,
            )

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
        artifact = finding.get("verification_artifact")
        if isinstance(artifact, Mapping):
            proof = artifact.get("sanitizer_proof")
            if isinstance(proof, Mapping) and str(proof.get("verdict") or "").lower() == "bypassable":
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
        tools: list[BaseAuditTool[Any]] = [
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
        arbiter_prompt = self._localize_prompt(_orch_attr("_ARBITER_SYSTEM_PROMPT", _ARBITER_SYSTEM_PROMPT), include_template=False)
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
                max_extension_iterations=0,
                max_tool_concurrency=6,
                timeout_seconds=self.config.agent_timeout_seconds,
                stall_limit=3,
                require_terminal_tool=True,
                temperature=self.config.audit_temperature,
                max_tokens=None,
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
            dumped: dict[str, Any] = updated.model_dump()
            return dumped
        return finding

    async def _apply_low_info_static_fast_path(self, finding_id: str) -> Any:
        async with self.board._lock:
            cand = self.board._state.findings.get(finding_id)
            if cand is None:
                return None
            dump = cand.model_dump()
            if not _orch_attr("_should_fast_path_verifier", _should_fast_path_verifier)(dump, audit_domain=self.audit_domain):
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

    async def _apply_sanitizer_proof(self, finding: dict[str, Any]) -> dict[str, Any]:
        """Run deterministic sanitizer bypass and Z3/fallback symbolic path-constraint proofs."""
        fid = str(finding.get("finding_id") or "")
        if not fid:
            return finding
        existing_art = finding.get("verification_artifact")
        has_sanitizer_proof = isinstance(existing_art, Mapping) and isinstance(
            existing_art.get("sanitizer_proof"), Mapping
        )
        has_symbolic_proof = isinstance(existing_art, Mapping) and isinstance(
            existing_art.get("symbolic_proof"), Mapping
        )
        if has_sanitizer_proof and has_symbolic_proof:
            return finding

        extracted = _extract_sanitizer_proof_inputs(finding)
        if extracted is None:
            return finding
        snippet, sink_kind, lang, function_name, file_path, line = extracted
        needs_sanitizer = _references_sanitizer_claim(finding) and not has_sanitizer_proof

        safe_proof: dict[str, Any] | None = None
        verdict = ""
        safe_symbolic: dict[str, Any] | None = (
            dict(existing_art["symbolic_proof"])
            if has_symbolic_proof and isinstance(existing_art, Mapping)
            else None
        )

        if needs_sanitizer:
            try:
                from ...sanitizer_bypass_prover import prove_sanitizer_strength
            except ImportError as exc:
                await self._warn(f"Sanitizer bypass prover unavailable: {exc}")
            else:
                try:
                    proof = await asyncio.wait_for(
                        asyncio.to_thread(
                            prove_sanitizer_strength,
                            snippet,
                            sink_kind=sink_kind,
                            lang=lang,
                            function_name=function_name,
                            file_path=file_path,
                            line=line,
                            allow_concrete_exec=True,
                        ),
                        timeout=10.0,
                    )
                    verdict = str(getattr(proof, "verdict", "") or "").strip().lower()
                    raw_proof = (
                        proof.to_dict() if hasattr(proof, "to_dict") else {"verdict": verdict}
                    )
                    safe_proof = (
                        _sanitize_ux_value(dict(raw_proof), getattr(self, "root", None))
                        if isinstance(raw_proof, Mapping)
                        else {"verdict": verdict}
                    )
                    raw_sym = getattr(proof, "symbolic_proof", None)
                    if not isinstance(raw_sym, Mapping) and isinstance(safe_proof, Mapping):
                        raw_sym = safe_proof.get("symbolic_proof")
                    if safe_symbolic is None and isinstance(raw_sym, Mapping):
                        safe_symbolic = _sanitize_ux_value(
                            dict(raw_sym), getattr(self, "root", None)
                        )
                except Exception as exc:
                    await self._warn(
                        redact_secrets(f"Sanitizer bypass proof failed for {fid}: {exc}")[:240]
                    )

        if safe_symbolic is None:
            try:
                from ...symbolic_constraint_prover import prove_code_path_constraints
            except ImportError:
                prove_code_path_constraints = None  # type: ignore[assignment]
            if callable(prove_code_path_constraints):
                try:
                    sym_res = await asyncio.wait_for(
                        asyncio.to_thread(
                            prove_code_path_constraints,
                            snippet,
                            sink_kind,
                            language=lang or "python",
                            timeout_ms=500,
                        ),
                        timeout=5.0,
                    )
                    raw_sym = (
                        sym_res.to_dict() if hasattr(sym_res, "to_dict") else sym_res
                    )
                    if isinstance(raw_sym, Mapping):
                        safe_symbolic = _sanitize_ux_value(
                            dict(raw_sym), getattr(self, "root", None)
                        )
                except Exception as exc:
                    await self._warn(
                        redact_secrets(f"Symbolic constraint proof skipped for {fid}: {exc}")[:240]
                    )

        if safe_proof is None and (safe_symbolic is None or has_symbolic_proof):
            return finding

        stored = await self.board.get_finding(fid)
        if stored is None:
            return finding

        artifact = (
            dict(stored.verification_artifact)
            if isinstance(stored.verification_artifact, dict)
            else {}
        )
        if safe_proof is not None:
            artifact["sanitizer_proof"] = safe_proof
            if verdict == "bypassable":
                detail = redact_secrets(
                    str(
                        safe_proof.get("reason")
                        or safe_proof.get("summary")
                        or safe_proof.get("witness")
                        or safe_proof.get("bypass_payload")
                        or "concretely bypassable"
                    )
                )[:320]
                note = (
                    f"[Sanitizer Proof: bypassable] Deterministic evidence: claimed sanitizer "
                    f"for {sink_kind} is concretely bypassable ({detail}); do NOT reject as a "
                    "false positive solely based on this guard."
                )
                base_reasoning = (stored.critic_reasoning or "").strip()
                if "[Sanitizer Proof: bypassable]" not in base_reasoning:
                    stored.critic_reasoning = f"{base_reasoning}\n{note}" if base_reasoning else note
            elif verdict == "sound":
                detail = redact_secrets(
                    str(
                        safe_proof.get("reason")
                        or safe_proof.get("summary")
                        or f"verified sound sanitizer for {sink_kind}"
                    )
                )[:320]
                already_present = any(
                    isinstance(item, Mapping)
                    and item.get("kind") == "sanitizer_proof"
                    and item.get("verdict") == "sound"
                    for item in stored.counter_evidence
                )
                if not already_present:
                    stored.counter_evidence.append(
                        {
                            "kind": "sanitizer_proof",
                            "verdict": "sound",
                            "file_path": file_path,
                            "line_start": line,
                            "evidence": f"[Sanitizer Proof: sound] {detail}",
                            "proof": safe_proof,
                        }
                    )

        if safe_symbolic is not None and not has_symbolic_proof:
            artifact["symbolic_proof"] = safe_symbolic
            sym_status = str(safe_symbolic.get("status") or "").strip().lower()
            unsat_core = [
                str(item)
                for item in (safe_symbolic.get("unsat_core") or ())
                if str(item).strip()
            ]
            if sym_status == "unsat_guarded" and unsat_core:
                core_preview = redact_secrets("; ".join(unsat_core[:4]))[:320]
                already_sym = any(
                    isinstance(item, Mapping)
                    and item.get("kind") == "symbolic_proof"
                    and item.get("status") == "unsat_guarded"
                    for item in stored.counter_evidence
                )
                if not already_sym:
                    stored.counter_evidence.append(
                        {
                            "kind": "symbolic_proof",
                            "status": "unsat_guarded",
                            "solver": safe_symbolic.get("solver"),
                            "unsat_core": unsat_core[:8],
                            "file_path": file_path,
                            "line_start": line,
                            "evidence": (
                                f"[Symbolic Proof: unsat_guarded] Deterministic path constraints "
                                f"block {sink_kind} exploitability (unsat_core: {core_preview})."
                            ),
                            "proof": safe_symbolic,
                        }
                    )
                sym_note = (
                    f"[Symbolic Proof: unsat_guarded] Deterministic FP downgrade evidence "
                    f"(unsat_core: {core_preview}); finding preserved for audit traceability."
                )
                base_reasoning = (stored.critic_reasoning or "").strip()
                if "[Symbolic Proof: unsat_guarded]" not in base_reasoning:
                    stored.critic_reasoning = (
                        f"{base_reasoning}\n{sym_note}" if base_reasoning else sym_note
                    )

        stored.verification_artifact = artifact
        updated = await self.board.add_finding(stored)
        result: dict[str, Any] = updated.model_dump()
        return result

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
