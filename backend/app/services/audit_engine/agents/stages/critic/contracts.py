"""Shared constants, arbitration tool schema, pure helpers, and typing host contract."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Literal

from ....runtime.tool_protocol import BaseAuditTool, ToolExecutionResult
from ....tools._base import NonEmpty, ToolArgs
from .. import _SEVERITY_RANK
from ..contracts import _StageHostMixin
from . import _resolve_critic_attr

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
    claim_re = _resolve_critic_attr("_SANITIZER_CLAIM_RE", _SANITIZER_CLAIM_RE)
    claim_zh_re = _resolve_critic_attr("_SANITIZER_CLAIM_ZH_RE", _SANITIZER_CLAIM_ZH_RE)
    return bool(claim_re.search(blob) or claim_zh_re.search(blob))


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
    ext_to_lang = _resolve_critic_attr("_EXT_TO_LANG", _EXT_TO_LANG)
    lang = ext_to_lang.get(suffix)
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
    sev_rank = _resolve_critic_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    return left if sev_rank.get(left, 2) <= sev_rank.get(right, 2) else right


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


class _CriticHostMixin(_StageHostMixin):
    """Typing-only host contract satisfied by ``CriticStageMixin`` and ``AuditOrchestrator``."""

    if TYPE_CHECKING:
        def _should_use_dual_critic(self, finding: dict[str, Any]) -> bool: ...

        async def _run_dual_critic(
            self,
            finding: dict[str, Any],
            task: dict[str, Any],
            live_board: dict[str, Any],
            base_prompt: str,
        ) -> dict[str, Any] | None: ...

        async def _review_one(
            self,
            finding: dict[str, Any],
            *,
            verify: bool,
            candidate_tests: dict[str, list[str]],
        ) -> dict[str, Any] | None: ...

        async def _review_critic_batch(
            self,
            batch: list[dict[str, Any]],
            *,
            candidate_tests: dict[str, list[str]],
        ) -> list[dict[str, Any]]: ...

        def _should_arbitrate(
            self, finding: dict[str, Any], snapshot: dict[str, Any]
        ) -> tuple[bool, str]: ...

        async def _arbitrate_finding(
            self,
            finding: dict[str, Any],
            support_reason: str,
            *,
            dual_critic_dispute: bool = False,
        ) -> dict[str, Any]: ...

        async def _apply_low_info_static_fast_path(self, finding_id: str) -> Any: ...

        async def _apply_sanitizer_proof(
            self, finding: dict[str, Any]
        ) -> dict[str, Any]: ...

        def _server_only_facts_for_prompt(
            self,
            files: Sequence[str] | set[str],
            *,
            texts: Iterable[str] = (),
            limit: int = 16,
        ) -> list[dict[str, Any]]: ...

        def _live_guarded_routes_for_prompt(
            self,
            files: Sequence[str] | set[str],
            *,
            limit: int = 40,
        ) -> list[dict[str, Any]]: ...


__all__ = [
    "_ARBITER_SYSTEM_PROMPT",
    "_ArbiterDecisionArgs",
    "_ArbiterDecisionTool",
    "_CriticHostMixin",
    "_EXT_TO_LANG",
    "_MAX_ARBITRATIONS",
    "_MAX_DUAL_CRITIC_ARBITRATIONS",
    "_SANITIZER_CLAIM_RE",
    "_SANITIZER_CLAIM_ZH_RE",
    "_extract_sanitizer_proof_inputs",
    "_lower_severity",
    "_merge_counter_evidence",
    "_references_sanitizer_claim",
]
