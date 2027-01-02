"""Balanced false-positive gating and hygiene CWE classification."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from ..agents.prompts import is_chinese_output
from ..ast_context import matching_defenses_for_vuln
from .context_extract import CrossFileContext

_STATUS_BY_VERDICT: dict[str, str] = {
    "accepted": "open",
    "needs_review": "needs_review",
    "rejected_fp": "false_positive",
}


@dataclass
class FPDecision:
    verdict: Literal["accepted", "needs_review", "rejected_fp"]
    severity: str
    counter_evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    status: str = ""

    def __post_init__(self) -> None:
        if not self.status:
            self.status = _STATUS_BY_VERDICT[self.verdict]


_HYGIENE_CONFIG_CWES = frozenset({"CWE-319", "CWE-400", "CWE-614", "CWE-693", "CWE-1004"})
_CWE_NUM_RE = re.compile(r"CWE[-_:\s]*(\d+)", re.I)


def _normalize_cwe_id(value: str | None) -> str:
    raw = (value or "").strip().upper()
    if not raw:
        return ""
    match = _CWE_NUM_RE.search(raw)
    if match:
        return f"CWE-{int(match.group(1))}"
    if raw.isdigit():
        return f"CWE-{int(raw)}"
    return raw


def is_hygiene_config_cwe(cwe_id: str | None) -> bool:
    """Return True for config/transport/cookie hygiene CWEs that require concrete exploit impact."""
    return _normalize_cwe_id(cwe_id) in _HYGIENE_CONFIG_CWES


def evaluate_balanced_fp_gate(
    *,
    file_path: str,
    severity: str,
    reachability: str | None = None,
    counter_evidence: list[str] | None = None,
    grounding_status: str = "grounded",
    cross_file_ctx: CrossFileContext | None = None,
    critic_verdict: str | None = None,
    caller_checked: bool = False,
    defense_checked: bool = False,
    issue_type: str = "security",
    vulnerability_type: str | None = None,
    cwe_id: str | None = None,
    output_language: str | None = None,
) -> FPDecision:
    """Apply Decision D2 balanced, traceable false-positive gating."""
    zh = is_chinese_output(output_language)
    sev = (severity or "medium").strip().lower()
    kind = (issue_type or "security").strip().lower()
    is_security = kind == "security"
    is_domain_non_security = kind in {"quality", "performance"}
    evidence = [item.strip() for item in (counter_evidence or []) if item and item.strip()]
    notes: list[str] = []

    if is_security and vulnerability_type and cross_file_ctx and cross_file_ctx.ast_enrichment:
        ast_info = cross_file_ctx.ast_enrichment
        matched_defenses = matching_defenses_for_vuln(
            vulnerability_type,
            ast_info.guards,
            ast_info.sink_safety,
        )
        if matched_defenses and critic_verdict != "accepted":
            for guard in matched_defenses[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)
            defense_kinds = ", ".join(sorted({g.kind for g in matched_defenses}))
            notes.append(
                f"AST 防护机制已中和 {vulnerability_type}: {defense_kinds}"
                if zh
                else f"concrete AST defense neutralizes {vulnerability_type}: {defense_kinds}"
            )
            return FPDecision(
                verdict="rejected_fp",
                severity=sev,
                counter_evidence=evidence,
                notes=notes,
            )
        if matched_defenses and critic_verdict == "accepted":
            for guard in matched_defenses[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)
            notes.append(
                f"检测到针对 {vulnerability_type} 的 AST 防护机制，但 Critic 判定保留"
                if zh
                else f"concrete AST defense observed for {vulnerability_type} while critic accepted"
            )
        elif ast_info.guards:
            # Record non-neutralizing guards (e.g. auth guard on SQLi) as context only.
            for guard in ast_info.guards[:3]:
                formatted = guard.format_evidence()
                if formatted not in evidence:
                    evidence.append(formatted)

    is_test_or_dead = bool(is_security and cross_file_ctx and cross_file_ctx.is_test_or_dead_file)
    unreachable_blocks = not is_domain_non_security and reachability == "unreachable_or_guarded"
    if unreachable_blocks or critic_verdict == "rejected_fp" or is_test_or_dead:
        if is_test_or_dead:
            notes.append(
                f"安全发现位于测试/死代码/fixture 路径 ({file_path})"
                if zh
                else f"security finding is located in test/dead/fixture path ({file_path})"
            )
            marker = (
                f"{file_path}:1 被判定为测试/死代码/fixture 路径"
                if zh
                else f"{file_path}:1 classified as test/dead/fixture path"
            )
            if not any(file_path in item for item in evidence):
                evidence.append(marker)
        if unreachable_blocks:
            notes.append(
                "可达性标记为 unreachable_or_guarded"
                if zh
                else "finding marked unreachable_or_guarded"
            )
        if critic_verdict == "rejected_fp":
            notes.append("Critic 判定为误报 (rejected_fp)" if zh else "critic returned rejected_fp")
        if cross_file_ctx and cross_file_ctx.defenses and not any(":" in item for item in evidence):
            for d in cross_file_ctx.defenses[:3]:
                evidence.append(f"{d.file_path}:{d.line} [{d.kind}] {d.snippet[:120]}")
        if not evidence:
            reason = critic_verdict or reachability or "rejected_fp"
            evidence.append(
                f"{file_path}:1 由平衡误报门控拦截 ({reason})"
                if zh
                else f"{file_path}:1 rejected by balanced FP gate ({reason})"
            )
        return FPDecision(
            verdict="rejected_fp",
            severity=sev,
            counter_evidence=evidence,
            notes=notes,
        )

    if not is_security:
        if is_domain_non_security and grounding_status == "ungrounded":
            notes.append(
                "无法将该发现锚定到磁盘源码行"
                if zh
                else "finding could not be grounded to disk source lines"
            )
            return FPDecision(
                verdict="needs_review",
                severity=sev,
                counter_evidence=evidence,
                notes=notes,
            )
        return FPDecision(
            verdict="accepted",
            severity=sev,
            counter_evidence=evidence,
            notes=notes,
        )

    review_reasons: list[str] = []
    if reachability == "internal_unproven":
        review_reasons.append(
            "可达性为 internal_unproven" if zh else "reachability is internal_unproven"
        )
    if grounding_status == "ungrounded":
        review_reasons.append(
            "无法将该发现锚定到磁盘源码行"
            if zh
            else "finding could not be grounded to disk source lines"
        )
    if (
        sev in {"critical", "high"}
        and reachability != "external_proven"
        and not caller_checked
        and not (cross_file_ctx and cross_file_ctx.has_external_entrypoint_caller)
    ):
        review_reasons.append(
            f"{sev} 级安全发现缺乏外部可达性证明或 caller_checked 确认"
            if zh
            else f"{sev} security finding lacks proven external reachability or caller_checked confirmation"
        )
    hygiene_cwe = (
        _normalize_cwe_id(cwe_id)
        if is_hygiene_config_cwe(cwe_id)
        else (
            _normalize_cwe_id(vulnerability_type)
            if is_hygiene_config_cwe(vulnerability_type)
            else ""
        )
    )
    if hygiene_cwe and sev in {"critical", "high"} and critic_verdict != "accepted":
        review_reasons.append(
            f"配置/安全基线类问题 ({hygiene_cwe}) 标记为 {sev} 级，需提供具体可利用影响证据"
            if zh
            else f"config/hygiene category ({hygiene_cwe}) at {sev} severity requires concrete exploit impact"
        )
    if review_reasons:
        capped = "medium" if sev in {"critical", "high"} else sev
        if capped != sev:
            review_reasons.append(
                f"待进一步验证，严重度由 {sev} 降级为 {capped}"
                if zh
                else f"severity capped from {sev} to {capped} pending verification"
            )
        if defense_checked:
            notes.append("defense_checked=True")
        notes.extend(review_reasons)
        return FPDecision(
            verdict="needs_review",
            severity=capped,
            counter_evidence=evidence,
            notes=notes,
        )

    return FPDecision(
        verdict="accepted",
        severity=sev,
        counter_evidence=evidence,
        notes=notes,
    )
