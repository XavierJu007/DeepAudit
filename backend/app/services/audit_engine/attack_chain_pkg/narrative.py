"""Composite severity scoring and bilingual narrative rendering for attack chains."""

from __future__ import annotations

from . import _ac_attr
from .models import _RANK_TO_SEVERITY, _SEVERITY_RANK, _PreparedFinding

_PRIMITIVE_LABEL_EN: dict[str, str] = {
    "auth_bypass": "Auth Bypass",
    "info_leak": "Info Leak",
    "file_write": "File Write",
    "file_read_ssrf": "File Read / SSRF",
    "db_write_sqli": "SQLi / DB Write",
    "deserialization": "Deserialization",
    "code_exec_rce": "Code Execution / RCE",
}
_PRIMITIVE_LABEL_ZH: dict[str, str] = {
    "auth_bypass": "认证/鉴权绕过",
    "info_leak": "敏感信息泄露",
    "file_write": "任意文件写入",
    "file_read_ssrf": "文件读取/SSRF",
    "db_write_sqli": "SQL注入/写库",
    "deserialization": "反序列化",
    "code_exec_rce": "代码/命令执行",
}


def _compute_composite_severity(
    nodes: tuple[_PreparedFinding, ...],
    chain_confidence: str,
) -> str:
    sev_rank: dict[str, int] = _ac_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    rank_to_sev: dict[int, str] = _ac_attr("_RANK_TO_SEVERITY", _RANK_TO_SEVERITY)

    max_rank = max((sev_rank.get(n.severity, 1) for n in nodes), default=1)
    max_rank = max(1, min(4, max_rank))
    if chain_confidence == "candidate":
        return rank_to_sev[max_rank]
    terminal = nodes[-1].primitive
    if terminal in {"code_exec_rce", "deserialization"}:
        return "critical"
    if nodes[0].primitive == "auth_bypass" or terminal == "auth_bypass":
        return rank_to_sev[max(3, min(4, max_rank + 1))]
    return rank_to_sev[min(4, max(max_rank, 2))]


def _build_chain_text(
    nodes: tuple[_PreparedFinding, ...],
    chain_confidence: str,
    shared_assets: list[str],
    unlinked_pairs: list[tuple[_PreparedFinding, _PreparedFinding]],
    ungrounded_ids: list[str],
    *,
    zh: bool,
) -> tuple[str, str, list[str]]:
    labels_zh: dict[str, str] = _ac_attr("_PRIMITIVE_LABEL_ZH", _PRIMITIVE_LABEL_ZH)
    labels_en: dict[str, str] = _ac_attr("_PRIMITIVE_LABEL_EN", _PRIMITIVE_LABEL_EN)
    labels = labels_zh if zh else labels_en
    title = " → ".join(labels.get(n.primitive, n.primitive) for n in nodes)

    assumptions: list[str] = []
    if unlinked_pairs:
        for src, dst in unlinked_pairs:
            if zh:
                assumptions.append(
                    f"步骤 {src.finding_id}（{labels.get(src.primitive, src.primitive)}）与 "
                    f"{dst.finding_id}（{labels.get(dst.primitive, dst.primitive)}）之间缺少共享数据表、"
                    "存储路径或路由上下文的静态证据，需人工确认前序产出可到达后续触发点。"
                )
            else:
                assumptions.append(
                    f"No deterministic shared table, storage path, module, or route evidence links "
                    f"{src.finding_id} ({src.primitive}) to {dst.finding_id} ({dst.primitive}); "
                    "runtime reachability between steps must be verified manually."
                )
    if ungrounded_ids:
        joined = ", ".join(ungrounded_ids)
        if zh:
            assumptions.append(f"组成漏洞 {joined} 未全部通过静态硬门控校验，链条仍为候选推演。")
        else:
            assumptions.append(
                f"Constituent finding(s) {joined} have not all passed static hard-gate validation."
            )

    has_recon = any(n.source_kind != "finding" for n in nodes)
    has_real_finding = any(n.source_kind == "finding" for n in nodes)
    idor_nodes = [n.finding_id for n in nodes if n.recon_kind == "horizontal_idor_candidate"]
    recon_nodes = [n.finding_id for n in nodes if n.source_kind != "finding"]

    if chain_confidence == "candidate":
        if idor_nodes:
            joined = ", ".join(idor_nodes)
            if zh:
                assumptions.append(
                    f"节点 {joined} 为基于静态启发式的水平越权候选（horizontal_idor_candidate），"
                    "需人工确认下游服务或中间件是否已实施对象归属/租户隔离校验。"
                )
            else:
                assumptions.append(
                    f"Node(s) {joined} are static horizontal_idor_candidate heuristics; "
                    "verify that downstream services or middleware do not enforce object ownership."
                )
        if has_recon and not has_real_finding:
            joined = ", ".join(recon_nodes)
            if zh:
                assumptions.append(
                    f"该链条仅由 Phase 0 静态侦察上下文（{joined}）关联构成，尚未经端到端漏洞验证确认。"
                )
            else:
                assumptions.append(
                    f"This chain correlates Phase 0 static recon context ({joined}) without an "
                    "end-to-end verified finding; runtime exploitability must be confirmed."
                )
        if not assumptions:
            if zh:
                assumptions.append("链条包含静态侦察推断节点，跨步骤可达性与利用前置条件仍需验证。")
            else:
                assumptions.append(
                    "Chain incorporates static recon context; cross-step exploitability and "
                    "runtime preconditions must be verified."
                )

    step_phrases = [f"{n.finding_id} ({n.title})" if n.title else n.finding_id for n in nodes]
    if zh:
        chain_desc = " -> ".join(step_phrases)
        if chain_confidence == "confirmed":
            narrative = (
                f"高置信组合攻击链：{chain_desc}。所有节点均已通过动态验证，"
                f"且相邻步骤通过共享资产（{', '.join(shared_assets)}）建立确定性关联。"
            )
        elif chain_confidence == "supported":
            if has_recon:
                narrative = (
                    f"静态证据支撑的组合攻击链（含 Phase 0 可达组件/鉴权异常上下文）：{chain_desc}。"
                    f"相邻步骤共享确定性上下文资产（{', '.join(shared_assets)}）。"
                )
            else:
                narrative = (
                    f"静态证据支撑的组合攻击链：{chain_desc}。所有节点均通过硬门控校验，"
                    f"且相邻步骤共享上下文资产（{', '.join(shared_assets)}）。"
                )
        else:
            narrative = (
                f"候选能力组合链（待验证）：{chain_desc}。各节点在能力原语上可衔接，"
                "但存在未完全证实的关联或侦察假设，仅作为人工复核优先级线索。"
            )
    else:
        chain_desc = " -> ".join(step_phrases)
        if chain_confidence == "confirmed":
            narrative = (
                f"Confirmed multi-hop attack chain: {chain_desc}. All constituent findings are "
                f"dynamically verified and every adjacent hop is linked by shared assets ({', '.join(shared_assets)})."
            )
        elif chain_confidence == "supported":
            if has_recon:
                narrative = (
                    f"Statically supported multi-hop attack chain (with grounded Phase 0 recon context): "
                    f"{chain_desc}. Every adjacent hop shares deterministic module/route/file evidence "
                    f"({', '.join(shared_assets)})."
                )
            else:
                narrative = (
                    f"Statically supported multi-hop attack chain: {chain_desc}. All constituent findings "
                    f"passed hard-gate grounding and every adjacent hop shares deterministic assets ({', '.join(shared_assets)})."
                )
        else:
            narrative = (
                f"Candidate capability-compatible chain (unproven linkage): {chain_desc}. "
                "Steps match producer-to-consumer capability transitions within the same repository "
                "but retain unproven linkage or static recon assumptions."
            )
    return title, narrative, assumptions


__all__ = [
    "_PRIMITIVE_LABEL_EN",
    "_PRIMITIVE_LABEL_ZH",
    "_build_chain_text",
    "_compute_composite_severity",
]
