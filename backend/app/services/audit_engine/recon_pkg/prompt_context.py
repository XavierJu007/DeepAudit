"""Bounded Phase 0 reconnaissance prompt context formatting."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from .common import _rm_attr


def _prioritize_for_targets(
    items: list[dict[str, Any]],
    targets: set[str] | None,
    file_keys: tuple[str, ...],
    limit: int,
) -> list[dict[str, Any]]:
    if not items:
        return []
    if not targets:
        return items[:limit]
    matched = [item for item in items if any(item.get(k) in targets for k in file_keys)]
    if matched:
        return matched[:limit]
    return items[: min(limit, 3)]


def format_recon_prompt_context(
    recon_model: dict[str, Any] | None,
    *,
    target_files: Collection[str] | None = None,
    max_chars: int = 4500,
) -> str:
    """Format a compact Phase 0 recon context block bounded to max_chars."""
    if not recon_model or max_chars <= 0:
        return ""
    prioritize_fn = _rm_attr("_prioritize_for_targets", _prioritize_for_targets)

    targets: set[str] | None = None
    if target_files is not None:
        targets = {
            str(p).replace("\\", "/").removeprefix("/workspace/").lstrip("./")
            for p in target_files
            if p
        } or None

    summary = recon_model.get("summary") or {}
    languages = ", ".join(recon_model.get("languages") or ()) or "unknown"
    frameworks = ", ".join(recon_model.get("frameworks") or ()) or "none detected"
    lines = [
        "## Phase 0 Recon Summary",
        f"Languages: {languages} | Frameworks: {frameworks}",
        (
            f"Files: {summary.get('files_indexed', 0)}, "
            f"Entrypoints: {summary.get('entrypoints_count', 0)}, "
            f"Routes: {summary.get('routes_count', 0)}, "
            f"Authz anomalies: {summary.get('authz_anomalies_count', 0)}, "
            f"Offline hits: {summary.get('offline_hits_count', 0)}, "
            f"CVEs: {summary.get('cve_hits_count', 0)}, "
            f"Defenses: {summary.get('defenses_count', 0)}, "
            f"Candidate paths: {summary.get('candidate_paths_count', 0)}, "
            f"IaC: {summary.get('iac_findings_count', 0)}, "
            f"Secrets: {summary.get('secret_findings_count', 0)}"
        ),
    ]

    anomalies = prioritize_fn(
        list(recon_model.get("route_anomalies") or ()), targets, ("file_path",), 10
    )
    if anomalies:
        lines.append("\n### Authz Route Anomalies")
        for item in anomalies:
            lines.append(
                f"- {item.get('method')} {item.get('path')} ({item.get('file_path')}:{item.get('line')}) "
                f"[{item.get('guard_status')}]: {item.get('anomaly_reason')}"
            )

    biz_anomalies = prioritize_fn(
        list(recon_model.get("business_logic_anomalies") or ()), targets, ("file_path",), 8
    )
    if biz_anomalies:
        lines.append("\n### Business Logic & IDOR Anomalies")
        for item in biz_anomalies:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] ({item.get('kind')}) "
                f"{item.get('method')} {item.get('path')} ({item.get('file_path')}:{item.get('line')}): "
                f"{item.get('evidence')}"
            )

    server_only_facts = list(recon_model.get("server_only_storage_facts") or ())[:10]
    if server_only_facts:
        lines.append("\n### Server-Only Storage Facts (Counter-Evidence)")
        for fact in server_only_facts:
            cols = ",".join(str(c) for c in (fact.get("columns") or ())[:4])
            col_suffix = f" [{cols}]" if cols else ""
            lines.append(
                f"- {fact.get('storage_kind')}:{fact.get('target_name')}{col_suffix}: "
                f"{fact.get('reason')}"
            )

    paths = prioritize_fn(
        list(recon_model.get("candidate_paths") or ()), targets, ("file_path", "sink_file"), 10
    )
    if paths:
        lines.append("\n### Candidate Entrypoint-to-Sink Paths")
        for item in paths:
            chain = " -> ".join(str(h) for h in (item.get("hops") or ())[:5])
            lines.append(f"- [{item.get('cwe_id') or item.get('pattern_id')}] {chain}")

    hits = prioritize_fn(list(recon_model.get("offline_hits") or ()), targets, ("file_path",), 12)
    if hits:
        lines.append("\n### Offline Vuln DB Code Hits")
        for item in hits:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('pattern_id')} ({item.get('cwe_id') or 'N/A'}): {item.get('title')}"
            )

    cves = list(recon_model.get("dependency_cves") or ())[:8]
    if cves:
        lines.append("\n### Dependency CVEs")
        for item in cves:
            fixed = f" -> fix {item.get('fixed_version')}" if item.get("fixed_version") else ""
            reach = f" [{item['reachability']}]" if item.get("reachability") else ""
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}]{reach} {item.get('id')} "
                f"{item.get('package')}@{item.get('installed_version')}{fixed} "
                f"({item.get('manifest_path')})"
            )

    entrypoints = prioritize_fn(
        list(recon_model.get("entrypoints") or ()), targets, ("file_path",), 10
    )
    if entrypoints:
        lines.append("\n### Detected Entrypoints")
        for item in entrypoints:
            lines.append(
                f"- {item.get('file_path')}:{item.get('line')} [{item.get('kind')}] {item.get('symbol')}"
            )

    defenses = prioritize_fn(list(recon_model.get("defenses") or ()), targets, ("file_path",), 8)
    if defenses:
        lines.append("\n### Known Defenses & Guards")
        for item in defenses:
            lines.append(
                f"- [{item.get('category')}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('scope')}"
            )

    cards = list(recon_model.get("matched_knowledge_cards") or ())[:6]
    if cards:
        lines.append("\n### Matched Knowledge Cards")
        for card in cards:
            title = card.get("title") or card.get("name") or card.get("id") or "card"
            cwe = card.get("cwe_id") or ""
            guidance = card.get("remediation") or card.get("summary") or card.get("check") or ""
            suffix = f" ({cwe})" if cwe else ""
            lines.append(f"- {title}{suffix}: {str(guidance)[:140]}")

    iac_items = prioritize_fn(
        list(recon_model.get("iac_findings") or ()), targets, ("file_path",), 6
    )
    if iac_items:
        lines.append("\n### IaC Misconfigurations")
        for item in iac_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('rule_id')}: {item.get('title')}"
            )

    secret_items = prioritize_fn(
        list(recon_model.get("secret_findings") or ()), targets, ("file_path",), 6
    )
    if secret_items:
        lines.append("\n### Redacted Secret Findings")
        for item in secret_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('rule_id')} ({item.get('match_preview') or '****'})"
            )

    poison_items = prioritize_fn(
        list(recon_model.get("poisoning_alerts") or ()), targets, ("file_path",), 6
    )
    if poison_items:
        lines.append("\n### Suspected Prompt Poisoning Alerts")
        for item in poison_items:
            lines.append(
                f"- [{str(item.get('severity', '')).upper()}] {item.get('file_path')}:{item.get('line')} "
                f"{item.get('kind')}"
            )

    def _append_hotspot_section(
        heading: str,
        payload: Any,
        metric_keys: tuple[tuple[str, str], ...],
    ) -> None:
        if not isinstance(payload, dict) or not payload:
            return
        hotspots_raw = payload.get("hotspots")
        raw_metrics = payload.get("metrics_summary")
        metrics = raw_metrics if isinstance(raw_metrics, dict) else {}
        hotspots_list = [
            (str(path), float(score))
            for path, score in (hotspots_raw.items() if isinstance(hotspots_raw, dict) else ())
        ]
        if not hotspots_list and not metrics:
            return
        hotspots_list.sort(key=lambda kv: (-kv[1], kv[0]))
        if targets:
            matched = [pair for pair in hotspots_list if pair[0] in targets]
            selected = matched[:10] if matched else hotspots_list[:3]
        else:
            selected = hotspots_list[:10]
        lines.append(f"\n### {heading}")
        metric_parts = [
            f"{label}: {metrics[key]}"
            for key, label in metric_keys
            if key in metrics and metrics[key] is not None
        ]
        if metric_parts:
            lines.append(", ".join(metric_parts))
        for path, score in selected:
            lines.append(f"- {path} (score {score:.1f})")

    _append_hotspot_section(
        "Code Quality Hotspots",
        recon_model.get("quality_hotspots"),
        (
            ("files_scanned", "Files"),
            ("total_findings", "Findings"),
            ("max_cyclomatic_complexity", "Max CC"),
            ("max_cognitive_complexity", "Max CogC"),
            ("clone_cluster_count", "Clones"),
            ("circular_dependency_count", "Cycles"),
        ),
    )
    _append_hotspot_section(
        "Performance Hotspots",
        recon_model.get("performance_hotspots"),
        (
            ("files_scanned", "Files"),
            ("total_findings", "Findings"),
            ("n_plus_one_count", "N+1"),
            ("blocking_async_count", "Blocking async"),
            ("redos_count", "ReDoS"),
            ("quadratic_count", "O(N^2)"),
        ),
    )

    text = "\n".join(lines).strip()
    if len(text) <= max_chars:
        return text
    cutoff = text.rfind("\n", 0, max(0, max_chars - 4))
    if cutoff > max_chars // 2:
        return text[:cutoff].rstrip() + "\n..."
    return text[: max(0, max_chars - 3)].rstrip() + "..."
