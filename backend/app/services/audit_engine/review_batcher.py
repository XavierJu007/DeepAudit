"""Critic finding batcher: isolates High/Critical findings and batches same-file Medium/Low/Info."""

from __future__ import annotations

from typing import Any

_ISOLATED_SEVERITIES = frozenset({"critical", "high"})
_BATCHABLE_SEVERITIES = frozenset({"medium", "low", "info"})


def _normalize_file_key(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def group_findings_for_critic(
    findings: list[dict[str, Any]],
    *,
    dual_critic_high_severity: bool = True,
    max_batch_size: int = 4,
) -> list[list[dict[str, Any]]]:
    """Group findings into Critic review batches.

    Every ``critical``/``high`` finding (and any finding without a valid file path)
    remains in its own singleton list so High/Critical findings stay isolated for
    dedicated / Dual-Critic evaluation. Same-file ``medium``/``low``/``info``
    findings are grouped together into batches of up to ``max_batch_size``.
    """
    if not findings:
        return []
    limit = max(1, int(max_batch_size))
    # High/Critical findings are always isolated into singletons (required for Dual-Critic
    # and preserved even when dual_critic_high_severity is disabled).
    _ = dual_critic_high_severity

    batches: list[list[dict[str, Any]]] = []
    open_batches_by_file: dict[str, list[dict[str, Any]]] = {}

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity") or "").strip().lower()
        file_key = _normalize_file_key(finding.get("file_path"))

        if (
            severity in _ISOLATED_SEVERITIES
            or severity not in _BATCHABLE_SEVERITIES
            or not file_key
        ):
            batches.append([finding])
            continue

        current = open_batches_by_file.get(file_key)
        if current is None or len(current) >= limit:
            current = [finding]
            batches.append(current)
            open_batches_by_file[file_key] = current
        else:
            current.append(finding)

    return batches


__all__ = ["group_findings_for_critic"]
