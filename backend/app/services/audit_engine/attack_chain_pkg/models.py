"""Core graph transition rules, data models, and normalization helpers."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from . import _ac_attr

# Strict producer -> consumer capability composition rules.
_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "auth_bypass": (
        "file_write",
        "db_write_sqli",
        "deserialization",
        "code_exec_rce",
        "file_read_ssrf",
    ),
    "file_read_ssrf": ("info_leak", "auth_bypass", "deserialization"),
    "info_leak": ("auth_bypass", "deserialization", "code_exec_rce"),
    "db_write_sqli": ("deserialization", "code_exec_rce"),
    "file_write": ("code_exec_rce", "deserialization"),
}

_CONFIDENCE_RANK = {"confirmed": 3, "supported": 2, "candidate": 1}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_RANK_TO_SEVERITY = {4: "critical", 3: "high", 2: "medium", 1: "low"}
_DYNAMIC_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc", "tier_b_script"})

_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.I)


@dataclass(frozen=True)
class _PreparedFinding:
    finding_id: str
    title: str
    primitive: str
    severity: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    hard_gate_passed: bool
    dynamically_confirmed: bool
    evidence_refs: tuple[str, ...]
    assets: frozenset[str]
    source_kind: str = "finding"
    recon_kind: str | None = None
    evidence_files: frozenset[str] = frozenset()


def _as_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, Mapping):
        return dict(item)
    if hasattr(item, "model_dump"):
        return dict(item.model_dump())
    raise TypeError(f"Unsupported finding item type: {type(item).__name__}")


def _norm_path(path: str | None) -> str | None:
    if not path:
        return None
    clean = str(path).replace("\\", "/").strip().removeprefix("/workspace/").lstrip("./")
    return clean or None


def _norm_severity(value: Any) -> str:
    sev_rank: dict[str, int] = _ac_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    sev = str(value or "medium").strip().lower()
    return sev if sev in sev_rank else "medium"


def _normalize_cwe(raw: Any) -> str | None:
    if not raw:
        return None
    cwe_re: re.Pattern[str] = _ac_attr("_CWE_RE", _CWE_RE)
    m = cwe_re.search(str(raw))
    return f"CWE-{m.group(1)}" if m else None


def _evidence_steps(raw: dict[str, Any]) -> list[dict[str, Any]]:
    chain = raw.get("evidence_chain") or []
    out: list[dict[str, Any]] = []
    for step in chain:
        if isinstance(step, Mapping):
            out.append(dict(step))
        elif hasattr(step, "model_dump"):
            out.append(dict(step.model_dump()))
    return out


def _safe_int(value: Any, default: int | None = None) -> int | None:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _evidence_refs(finding: Mapping[str, Any], steps: list[dict[str, Any]]) -> tuple[str, ...]:
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    refs: list[str] = []
    seen: set[str] = set()
    for step in steps:
        fp = norm_path_fn(step.get("file_path"))
        ln = _safe_int(step.get("line_start"))
        if fp and ln is not None:
            ref = f"{fp}:{ln}"
            if ref not in seen:
                seen.add(ref)
                refs.append(ref)
    if not refs:
        fp = norm_path_fn(finding.get("file_path"))
        ln = _safe_int(finding.get("line_start"))
        if fp:
            refs.append(f"{fp}:{ln}" if ln is not None else fp)
    return tuple(refs)


def _is_same_location(a: _PreparedFinding, b: _PreparedFinding) -> bool:
    if a.finding_id == b.finding_id:
        return True
    if not a.file_path or not b.file_path or a.file_path != b.file_path:
        return False
    if a.line_start is None or b.line_start is None:
        return False
    a_end = a.line_end if a.line_end is not None else a.line_start
    b_end = b.line_end if b.line_end is not None else b.line_start
    return a.line_start <= b_end and b.line_start <= a_end


def _deduplicate_findings(items: list[_PreparedFinding]) -> list[_PreparedFinding]:
    sev_rank: dict[str, int] = _ac_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    same_loc_fn: Callable[[_PreparedFinding, _PreparedFinding], bool] = _ac_attr(
        "_is_same_location", _is_same_location
    )
    ranked = sorted(
        items,
        key=lambda f: (
            -int(f.source_kind == "finding"),
            -int(f.dynamically_confirmed),
            -int(f.hard_gate_passed),
            -sev_rank.get(f.severity, 0),
            f.finding_id,
        ),
    )
    kept: list[_PreparedFinding] = []
    for item in ranked:
        if any(same_loc_fn(item, prev) for prev in kept):
            continue
        kept.append(item)
    return sorted(kept, key=lambda f: f.finding_id)


def _is_truth_contradicted(data: Mapping[str, Any]) -> bool:
    if data.get("truth_contradicted") is True:
        return True
    meta = data.get("finding_metadata")
    return isinstance(meta, Mapping) and (
        bool(meta.get("truth_conflicts")) or meta.get("truth_contradicted") is True
    )


def is_chain_live_confirmed(chain: Mapping[str, Any]) -> bool:
    """Return True only when a chain has explicit live confirmation."""
    return bool(
        chain.get("live_verified") is True and chain.get("verification_status") == "confirmed"
    )


__all__ = [
    "_CONFIDENCE_RANK",
    "_CWE_RE",
    "_DYNAMIC_TIERS",
    "_RANK_TO_SEVERITY",
    "_SEVERITY_RANK",
    "_TRANSITIONS",
    "_PreparedFinding",
    "_as_dict",
    "_deduplicate_findings",
    "_evidence_refs",
    "_evidence_steps",
    "_is_same_location",
    "_is_truth_contradicted",
    "_norm_path",
    "_norm_severity",
    "_normalize_cwe",
    "_safe_int",
    "is_chain_live_confirmed",
]
