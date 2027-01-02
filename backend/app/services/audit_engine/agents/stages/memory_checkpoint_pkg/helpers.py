"""Shared file-hashing and slice-memory sanitization helpers."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from copy import deepcopy
from pathlib import Path
from typing import Any

from ....grounding import _resolve_safe_path
from . import _resolve_mc_attr

_SLICE_MEMORY_REVIEW_FIELDS = frozenset(
    {
        "critic_verdict",
        "critic_confidence",
        "critic_reasoning",
        "counter_evidence",
        "verification_tier",
        "verification_status",
        "poc_script",
        "poc_output",
        "reproduction_steps",
        "expected_observation",
        "verification_artifact",
        "blind_repro",
        "fingerprint",
    }
)


def _compute_file_hashes(root: Path, rel_paths: Iterable[str]) -> dict[str, str]:
    """Compute SHA-256 digests for safe, existing relative file paths under *root*."""
    resolve_safe = _resolve_mc_attr("_resolve_safe_path", _resolve_safe_path)
    hashes: dict[str, str] = {}
    for raw in rel_paths:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm in hashes:
            continue
        resolved, safe_rel, err = resolve_safe(root, norm)
        if err or resolved is None or not resolved.is_file():
            continue
        try:
            digest = hashlib.sha256()
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    digest.update(chunk)
            hashes[safe_rel or norm] = digest.hexdigest()
        except OSError:
            continue
    return hashes


def _strip_review_fields_for_slice_memory(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of *finding* with review/verification fields stripped."""
    review_fields = _resolve_mc_attr("_SLICE_MEMORY_REVIEW_FIELDS", _SLICE_MEMORY_REVIEW_FIELDS)
    cleaned = {k: deepcopy(v) for k, v in finding.items() if k not in review_fields}
    cleaned["hard_gate_passed"] = bool(finding.get("hard_gate_passed", True))
    return cleaned


__all__ = [
    "_SLICE_MEMORY_REVIEW_FIELDS",
    "_compute_file_hashes",
    "_strip_review_fields_for_slice_memory",
]
