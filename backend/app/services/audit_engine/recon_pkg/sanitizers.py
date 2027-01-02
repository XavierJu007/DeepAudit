"""Path/scope filtering, redaction/sanitization helpers, IaC path collection, and poisoning scan."""

from __future__ import annotations

import os
from collections.abc import Collection
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from ..intelligence.indexer import excluded_path
from ..prompt_defense import scan_code_poisoning
from ..vuln_db.iac_secrets import redact_secret_text
from .common import (
    _IAC_SECRET_SKIP_DIRS,
    _MAX_POISONING_FILE_BYTES,
    _SEVERITY_ORDER,
    MAX_POISONING_ALERTS,
    _rm_attr,
)


def _clean_text(value: Any, root: Path, limit: int = 240) -> str:
    redact_fn = _rm_attr("redact_secret_text", redact_secret_text)
    sanitize_fn = _rm_attr("_sanitize_text", _sanitize_text)
    return sanitize_fn(redact_fn(str(value or "")), root).strip()[:limit]


def _safe_secret_preview(value: Any, root: Path) -> str:
    clean_fn = _rm_attr("_clean_text", _clean_text)
    cleaned = clean_fn(value, root, 64)
    if not cleaned:
        return "****"
    if (
        "****" not in cleaned
        and "<redacted" not in cleaned
        and not cleaned.startswith("-----BEGIN ")
        and len(cleaned) > 8
    ):
        return f"{cleaned[:4]}****"
    return cleaned


def _sanitize_text(value: Any, root: Path) -> str:
    text = str(value or "")
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in text:
            text = text.replace(candidate, "<repo>")
    return text


def _safe_rel(raw: str | None, root: Path) -> str:
    """Convert a path to a normalized repo-relative POSIX path with no host prefix."""
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _in_scope(
    rel_path: str,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
) -> bool:
    if not rel_path:
        return False
    if exclude_tuple:
        excluded_fn = _rm_attr("excluded_path", excluded_path)
        parsed = PurePosixPath(rel_path)
        if any(excluded_fn(p.as_posix(), exclude_tuple) for p in (parsed, *parsed.parents)):
            return False
    if target_set is not None and rel_path not in target_set:
        return False
    return True


def _severity_rank(value: Any) -> int:
    sev_order = _rm_attr("_SEVERITY_ORDER", _SEVERITY_ORDER)
    return sev_order.get(str(value or "").strip().lower(), 0)


def _sanitize_offline_hit(hit: dict[str, Any], root: Path) -> dict[str, Any]:
    sanitize_fn = _rm_attr("_sanitize_text", _sanitize_text)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    redact_fn = _rm_attr("redact_secret_text", redact_secret_text)
    return {
        "pattern_id": str(hit.get("pattern_id") or ""),
        "title": sanitize_fn(hit.get("title"), root),
        "title_zh": sanitize_fn(hit.get("title_zh"), root),
        "cwe_id": hit.get("cwe_id"),
        "severity": str(hit.get("severity") or "medium").lower(),
        "category": str(hit.get("category") or ""),
        "file_path": safe_rel_fn(hit.get("file_path"), root),
        "line": int(hit.get("line") or 1),
        "snippet": sanitize_fn(redact_fn(str(hit.get("snippet") or "")), root)[:240],
        "remediation": sanitize_fn(hit.get("remediation"), root)[:300],
        "engine": str(hit.get("engine") or "regex"),
    }


def _collect_iac_and_secret_paths(
    root: Path,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
    max_files: int,
) -> list[str]:
    if not root.is_dir():
        return []
    in_scope_fn = _rm_attr("_in_scope", _in_scope)
    skip_dirs = _rm_attr("_IAC_SECRET_SKIP_DIRS", _IAC_SECRET_SKIP_DIRS)
    excluded_fn = _rm_attr("excluded_path", excluded_path)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)

    if target_set is not None:
        return [
            rel
            for rel in sorted(target_set)
            if in_scope_fn(rel, target_set, exclude_tuple)
            and not any(part in skip_dirs for part in PurePosixPath(rel).parts)
        ]

    priority_iac: list[str] = []
    regular: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in skip_dirs:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(root).as_posix()
            if exclude_tuple and excluded_fn(rel_dir, exclude_tuple):
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = safe_rel_fn(fpath.relative_to(root).as_posix(), root)
            if not rel_posix or not in_scope_fn(rel_posix, target_set, exclude_tuple):
                continue
            lower_rel = rel_posix.lower()
            lower_name = filename.lower()
            is_iac_hint = (
                lower_name == "dockerfile"
                or lower_name.startswith(("dockerfile.", "docker-compose", "compose"))
                or lower_name.endswith((".dockerfile", ".tf", ".yml", ".yaml"))
                or ".github/workflows/" in lower_rel
            )
            if is_iac_hint:
                priority_iac.append(rel_posix)
            elif len(regular) < max(1, max_files):
                regular.append(rel_posix)
    return [*priority_iac, *regular]


def _sanitize_iac_finding(item: dict[str, Any], root: Path) -> dict[str, Any]:
    clean_fn = _rm_attr("_clean_text", _clean_text)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    return {
        "rule_id": str(item.get("rule_id") or ""),
        "title": clean_fn(item.get("title"), root, 200),
        "cwe_id": item.get("cwe_id"),
        "severity": str(item.get("severity") or "medium").lower(),
        "category": str(item.get("category") or ""),
        "file_path": safe_rel_fn(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "snippet": clean_fn(item.get("snippet"), root, 200),
        "remediation": clean_fn(item.get("remediation"), root, 280),
    }


def _sanitize_secret_finding(item: dict[str, Any], root: Path) -> dict[str, Any]:
    clean_fn = _rm_attr("_clean_text", _clean_text)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    preview_fn = _rm_attr("_safe_secret_preview", _safe_secret_preview)
    return {
        "rule_id": str(item.get("rule_id") or ""),
        "title": clean_fn(item.get("title"), root, 200),
        "cwe_id": item.get("cwe_id") or "CWE-798",
        "severity": str(item.get("severity") or "high").lower(),
        "category": "secrets",
        "file_path": safe_rel_fn(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "match_preview": preview_fn(item.get("match_preview"), root),
        "entropy": item.get("entropy"),
        "snippet": clean_fn(item.get("snippet"), root, 200),
        "remediation": clean_fn(item.get("remediation"), root, 280),
    }


def _sanitize_poisoning_alert(item: dict[str, Any], root: Path) -> dict[str, Any]:
    clean_fn = _rm_attr("_clean_text", _clean_text)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    return {
        "kind": str(item.get("kind") or ""),
        "file_path": safe_rel_fn(item.get("file_path"), root),
        "line": int(item.get("line") or 1),
        "severity": str(item.get("severity") or "medium").lower(),
        "excerpt": clean_fn(item.get("excerpt"), root, 160),
    }


def _scan_repo_poisoning(
    root: Path,
    candidate_paths: Collection[str],
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
    max_files: int,
) -> list[dict[str, Any]]:
    """Scan confined repository text files in Phase 0 for Trojan Source & prompt-injection payloads."""
    if not root.is_dir():
        return []
    max_alerts = _rm_attr("MAX_POISONING_ALERTS", MAX_POISONING_ALERTS)
    max_file_bytes = _rm_attr("_MAX_POISONING_FILE_BYTES", _MAX_POISONING_FILE_BYTES)
    skip_dirs = _rm_attr("_IAC_SECRET_SKIP_DIRS", _IAC_SECRET_SKIP_DIRS)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    in_scope_fn = _rm_attr("_in_scope", _in_scope)
    scan_poison_fn = _rm_attr("scan_code_poisoning", scan_code_poisoning)
    sanitize_alert_fn = _rm_attr("_sanitize_poisoning_alert", _sanitize_poisoning_alert)
    sev_rank_fn = _rm_attr("_severity_rank", _severity_rank)

    root_resolved = root.resolve(strict=False)
    alerts: list[dict[str, Any]] = []
    scanned = 0
    cap = max(1, max_files)

    for raw_rel in dict.fromkeys(candidate_paths):
        if scanned >= cap or len(alerts) >= max_alerts:
            break
        rel = safe_rel_fn(raw_rel, root)
        if not rel or not in_scope_fn(rel, target_set, exclude_tuple):
            continue
        if any(part in skip_dirs for part in PurePosixPath(rel).parts):
            continue
        current = root_resolved
        symlink_hit = False
        for part in PurePosixPath(rel).parts:
            current = current / part
            if current.is_symlink():
                symlink_hit = True
                break
        if symlink_hit:
            continue
        resolved = current.resolve(strict=False)
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            continue
        try:
            if resolved.stat().st_size > max_file_bytes:
                continue
            raw_bytes = resolved.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:8192]:
            continue
        scanned += 1
        text = raw_bytes.decode("utf-8", errors="replace")
        remaining = max_alerts - len(alerts)
        for raw_alert in scan_poison_fn(text, file_path=rel, max_alerts=remaining):
            sanitized = sanitize_alert_fn(raw_alert, root)
            if sanitized["file_path"] and in_scope_fn(
                sanitized["file_path"], target_set, exclude_tuple
            ):
                alerts.append(sanitized)

    alerts.sort(key=lambda a: (-sev_rank_fn(a["severity"]), a["file_path"], a["line"], a["kind"]))
    return alerts


def _sanitize_cve(cve: dict[str, Any], root: Path) -> dict[str, Any]:
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    sanitize_fn = _rm_attr("_sanitize_text", _sanitize_text)
    return {
        "id": str(cve.get("id") or ""),
        "ecosystem": str(cve.get("ecosystem") or ""),
        "package": str(cve.get("package") or ""),
        "installed_version": str(cve.get("installed_version") or ""),
        "fixed_version": str(cve.get("fixed_version") or ""),
        "severity": str(cve.get("severity") or "medium").lower(),
        "cvss": cve.get("cvss"),
        "cwe_ids": list(cve.get("cwe_ids") or ()),
        "manifest_path": safe_rel_fn(cve.get("manifest_path"), root),
        "summary": sanitize_fn(cve.get("summary"), root)[:280],
        "remediation": sanitize_fn(cve.get("remediation"), root)[:280],
    }


def _sanitize_card(card: Any, root: Path) -> dict[str, Any]:
    sanitize_fn = _rm_attr("_sanitize_text", _sanitize_text)
    if hasattr(card, "model_dump"):
        data = card.model_dump()
    elif isinstance(card, dict):
        data = dict(card)
    else:
        return {}
    out: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, str):
            out[key] = sanitize_fn(val, root)[:400]
        elif isinstance(val, list):
            out[key] = [
                sanitize_fn(item, root)[:240] if isinstance(item, str) else item
                for item in val[:12]
            ]
        else:
            out[key] = val
    return out
