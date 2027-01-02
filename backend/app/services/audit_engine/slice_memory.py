"""Deterministic slice fingerprinting and cached-finding validation for slice audit reuse."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

_AUTH_ROUTE_CONFIG_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"auth[a-z0-9_.-]*|authz[a-z0-9_.-]*|security[a-z0-9_.-]*|"
    r"middleware[a-z0-9_.-]*|filters?[a-z0-9_.-]*|interceptors?[a-z0-9_.-]*|"
    r"guards?[a-z0-9_.-]*|polic(?:y|ies)[a-z0-9_.-]*|rbac[a-z0-9_.-]*|"
    r"acl[a-z0-9_.-]*|permissions?[a-z0-9_.-]*|roles?[a-z0-9_.-]*|"
    r"session[a-z0-9_.-]*|jwt[a-z0-9_.-]*|oauth[a-z0-9_.-]*|"
    r"csrf[a-z0-9_.-]*|cors[a-z0-9_.-]*|login[a-z0-9_.-]*|sso[a-z0-9_.-]*|"
    r"routes?[a-z0-9_.-]*|router[a-z0-9_.-]*|routing[a-z0-9_.-]*|urls?[a-z0-9_.-]*|"
    r"gateway[a-z0-9_.-]*|proxy[a-z0-9_.-]*|config[a-z0-9_.-]*|settings?[a-z0-9_.-]*|"
    r"application(?:\.[a-z0-9_-]+)?|bootstrap[a-z0-9_.-]*|"
    r"web\.xml|struts\.xml|shiro\.ini|spring-security[a-z0-9_.-]*|"
    r"(?:main|app|server|index)\.(?:py|go|ts|tsx|js|jsx|java|kt|php|rb|rs|cs)"
    r")(?:/|$)",
    re.I,
)

_MANIFEST_FILENAMES = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "composer.json",
        "composer.lock",
        "cargo.toml",
        "cargo.lock",
        "gemfile",
        "gemfile.lock",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".env",
        ".env.example",
        "nginx.conf",
        "caddyfile",
    }
)

_CONFIG_EXTENSIONS = frozenset(
    {".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml"}
)

_PATH_FIELD_KEYS = frozenset(
    {
        "file_path",
        "sink_file",
        "entrypoint_file",
        "manifest_path",
        "source_file",
    }
)

_UNIX_HOST_PATH_TEXT_RE = re.compile(
    r"(?:^|(?<=[\s(\['\"`=:])|(?<=file://))"
    r"(?:/Users|/home|/private/var/folders|/var/folders|/root)/[^\s'\"<>]+"
)
_OTHER_HOST_PATH_TEXT_RE = re.compile(
    r"(?:"
    r"[A-Za-z]:\\(?:Users|Windows|Program Files)\\[^\s'\"<>]+"
    r"|(?:unix|npipe)://[^\s'\"<>]+"
    r")",
    re.I,
)


def _contains_host_path_text(value: str) -> bool:
    return bool(_UNIX_HOST_PATH_TEXT_RE.search(value) or _OTHER_HOST_PATH_TEXT_RE.search(value))


_MAX_DISK_SCAN_FILES = 5000
_MAX_HASH_BYTES = 2 * 1024 * 1024


def _normalize_rel_path(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.replace("\\", "/").strip()
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    while text.startswith("./"):
        text = text[2:]
    return text


def _is_safe_rel_path(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    text = raw.strip()
    if not text or "\x00" in text:
        return False
    if text.startswith(("/", "\\", "~")):
        return False
    if PureWindowsPath(text).drive:
        return False
    posix_text = text.replace("\\", "/")
    parsed = PurePosixPath(posix_text)
    if parsed.is_absolute():
        return False
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return False
    return True


def _is_auth_route_config_path(rel_path: str) -> bool:
    if not rel_path:
        return False
    lower = rel_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in _MANIFEST_FILENAMES:
        return True
    if basename.startswith(("dockerfile.", "docker-compose.", "compose.", "application.")):
        return True
    if _AUTH_ROUTE_CONFIG_PATH_RE.search(lower):
        return True
    suffix = PurePosixPath(basename).suffix
    if suffix in _CONFIG_EXTENSIONS and any(
        token in lower for token in ("config", "security", "auth", "route", "policy", "rbac", "web")
    ):
        return True
    return False


def _sha256_disk_file(root: Path, rel_path: str) -> str | None:
    if not root.is_dir() or not _is_safe_rel_path(rel_path):
        return None
    try:
        resolved_root = root.resolve(strict=True)
        candidate = (resolved_root / rel_path).resolve(strict=True)
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            return None
        if candidate.stat().st_size > _MAX_HASH_BYTES:
            return f"oversized:{candidate.stat().st_size}"
        return hashlib.sha256(candidate.read_bytes()).hexdigest()
    except OSError:
        return None


def _collect_disk_auth_config_files(root: Path) -> set[str]:
    found: set[str] = set()
    if not root.is_dir():
        return found
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            name
            for name in sorted(dirnames)
            if name not in _SKIP_DIRS and not (current / name).is_symlink()
        ]
        for filename in sorted(filenames):
            scanned += 1
            if scanned > _MAX_DISK_SCAN_FILES:
                return found
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                rel = fpath.relative_to(root).as_posix()
            except ValueError:
                continue
            if _is_auth_route_config_path(rel):
                found.add(rel)
    return found


def _extract_recon_auth_paths(recon_model: dict[str, Any] | None) -> set[str]:
    paths: set[str] = set()
    if not isinstance(recon_model, dict):
        return paths
    for section, key in (
        ("defenses", "file_path"),
        ("entrypoints", "file_path"),
        ("route_anomalies", "file_path"),
        ("business_logic_anomalies", "file_path"),
        ("iac_findings", "file_path"),
        ("dependency_cves", "manifest_path"),
    ):
        items = recon_model.get(section)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                rel = _normalize_rel_path(item.get(key))
                if rel and _is_safe_rel_path(rel):
                    paths.add(rel)
    return paths


def _extract_recon_structural_digest(recon_model: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(recon_model, dict):
        return {}
    frameworks = sorted(
        str(f).strip() for f in (recon_model.get("frameworks") or ()) if str(f).strip()
    )
    defenses = sorted(
        (
            _normalize_rel_path(item.get("file_path")),
            str(item.get("category") or ""),
            str(item.get("name") or ""),
            str(item.get("scope") or ""),
        )
        for item in (recon_model.get("defenses") or ())
        if isinstance(item, dict)
    )
    route_anomalies = sorted(
        (
            _normalize_rel_path(item.get("file_path")),
            str(item.get("method") or ""),
            str(item.get("path") or ""),
            str(item.get("guard_status") or ""),
        )
        for item in (recon_model.get("route_anomalies") or ())
        if isinstance(item, dict)
    )
    entrypoints = sorted(
        (
            _normalize_rel_path(item.get("file_path")),
            str(item.get("symbol") or ""),
            str(item.get("kind") or ""),
        )
        for item in (recon_model.get("entrypoints") or ())
        if isinstance(item, dict)
    )
    return {
        "frameworks": frameworks,
        "defenses": defenses,
        "route_anomalies": route_anomalies,
        "entrypoints": entrypoints,
    }


def compute_auth_route_config_fingerprint(
    root: Path,
    recon_model: dict[str, Any] | None,
    file_hashes: dict[str, str],
    *,
    rule_version: str = "v12",
    audit_profile: str = "standard",
    audit_domain: str = "security",
) -> str:
    """Hash repo auth/route/middleware/filter/config/manifest state + rule_version + audit_profile."""
    norm_hashes: dict[str, str] = {}
    for raw_path, sha in (file_hashes or {}).items():
        rel = _normalize_rel_path(raw_path)
        clean_sha = str(sha or "").strip()
        if rel and clean_sha:
            norm_hashes[rel] = clean_sha

    candidate_paths: set[str] = {rel for rel in norm_hashes if _is_auth_route_config_path(rel)}
    candidate_paths.update(_extract_recon_auth_paths(recon_model))
    if isinstance(root, Path):
        candidate_paths.update(_collect_disk_auth_config_files(root))

    hashed_files: list[list[str]] = []
    for rel in sorted(candidate_paths):
        file_sha = norm_hashes.get(rel)
        if not file_sha and isinstance(root, Path):
            file_sha = _sha256_disk_file(root, rel)
        if file_sha:
            hashed_files.append([rel, file_sha])

    payload = {
        "version": "auth_route_cfg_v2",
        "rule_version": str(rule_version or "v12").strip(),
        "audit_profile": str(audit_profile or "standard").strip().lower(),
        "audit_domain": str(audit_domain or "security").strip().lower(),
        "files": hashed_files,
        "recon": _extract_recon_structural_digest(recon_model),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_summary_fields(sym_key: str, record: Any) -> tuple[str, str]:
    """Return (normalized_file_path, callee_summary_sha256) from a summary record or dict."""
    if isinstance(record, dict):
        file_path = _normalize_rel_path(record.get("file_path"))
        callee_sha = str(record.get("callee_summary_sha256") or "").strip()
        return file_path, callee_sha
    file_path = _normalize_rel_path(getattr(record, "file_path", ""))
    callee_sha = str(getattr(record, "callee_summary_sha256", "") or "").strip()
    if not file_path and "::" in sym_key:
        file_path = _normalize_rel_path(sym_key.split("::", 1)[0])
    return file_path, callee_sha


def compute_slice_fingerprint(
    target_files: list[str],
    file_hashes: dict[str, str],
    compositional_summaries: dict[str, Any],
    auth_config_fp: str,
    *,
    rule_version: str = "v12",
    audit_domain: str = "security",
) -> str:
    """Hash sorted target file SHAs + sorted matching callee_summary_sha256 + auth_config_fp + rule_version."""
    norm_hashes: dict[str, str] = {}
    for raw_path, sha in (file_hashes or {}).items():
        rel = _normalize_rel_path(raw_path)
        clean_sha = str(sha or "").strip()
        if rel and clean_sha:
            norm_hashes[rel] = clean_sha

    sorted_targets = sorted(
        {norm for raw in (target_files or ()) if (norm := _normalize_rel_path(raw))}
    )
    target_set = set(sorted_targets)

    matched_callees: list[list[str]] = []
    for sym_key, record in (compositional_summaries or {}).items():
        key_str = str(sym_key or "").strip()
        if not key_str:
            continue
        file_path, callee_sha = _extract_summary_fields(key_str, record)
        matches_target = file_path in target_set or any(
            key_str.startswith(f"{rel}::") or key_str.startswith(f"{rel}:") for rel in target_set
        )
        if not matches_target:
            continue
        matched_callees.append([key_str, callee_sha])

    payload = {
        "version": "slice_fp_v2",
        "rule_version": str(rule_version or "v12").strip(),
        "audit_domain": str(audit_domain or "security").strip().lower(),
        "auth_config_fp": str(auth_config_fp or "").strip(),
        "targets": [[rel, norm_hashes.get(rel, "<missing>")] for rel in sorted_targets],
        "callee_summaries": sorted(matched_callees),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _contains_unsafe_value(value: Any, *, key_name: str = "") -> bool:
    if isinstance(value, str):
        if key_name in _PATH_FIELD_KEYS:
            if not _is_safe_rel_path(value):
                return True
        if _contains_host_path_text(value):
            return True
        return False
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                return True
            if v is None:
                continue
            if _contains_unsafe_value(v, key_name=k):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_unsafe_value(elem) for elem in value)
    return False


def validate_cached_slice_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter cached findings, rejecting non-dict entries, path traversal, and host paths."""
    if not isinstance(findings, list):
        return []
    validated: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        file_path = item.get("file_path")
        if file_path is not None and not _is_safe_rel_path(file_path):
            continue
        evidence_chain = item.get("evidence_chain")
        if evidence_chain is not None:
            if not isinstance(evidence_chain, list) or any(
                not isinstance(step, dict) for step in evidence_chain
            ):
                continue
        if _contains_unsafe_value(item):
            continue
        copied = copy.deepcopy(item)
        if isinstance(copied.get("file_path"), str):
            copied["file_path"] = _normalize_rel_path(copied["file_path"])
        if isinstance(copied.get("evidence_chain"), list):
            for step in copied["evidence_chain"]:
                if isinstance(step, dict) and isinstance(step.get("file_path"), str):
                    step["file_path"] = _normalize_rel_path(step["file_path"])
        validated.append(copied)
    return validated


__all__ = [
    "compute_auth_route_config_fingerprint",
    "compute_slice_fingerprint",
    "validate_cached_slice_findings",
]
