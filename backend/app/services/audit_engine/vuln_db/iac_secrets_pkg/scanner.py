"""Repository file classification and top-level IaC + redacted secret scanner."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from .ci_and_terraform import _scan_gha, _scan_terraform
from .common import (
    _LOCKFILES,
    _MAX_FILE_BYTES,
    _SEVERITY_RANK,
    _SKIP_DIRS,
    _iac_attr,
    _safe_rel_path,
)
from .containers_and_env import _scan_compose, _scan_dockerfile, _scan_dotenv, _scan_helm_values
from .k8s import _scan_k8s
from .secrets import _scan_secrets_in_text


def _classify_iac(rel_posix: str, text: str) -> str | None:
    lower_rel = rel_posix.lower()
    name = PurePosixPath(rel_posix).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name.startswith(("docker-compose", "compose")) and name.endswith((".yml", ".yaml")):
        return "compose"
    if ".github/workflows/" in lower_rel and name.endswith((".yml", ".yaml")):
        return "gha"
    if name.endswith(".tf"):
        return "terraform"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        if not any(
            marker in name
            for marker in (".example", ".sample", ".template", ".dist", ".defaults", ".schema")
        ) and not name.startswith(("example.", "sample.", "template.")):
            return "dotenv"
        return None
    if (
        name in {"values.yaml", "values.yml"}
        or (name.startswith(("values-", "values.")) and name.endswith((".yaml", ".yml")))
    ) and not any(marker in name for marker in ("example", "sample", "template")):
        return "helm_values"
    if name.endswith((".yml", ".yaml")) and "apiVersion:" in text and "kind:" in text:
        return "k8s"
    return None


def scan_iac_and_secrets(
    project_root: Path,
    rel_paths: Iterable[str],
    *,
    max_findings: int = 80,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan repository files for IaC misconfigurations and hardcoded secrets (always redacted)."""
    try:
        root = Path(project_root).resolve(strict=False)
        if not root.is_dir():
            return [], []
    except (OSError, UnicodeError, ValueError):
        return [], []
    bound = max(1, max_findings)

    safe_rel_fn = _iac_attr("_safe_rel_path", _safe_rel_path)
    skip_dirs: frozenset[str] = _iac_attr("_SKIP_DIRS", _SKIP_DIRS)
    max_file_bytes: int = _iac_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES)
    lockfiles: frozenset[str] = _iac_attr("_LOCKFILES", _LOCKFILES)
    severity_rank: dict[str, int] = _iac_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    classify_fn = _iac_attr("_classify_iac", _classify_iac)
    scan_dockerfile = _iac_attr("_scan_dockerfile", _scan_dockerfile)
    scan_compose = _iac_attr("_scan_compose", _scan_compose)
    scan_k8s = _iac_attr("_scan_k8s", _scan_k8s)
    scan_gha = _iac_attr("_scan_gha", _scan_gha)
    scan_terraform = _iac_attr("_scan_terraform", _scan_terraform)
    scan_dotenv = _iac_attr("_scan_dotenv", _scan_dotenv)
    scan_helm_values = _iac_attr("_scan_helm_values", _scan_helm_values)
    scan_secrets = _iac_attr("_scan_secrets_in_text", _scan_secrets_in_text)

    iac_findings: list[dict[str, Any]] = []
    secret_findings: list[dict[str, Any]] = []
    iac_seen: set[tuple[str, int, str]] = set()
    secret_seen: set[tuple[str, int, str]] = set()
    visited: set[str] = set()

    for raw_rel in rel_paths:
        rel_posix = str(safe_rel_fn(raw_rel, root))
        if not rel_posix or rel_posix in visited:
            continue
        visited.add(rel_posix)
        parts = PurePosixPath(rel_posix).parts
        if any(part in skip_dirs for part in parts):
            continue
        candidate = root / rel_posix
        try:
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            if resolved.stat().st_size > max_file_bytes:
                continue
            raw_bytes = resolved.read_bytes()
        except (OSError, UnicodeError, ValueError):
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")
        if not text:
            continue

        iac_kind = classify_fn(rel_posix, text)
        if iac_kind is not None:
            lines = text.splitlines()
            if iac_kind == "dockerfile":
                scan_dockerfile(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "compose":
                scan_compose(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "k8s":
                scan_k8s(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "gha":
                scan_gha(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "terraform":
                scan_terraform(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "dotenv":
                scan_dotenv(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "helm_values":
                scan_helm_values(rel_posix, lines, iac_findings, iac_seen)

        from ..rules_packs.cloud_cicd_and_supply_chain import scan_cloud_cicd_rules

        for cicd_hit in scan_cloud_cicd_rules(rel_posix, text):
            rule_id = str(cicd_hit.get("rule_id") or cicd_hit.get("pattern_id") or "")
            line_no = int(cicd_hit.get("line") or 0)
            key = (rel_posix, line_no, rule_id)
            if key in iac_seen:
                continue
            iac_seen.add(key)
            normalized = dict(cicd_hit)
            normalized.setdefault("rule_id", rule_id)
            normalized.setdefault("severity", "medium")
            iac_findings.append(normalized)

        filename = PurePosixPath(rel_posix).name
        if filename not in lockfiles:
            scan_secrets(rel_posix, text, root, secret_findings, secret_seen)

    iac_findings.sort(
        key=lambda f: (
            -severity_rank.get(f["severity"], 0),
            f["file_path"],
            f["line"],
            f["rule_id"],
        )
    )
    secret_findings.sort(
        key=lambda f: (
            -severity_rank.get(f["severity"], 0),
            f["file_path"],
            f["line"],
            f["rule_id"],
        )
    )
    return iac_findings[:bound], secret_findings[:bound]
