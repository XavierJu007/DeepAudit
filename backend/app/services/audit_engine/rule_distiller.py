"""Distill human-triaged findings into isolated private-pack YAML rules."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from .impact_cone import _canonical_cwe_or_type, _clean_rel_path
from .project_security_memory import _clean_triage_text

_VALID_VERDICTS: frozenset[str] = frozenset({"confirmed", "false_positive"})
_SAFE_SLUG_RE = re.compile(r"^[a-z0-9_-]+$")
_NON_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_IDENT_CHAIN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_MAX_PATTERN_CHARS = 200
_MAX_TEXT_CHARS = 500

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".scala": "scala",
    ".swift": "swift",
    ".vue": "html",
    ".html": "html",
    ".htm": "html",
    ".xml": "xml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".sql": "sql",
    ".sh": "bash",
}

_PRIVATE_REL_DIR = Path("packs") / "private" / "distilled_rules"
_GITIGNORE_REMINDER = (
    "Add 'packs/private/' to .gitignore before committing to keep distilled rules private."
)


def _redact_text(raw: Any, *, max_len: int = _MAX_TEXT_CHARS) -> str:
    return _clean_triage_text(raw, max_len=max_len)


def _normalize_verdict(verdict: str) -> str:
    norm = str(verdict or "").replace("\x00", "").strip().lower()
    if norm not in _VALID_VERDICTS:
        raise ValueError(f"Invalid verdict {verdict!r}; expected one of {sorted(_VALID_VERDICTS)}")
    return norm


def _reject_traversal_tokens(raw: Any, *, field_name: str) -> str:
    text = str(raw or "")
    if "\x00" in text:
        raise ValueError(f"{field_name} contains null byte")
    if ".." in text or "/" in text or "\\" in text:
        raise ValueError(f"{field_name} contains unsafe path characters")
    return text.strip()


def _slugify(raw: str, *, fallback: str = "finding", max_len: int = 32) -> str:
    cleaned = _NON_SLUG_RE.sub("-", raw.casefold()).strip("-_")
    if not cleaned:
        return fallback
    return cleaned[:max_len].strip("-_") or fallback


def _extract_snippet(finding: Mapping[str, Any]) -> str:
    direct = finding.get("code_snippet")
    if isinstance(direct, str) and direct.strip():
        return direct
    chain = finding.get("evidence_chain")
    if isinstance(chain, list):
        for step in reversed(chain):
            if isinstance(step, Mapping):
                snippet = step.get("code_snippet")
                if isinstance(snippet, str) and snippet.strip():
                    return snippet
    context = finding.get("code_context")
    if isinstance(context, str) and context.strip():
        return context
    return ""


def _infer_language(finding: Mapping[str, Any], file_path: str) -> str:
    explicit = str(finding.get("language") or "").replace("\x00", "").strip().lower()
    if explicit and _SAFE_SLUG_RE.fullmatch(explicit):
        return explicit
    suffix = Path(file_path).suffix.lower() if file_path else ""
    return _EXT_TO_LANGUAGE.get(suffix, "python")


def _map_severity(raw: Any) -> str:
    sev = str(raw or "").strip().lower()
    if sev in {"critical", "high", "error"}:
        return "error"
    if sev in {"low", "info", "informational", "hint"}:
        return "info"
    return "warning"


def _build_ast_pattern(snippet: str, symbol_name: str) -> str:
    redacted = _redact_text(snippet, max_len=2000)
    for line in redacted.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        if stripped != "[REDACTED]":
            return stripped[:_MAX_PATTERN_CHARS]
    cleaned_sym = symbol_name.split("(", 1)[0].strip().replace("::", ".").replace("#", ".")
    if cleaned_sym and _IDENT_CHAIN_RE.fullmatch(cleaned_sym):
        return f"{cleaned_sym}($$$)"
    return "$EXPR"


def _build_rule_id(
    verdict: str,
    cwe_or_type: str,
    finding: Mapping[str, Any],
    *,
    file_path: str,
    symbol_name: str,
    pattern_or_sig: str,
) -> str:
    raw_explicit = finding.get("rule_id")
    if raw_explicit is not None and str(raw_explicit).strip():
        explicit = _reject_traversal_tokens(raw_explicit, field_name="rule_id")
        slug = _slugify(explicit, fallback="", max_len=64)
        if not slug or not _SAFE_SLUG_RE.fullmatch(slug):
            raise ValueError(f"Invalid rule_id slug: {raw_explicit!r}")
        return slug

    raw_finding_id = finding.get("finding_id")
    if raw_finding_id is not None and str(raw_finding_id).strip():
        _reject_traversal_tokens(raw_finding_id, field_name="finding_id")

    prefix = "tp" if verdict == "confirmed" else "fp"
    cwe_slug = _slugify(cwe_or_type, fallback="finding", max_len=24)
    fp = str(finding.get("fingerprint") or "").replace("\x00", "").strip()
    digest_input = "|".join((verdict, cwe_or_type, file_path, symbol_name, fp, pattern_or_sig))
    digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:10]
    rule_id = f"distilled-{prefix}-{cwe_slug}-{digest}"
    if not _SAFE_SLUG_RE.fullmatch(rule_id):
        raise ValueError(f"Generated unsafe rule_id: {rule_id!r}")
    return rule_id


def _is_private_pack_gitignored(repo_root: Path) -> bool:
    gitignore_path = repo_root / ".gitignore"
    if not gitignore_path.is_file() or gitignore_path.is_symlink():
        return False
    accepted = {
        "packs",
        "packs/",
        "packs/*",
        "packs/**",
        "packs/private",
        "packs/private/",
        "packs/private/*",
        "packs/private/**",
        "packs/private/distilled_rules",
        "packs/private/distilled_rules/",
        "packs/private/distilled_rules/*",
        "packs/private/distilled_rules/**",
    }
    try:
        lines = gitignore_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        normalized = line.lstrip("/")
        if normalized in accepted:
            return True
    return False


def _resolve_private_target_path(repo_root: Path, rule_id: str) -> tuple[Path, Path]:
    if not _SAFE_SLUG_RE.fullmatch(rule_id):
        raise ValueError(f"Unsafe rule_id: {rule_id!r}")
    raw_root = str(repo_root)
    if "\x00" in raw_root:
        raise ValueError("repo_root contains null byte")
    root_resolved = Path(repo_root).resolve(strict=False)

    # Walk each segment under repo_root and refuse any symlink component.
    cursor = root_resolved
    for part in _PRIVATE_REL_DIR.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError(f"Refusing symlink inside private pack path: {part}")

    base_dir_candidate = cursor.resolve(strict=False)
    try:
        base_dir_candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rules directory escapes repo_root") from exc

    base_dir_candidate.mkdir(parents=True, exist_ok=True)
    if base_dir_candidate.is_symlink():
        raise ValueError("Refusing symlink distilled rules directory")
    base_dir_resolved = base_dir_candidate.resolve(strict=True)
    try:
        base_dir_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rules directory escapes repo_root") from exc

    filename = f"{rule_id}.yml"
    target = base_dir_resolved / filename
    if target.is_symlink():
        raise ValueError(f"Refusing to follow symlink target: {filename}")
    target_resolved = target.resolve(strict=False)
    if target_resolved.parent != base_dir_resolved:
        raise ValueError("Distilled rule target escapes private distilled_rules directory")
    try:
        target_resolved.relative_to(base_dir_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rule target escapes private distilled_rules directory") from exc
    return root_resolved, target_resolved


def _validate_yaml(yaml_text: str, *, rule_kind: str) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Distilled rule YAML failed to parse: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Distilled rule YAML must decode to a mapping")
    if rule_kind == "ast_grep":
        if not all(parsed.get(key) for key in ("id", "language", "rule")):
            raise ValueError("Distilled ast_grep YAML requires id, language, and rule")
    elif not all(parsed.get(key) for key in ("id", "kind", "verdict", "match", "action")):
        raise ValueError("Distilled defense_suppression YAML missing required fields")
    return parsed


def _write_no_follow(target: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def distill_finding_to_private_pack(
    finding: Mapping[str, Any],
    *,
    verdict: str,
    triage_reason: str = "",
    repo_root: Path,
) -> dict[str, Any]:
    """Distill a triaged finding into an isolated YAML rule under packs/private/distilled_rules/."""
    if not isinstance(finding, Mapping):
        raise TypeError("finding must be a mapping")
    norm_verdict = _normalize_verdict(verdict)
    raw_file_path = finding.get("file_path")
    if raw_file_path is not None and "\x00" in str(raw_file_path):
        raise ValueError("file_path contains null byte")
    safe_file_path = _clean_rel_path(str(raw_file_path or ""))
    raw_symbol = str(finding.get("symbol_name") or finding.get("symbol") or "")
    if "\x00" in raw_symbol:
        raise ValueError("symbol_name contains null byte")
    safe_symbol = _redact_text(raw_symbol, max_len=160)
    cwe_or_type = _canonical_cwe_or_type(finding) or "finding"
    redacted_reason = _redact_text(triage_reason, max_len=_MAX_TEXT_CHARS)
    redacted_note = _redact_text(
        finding.get("note") or finding.get("triage_note") or "",
        max_len=_MAX_TEXT_CHARS,
    )
    redacted_title = _redact_text(finding.get("title") or cwe_or_type, max_len=200)
    snippet = _extract_snippet(finding)
    safe_fp = _redact_text(finding.get("fingerprint") or "", max_len=128)

    if norm_verdict == "confirmed":
        rule_kind = "ast_grep"
        language = _infer_language(finding, safe_file_path)
        pattern = _build_ast_pattern(snippet, safe_symbol)
        rule_id = _build_rule_id(
            norm_verdict,
            cwe_or_type,
            finding,
            file_path=safe_file_path,
            symbol_name=safe_symbol,
            pattern_or_sig=pattern,
        )
        message = f"Potential {cwe_or_type}: {redacted_title}"
        if redacted_reason:
            message = f"{message} ({redacted_reason})"
        document: dict[str, Any] = {
            "id": rule_id,
            "language": language,
            "severity": _map_severity(finding.get("severity")),
            "message": _redact_text(message, max_len=_MAX_TEXT_CHARS),
            "metadata": {
                "source": "shadowlens_hitl_distill",
                "verdict": norm_verdict,
                "cwe": cwe_or_type,
                "triage_reason": redacted_reason,
                "file_path": safe_file_path,
                "symbol_name": safe_symbol,
                "note": redacted_note,
            },
            "rule": {"pattern": pattern},
        }
    else:
        rule_kind = "defense_suppression"
        redacted_sig = " ".join(_redact_text(snippet, max_len=240).split())
        rule_id = _build_rule_id(
            norm_verdict,
            cwe_or_type,
            finding,
            file_path=safe_file_path,
            symbol_name=safe_symbol,
            pattern_or_sig=redacted_sig,
        )
        document = {
            "id": rule_id,
            "kind": "defense_suppression",
            "verdict": norm_verdict,
            "cwe": cwe_or_type,
            "match": {
                "fingerprint": safe_fp,
                "file_path": safe_file_path,
                "symbol_name": safe_symbol,
                "code_signature": redacted_sig,
            },
            "triage_reason": redacted_reason,
            "note": redacted_note,
            "action": "suppress_in_critic",
            "metadata": {
                "source": "shadowlens_hitl_distill",
                "private_pack_only": True,
            },
        }

    yaml_text = yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
    _validate_yaml(yaml_text, rule_kind=rule_kind)

    root_resolved, target_path = _resolve_private_target_path(repo_root, rule_id)
    _write_no_follow(target_path, yaml_text)

    relative_path = f"{_PRIVATE_REL_DIR.as_posix()}/{rule_id}.yml"
    gitignored_reminder = (
        None if _is_private_pack_gitignored(root_resolved) else _GITIGNORE_REMINDER
    )
    return {
        "rule_id": rule_id,
        "rule_kind": rule_kind,
        "relative_path": relative_path,
        "verdict": norm_verdict,
        "triage_reason": redacted_reason,
        "yaml_preview": yaml_text,
        "private_pack_isolated": True,
        "gitignored_reminder": gitignored_reminder,
    }


__all__ = [
    "distill_finding_to_private_pack",
]
