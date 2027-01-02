"""Data-plane loader for optional external prompt and SAST rule packs.

When ``SHADOWLENS_PACK_DIR`` is unset or empty, this module returns an inert
``ExternalPack`` that introduces zero behavior change to the built-in engine.

Anti-leak guarantees:
- External prompt text is kept in memory only and redacted before any
  checkpoint serialization via ``redact_checkpoint_history``.
- ``ExternalRuleFile`` never exposes host filesystem paths.
- ``status_summary()`` and ``ExternalPackError`` never include host paths,
  raw prompt text, or raw rule YAML bodies.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

EXTERNAL_PROMPT_PLACEHOLDER = "[EXTERNAL_PROMPT_REDACTED]"

ALLOWED_PROMPT_ROLES: frozenset[str] = frozenset(
    {
        "architect",
        "hunter.sast_cluster",
        "hunter.entrypoint_module",
        "hunter.sink_family",
        "hunter.variant_expansion",
        "hunter.call_chain",
        "hunter.second_order",
        "hunter.business_logic",
        "critic",
        "verifier",
    }
)

_ALLOWED_PROMPT_MODES: frozenset[str] = frozenset({"append", "replace"})
_YAML_SUFFIXES: frozenset[str] = frozenset({".yml", ".yaml"})
_VERSION_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+][0-9A-Za-z.-]+)?$")
_WILDCARD_RE = re.compile(r"^v?(\d+)(?:\.(\d+|\*|x|X))?(?:\.(\d+|\*|x|X))?$")
_CLAUSE_OP_RE = re.compile(r"^(>=|<=|!=|==|=|>|<|\^|~)\s*(.+)$")


def _parse_version_tuple(raw: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.match(raw.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2) or 0), int(match.group(3) or 0))


def _parse_version_parts(raw: str) -> tuple[int, int | None, int | None] | None:
    match = _VERSION_RE.match(raw.strip())
    if not match:
        return None
    minor = int(match.group(2)) if match.group(2) is not None else None
    patch = int(match.group(3)) if match.group(3) is not None else None
    return (int(match.group(1)), minor, patch)


def _current_core_version() -> str:
    from app.core.config import settings as app_settings

    value = getattr(app_settings, "SHADOWLENS_CORE_VERSION", None) or getattr(
        app_settings, "APP_VERSION", "1.0.0"
    )
    return str(value).strip() or "1.0.0"


def _evaluate_clause(core: tuple[int, int, int], clause: str) -> bool:
    token = clause.strip()
    if not token:
        raise ExternalPackError("External pack manifest 'core_version' constraint is invalid")
    if token in {"*", "x", "X"}:
        return True

    op_match = _CLAUSE_OP_RE.match(token)
    if op_match:
        op, rhs = op_match.group(1), op_match.group(2).strip()
        parts = _parse_version_parts(rhs)
        if parts is None:
            raise ExternalPackError("External pack manifest 'core_version' constraint is invalid")
        major, minor, patch = parts
        target = (major, minor or 0, patch or 0)
        if op == ">=":
            return core >= target
        if op == "<=":
            return core <= target
        if op == ">":
            return core > target
        if op == "<":
            return core < target
        if op in {"==", "="}:
            return core == target
        if op == "!=":
            return core != target
        if op == "^":
            if major > 0:
                upper = (major + 1, 0, 0)
            elif minor is not None and minor > 0:
                upper = (0, minor + 1, 0)
            elif patch is not None:
                upper = (0, 0, patch + 1)
            elif minor is not None:
                upper = (0, 1, 0)
            else:
                upper = (1, 0, 0)
            return target <= core < upper
        if op == "~":
            upper = (major + 1, 0, 0) if minor is None else (major, minor + 1, 0)
            return target <= core < upper

    wildcard_match = _WILDCARD_RE.match(token)
    if wildcard_match:
        g1, g2, g3 = wildcard_match.groups()
        if any(part in {"*", "x", "X"} for part in (g2, g3)):
            if g2 in {"*", "x", "X"} and g3 is not None and g3 not in {"*", "x", "X"}:
                raise ExternalPackError(
                    "External pack manifest 'core_version' constraint is invalid"
                )
            if core[0] != int(g1):
                return False
            if g2 is not None and g2 not in {"*", "x", "X"} and core[1] != int(g2):
                return False
            return True

    exact = _parse_version_tuple(token)
    if exact is None:
        raise ExternalPackError("External pack manifest 'core_version' constraint is invalid")
    return core == exact


def _check_core_version_constraint(constraint: str, core_version: str) -> bool:
    core = _parse_version_tuple(core_version)
    if core is None:
        raise ExternalPackError("Unable to parse current core version")
    clauses = constraint.split(",")
    if not clauses or any(not item.strip() for item in clauses):
        raise ExternalPackError("External pack manifest 'core_version' constraint is invalid")
    return all(_evaluate_clause(core, item) for item in clauses)


class ExternalPackError(ValueError):
    """Sanitized pack loading/validation error (never exposes host paths or pack contents)."""

    def __init__(self, safe_reason: str):
        super().__init__(safe_reason)
        self.safe_reason = safe_reason


class PackSettings(BaseSettings):
    """Lightweight environment configuration for the Data Plane pack loader."""

    model_config = SettingsConfigDict(extra="ignore")

    SHADOWLENS_PACK_DIR: str = ""
    SHADOWLENS_PACK_FAIL_CLOSED: bool = False


@dataclass(frozen=True, slots=True)
class PromptOverride:
    role_key: str
    mode: Literal["append", "replace"]
    content: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class ResolvedPrompt:
    content: str = field(repr=False)
    is_external: bool


@dataclass(frozen=True, slots=True)
class ExternalRuleFile:
    engine: Literal["semgrep", "ast_grep"]
    content_sha256: str
    content: str = field(repr=False)
    mask_rule_ids: bool = True


class ExternalPack:
    """In-memory representation of an optional external prompt & SAST rule pack."""

    def __init__(
        self,
        *,
        loaded: bool = False,
        pack_id: str | None = None,
        version: str | None = None,
        enabled: bool = False,
        core_version: str | None = None,
        compatible: bool = True,
        mask_rule_ids: bool = True,
        prompts: dict[str, PromptOverride] | None = None,
        rules: tuple[ExternalRuleFile, ...] = (),
        vuln_patterns: tuple[dict[str, Any], ...] = (),
        vuln_cves: tuple[dict[str, Any], ...] = (),
        warnings: tuple[str, ...] = (),
    ):
        self.loaded = loaded
        self.pack_id = pack_id
        self.version = version
        self.enabled = enabled
        self.core_version = core_version
        self.compatible = compatible
        self.mask_rule_ids = mask_rule_ids
        self._prompts: dict[str, PromptOverride] = dict(prompts or {})
        self._rules: tuple[ExternalRuleFile, ...] = tuple(rules)
        self._vuln_patterns: tuple[dict[str, Any], ...] = tuple(vuln_patterns)
        self._vuln_cves: tuple[dict[str, Any], ...] = tuple(vuln_cves)
        self.warnings: tuple[str, ...] = tuple(warnings)

    @classmethod
    def inert(
        cls,
        *,
        pack_id: str | None = None,
        version: str | None = None,
        enabled: bool = False,
        core_version: str | None = None,
        compatible: bool = True,
        warnings: tuple[str, ...] = (),
    ) -> ExternalPack:
        return cls(
            loaded=False,
            pack_id=pack_id,
            version=version,
            enabled=enabled,
            core_version=core_version,
            compatible=compatible,
            mask_rule_ids=True,
            prompts={},
            rules=(),
            warnings=warnings,
        )

    def resolve_prompt(self, role_key: str, builtin_prompt: str) -> ResolvedPrompt:
        """Resolve the effective system prompt for a role without mutating built-ins."""
        override = self._prompts.get(role_key)
        if not self.loaded or override is None:
            return ResolvedPrompt(content=builtin_prompt, is_external=False)
        if override.mode == "replace":
            return ResolvedPrompt(content=override.content, is_external=True)
        # append mode
        if not builtin_prompt:
            return ResolvedPrompt(content=override.content, is_external=True)
        combined = f"{builtin_prompt.rstrip()}\n\n{override.content.lstrip()}"
        return ResolvedPrompt(content=combined, is_external=True)

    def external_rules(
        self, engine: Literal["semgrep", "ast_grep"] | None = None
    ) -> list[ExternalRuleFile]:
        """Return loaded external rule files, optionally filtered by SAST engine."""
        if not self.loaded:
            return []
        if engine is None:
            return list(self._rules)
        return [rule for rule in self._rules if rule.engine == engine]

    def external_vuln_patterns(self) -> list[dict[str, Any]]:
        """Return defensive copies of loaded private offline vulnerability code patterns."""
        if not self.loaded:
            return []
        return [copy.deepcopy(item) for item in self._vuln_patterns]

    def external_vuln_cves(self) -> list[dict[str, Any]]:
        """Return defensive copies of loaded private offline CVE/OSV advisories."""
        if not self.loaded:
            return []
        return [copy.deepcopy(item) for item in self._vuln_cves]

    def status_summary(self) -> dict[str, Any]:
        """Return sanitized read-only metadata without prompt text, rule bodies, or host paths."""
        return {
            "pack_loaded": self.loaded,
            "pack_id": self.pack_id,
            "core_version": self.core_version,
            "compatible": self.compatible,
            "prompt_override_count": len(self._prompts),
            "external_rule_count": len(self._rules),
        }

    def __repr__(self) -> str:
        return f"ExternalPack({self.status_summary()!r})"


def _resolve_confined_path(pack_root: Path, rel_path: str, *, expect_dir: bool = False) -> Path:
    """Resolve a manifest-relative path and enforce strict confinement inside ``pack_root``."""
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        raise ExternalPackError("Invalid path entry in external pack manifest")
    raw = Path(rel_path)
    if raw.is_absolute() or raw.drive or "\\" in rel_path:
        raise ExternalPackError(
            "Absolute or non-POSIX paths are forbidden in external pack manifest"
        )
    if ".." in raw.parts:
        raise ExternalPackError("Path traversal is forbidden in external pack manifest")
    candidate = pack_root / raw
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ExternalPackError("Referenced external pack resource does not exist") from exc
    except OSError as exc:
        raise ExternalPackError("Referenced external pack resource is inaccessible") from exc
    if not resolved.is_relative_to(pack_root):
        raise ExternalPackError("External pack resource escapes pack directory")
    if expect_dir:
        if not resolved.is_dir():
            raise ExternalPackError("Expected directory in external pack manifest")
    else:
        if not resolved.is_file():
            raise ExternalPackError("Expected regular file in external pack manifest")
    return resolved


def _iter_confined_yaml_files(pack_root: Path, rule_dir: Path) -> list[Path]:
    """Collect YAML files under ``rule_dir`` while rejecting any symlink escaping ``pack_root``."""
    files: list[Path] = []
    visited_dirs: set[Path] = set()

    def walk(directory: Path) -> None:
        if directory in visited_dirs:
            return
        visited_dirs.add(directory)
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise ExternalPackError("Failed to scan external pack rule directory") from exc
        for entry in entries:
            try:
                resolved = entry.resolve(strict=True)
            except OSError as exc:
                raise ExternalPackError(
                    "Unresolvable entry in external pack rule directory"
                ) from exc
            if not resolved.is_relative_to(pack_root):
                raise ExternalPackError("External pack rule entry escapes pack directory")
            if resolved.is_dir():
                walk(resolved)
            elif resolved.is_file() and entry.suffix.lower() in _YAML_SUFFIXES:
                files.append(resolved)

    walk(rule_dir)
    return files


def _validate_rule_yaml(engine: Literal["semgrep", "ast_grep"], content: str) -> None:
    """Validate external rule YAML syntax and required top-level structure."""
    if engine == "semgrep":
        try:
            document = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            raise ExternalPackError("Invalid Semgrep YAML syntax in external pack") from exc
        if not isinstance(document, dict):
            raise ExternalPackError("Semgrep rule file must be a YAML mapping")
        rules = document.get("rules")
        if not isinstance(rules, list) or not rules:
            raise ExternalPackError("Semgrep rule file requires a non-empty rules list")
        for item in rules:
            if not isinstance(item, dict) or not item.get("id"):
                raise ExternalPackError("Each external Semgrep rule requires an id")
        return

    try:
        documents = [doc for doc in yaml.safe_load_all(content) if doc is not None]
    except yaml.YAMLError as exc:
        raise ExternalPackError("Invalid ast-grep YAML syntax in external pack") from exc
    if not documents:
        raise ExternalPackError("ast-grep rule file is empty")
    for document in documents:
        if not isinstance(document, dict):
            raise ExternalPackError("ast-grep rule document must be a YAML mapping")
        if not all(document.get(key) for key in ("id", "language", "rule")):
            raise ExternalPackError("ast-grep rule document requires id, language, and rule")


def _load_pack_strict(raw_dir: str, *, fail_closed: bool = False) -> ExternalPack:
    try:
        pack_root = Path(raw_dir).resolve(strict=True)
    except OSError as exc:
        raise ExternalPackError("External pack directory is missing or inaccessible") from exc
    if not pack_root.is_dir():
        raise ExternalPackError("External pack path is not a directory")

    manifest_path = _resolve_confined_path(pack_root, "pack.yaml", expect_dir=False)
    try:
        manifest_raw = manifest_path.read_text(encoding="utf-8")
        manifest = yaml.safe_load(manifest_raw)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ExternalPackError("External pack manifest could not be parsed") from exc

    if not isinstance(manifest, dict):
        raise ExternalPackError("External pack manifest must be a YAML mapping")

    pack_id = manifest.get("pack_id")
    if (
        not isinstance(pack_id, str)
        or not pack_id.strip()
        or any(ch in pack_id for ch in "\r\n\x00")
    ):
        raise ExternalPackError("External pack manifest requires a valid pack_id")
    pack_id = pack_id.strip()

    raw_version = manifest.get("version")
    if isinstance(raw_version, bool) or not isinstance(raw_version, (str, int, float)):
        raise ExternalPackError("External pack manifest requires a valid version")
    version = str(raw_version).strip()
    if not version:
        raise ExternalPackError("External pack manifest requires a non-empty version")

    enabled = manifest.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ExternalPackError("External pack manifest 'enabled' must be a boolean")
    if not enabled:
        return ExternalPack.inert(pack_id=pack_id, version=version, enabled=False)

    raw_core_version = manifest.get("core_version")
    core_version: str | None = None
    if raw_core_version is not None:
        if (
            not isinstance(raw_core_version, str)
            or not raw_core_version.strip()
            or any(ch in raw_core_version for ch in "\r\n\x00")
        ):
            raise ExternalPackError(
                "External pack manifest 'core_version' must be a non-empty string"
            )
        core_version = raw_core_version.strip()
        current_version = _current_core_version()
        if not _check_core_version_constraint(core_version, current_version):
            reason = (
                f"core_version '{core_version}' is incompatible with core version "
                f"'{current_version}'"
            )
            if fail_closed:
                raise ExternalPackError(reason)
            warning = f"External pack disabled ({reason}); using built-in defaults."
            logger.warning("%s", warning)
            return ExternalPack.inert(
                pack_id=pack_id,
                version=version,
                enabled=True,
                core_version=core_version,
                compatible=False,
                warnings=(warning,),
            )

    # Parse prompt overrides
    raw_prompts = manifest.get("prompts")
    if raw_prompts is None:
        raw_prompts = {}
    if not isinstance(raw_prompts, dict):
        raise ExternalPackError("External pack manifest 'prompts' must be a mapping")

    prompts: dict[str, PromptOverride] = {}
    for role_key, spec in raw_prompts.items():
        if not isinstance(role_key, str) or role_key not in ALLOWED_PROMPT_ROLES:
            raise ExternalPackError("Unsupported prompt role key in external pack manifest")
        if not isinstance(spec, dict):
            raise ExternalPackError("Prompt override specification must be a mapping")
        rel_file = spec.get("file")
        if not isinstance(rel_file, str):
            raise ExternalPackError("Invalid path entry in external pack manifest")
        mode = spec.get("mode", "append")
        if mode not in _ALLOWED_PROMPT_MODES:
            raise ExternalPackError("Prompt override mode must be 'append' or 'replace'")
        prompt_path = _resolve_confined_path(pack_root, rel_file, expect_dir=False)
        try:
            content = prompt_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ExternalPackError("External prompt file could not be read as UTF-8") from exc
        if not content.strip():
            raise ExternalPackError("External prompt override file is empty")
        prompts[role_key] = PromptOverride(role_key=role_key, mode=mode, content=content)

    # Parse SAST rule packs
    raw_rules = manifest.get("rules")
    if raw_rules is None:
        raw_rules = {}
    if not isinstance(raw_rules, dict):
        raise ExternalPackError("External pack manifest 'rules' must be a mapping")

    mask_rule_ids = raw_rules.get("mask_rule_ids", True)
    if not isinstance(mask_rule_ids, bool):
        raise ExternalPackError("External pack manifest 'rules.mask_rule_ids' must be a boolean")

    loaded_rules: list[ExternalRuleFile] = []
    seen_rules: set[tuple[str, str]] = set()
    rule_specs: tuple[tuple[str, Literal["semgrep", "ast_grep"]], ...] = (
        ("semgrep_dirs", "semgrep"),
        ("ast_grep_dirs", "ast_grep"),
    )
    for field_name, engine in rule_specs:
        dirs = raw_rules.get(field_name)
        if dirs is None:
            dirs = []
        if not isinstance(dirs, list) or not all(isinstance(item, str) for item in dirs):
            raise ExternalPackError(
                f"External pack manifest 'rules.{field_name}' must be a list of strings"
            )
        for rel_dir in dirs:
            resolved_dir = _resolve_confined_path(pack_root, rel_dir, expect_dir=True)
            for yaml_file in _iter_confined_yaml_files(pack_root, resolved_dir):
                try:
                    content = yaml_file.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    raise ExternalPackError(
                        "External rule file could not be read as UTF-8"
                    ) from exc
                _validate_rule_yaml(engine, content)
                digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                dedup_key = (engine, digest)
                if dedup_key in seen_rules:
                    continue
                seen_rules.add(dedup_key)
                loaded_rules.append(
                    ExternalRuleFile(
                        engine=engine,
                        content_sha256=digest,
                        content=content,
                        mask_rule_ids=mask_rule_ids,
                    )
                )

    # Parse optional offline vulnerability knowledge base overlay
    raw_vuln_db = manifest.get("vuln_db")
    if raw_vuln_db is None:
        raw_vuln_db = {}
    if not isinstance(raw_vuln_db, dict):
        raise ExternalPackError("External pack manifest 'vuln_db' must be a mapping")

    vuln_patterns = _load_vuln_patterns(pack_root, raw_vuln_db.get("patterns"))
    vuln_cves = _load_vuln_cves(pack_root, raw_vuln_db.get("cves"))

    return ExternalPack(
        loaded=True,
        pack_id=pack_id,
        version=version,
        enabled=True,
        core_version=core_version,
        compatible=True,
        mask_rule_ids=mask_rule_ids,
        prompts=prompts,
        rules=tuple(loaded_rules),
        vuln_patterns=tuple(vuln_patterns),
        vuln_cves=tuple(vuln_cves),
    )


def _normalize_vuln_db_paths(raw_paths: Any, field_name: str) -> list[str]:
    if raw_paths is None:
        return []
    if isinstance(raw_paths, str):
        return [raw_paths]
    if isinstance(raw_paths, list) and all(isinstance(item, str) for item in raw_paths):
        return list(raw_paths)
    raise ExternalPackError(
        f"External pack manifest 'vuln_db.{field_name}' must be a path string or list of strings"
    )


def _load_vuln_patterns(pack_root: Path, raw_paths: Any) -> list[dict[str, Any]]:
    loaded: list[dict[str, Any]] = []
    for rel_path in _normalize_vuln_db_paths(raw_paths, "patterns"):
        resolved = _resolve_confined_path(pack_root, rel_path, expect_dir=False)
        if resolved.suffix.lower() not in _YAML_SUFFIXES:
            raise ExternalPackError("External vuln_db patterns file must be YAML")
        try:
            content = resolved.read_text(encoding="utf-8")
            document = yaml.safe_load(content)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ExternalPackError("External vuln_db patterns file could not be parsed") from exc
        if isinstance(document, dict):
            entries = document.get("patterns")
        elif isinstance(document, list):
            entries = document
        else:
            entries = None
        if not isinstance(entries, list):
            raise ExternalPackError("External vuln_db patterns file requires a patterns list")
        for item in entries:
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                raise ExternalPackError("Each external vuln_db pattern requires an id")
            loaded.append(copy.deepcopy(item))
    return loaded


def _load_vuln_cves(pack_root: Path, raw_paths: Any) -> list[dict[str, Any]]:
    loaded: list[dict[str, Any]] = []
    for rel_path in _normalize_vuln_db_paths(raw_paths, "cves"):
        resolved = _resolve_confined_path(pack_root, rel_path, expect_dir=False)
        if resolved.suffix.lower() != ".json":
            raise ExternalPackError("External vuln_db cves file must be JSON")
        try:
            content = resolved.read_text(encoding="utf-8")
            document = json.loads(content)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ExternalPackError("External vuln_db cves file could not be parsed") from exc
        if isinstance(document, list):
            entries = document
        elif isinstance(document, dict):
            if isinstance(document.get("advisories"), list):
                entries = document["advisories"]
            elif isinstance(document.get("vulns"), list):
                entries = document["vulns"]
            elif document.get("id"):
                entries = [document]
            else:
                entries = None
        else:
            entries = None
        if not isinstance(entries, list):
            raise ExternalPackError("External vuln_db cves file has unsupported structure")
        for item in entries:
            if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                raise ExternalPackError("Each external vuln_db CVE entry requires an id")
            loaded.append(copy.deepcopy(item))
    return loaded


def load_external_pack(settings: PackSettings | None = None) -> ExternalPack:
    """Load the configured external pack, or return an inert pack when unconfigured."""
    cfg = settings if settings is not None else PackSettings()
    pack_dir = (cfg.SHADOWLENS_PACK_DIR or "").strip()
    if not pack_dir:
        return ExternalPack.inert()
    try:
        return _load_pack_strict(pack_dir, fail_closed=cfg.SHADOWLENS_PACK_FAIL_CLOSED)
    except ExternalPackError as exc:
        if cfg.SHADOWLENS_PACK_FAIL_CLOSED:
            raise
        warning = f"External pack disabled ({exc.safe_reason}); using built-in defaults."
        logger.warning("%s", warning)
        return ExternalPack.inert(warnings=(warning,))


def resolve_prompt(
    role_key: str,
    builtin_prompt: str,
    *,
    pack: ExternalPack | None = None,
) -> ResolvedPrompt:
    """Resolve a role system prompt against an active ``ExternalPack``."""
    active = pack if pack is not None else load_external_pack()
    return active.resolve_prompt(role_key, builtin_prompt)


def external_rules(
    engine: Literal["semgrep", "ast_grep"] | None = None,
    *,
    pack: ExternalPack | None = None,
) -> list[ExternalRuleFile]:
    """Return external SAST rules from an active ``ExternalPack``."""
    active = pack if pack is not None else load_external_pack()
    return active.external_rules(engine)


def external_vuln_patterns(*, pack: ExternalPack | None = None) -> list[dict[str, Any]]:
    """Return external offline vulnerability code patterns from an active ``ExternalPack``."""
    active = pack if pack is not None else load_external_pack()
    return active.external_vuln_patterns()


def external_vuln_cves(*, pack: ExternalPack | None = None) -> list[dict[str, Any]]:
    """Return external offline CVE/OSV advisories from an active ``ExternalPack``."""
    active = pack if pack is not None else load_external_pack()
    return active.external_vuln_cves()


def status_summary(*, pack: ExternalPack | None = None) -> dict[str, Any]:
    """Return sanitized metadata about the active ``ExternalPack``."""
    active = pack if pack is not None else load_external_pack()
    return active.status_summary()


def _redact_message_list(messages: list[Any]) -> list[Any]:
    redacted: list[Any] = []
    for idx, message in enumerate(messages):
        if isinstance(message, dict) and (
            message.get("role") == "system"
            or (idx == 0 and "role" not in message and "content" in message)
        ):
            redacted.append({**message, "content": EXTERNAL_PROMPT_PLACEHOLDER})
        else:
            redacted.append(message)
    return redacted


def redact_checkpoint_history(checkpoint_dict: dict[str, Any], is_external: bool) -> dict[str, Any]:
    """Return a checkpoint dict with external system prompts redacted prior to persistence.

    When ``is_external`` is ``False``, returns ``checkpoint_dict`` unchanged.
    Never mutates the caller's live message list in place.
    """
    if not is_external or not isinstance(checkpoint_dict, dict):
        return checkpoint_dict

    redacted = dict(checkpoint_dict)
    if "system_prompt" in redacted and isinstance(redacted["system_prompt"], str):
        redacted["system_prompt"] = EXTERNAL_PROMPT_PLACEHOLDER

    for list_key in ("messages", "history"):
        raw_list = redacted.get(list_key)
        if isinstance(raw_list, list):
            redacted[list_key] = _redact_message_list(raw_list)

    raw_context = redacted.get("context")
    if isinstance(raw_context, dict):
        ctx = dict(raw_context)
        if "system_prompt" in ctx and isinstance(ctx["system_prompt"], str):
            ctx["system_prompt"] = EXTERNAL_PROMPT_PLACEHOLDER
        for list_key in ("messages", "history"):
            raw_list = ctx.get(list_key)
            if isinstance(raw_list, list):
                ctx[list_key] = _redact_message_list(raw_list)
        redacted["context"] = ctx

    raw_state = redacted.get("state")
    if isinstance(raw_state, dict) and isinstance(raw_state.get("system_prompt"), str):
        redacted["state"] = {**raw_state, "system_prompt": EXTERNAL_PROMPT_PLACEHOLDER}

    return redacted
