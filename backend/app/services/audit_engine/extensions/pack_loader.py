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

import hashlib
import logging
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
        "critic",
        "verifier",
    }
)

_ALLOWED_PROMPT_MODES: frozenset[str] = frozenset({"append", "replace"})
_YAML_SUFFIXES: frozenset[str] = frozenset({".yml", ".yaml"})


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
        mask_rule_ids: bool = True,
        prompts: dict[str, PromptOverride] | None = None,
        rules: tuple[ExternalRuleFile, ...] = (),
        warnings: tuple[str, ...] = (),
    ):
        self.loaded = loaded
        self.pack_id = pack_id
        self.version = version
        self.enabled = enabled
        self.mask_rule_ids = mask_rule_ids
        self._prompts: dict[str, PromptOverride] = dict(prompts or {})
        self._rules: tuple[ExternalRuleFile, ...] = tuple(rules)
        self.warnings: tuple[str, ...] = tuple(warnings)

    @classmethod
    def inert(
        cls,
        *,
        pack_id: str | None = None,
        version: str | None = None,
        enabled: bool = False,
        warnings: tuple[str, ...] = (),
    ) -> ExternalPack:
        return cls(
            loaded=False,
            pack_id=pack_id,
            version=version,
            enabled=enabled,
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

    def status_summary(self) -> dict[str, Any]:
        """Return sanitized read-only metadata without prompt text, rule bodies, or host paths."""
        return {
            "pack_loaded": self.loaded,
            "pack_id": self.pack_id,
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


def _load_pack_strict(raw_dir: str) -> ExternalPack:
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
    for field_name, engine in (("semgrep_dirs", "semgrep"), ("ast_grep_dirs", "ast_grep")):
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

    return ExternalPack(
        loaded=True,
        pack_id=pack_id,
        version=version,
        enabled=True,
        mask_rule_ids=mask_rule_ids,
        prompts=prompts,
        rules=tuple(loaded_rules),
    )


def load_external_pack(settings: PackSettings | None = None) -> ExternalPack:
    """Load the configured external pack, or return an inert pack when unconfigured."""
    cfg = settings if settings is not None else PackSettings()
    pack_dir = (cfg.SHADOWLENS_PACK_DIR or "").strip()
    if not pack_dir:
        return ExternalPack.inert()
    try:
        return _load_pack_strict(pack_dir)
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
