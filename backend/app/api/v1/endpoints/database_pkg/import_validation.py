"""Validation and canonicalization helpers for database backup imports."""

from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.endpoints.config import LLMConfigSchema, OtherConfigSchema
from app.core.encryption import reencrypt_value
from app.utils.git_transport import parse_git_target

_ROLE_MODEL_FIELD_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("provider", ("provider", "llmProvider")),
    ("model", ("model", "llmModel")),
    ("baseUrl", ("baseUrl", "base_url", "llmBaseUrl")),
    ("apiKey", ("apiKey", "api_key", "llmApiKey")),
    ("reasoningEffort", ("reasoningEffort", "reasoning_effort", "llmReasoningEffort")),
)
_ROLE_MODEL_API_KEY_FIELDS: tuple[str, ...] = ("apiKey", "api_key", "llmApiKey")


def _canonicalize_role_models_for_import(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    canonicalized: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            canonicalized[role] = spec
            continue
        entry: dict[str, Any] = {}
        for canonical, aliases in _ROLE_MODEL_FIELD_ALIASES:
            found = False
            chosen: Any = None
            for alias in aliases:
                if alias not in spec:
                    continue
                val = spec[alias]
                if not found:
                    found = True
                    chosen = val
                if isinstance(val, str):
                    if val.strip():
                        chosen = val
                        break
                elif val is not None:
                    chosen = val
                    break
            if found:
                entry[canonical] = chosen
        canonicalized[role] = entry
    return canonicalized


def _protect_role_models_for_import(llm_cfg: dict[str, Any]) -> dict[str, Any]:
    role_models = llm_cfg.get("roleModels")
    if not isinstance(role_models, dict):
        return llm_cfg
    protected_roles: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            protected_roles[role] = spec
            continue
        copied = dict(spec)
        for key_field in _ROLE_MODEL_API_KEY_FIELDS:
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = reencrypt_value(raw.strip())
        protected_roles[role] = copied
    return {**llm_cfg, "roleModels": protected_roles}


def _validate_imported_user_config(
    incoming_llm: dict[str, Any], incoming_other: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    llm_for_validation = dict(incoming_llm)
    if "roleModels" in llm_for_validation:
        llm_for_validation["roleModels"] = _canonicalize_role_models_for_import(
            llm_for_validation["roleModels"]
        )
    raw_headers = llm_for_validation.get("llmCustomHeaders")
    encrypted_headers: str | None = None
    if isinstance(raw_headers, str) and raw_headers.startswith("gAAAAA"):
        # Already-encrypted Fernet header blob from an export; rotated below via reencrypt_value.
        encrypted_headers = raw_headers
        llm_for_validation.pop("llmCustomHeaders", None)
    try:
        validated_llm = LLMConfigSchema.model_validate(llm_for_validation)
        validated_other = OtherConfigSchema.model_validate(incoming_other)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"备份中的用户配置无效: {exc}") from None

    cleaned_llm = validated_llm.model_dump(exclude_unset=True)
    if encrypted_headers is not None:
        cleaned_llm["llmCustomHeaders"] = encrypted_headers

    cleaned_other = dict(incoming_other)
    cleaned_other.update(validated_other.model_dump(exclude_unset=True))
    return cleaned_llm, cleaned_other


def _validate_import_programming_languages(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise HTTPException(
            status_code=400, detail="备份中的 programming_languages 必须为字符串数组"
        )
    return raw


def _validate_import_repository_url(raw_url: Any, repo_type: Any) -> str | None:
    if raw_url is None:
        return None
    if not isinstance(raw_url, str):
        raise HTTPException(status_code=400, detail="备份中的仓库 URL 格式无效")
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    try:
        parse_git_target(cleaned, repo_type if isinstance(repo_type, str) else None)
    except ValueError:
        raise HTTPException(status_code=400, detail="备份中包含无效或不受支持的仓库 URL") from None
    return cleaned


__all__ = [
    "_ROLE_MODEL_API_KEY_FIELDS",
    "_ROLE_MODEL_FIELD_ALIASES",
    "_canonicalize_role_models_for_import",
    "_protect_role_models_for_import",
    "_validate_import_programming_languages",
    "_validate_import_repository_url",
    "_validate_imported_user_config",
]
