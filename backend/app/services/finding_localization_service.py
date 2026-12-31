"""Cached, non-destructive localization helpers for Agent Audit findings."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal

from app.models.agent_task import AgentFinding
from app.services.audit_engine.agents.prompts import normalize_output_language
from app.services.llm import LLMService
from app.services.llm.factory import LLMFactory
from app.services.llm.types import LLMMessage, LLMRequest

logger = logging.getLogger(__name__)

LangKey = Literal["zh", "en"]

_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_ASCII_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)

_BATCH_SIZE = 6

_ZH_TRANSLATE_SYSTEM_PROMPT = """You are a senior application security engineer translating audit findings into natural, concise Simplified Chinese (简体中文).
Translate ONLY the human-readable text fields (`title`, `description`, `attack_preconditions`, `critic_reasoning`, `suggestion`, `evidence_explanations`, `poc_steps`) for each item.
Rules:
1. Keep technical/security terms, identifiers, and verbatim literals untranslated:
   SQL Injection / SQLi, XSS, SSRF, IDOR, RCE, CSRF, XXE, SSTI, JWT, OAuth, RBAC, CORS, Path Traversal, Deserialization,
   CWE-xxx, CVE-xxxx, HTTP methods/headers, URLs, file paths, class/function/variable names, code expressions, and enum values.
2. Do NOT add or drop meaning, severity claims, or facts. Keep the exact array lengths for `evidence_explanations` and `poc_steps`.
3. Output strict JSON ONLY with shape:
   {"items":[{"id":"...","title":"...","description":"...","attack_preconditions":"...","critic_reasoning":"...","suggestion":"...","evidence_explanations":["..."],"poc_steps":["..."]}]}
   Omit optional fields only if they were null/empty in the input."""

_EN_TRANSLATE_SYSTEM_PROMPT = """You are a senior application security engineer translating audit findings into concise, clear English.
Translate ONLY the human-readable text fields (`title`, `description`, `attack_preconditions`, `critic_reasoning`, `suggestion`, `evidence_explanations`, `poc_steps`) for each item.
Rules:
1. Keep technical/security terms, identifiers, CWE/CVE IDs, file paths, symbol names, HTTP methods/headers, code expressions, and enum values verbatim.
2. Preserve exact meaning and array lengths for `evidence_explanations` and `poc_steps`.
3. Output strict JSON ONLY with shape:
   {"items":[{"id":"...","title":"...","description":"...","attack_preconditions":"...","critic_reasoning":"...","suggestion":"...","evidence_explanations":["..."],"poc_steps":["..."]}]}
   Omit optional fields only if they were null/empty in the input."""


def canonical_lang_key(locale: str | None) -> LangKey:
    """Map a locale string or Accept-Language header to 'zh' or 'en'."""
    return "en" if normalize_output_language(locale) == "en-US" else "zh"


def has_cjk(text: str | None) -> bool:
    """Return True if text contains any CJK Unified Ideograph."""
    return bool(_CJK_RE.search(text or ""))


def _looks_like_ascii_sentence(text: str | None) -> bool:
    if not text or has_cjk(text):
        return False
    return len(_ASCII_WORD_RE.findall(text)) >= 3


def _get_metadata(finding: Any) -> dict[str, Any]:
    if isinstance(finding, dict):
        meta = finding.get("finding_metadata")
        if isinstance(meta, dict):
            return meta
        return finding
    meta = getattr(finding, "finding_metadata", None)
    return meta if isinstance(meta, dict) else {}


def _get_cached_translation(finding: Any, lang_key: LangKey) -> dict[str, Any] | None:
    if isinstance(finding, dict):
        raw_translations = finding.get("translations")
        if not isinstance(raw_translations, dict):
            raw_translations = _get_metadata(finding).get("translations")
    else:
        raw_translations = _get_metadata(finding).get("translations")
    if not isinstance(raw_translations, dict):
        return None
    entry = raw_translations.get(lang_key)
    return entry if isinstance(entry, dict) and entry else None


def _get_field(finding: Any, name: str) -> Any:
    if isinstance(finding, dict):
        return finding.get(name)
    return getattr(finding, name, None)


def _evidence_chain(finding: Any) -> list[dict[str, Any]]:
    raw = _get_field(finding, "evidence_chain")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if not isinstance(raw, list):
        return []
    return [step for step in raw if isinstance(step, dict)]


def finding_needs_localization(
    finding: Any,
    target_lang: LangKey,
    *,
    force: bool = False,
) -> bool:
    """Return True when a finding lacks a cached translation and needs localization."""
    if not force and _get_cached_translation(finding, target_lang) is not None:
        return False

    title = str(_get_field(finding, "title") or "")
    description = str(_get_field(finding, "description") or _get_field(finding, "summary") or "")
    preconditions = str(_get_field(finding, "attack_preconditions") or "")
    reasoning = str(_get_field(finding, "critic_reasoning") or "")
    suggestion = str(
        _get_field(finding, "suggestion") or _get_field(finding, "fix_description") or ""
    )
    step_explanations = [str(step.get("explanation") or "") for step in _evidence_chain(finding)]
    poc_steps_raw = _get_field(finding, "poc_steps")
    poc_steps = [str(s) for s in poc_steps_raw] if isinstance(poc_steps_raw, list) else []

    if target_lang == "zh":
        if (_LATIN_RE.search(title) and not has_cjk(title)) or (
            _LATIN_RE.search(description) and not has_cjk(description)
        ):
            return True
        return any(
            _looks_like_ascii_sentence(text)
            for text in (preconditions, reasoning, suggestion, *step_explanations, *poc_steps)
        )

    return any(
        has_cjk(text)
        for text in (
            title,
            description,
            preconditions,
            reasoning,
            suggestion,
            *step_explanations,
            *poc_steps,
        )
    )


def apply_translation_overlay(finding_data: dict[str, Any], locale: str) -> dict[str, Any]:
    """Return a shallow copy of finding_data with cached localized fields applied."""
    lang_key = canonical_lang_key(locale)
    entry = _get_cached_translation(finding_data, lang_key)
    if not entry:
        return finding_data

    result = dict(finding_data)
    for field in ("title", "description", "attack_preconditions", "critic_reasoning"):
        translated = entry.get(field)
        if isinstance(translated, str) and translated.strip():
            result[field] = translated

    translated_suggestion = entry.get("suggestion")
    if isinstance(translated_suggestion, str) and translated_suggestion.strip():
        result["suggestion"] = translated_suggestion
        result["fix_description"] = translated_suggestion
        if "remediation_guide" in result:
            result["remediation_guide"] = translated_suggestion

    translated_poc_steps = entry.get("poc_steps")
    if isinstance(translated_poc_steps, list) and translated_poc_steps:
        result["poc_steps"] = [str(step) for step in translated_poc_steps]

    translated_explanations = entry.get("evidence_explanations")
    chain = finding_data.get("evidence_chain")
    if isinstance(translated_explanations, list) and isinstance(chain, list) and chain:
        updated_chain: list[Any] = []
        for idx, step in enumerate(chain):
            if (
                isinstance(step, dict)
                and idx < len(translated_explanations)
                and isinstance(translated_explanations[idx], str)
                and translated_explanations[idx].strip()
            ):
                updated_chain.append({**step, "explanation": translated_explanations[idx]})
            else:
                updated_chain.append(step)
        result["evidence_chain"] = updated_chain

    return result


def localized_finding_attr(finding: Any, field: str, locale: str) -> Any:
    """Read a finding field with cached translation overlay for Markdown report generation."""
    lang_key = canonical_lang_key(locale)
    entry = _get_cached_translation(finding, lang_key)
    if entry:
        if field == "evidence_chain":
            chain = _evidence_chain(finding)
            explanations = entry.get("evidence_explanations")
            if isinstance(explanations, list) and chain:
                return [
                    {**step, "explanation": explanations[idx]}
                    if idx < len(explanations)
                    and isinstance(explanations[idx], str)
                    and explanations[idx].strip()
                    else step
                    for idx, step in enumerate(chain)
                ]
        else:
            translated = entry.get(field)
            if isinstance(translated, str) and translated.strip():
                return translated
    return _get_field(finding, field)


def _parse_localization_payload(text: str) -> list[dict[str, Any]]:
    raw = (text or "").strip()
    candidates = [raw]
    fenced = _FENCE_RE.search(raw)
    if fenced:
        candidates.append(fenced.group(1).strip())
    brace_start = raw.find("{")
    brace_end = raw.rfind("}")
    if brace_start != -1 and brace_end > brace_start:
        candidates.append(raw[brace_start : brace_end + 1])

    last_error: Exception | None = None
    for candidate in candidates:
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except Exception as exc:
            last_error = exc
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("items"), list):
            return [item for item in parsed["items"] if isinstance(item, dict)]
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
    raise ValueError(f"Failed to parse localization JSON response: {last_error or 'invalid shape'}")


def _build_translation_item(finding: AgentFinding) -> dict[str, Any]:
    chain = _evidence_chain(finding)
    raw_steps = finding.poc_steps if isinstance(finding.poc_steps, list) else []
    payload: dict[str, Any] = {
        "id": finding.id,
        "title": finding.title or "",
        "description": finding.description or "",
    }
    if finding.attack_preconditions:
        payload["attack_preconditions"] = finding.attack_preconditions
    if finding.critic_reasoning:
        payload["critic_reasoning"] = finding.critic_reasoning
    suggestion = finding.suggestion or finding.fix_description
    if suggestion:
        payload["suggestion"] = suggestion
    if chain:
        payload["evidence_explanations"] = [str(step.get("explanation") or "") for step in chain]
    if raw_steps:
        payload["poc_steps"] = [str(step) for step in raw_steps]
    return payload


def _sanitize_translation_entry(
    translated: dict[str, Any],
    original: dict[str, Any],
) -> dict[str, Any]:
    entry: dict[str, Any] = {}
    for field in ("title", "description", "attack_preconditions", "critic_reasoning", "suggestion"):
        val = translated.get(field)
        if isinstance(val, str) and val.strip():
            entry[field] = val.strip()

    for list_field in ("evidence_explanations", "poc_steps"):
        orig_list = original.get(list_field)
        val_list = translated.get(list_field)
        if isinstance(orig_list, list) and isinstance(val_list, list) and orig_list:
            normalized_list: list[str] = []
            for idx, orig_item in enumerate(orig_list):
                if idx < len(val_list) and isinstance(val_list[idx], str) and val_list[idx].strip():
                    normalized_list.append(val_list[idx].strip())
                else:
                    normalized_list.append(str(orig_item))
            entry[list_field] = normalized_list
    return entry


async def localize_findings_with_llm(
    findings: list[AgentFinding],
    llm_service: LLMService,
    *,
    target_locale: str = "zh-CN",
    force: bool = False,
) -> tuple[int, int]:
    """Translate eligible findings via LLM and cache results in finding_metadata['translations']."""
    lang_key = canonical_lang_key(target_locale)
    to_translate: list[AgentFinding] = []
    skipped = 0
    for finding in findings:
        if finding_needs_localization(finding, lang_key, force=force):
            to_translate.append(finding)
        else:
            skipped += 1

    if not to_translate:
        return 0, skipped

    adapter_factory = getattr(llm_service, "adapter_factory", None)
    adapter = (
        adapter_factory(llm_service.config)
        if callable(adapter_factory)
        else LLMFactory.create_adapter(llm_service.config, use_cache=False)
    )
    system_prompt = _ZH_TRANSLATE_SYSTEM_PROMPT if lang_key == "zh" else _EN_TRANSLATE_SYSTEM_PROMPT
    translated_count = 0

    for offset in range(0, len(to_translate), _BATCH_SIZE):
        batch = to_translate[offset : offset + _BATCH_SIZE]
        batch_inputs = [_build_translation_item(finding) for finding in batch]
        by_id = {finding.id: (finding, item) for finding, item in zip(batch, batch_inputs, strict=False)}
        request = LLMRequest(
            messages=[
                LLMMessage(role="system", content=system_prompt),
                LLMMessage(
                    role="user",
                    content=json.dumps({"items": batch_inputs}, ensure_ascii=False),
                ),
            ],
            temperature=0.0,
            max_tokens=llm_service.config.output_token_limit(),
        )
        masked_request, masking_active = llm_service._mask_request(request)
        response = llm_service._restore_response(
            await adapter.complete(masked_request), masking_active
        )
        items = _parse_localization_payload(response.content or "")
        for item in items:
            fid = str(item.get("id") or "")
            target = by_id.get(fid)
            if target is None:
                continue
            finding, orig_payload = target
            sanitized = _sanitize_translation_entry(item, orig_payload)
            if not sanitized:
                continue
            existing_meta = (
                dict(finding.finding_metadata)
                if isinstance(finding.finding_metadata, dict)
                else {}
            )
            existing_translations = (
                dict(existing_meta["translations"])
                if isinstance(existing_meta.get("translations"), dict)
                else {}
            )
            existing_translations[lang_key] = sanitized
            # Assign a brand-new dict so SQLAlchemy tracks the JSON column update.
            finding.finding_metadata = {
                **existing_meta,
                "translations": existing_translations,
            }
            translated_count += 1

    return translated_count, skipped
