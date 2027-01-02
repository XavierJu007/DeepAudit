"""Core text, message, and preview masking engine."""

import copy
import dataclasses
import fnmatch
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.services.masking.policy import (
    MaskingEnforcement,
    MaskingPolicy,
    resolve_effective_policy,
)
from app.services.masking.rules import (
    FORCED_PII_CATEGORIES,
    FORCED_PII_KINDS,
    JSON_KEY_SECRET_RULES,
    PII_RULES,
    SECRET_KINDS,
    SECRET_RULES,
    MaskRule,
    compile_custom_words,
    compile_extra_patterns,
    has_version_prefix,
    is_dummy_literal,
)
from app.services.masking.scope import PLACEHOLDER_RE, MaskingScope


class MaskHit(BaseModel):
    """Summary of a single masked span without exposing raw secret text."""

    kind: str
    by: str
    placeholder: str
    head: str
    length: int


class MaskingPreviewResult(BaseModel):
    """Result returned by dry-run masking preview."""

    model_config = ConfigDict(populate_by_name=True)

    masked: str
    count: int
    hits: list[MaskHit]
    roundtrip_ok: bool = Field(alias="roundtripOk")
    elapsed_ms: float = Field(alias="elapsedMs")
    enforcement: MaskingEnforcement


def _mask_head(raw: str) -> str:
    return f"{raw[:2]}***" if len(raw) >= 6 else "***"


def _overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for s_start, s_end in spans:
        if start < s_end and end > s_start:
            return True
    return False


def _is_allowed(
    raw: str,
    allow_patterns: tuple[str, ...],
    *,
    is_forced: bool,
) -> bool:
    if is_forced or not allow_patterns:
        return False
    lowered = raw.lower()
    return any(fnmatch.fnmatchcase(lowered, pat) for pat in allow_patterns)


def _match_json_secret_key(key: str) -> tuple[str, str, str, int] | None:
    for pattern, kind, category, rule_id, min_len in JSON_KEY_SECRET_RULES:
        if pattern.search(key):
            return kind, category, rule_id, min_len
    return None


def mask_text(
    text: str,
    policy: MaskingPolicy,
    scope: MaskingScope,
    *,
    forced_secrets: bool = False,
    forced_pii: bool | None = None,
    _key_secret_hint: tuple[str, str, str, int] | None = None,
) -> tuple[str, list[MaskHit]]:
    """Mask sensitive spans in text deterministically and return (masked_text, hits)."""
    if not text or not policy.enabled:
        return text, []

    effective_forced_pii = policy._forced_pii if forced_pii is None else forced_pii
    protected = [m.span() for m in PLACEHOLDER_RE.finditer(text)] if "{{" in text else []
    allow_patterns = tuple(item.lower() for item in policy.allow)
    lower_text = text.lower()
    candidates: list[tuple[int, int, int, str, str, str]] = []

    categories = policy.categories
    active_rules: list[MaskRule] = []
    if policy.secrets:
        active_rules.extend(rule for rule in SECRET_RULES if getattr(categories, rule.category))
    if policy.personal:
        active_rules.extend(rule for rule in PII_RULES if getattr(categories, rule.category))

    for rule in active_rules:
        if rule.markers:
            haystack = text if rule.case_sensitive_markers else lower_text
            if not any(marker in haystack for marker in rule.markers):
                continue
        for match in rule.regex.finditer(text):
            start, end = match.span(rule.group)
            if start == end:
                continue
            if protected and _overlaps(start, end, protected):
                continue
            raw = match.group(rule.group)
            if rule.skip_dummy and is_dummy_literal(raw, quoted=rule.quoted_assignment):
                continue
            if rule.validator is not None and not rule.validator(raw):
                continue
            if rule.skip_version_prefix and has_version_prefix(text, start):
                continue
            if _is_allowed(
                raw,
                allow_patterns,
                is_forced=(
                    (forced_secrets and rule.is_secret_category)
                    or (effective_forced_pii and rule.category in FORCED_PII_CATEGORIES)
                ),
            ):
                continue
            candidates.append((start, end, 0, rule.kind, rule.rule_id, raw))

    if _key_secret_hint is not None and policy.secrets:
        hint_kind, hint_category, hint_rule_id, hint_min_len = _key_secret_hint
        if (
            getattr(categories, hint_category)
            and len(text) >= hint_min_len
            and not (protected and _overlaps(0, len(text), protected))
            and not is_dummy_literal(text, quoted=True)
            and not _is_allowed(text, allow_patterns, is_forced=forced_secrets)
        ):
            candidates.append((0, len(text), 0, hint_kind, hint_rule_id, text))

    if policy.extra_patterns:
        compiled_extras = compile_extra_patterns(
            tuple((item.kind, item.pattern) for item in policy.extra_patterns)
        )
        for extra_kind, pattern in compiled_extras:
            upper_kind = extra_kind.upper()
            by_label = f"extra:{extra_kind}"
            for match in pattern.finditer(text):
                start, end = match.span()
                if start == end:
                    continue
                if protected and _overlaps(start, end, protected):
                    continue
                raw = match.group(0)
                if _is_allowed(raw, allow_patterns, is_forced=False):
                    continue
                candidates.append((start, end, 1, upper_kind, by_label, raw))

    if policy.words:
        words_re = compile_custom_words(
            tuple(policy.words),
            policy.words_any_case,
            policy.words_whole,
        )
        if words_re is not None:
            for match in words_re.finditer(text):
                start, end = match.span()
                if protected and _overlaps(start, end, protected):
                    continue
                raw = match.group(0)
                if _is_allowed(raw, allow_patterns, is_forced=False):
                    continue
                candidates.append((start, end, 2, "TERM", "word", raw))

    for start, end, kind, raw in scope.find_known_spans(text):
        if _is_allowed(
            raw,
            allow_patterns,
            is_forced=(
                (forced_secrets and kind in SECRET_KINDS)
                or (effective_forced_pii and kind in FORCED_PII_KINDS)
            ),
        ):
            continue
        candidates.append((start, end, 3, kind, "known", raw))

    if not candidates:
        return text, []

    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), item[2]))

    parts: list[str] = []
    hits: list[MaskHit] = []
    cursor = 0
    for start, end, _prio, kind, by, raw in candidates:
        if start < cursor:
            continue
        placeholder = scope.placeholder_for(kind, raw, shape=policy.shape)
        parts.append(text[cursor:start])
        parts.append(placeholder)
        hits.append(
            MaskHit(
                kind=kind,
                by=by,
                placeholder=placeholder,
                head=_mask_head(raw),
                length=len(raw),
            )
        )
        cursor = end

    if not hits:
        return text, []
    parts.append(text[cursor:])
    return "".join(parts), hits


def _mask_json_value(
    value: Any,
    policy: MaskingPolicy,
    scope: MaskingScope,
    *,
    forced_secrets: bool,
    forced_pii: bool,
    key_name: str | None = None,
) -> tuple[Any, int]:
    if isinstance(value, str):
        hint = _match_json_secret_key(key_name) if key_name is not None else None
        masked, hits = mask_text(
            value,
            policy,
            scope,
            forced_secrets=forced_secrets,
            forced_pii=forced_pii,
            _key_secret_hint=hint,
        )
        return masked, len(hits)
    if isinstance(value, dict):
        total = 0
        out: dict[Any, Any] = {}
        for k, v in value.items():
            masked_v, count = _mask_json_value(
                v,
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
                key_name=k if isinstance(k, str) else None,
            )
            out[k] = masked_v
            total += count
        return out, total
    if isinstance(value, list):
        total = 0
        out_list: list[Any] = []
        for item in value:
            masked_item, count = _mask_json_value(
                item,
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
            )
            out_list.append(masked_item)
            total += count
        return out_list, total
    if isinstance(value, tuple):
        total = 0
        out_tuple: list[Any] = []
        for item in value:
            masked_item, count = _mask_json_value(
                item,
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
            )
            out_tuple.append(masked_item)
            total += count
        return tuple(out_tuple), total
    return value, 0


def _mask_tool_calls(
    tool_calls: list[dict[str, Any]],
    policy: MaskingPolicy,
    scope: MaskingScope,
    *,
    forced_secrets: bool,
    forced_pii: bool,
) -> tuple[list[dict[str, Any]], int]:
    total = 0
    out_calls: list[dict[str, Any]] = []
    for tc in tool_calls:
        if not isinstance(tc, dict):
            out_calls.append(tc)
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict) or not isinstance(fn.get("arguments"), str):
            out_calls.append(tc)
            continue
        raw_args = fn["arguments"]
        try:
            parsed = json.loads(raw_args)
        except ValueError:
            masked_args, hits = mask_text(
                raw_args,
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
            )
            count = len(hits)
        else:
            masked_obj, count = _mask_json_value(
                parsed,
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
            )
            masked_args = json.dumps(masked_obj, ensure_ascii=False) if count > 0 else raw_args
        if count > 0:
            new_fn = dict(fn)
            new_fn["arguments"] = masked_args
            new_tc = dict(tc)
            new_tc["function"] = new_fn
            out_calls.append(new_tc)
            total += count
        else:
            out_calls.append(tc)
    return out_calls, total


def _mask_content_blocks(
    blocks: list[Any],
    policy: MaskingPolicy,
    scope: MaskingScope,
    *,
    forced_secrets: bool,
    forced_pii: bool,
) -> tuple[list[Any], int]:
    total = 0
    out_blocks: list[Any] = []
    for item in blocks:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            masked_text, hits = mask_text(
                item["text"],
                policy,
                scope,
                forced_secrets=forced_secrets,
                forced_pii=forced_pii,
            )
            if hits:
                new_item = dict(item)
                new_item["text"] = masked_text
                out_blocks.append(new_item)
                total += len(hits)
                continue
        out_blocks.append(item)
    return out_blocks, total


def mask_messages(
    messages: list[Any],
    policy: MaskingPolicy,
    scope: MaskingScope,
    *,
    forced_secrets: bool = False,
    forced_pii: bool | None = None,
) -> tuple[list[Any], int]:
    """Return shallow-copied messages with content, reasoning, and tool call arguments masked."""
    if not messages or not policy.enabled:
        return list(messages), 0

    effective_forced_pii = policy._forced_pii if forced_pii is None else forced_pii
    masked_messages: list[Any] = []
    total_hits = 0

    for msg in messages:
        if isinstance(msg, dict):
            new_msg = dict(msg)
            content = new_msg.get("content")
            if isinstance(content, str):
                masked_content, hits = mask_text(
                    content,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if hits:
                    new_msg["content"] = masked_content
                    total_hits += len(hits)
            elif isinstance(content, list):
                masked_blocks, count = _mask_content_blocks(
                    content,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if count > 0:
                    new_msg["content"] = masked_blocks
                    total_hits += count
            for reasoning_key in ("reasoning_content", "reasoning"):
                reasoning = new_msg.get(reasoning_key)
                if isinstance(reasoning, str):
                    masked_reasoning, hits = mask_text(
                        reasoning,
                        policy,
                        scope,
                        forced_secrets=forced_secrets,
                        forced_pii=effective_forced_pii,
                    )
                    if hits:
                        new_msg[reasoning_key] = masked_reasoning
                        total_hits += len(hits)
            tool_calls = new_msg.get("tool_calls")
            if isinstance(tool_calls, list):
                masked_calls, count = _mask_tool_calls(
                    tool_calls,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if count > 0:
                    new_msg["tool_calls"] = masked_calls
                    total_hits += count
            masked_messages.append(new_msg)
            continue

        if dataclasses.is_dataclass(msg) and not isinstance(msg, type):
            updates: dict[str, Any] = {}
            content = getattr(msg, "content", None)
            if isinstance(content, str):
                masked_content, hits = mask_text(
                    content,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if hits:
                    updates["content"] = masked_content
                    total_hits += len(hits)
            elif isinstance(content, list):
                masked_blocks, count = _mask_content_blocks(
                    content,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if count > 0:
                    updates["content"] = masked_blocks
                    total_hits += count
            reasoning = getattr(msg, "reasoning_content", None)
            if isinstance(reasoning, str):
                masked_reasoning, hits = mask_text(
                    reasoning,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if hits:
                    updates["reasoning_content"] = masked_reasoning
                    total_hits += len(hits)
            tool_calls = getattr(msg, "tool_calls", None)
            if isinstance(tool_calls, list):
                masked_calls, count = _mask_tool_calls(
                    tool_calls,
                    policy,
                    scope,
                    forced_secrets=forced_secrets,
                    forced_pii=effective_forced_pii,
                )
                if count > 0:
                    updates["tool_calls"] = masked_calls
                    total_hits += count
            masked_messages.append(
                dataclasses.replace(msg, **updates) if updates else copy.copy(msg)
            )
            continue

        masked_messages.append(msg)

    return masked_messages, total_hits


def preview_masking(
    text: str,
    raw_config: dict[str, Any] | MaskingPolicy | None,
) -> MaskingPreviewResult:
    """Run a transient masking dry-run including round-trip restoration check."""
    started = time.perf_counter()
    policy, enforcement, forced_secrets = resolve_effective_policy(raw_config)
    forced_pii = enforcement.mode != "disabled" and enforcement.force_pii
    scope = MaskingScope()
    masked, hits = mask_text(
        text, policy, scope, forced_secrets=forced_secrets, forced_pii=forced_pii
    )
    roundtrip_ok = scope.restore_text(masked) == text
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return MaskingPreviewResult(
        masked=masked,
        count=len(hits),
        hits=hits,
        roundtripOk=roundtrip_ok,
        elapsedMs=elapsed_ms,
        enforcement=enforcement,
    )
