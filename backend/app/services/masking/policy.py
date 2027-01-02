"""Data masking policy models and admin enforcement resolution."""

import re
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

from app.core.config import settings

_KIND_RE = re.compile(r"^[a-z0-9_]{1,32}$")
_TRUSTED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "host.docker.internal"})
_MAX_TERMS = 256
_MAX_TERM_LEN = 128
_MAX_PATTERN_LEN = 200


def _quantifier_info(pattern: str, pos: int) -> tuple[bool, bool, bool, int]:
    """Return (can_repeat, can_vary_or_repeat, is_unbounded, next_pos) for a quantifier at pos."""
    n = len(pattern)
    if pos >= n:
        return False, False, False, pos
    ch = pattern[pos]
    if ch in {"+", "*"}:
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, end
    if ch == "?":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return False, True, False, end
    if ch != "{":
        return False, False, False, pos
    close = pattern.find("}", pos + 1)
    if close == -1:
        return False, False, False, pos
    body = pattern[pos + 1 : close]
    if "," not in body:
        if not (body.isascii() and body.isdigit()):
            return False, False, False, pos
        end = close + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        can_rep = int(body) > 1
        return can_rep, can_rep, False, end
    parts = body.split(",", 1)
    if not (parts[0] == "" or (parts[0].isascii() and parts[0].isdigit())):
        return False, False, False, pos
    if parts[1] == "":
        end = close + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, end
    if not (parts[1].isascii() and parts[1].isdigit()):
        return False, False, False, pos
    end = close + 1
    if end < n and pattern[end] in {"?", "+"}:
        end += 1
    min_rep = int(parts[0]) if parts[0] else 0
    max_rep = int(parts[1])
    can_rep = max_rep > 1
    can_vary_or_rep = can_rep or min_rep != max_rep
    return can_rep, can_vary_or_rep, False, end


def _has_nested_quantifier(pattern: str) -> bool:
    """Reject nested/ambiguous quantifiers, quantified alternations, and adjacent unbounded quantifiers."""
    # Each frame tracks [has_inner_ambig, has_alternation, prev_atom_unbounded].
    stack: list[list[bool]] = [[False, False, False]]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            escaped = pattern[i + 1] if i + 1 < n else ""
            i += 2
            _, can_vary, is_unbounded, i = _quantifier_info(pattern, i)
            if is_unbounded:
                if stack[-1][2]:
                    return True
                stack[-1][2] = True
            elif escaped not in {"b", "B", "A", "Z"}:
                stack[-1][2] = False
            if can_vary:
                stack[-1][0] = True
            continue
        if ch == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
            if i < n:
                i += 1
            _, can_vary, is_unbounded, i = _quantifier_info(pattern, i)
            if is_unbounded:
                if stack[-1][2]:
                    return True
                stack[-1][2] = True
            else:
                stack[-1][2] = False
            if can_vary:
                stack[-1][0] = True
            continue
        if ch == "(":
            stack.append([False, False, False])
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i : i + 2] == "P<":
                    end = pattern.find(">", i + 2)
                    i = end + 1 if end != -1 else i
                elif i < n and pattern[i] in {":", "=", "!"}:
                    i += 1
                elif i < n and pattern[i : i + 2] in {"<=", "<!"}:
                    i += 2
                else:
                    while i < n and pattern[i] in "aiLmsux-":
                        i += 1
                    if i < n and pattern[i] == ":":
                        i += 1
            continue
        if ch == "|":
            stack[-1][1] = True
            stack[-1][2] = False
            i += 1
            continue
        if ch == ")":
            if len(stack) > 1:
                inner_ambig, inner_alt, _ = stack.pop()
            else:
                inner_ambig, inner_alt = False, False
            i += 1
            outer_rep, outer_vary, outer_unbounded, i = _quantifier_info(pattern, i)
            if (inner_ambig or inner_alt) and outer_rep:
                return True
            if outer_unbounded and stack[-1][2]:
                return True
            stack[-1][2] = outer_unbounded
            if inner_ambig or outer_vary:
                stack[-1][0] = True
            if inner_alt:
                stack[-1][1] = True
            continue
        i += 1
        _, can_vary, is_unbounded, i = _quantifier_info(pattern, i)
        if is_unbounded:
            if stack[-1][2]:
                return True
            stack[-1][2] = True
        elif ch not in {"^", "$"}:
            stack[-1][2] = False
        if can_vary:
            stack[-1][0] = True
    return False


def _clean_term_list(values: list[str]) -> list[str]:
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in values:
        item = raw.strip()
        if not item:
            continue
        if len(item) > _MAX_TERM_LEN:
            raise ValueError(f"Term length must not exceed {_MAX_TERM_LEN} characters")
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    if len(cleaned) > _MAX_TERMS:
        raise ValueError(f"At most {_MAX_TERMS} unique terms are allowed")
    return cleaned


def _is_trusted_local_url(base_url: str | None) -> bool:
    if not base_url:
        return False
    parsed = urlsplit(base_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    return parsed.hostname.lower().rstrip(".") in _TRUSTED_LOCAL_HOSTS


class ExtraMaskPattern(BaseModel):
    """User-defined regex masking rule."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    kind: str
    pattern: str

    @field_validator("kind")
    @classmethod
    def validate_kind(cls, value: str) -> str:
        cleaned = value.strip()
        if not _KIND_RE.fullmatch(cleaned):
            raise ValueError("kind must match ^[a-z0-9_]{1,32}$")
        return cleaned

    @field_validator("pattern")
    @classmethod
    def validate_pattern(cls, value: str) -> str:
        if not (1 <= len(value) <= _MAX_PATTERN_LEN):
            raise ValueError(f"pattern length must be between 1 and {_MAX_PATTERN_LEN}")
        if _has_nested_quantifier(value):
            raise ValueError("pattern contains disallowed nested quantifiers")
        try:
            compiled = re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regex pattern: {exc}") from exc
        if compiled.search("") is not None:
            raise ValueError("pattern must not match the empty string")
        return value


class MaskingCategories(BaseModel):
    """Per-category toggles for built-in masking rules."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    credentials: bool = True
    private_keys: bool = Field(default=True, alias="privateKeys")
    authorization: bool = True
    webhooks: bool = True
    email: bool = True
    phone: bool = True
    id_card: bool = Field(default=True, alias="idCard")
    bank_card: bool = Field(default=True, alias="bankCard")
    private_ip: bool = Field(default=False, alias="privateIp")


class MaskingPolicy(BaseModel):
    """Effective or user-configured masking policy."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    enabled: bool = True
    secrets: bool = True
    personal: bool = False
    shape: bool = False
    categories: MaskingCategories = Field(default_factory=MaskingCategories)
    words: list[str] = Field(default_factory=list)
    words_any_case: bool = Field(default=False, alias="wordsAnyCase")
    words_whole: bool = Field(default=False, alias="wordsWhole")
    allow: list[str] = Field(default_factory=list)
    extra_patterns: list[ExtraMaskPattern] = Field(
        default_factory=list, alias="extraPatterns", max_length=32
    )
    skip_trusted_local: bool = Field(default=False, alias="skipTrustedLocal")
    _forced_pii: bool = PrivateAttr(default=False)

    @field_validator("words", "allow")
    @classmethod
    def validate_terms(cls, value: list[str]) -> list[str]:
        return _clean_term_list(value)

    def to_config_dict(self) -> dict[str, Any]:
        return self.model_dump(by_alias=True)


def default_masking_config_dict() -> dict[str, Any]:
    return MaskingPolicy().to_config_dict()


class MaskingEnforcement(BaseModel):
    """Admin-level enforcement state resolved from environment settings."""

    model_config = ConfigDict(populate_by_name=True)

    mode: Literal["default", "force", "disabled"]
    locked: bool
    force_pii: bool = Field(alias="forcePii")
    allow_local_bypass: bool = Field(alias="allowLocalBypass")
    allow_custom_regex: bool = Field(alias="allowCustomRegex")


def resolve_effective_policy(
    raw_config: dict[str, Any] | MaskingPolicy | None,
    *,
    base_url: str | None = None,
) -> tuple[MaskingPolicy, MaskingEnforcement, bool]:
    """Resolve effective masking policy with precedence: admin env > user config > defaults."""
    mode = settings.SHADOWLENS_MASKING_MODE
    force_pii = bool(settings.SHADOWLENS_MASKING_FORCE_PII)
    allow_local_bypass = bool(settings.SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS)
    allow_custom_regex = bool(settings.SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX)

    if raw_config is None:
        policy = MaskingPolicy()
    elif isinstance(raw_config, MaskingPolicy):
        policy = raw_config.model_copy(deep=True)
    else:
        policy = MaskingPolicy.model_validate(raw_config)

    locked = mode in {"force", "disabled"}
    forced_secrets = False

    if mode == "disabled":
        policy.enabled = False
    elif mode == "force":
        policy.enabled = True
        policy.secrets = True
        policy.categories.credentials = True
        policy.categories.private_keys = True
        policy.categories.authorization = True
        policy.categories.webhooks = True
        forced_secrets = True

    if mode != "disabled" and force_pii:
        policy.enabled = True
        policy.personal = True
        policy.categories.email = True
        policy.categories.phone = True
        policy.categories.id_card = True
        policy.categories.bank_card = True
        policy._forced_pii = True
    else:
        policy._forced_pii = False

    if not allow_custom_regex:
        policy.extra_patterns = []

    if (
        policy.skip_trusted_local
        and mode != "force"
        and not force_pii
        and allow_local_bypass
        and _is_trusted_local_url(base_url)
    ):
        policy.enabled = False

    enforcement = MaskingEnforcement(
        mode=mode,
        locked=locked,
        forcePii=force_pii,
        allowLocalBypass=allow_local_bypass,
        allowCustomRegex=allow_custom_regex,
    )
    return policy, enforcement, forced_secrets
