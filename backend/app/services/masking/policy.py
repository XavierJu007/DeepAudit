"""Data masking policy models and admin enforcement resolution."""

import re
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

from app.core.config import settings

_KIND_RE = re.compile(r"^[a-z0-9_]{1,32}$")
_TRUSTED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "host.docker.internal"})
_MAX_TERMS = 256
_MAX_TERM_LEN = 128
_MAX_PATTERN_LEN = 200
_MAX_BACKTRACK_PATHS = 4096


@dataclass
class _GroupFrame:
    has_ambig: bool = False
    has_alt: bool = False
    is_zero_width: bool = False
    completed_nullable: bool = False
    completed_starts_unb: bool = False
    completed_ends_unb: bool = False
    completed_paths: int = 0
    branch_nullable: bool = True
    branch_starts_unb: bool = False
    branch_ends_unb: bool = False
    branch_paths: int = 1


def _skip_inline_comments(pattern: str, pos: int) -> int:
    """Advance past consecutive (?#...) inline comments; return -1 if unterminated."""
    n = len(pattern)
    while pos + 2 < n and pattern[pos : pos + 3] == "(?#":
        pos += 3
        while pos < n and pattern[pos] != ")":
            pos += 2 if pattern[pos] == "\\" and pos + 1 < n else 1
        if pos >= n:
            return -1
        pos += 1
    return pos


def _quantifier_info(pattern: str, pos: int) -> tuple[bool, bool, bool, int, int, int] | None:
    """Return (can_rep, can_vary_or_rep, is_unbounded, min_rep, max_rep, next_pos), or None on bad comment."""
    pos = _skip_inline_comments(pattern, pos)
    if pos == -1:
        return None
    n = len(pattern)
    if pos >= n:
        return False, False, False, 1, 1, pos
    ch = pattern[pos]
    if ch == "*":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, 0, -1, end
    if ch == "+":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, 1, -1, end
    if ch == "?":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return False, True, False, 0, 1, end
    if ch != "{":
        return False, False, False, 1, 1, pos
    close = pattern.find("}", pos + 1)
    if close == -1:
        return False, False, False, 1, 1, pos
    body = pattern[pos + 1 : close]
    if "," not in body:
        if not (body.isascii() and body.isdigit()):
            return False, False, False, 1, 1, pos
        end = close + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        count = int(body)
        can_rep = count > 1
        return can_rep, can_rep, False, count, count, end
    parts = body.split(",", 1)
    if not (parts[0] == "" or (parts[0].isascii() and parts[0].isdigit())):
        return False, False, False, 1, 1, pos
    if parts[0] == "" and parts[1] == "":
        return False, False, False, 1, 1, pos
    min_rep = int(parts[0]) if parts[0] else 0
    if parts[1] == "":
        end = close + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, min_rep, -1, end
    if not (parts[1].isascii() and parts[1].isdigit()):
        return False, False, False, 1, 1, pos
    end = close + 1
    if end < n and pattern[end] in {"?", "+"}:
        end += 1
    max_rep = int(parts[1])
    can_rep = max_rep > 1
    can_vary_or_rep = can_rep or min_rep != max_rep
    return can_rep, can_vary_or_rep, False, min_rep, max_rep, end


def _apply_atom(
    frame: _GroupFrame,
    *,
    nullable: bool,
    starts_unb: bool,
    ends_unb: bool,
    paths: int,
    ambig: bool,
    alt: bool = False,
) -> bool:
    if frame.branch_ends_unb and starts_unb:
        return True
    if frame.branch_nullable and starts_unb:
        frame.branch_starts_unb = True
    if ends_unb:
        frame.branch_ends_unb = True
    elif not nullable:
        frame.branch_ends_unb = False
    frame.branch_nullable = frame.branch_nullable and nullable
    frame.branch_paths *= paths
    if frame.branch_paths > _MAX_BACKTRACK_PATHS:
        return True
    if ambig:
        frame.has_ambig = True
    if alt:
        frame.has_alt = True
    return False


def _has_nested_quantifier(pattern: str) -> bool:
    """Reject ReDoS-prone regexes: nested/adjacent unbounded quantifiers, (?x), and Cox chains."""
    stack: list[_GroupFrame] = [_GroupFrame()]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            escaped = pattern[i + 1] if i + 1 < n else ""
            i += 2 if i + 1 < n else 1
            q = _quantifier_info(pattern, i)
            if q is None:
                return True
            _, can_vary, is_unbounded, q_min, q_max, i = q
            is_zero_width = escaped in {"b", "B", "A", "Z", "z"}
            nullable = is_zero_width or q_min == 0
            paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
            if _apply_atom(
                stack[-1],
                nullable=nullable,
                starts_unb=is_unbounded,
                ends_unb=is_unbounded,
                paths=paths,
                ambig=can_vary,
            ):
                return True
            continue
        if ch == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" and i + 1 < n else 1
            if i < n:
                i += 1
            q = _quantifier_info(pattern, i)
            if q is None:
                return True
            _, can_vary, is_unbounded, q_min, q_max, i = q
            paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
            if _apply_atom(
                stack[-1],
                nullable=q_min == 0,
                starts_unb=is_unbounded,
                ends_unb=is_unbounded,
                paths=paths,
                ambig=can_vary,
            ):
                return True
            continue
        if ch == "(":
            if pattern[i : i + 3] == "(?#":
                next_i = _skip_inline_comments(pattern, i)
                if next_i == -1:
                    return True
                i = next_i
                continue
            frame = _GroupFrame()
            stack.append(frame)
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i : i + 2] == "P<":
                    end = pattern.find(">", i + 2)
                    i = end + 1 if end != -1 else i
                elif i < n and pattern[i : i + 2] == "P=":
                    i += 2
                elif i < n and pattern[i] in {":", ">"}:
                    i += 1
                elif i < n and pattern[i] in {"=", "!"}:
                    frame.is_zero_width = True
                    i += 1
                elif i < n and pattern[i : i + 2] in {"<=", "<!"}:
                    frame.is_zero_width = True
                    i += 2
                elif i < n and pattern[i] == "(":
                    end = pattern.find(")", i + 1)
                    i = end + 1 if end != -1 else i + 1
                else:
                    flag_start = i
                    while i < n and pattern[i] in "aiLmsux-":
                        i += 1
                    flags = pattern[flag_start:i]
                    if "x" in flags.split("-", 1)[0]:
                        return True
                    if i < n and pattern[i] == ":":
                        i += 1
                    elif i < n and pattern[i] == ")":
                        frame.is_zero_width = True
            continue
        if ch == "|":
            cur = stack[-1]
            cur.has_alt = True
            cur.completed_nullable = cur.completed_nullable or cur.branch_nullable
            cur.completed_starts_unb = cur.completed_starts_unb or cur.branch_starts_unb
            cur.completed_ends_unb = cur.completed_ends_unb or cur.branch_ends_unb
            cur.completed_paths += cur.branch_paths
            if cur.completed_paths > _MAX_BACKTRACK_PATHS:
                return True
            cur.branch_nullable = True
            cur.branch_starts_unb = False
            cur.branch_ends_unb = False
            cur.branch_paths = 1
            i += 1
            continue
        if ch == ")":
            inner = stack.pop() if len(stack) > 1 else _GroupFrame()
            i += 1
            q = _quantifier_info(pattern, i)
            if q is None:
                return True
            outer_rep, outer_vary, outer_unbounded, outer_min, outer_max, i = q
            group_nullable = inner.completed_nullable or inner.branch_nullable
            group_starts_unb = inner.completed_starts_unb or inner.branch_starts_unb
            group_ends_unb = inner.completed_ends_unb or inner.branch_ends_unb
            group_paths = inner.completed_paths + inner.branch_paths
            if group_paths > _MAX_BACKTRACK_PATHS:
                return True
            if (inner.has_ambig or inner.has_alt or group_nullable) and outer_rep:
                return True
            if inner.is_zero_width or outer_max == 0:
                atom_nullable = True
                atom_starts_unb = False
                atom_ends_unb = False
                atom_paths = 1
            else:
                atom_nullable = group_nullable or outer_min == 0
                atom_starts_unb = outer_unbounded or group_starts_unb
                atom_ends_unb = outer_unbounded or group_ends_unb
                if outer_unbounded:
                    atom_paths = group_paths
                elif outer_min == 0 and outer_max == 1:
                    atom_paths = group_paths + 1
                else:
                    atom_paths = group_paths * max(1, outer_max - outer_min + 1)
            if atom_paths > _MAX_BACKTRACK_PATHS:
                return True
            if _apply_atom(
                stack[-1],
                nullable=atom_nullable,
                starts_unb=atom_starts_unb,
                ends_unb=atom_ends_unb,
                paths=atom_paths,
                ambig=inner.has_ambig or outer_vary,
                alt=inner.has_alt,
            ):
                return True
            continue
        i += 1
        q = _quantifier_info(pattern, i)
        if q is None:
            return True
        _, can_vary, is_unbounded, q_min, q_max, i = q
        nullable = ch in {"^", "$"} or q_min == 0
        paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
        if _apply_atom(
            stack[-1],
            nullable=nullable,
            starts_unb=is_unbounded,
            ends_unb=is_unbounded,
            paths=paths,
            ambig=can_vary,
        ):
            return True
    root = stack[-1]
    return (root.completed_paths + root.branch_paths) > _MAX_BACKTRACK_PATHS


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
    try:
        parsed = urlsplit(base_url.strip())
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not host:
        return False
    return host.lower().rstrip(".") in _TRUSTED_LOCAL_HOSTS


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
