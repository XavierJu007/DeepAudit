"""Reversible per-scope masking table and streaming output restorer."""

import hashlib
import hmac
import json
import re
import secrets
import string
import threading
from collections import OrderedDict
from typing import Any

PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+_[0-9a-f]{16}(?:_[0-9]+)?)\}\}")
_SHAPE_CHARSET_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_NON_SHAPE_KINDS = frozenset(
    {
        "EMAIL",
        "PHONE",
        "ID_CARD",
        "BANK_CARD",
        "PRIVATE_IP",
        "TERM",
        "WEBHOOK_URL",
        "PRIVATE_KEY",
    }
)
_SHAPE_PREFIXES = (
    "sk-ant-api03-",
    "sk-ant-",
    "sk-svcacct-",
    "sk-or-v1-",
    "sk-proj-",
    "github_pat_",
    "glpat-",
    "AKIA",
    "ASIA",
    "LTAI",
    "AKID",
    "AKLT",
    "AKTP",
    "AIza",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "gsk_",
    "xai-",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxe-",
    "xoxb.",
    "xoxa.",
    "xoxp.",
    "xoxr.",
    "xoxe.",
    "hvs.",
    "hvb.",
    "eyJ",
    "sk-",
)
_KNOWN_REGEX_THRESHOLD = 512
_MAX_PLACEHOLDER_HOLD = 64
_STREAM_MAX_HOLD = 96
_STREAM_MAX_SHAPE_HOLD = 4096


def _match_shape_prefix(raw: str) -> str:
    for prefix in _SHAPE_PREFIXES:
        if raw.startswith(prefix):
            return prefix
    return ""


def _is_shape_eligible(kind: str, raw: str) -> tuple[bool, str]:
    if kind in _NON_SHAPE_KINDS or len(raw) < 8 or not _SHAPE_CHARSET_RE.fullmatch(raw):
        return False, ""
    prefix = _match_shape_prefix(raw)
    if not prefix and not any(ch.isdigit() for ch in raw):
        return False, ""
    tail = raw[len(prefix) :]
    if sum(1 for ch in tail if ch.isalnum()) < 6:
        return False, ""
    return True, prefix


def _generate_shape_stand_in(key: bytes, kind: str, raw: str, prefix: str, attempt: int) -> str:
    tail = raw[len(prefix) :]
    out: list[str] = [prefix]
    stream = bytearray()
    block_idx = 0
    byte_idx = 0
    for ch in tail:
        if ch in "._-":
            out.append(ch)
            continue
        if byte_idx >= len(stream):
            digest = hmac.new(
                key,
                f"shape:{kind}:{raw}:{attempt}:{block_idx}".encode(),
                hashlib.sha256,
            ).digest()
            stream.extend(digest)
            block_idx += 1
        b = stream[byte_idx]
        byte_idx += 1
        if ch.isupper():
            out.append(string.ascii_uppercase[b % 26])
        elif ch.islower():
            out.append(string.ascii_lowercase[b % 26])
        else:
            out.append(string.digits[b % 10])
    return "".join(out)


def _overlaps_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for s_start, s_end in spans:
        if start < s_end and end > s_start:
            return True
    return False


class MaskingScope:
    """Thread-safe reversible mapping between raw values and emitted placeholders/stand-ins."""

    def __init__(self, max_values: int = 50_000) -> None:
        self._key = secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._max_values = max(1, max_values)
        self._placeholder_to_raw: OrderedDict[str, str] = OrderedDict()
        self._raw_to_placeholder: dict[tuple[str, str], str] = {}
        self._token_to_kind: dict[str, str] = {}
        self._shapes: dict[str, str] = {}
        self._known: dict[str, str] = {}
        self._restore_re: re.Pattern[str] | None = None
        self._restore_dirty = True
        self._known_re: re.Pattern[str] | None = None
        self._known_dirty = True
        self._max_shape_len = 0

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._placeholder_to_raw)

    def _evict_if_needed(self) -> None:
        while len(self._placeholder_to_raw) >= self._max_values:
            old_token, old_raw = self._placeholder_to_raw.popitem(last=False)
            old_kind = self._token_to_kind.pop(old_token, "")
            self._raw_to_placeholder.pop((old_kind, old_raw), None)
            if old_token in self._shapes:
                del self._shapes[old_token]
                self._restore_dirty = True
                if len(old_token) == self._max_shape_len:
                    self._max_shape_len = max((len(k) for k in self._shapes), default=0)
            if old_raw in self._known and not any(
                raw == old_raw for raw in self._placeholder_to_raw.values()
            ):
                del self._known[old_raw]
                self._known_dirty = True

    def _record(self, norm_kind: str, raw: str, token: str, *, is_shape: bool) -> str:
        self._evict_if_needed()
        self._placeholder_to_raw[token] = raw
        self._raw_to_placeholder[(norm_kind, raw)] = token
        self._token_to_kind[token] = norm_kind
        if is_shape:
            self._shapes[token] = raw
            self._restore_dirty = True
            if len(token) > self._max_shape_len:
                self._max_shape_len = len(token)
        if len(raw) >= 6:
            self._known[raw] = norm_kind
            self._known_dirty = True
        return token

    def placeholder_for(self, kind: str, raw: str, *, shape: bool = False) -> str:
        norm_kind = kind.upper()
        with self._lock:
            existing = self._raw_to_placeholder.get((norm_kind, raw))
            if existing is not None:
                self._placeholder_to_raw.move_to_end(existing)
                return existing

            if shape:
                eligible, prefix = _is_shape_eligible(norm_kind, raw)
                if eligible:
                    for attempt in range(4):
                        candidate = _generate_shape_stand_in(
                            self._key, norm_kind, raw, prefix, attempt
                        )
                        if (
                            candidate != raw
                            and candidate not in self._placeholder_to_raw
                            and candidate not in self._known
                        ):
                            return self._record(norm_kind, raw, candidate, is_shape=True)

            digest = hmac.new(
                self._key,
                f"{norm_kind}:{raw}".encode(),
                hashlib.sha256,
            ).hexdigest()[:16]
            candidate = f"{{{{{norm_kind}_{digest}}}}}"
            suffix = 1
            while (
                candidate in self._placeholder_to_raw and self._placeholder_to_raw[candidate] != raw
            ):
                candidate = f"{{{{{norm_kind}_{digest}_{suffix}}}}}"
                suffix += 1
            return self._record(norm_kind, raw, candidate, is_shape=False)

    def _get_restore_re(self) -> re.Pattern[str]:
        if not self._restore_dirty and self._restore_re is not None:
            return self._restore_re
        if not self._shapes:
            self._restore_re = PLACEHOLDER_RE
        else:
            ordered = sorted(self._shapes, key=len, reverse=True)
            shapes_alt = "|".join(re.escape(item) for item in ordered)
            self._restore_re = re.compile(f"{PLACEHOLDER_RE.pattern}|{shapes_alt}")
        self._restore_dirty = False
        return self._restore_re

    def _get_known_re(self) -> re.Pattern[str] | None:
        if not self._known:
            return None
        if not self._known_dirty and self._known_re is not None:
            return self._known_re
        ordered = sorted(self._known, key=len, reverse=True)
        self._known_re = re.compile("|".join(re.escape(item) for item in ordered))
        self._known_dirty = False
        return self._known_re

    def find_known_spans(self, text: str) -> list[tuple[int, int, str, str]]:
        if not text:
            return []
        with self._lock:
            if not self._known:
                return []
            protected = [m.span() for m in PLACEHOLDER_RE.finditer(text)] if "{{" in text else []
            spans: list[tuple[int, int, str, str]] = []
            if len(self._known) <= _KNOWN_REGEX_THRESHOLD:
                pattern = self._get_known_re()
                if pattern is None:
                    return []
                for match in pattern.finditer(text):
                    start, end = match.span()
                    if protected and _overlaps_any(start, end, protected):
                        continue
                    raw = match.group(0)
                    spans.append((start, end, self._known[raw], raw))
                return spans

            for raw in sorted(self._known, key=len, reverse=True):
                if raw not in text:
                    continue
                kind = self._known[raw]
                idx = text.find(raw)
                while idx != -1:
                    end = idx + len(raw)
                    if not (protected and _overlaps_any(idx, end, protected)):
                        spans.append((idx, end, kind, raw))
                    idx = text.find(raw, idx + len(raw))
            return spans

    def restore_text(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            if not self._placeholder_to_raw:
                return text
            pattern = self._get_restore_re()
            if not self._shapes and "{{" not in text:
                return text
            return pattern.sub(
                lambda m: self._placeholder_to_raw.get(m.group(0), m.group(0)),
                text,
            )

    def restore_json_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.restore_text(obj)
        if isinstance(obj, dict):
            return {k: self.restore_json_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.restore_json_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.restore_json_obj(item) for item in obj)
        return obj

    def restore_json_string(self, raw_json: str) -> str:
        if not raw_json:
            return raw_json
        with self._lock:
            if not self._placeholder_to_raw:
                return raw_json
            try:
                parsed = json.loads(raw_json)
            except ValueError:
                pattern = self._get_restore_re()
                if not self._shapes and "{{" not in raw_json:
                    return raw_json
                return pattern.sub(
                    lambda m: (
                        json.dumps(self._placeholder_to_raw[m.group(0)], ensure_ascii=False)[1:-1]
                        if m.group(0) in self._placeholder_to_raw
                        else m.group(0)
                    ),
                    raw_json,
                )
        restored = self.restore_json_obj(parsed)
        if restored == parsed:
            return raw_json
        return json.dumps(restored, ensure_ascii=False)

    def shape_hold_index(self, data: str, max_hold: int | None = None) -> int:
        """Return earliest start index of a trailing suffix that may begin an active shape token."""
        with self._lock:
            if not self._shapes:
                return len(data)
            cap = (
                min(max(_STREAM_MAX_HOLD, self._max_shape_len), _STREAM_MAX_SHAPE_HOLD)
                if max_hold is None
                else max_hold
            )
            limit = min(len(data), cap, max(self._max_shape_len - 1, 0))
            if limit <= 0:
                return len(data)
            n = len(data)
            start_min = n - limit
            best = n
            completed_spans: list[tuple[int, int]] | None = None
            for stand_in in self._shapes:
                max_k = min(len(stand_in) - 1, limit)
                for k in range(max_k, 0, -1):
                    idx = n - k
                    if idx >= best or idx < start_min:
                        continue
                    if not data.endswith(stand_in[:k]):
                        continue
                    if completed_spans is None:
                        completed_spans = [m.span() for m in self._get_restore_re().finditer(data)]
                    # Never slice inside an already-complete placeholder or shape stand-in.
                    if any(s < idx < e for s, e in completed_spans):
                        continue
                    best = idx
                    break
            return best


class StreamRestorer:
    """Incrementally restores placeholders and shape stand-ins across chunk boundaries."""

    def __init__(self, scope: MaskingScope) -> None:
        self._scope = scope
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        if self._scope.count == 0 and not self._buf:
            return chunk
        data = self._buf + chunk
        cut = len(data)

        search_start = max(0, len(data) - _MAX_PLACEHOLDER_HOLD)
        open_idx = data.rfind("{{", search_start)
        if open_idx != -1 and "}}" not in data[open_idx + 2 :]:
            cut = min(cut, open_idx)
        elif data.endswith("{"):
            cut = min(cut, len(data) - 1)

        shape_cut = self._scope.shape_hold_index(data)
        if shape_cut < cut:
            cut = shape_cut

        ready = data[:cut]
        self._buf = data[cut:]
        return self._scope.restore_text(ready)

    def flush(self) -> str:
        if not self._buf:
            return ""
        remaining = self._buf
        self._buf = ""
        return self._scope.restore_text(remaining)
