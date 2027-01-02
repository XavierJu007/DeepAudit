"""Credential redaction for exported reports, activity logs, and provider error messages."""

import json
import re
from typing import Any

_REDACTED = "[REDACTED]"
# Keep usage counters such as prompt_tokens and total_tokens in exported logs.
_CREDENTIAL_KEY = re.compile(
    r"(?:authorization|(?:set-)?cookie|api[-_ ]?keys?|token|(?:^|access[-_]?|refresh[-_]?)tokens|secrets?|"
    r"password|passwd|(?:private|secret|access)[-_ ]?key(?:[-_ ]?id)?|custom[-_ ]?headers|^key)$",
    re.I,
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)",
    re.S,
)
_URL_CREDENTIAL = re.compile(
    r"(\b[a-z][a-z0-9+.-]{0,31}+://)"
    r"(?:(?:gh[pousr]_|github_pat_|glpat-)[^/\s@?#\\:\"'`<>]*|"
    r"(?:x-access-token|oauth2)(?::[^/\s?#\\\"'`<>]*)?|"
    r":[^/\s?#\\\"'`<>]+|"
    r"[^/\s@?#\\:\"'`<>]+:[^/\s?#\\\"'`<>]*)@",
    re.I,
)
_COOKIE_ATTR_NAMES = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned"}
)
_COOKIE_HEADER = re.compile(r"""(?im)(\b(set-)?cookie[ \t]*:[ \t]*)([^\r\n]+)""")
_AUTH_HEADER = re.compile(
    r"""(?i)(\b(?:proxy-)?authorization[ \t]*:[ \t]*)(?:(?:bearer|basic|token)[ \t]+(?:\[REDACTED(?:\s+len=\d+)?\]|[^\s,;"'\]}])+|\[REDACTED(?:\s+len=\d+)?\](?=$|["'\s,;&}\]])|[^\r\n]*)"""
)
_CREDENTIAL_ASSIGNMENT = re.compile(r"""(?ix)
    ((?<![a-z0-9])(?:authorization|(?:set-)?cookie|(?:[a-z0-9]+[-_]?)?api[-_ ]?key(?:\s+provided)?|
        (?:access|private|secret)[-_ ]?key(?:[-_ ]?id)?|
        (?:(?:access|refresh|auth|github|gitlab|gitea|bitbucket|gitblit)[-_]?)?token|
        password|passwd|(?:client[-_]?)?secret|key)
      \b["']? (?:[ \t]*:[ \t]*(?:str|string|bytes)[ \t]*(?==))? \s*[:=]\s*)
    (?:"{3}(?:\\[\s\S]|[^"\\]|"(?!""))*(?:"{3}|\\?\Z) |
       '{3}(?:\\[\s\S]|[^'\\]|'(?!''))*(?:'{3}|\\?\Z) |
       "(?:\\[^\r\n]|[^"\\\r\n])*(?:"|\\?(?=\r|\n|\Z)) |
       '(?:\\[^\r\n]|[^'\\\r\n])*(?:'|\\?(?=\r|\n|\Z)) |
       `(?:\\[^\r\n]|[^`\\\r\n])*(?:`|\\?(?=\r|\n|\Z)) |
       (?:(?:bearer|basic|token)\s+)? (?:\[REDACTED(?:\s+len=\d+)?\]|[^\s,;&}"'\]])+)
""")
_CREDENTIAL_TOKEN = re.compile(
    r"\b(?:bearer|basic)\s+[\w.+/~=-]+|"
    r"https?://open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[\w-]+|"
    r"https?://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?(?:[^\s\"'`<>)\]},;&]+&)*key=(?:\[REDACTED\]|[\w-]+)|"
    r"https?://oapi\.dingtalk\.com/robot/send\?(?:[^\s\"'`<>)\]},;&]+&)*access_token=(?:\[REDACTED\]|[\w-]+)|"
    r"https?://hooks\.slack\.com/services/[\w-]+(?:/[\w-]+)+|"
    r"https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+|"
    r"\b(?:sk[-_]|gsk_|xai-|gh[pousr]_|github_pat_|glpat-)[\w.+/=*-]+|"
    r"(?:sk-(?:proj|ant|or-v1|svcacct)-|sk_(?:live|test)_|github_pat_|glpat-)[\w.+/=*-]{8,}|"
    r"(?:gh[pousr]_[A-Za-z0-9]{16,}|(?:gsk_|xai-)[A-Za-z0-9_-]{16,})|"
    r"(?-i:AIza[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-]))|"
    r"(?-i:(?:(?:AKIA|ASIA)[A-Z0-9]{16}|LTAI[A-Za-z0-9]{12,30}|AKID[A-Za-z0-9]{13,40}|"
    r"AKLT[A-Za-z0-9_-]{16,50}|AKTP[A-Za-z0-9]{20,50})\b)|"
    r"\beyJ[\w-]+\.[\w-]+\.[\w-]+",
    re.I,
)
_GLUED_JWT_TAIL = re.compile(r"\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_JWT_HEADER_TAIL = re.compile(r"eyJ[A-Za-z0-9_-]{8,}$")


def _redact_glued_jwt(text: str) -> str:
    if ".eyJ" not in text:
        return text
    out: list[str] = []
    cursor = 0
    for match in _GLUED_JWT_TAIL.finditer(text):
        dot_pos = match.start()
        if dot_pos < cursor:
            continue
        hdr = _JWT_HEADER_TAIL.search(text, max(cursor, dot_pos - 256), dot_pos)
        if hdr is None:
            continue
        out.append(text[cursor : hdr.start()])
        out.append(_REDACTED)
        cursor = match.end()
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_cookie_header_match(match: re.Match[str]) -> str:
    prefix = match.group(1)
    is_set_cookie = bool(match.group(2))
    cleaned: list[str] = []
    for idx, raw_part in enumerate(match.group(3).split(";")):
        part = raw_part.strip()
        if not part:
            continue
        if "=" not in part:
            if is_set_cookie and idx > 0 and part.lower() in _COOKIE_ATTR_NAMES:
                cleaned.append(part)
            else:
                cleaned.append(_REDACTED)
            continue
        name, _ = part.split("=", 1)
        if is_set_cookie and idx > 0 and name.strip().lower() in _COOKIE_ATTR_NAMES:
            cleaned.append(part)
        elif part == _REDACTED:
            cleaned.append(part)
        else:
            cleaned.append(f"{name.strip()}={_REDACTED}")
    return f"{prefix}{'; '.join(cleaned)}"


def redact_secrets(text: str, *secrets: str | None) -> str:
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, _REDACTED)
    if "-----BEGIN " in text:
        text = _PRIVATE_KEY.sub(_REDACTED, text)
    if "://" in text and "@" in text:
        text = _URL_CREDENTIAL.sub(r"\1[REDACTED]@", text)
    if ":" in text:
        text = _AUTH_HEADER.sub(r"\1[REDACTED]", text)
        text = _CREDENTIAL_ASSIGNMENT.sub(r"\1[REDACTED]", text)
        text = _COOKIE_HEADER.sub(_redact_cookie_header_match, text)
    elif "=" in text:
        text = _CREDENTIAL_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _CREDENTIAL_TOKEN.sub(_REDACTED, text)
    return _redact_glued_jwt(text)


redact_secret_text = redact_secrets


def redact_log_value(value: Any) -> Any:
    """Return a redacted copy, preserving log structure and full-length messages."""
    if isinstance(value, dict):
        name = value.get("name")
        sensitive_header = isinstance(name, str) and _CREDENTIAL_KEY.search(name)
        return {
            (redact_secrets(key) if isinstance(key, str) else key): (
                _REDACTED
                if (isinstance(key, str) and _CREDENTIAL_KEY.search(key))
                or (key == "value" and sensitive_header)
                else redact_log_value(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        # Headers can also be stored as [name, value] pairs.
        if len(value) == 2 and isinstance(value[0], str) and _CREDENTIAL_KEY.search(value[0]):
            return [redact_secrets(value[0]), _REDACTED]
        return [redact_log_value(item) for item in value]
    if isinstance(value, tuple):
        if len(value) == 2 and isinstance(value[0], str) and _CREDENTIAL_KEY.search(value[0]):
            return (redact_secrets(value[0]), _REDACTED)
        return tuple(redact_log_value(item) for item in value)
    if isinstance(value, str):
        # Older tools stored their JSON arguments/results as strings.
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except ValueError:
                pass
            else:
                if isinstance(parsed, (dict, list)):
                    clean = redact_log_value(parsed)
                    return json.dumps(clean, ensure_ascii=False)
        return redact_secrets(value)
    return value
