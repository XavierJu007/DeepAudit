"""Secret literal detection, entropy analysis, and credential redaction helpers."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .common import _MAX_SNIPPET_CHARS, _iac_attr

_DB_DSN_PASSWORD_RE = re.compile(
    r"""(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)://[^:@/\s"'<>]{0,64}:([^@/\s"'<>]{6,128})@[A-Za-z0-9._\[\]-]+"""
)

_SECRET_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str], int], ...] = (
    (
        "secret-aws-access-key",
        "AWS access key ID detected",
        "critical",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        4,
    ),
    (
        "secret-github-token",
        "GitHub personal/OAuth access token detected",
        "critical",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        4,
    ),
    (
        "secret-gitlab-token",
        "GitLab personal access token detected",
        "critical",
        re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
        6,
    ),
    (
        "secret-slack-token",
        "Slack API token detected",
        "high",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        5,
    ),
    (
        "secret-stripe-live-key",
        "Stripe live API secret key detected",
        "critical",
        re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b"),
        8,
    ),
    (
        "secret-stripe-restricted-key",
        "Stripe live restricted API key detected",
        "critical",
        re.compile(r"\b(rk_live_[0-9A-Za-z]{20,})\b"),
        8,
    ),
    (
        "secret-anthropic-api-key",
        "Anthropic API secret key detected",
        "critical",
        re.compile(r"\b(sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,})\b"),
        7,
    ),
    (
        "secret-openai-api-key",
        "OpenAI API secret key detected",
        "critical",
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
        3,
    ),
    (
        "secret-groq-api-key",
        "Groq API key detected",
        "high",
        re.compile(r"\b(gsk_[A-Za-z0-9]{20,})\b"),
        4,
    ),
    (
        "secret-huggingface-token",
        "HuggingFace access token detected",
        "high",
        re.compile(r"\b(hf_[A-Za-z0-9]{24,})\b"),
        3,
    ),
    (
        "secret-replicate-api-token",
        "Replicate API token detected",
        "high",
        re.compile(r"\b(r8_[A-Za-z0-9]{24,})\b"),
        3,
    ),
    (
        "secret-google-api-key",
        "Google API key detected",
        "high",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        4,
    ),
    (
        "secret-slack-webhook-url",
        "Slack incoming webhook URL detected",
        "high",
        re.compile(
            r"(https?://hooks\.slack\.com/services/(?-i:T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}))(?![A-Za-z0-9])",
            re.IGNORECASE,
        ),
        19,
    ),
    (
        "secret-discord-webhook-url",
        "Discord webhook URL detected",
        "high",
        re.compile(
            r"(https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{32,})(?![A-Za-z0-9_-])",
            re.IGNORECASE,
        ),
        19,
    ),
    (
        "secret-telegram-bot-token",
        "Telegram bot token detected",
        "high",
        re.compile(r"\b([0-9]{8,12}:AA[A-Za-z0-9_-]{30,35})\b"),
        0,
    ),
    (
        "secret-db-dsn-password",
        "Database connection URI contains hardcoded password",
        "critical",
        _DB_DSN_PASSWORD_RE,
        0,
    ),
    (
        "secret-azure-storage-key",
        "Azure Storage connection string AccountKey detected",
        "critical",
        re.compile(r"(?i)\bAccountKey=([A-Za-z0-9+/]{40,88}={0,2})(?![A-Za-z0-9+/=])"),
        4,
    ),
    (
        "secret-npm-token",
        "NPM access token detected",
        "critical",
        re.compile(r"\b(npm_[A-Za-z0-9]{30,})\b"),
        4,
    ),
    (
        "secret-pypi-token",
        "PyPI API token detected",
        "critical",
        re.compile(r"\b(pypi-[A-Za-z0-9_-]{32,})\b"),
        5,
    ),
    (
        "secret-dockerhub-pat",
        "Docker Hub personal access token detected",
        "critical",
        re.compile(r"\b(dckr_pat_[A-Za-z0-9_-]{24,})\b"),
        5,
    ),
    (
        "secret-nuget-api-key",
        "NuGet API key detected",
        "high",
        re.compile(r"\b(oy2[a-z0-9]{43})\b"),
        3,
    ),
    (
        "secret-rubygems-api-key",
        "RubyGems API key detected",
        "high",
        re.compile(r"\b(rubygems_[0-9a-fA-F]{32,64})\b"),
        4,
    ),
    (
        "secret-vault-token",
        "HashiCorp Vault token detected",
        "critical",
        re.compile(r"\b(hv[sb]\.[A-Za-z0-9_-]{24,})\b"),
        4,
    ),
    (
        "secret-private-key-pem",
        "Private cryptographic key PEM header detected",
        "critical",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----)"),
        0,
    ),
    (
        "secret-jwt-literal",
        "Hardcoded JWT literal detected",
        "high",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        4,
    ),
)

_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Za-z_][A-Za-z0-9_.-]{0,48}(?:secret|token|password|passwd|api_?key|access_?key|private_?key|auth_?token|client_?secret|credential)[A-Za-z0-9_.-]{0,48})[ \t]*[:=][ \t]*["']([^"'\s]{20,160})["']"""
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|placeholder|your[_-]|dummy|changeme|replace[_-]|sample|fake|xxxx|00000000|1234567890|test[_-]?key|\$\{|\{\{)"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NEW_SECRET_TOKEN_PREFIXES: dict[str, tuple[str, ...]] = {
    "secret-stripe-restricted-key": ("rk_live_",),
    "secret-anthropic-api-key": ("sk-ant-api", "sk-ant-admin"),
    "secret-groq-api-key": ("gsk_",),
    "secret-huggingface-token": ("hf_",),
    "secret-replicate-api-token": ("r8_",),
    "secret-npm-token": ("npm_",),
    "secret-pypi-token": ("pypi-",),
    "secret-dockerhub-pat": ("dckr_pat_",),
    "secret-nuget-api-key": ("oy2",),
    "secret-rubygems-api-key": ("rubygems_",),
    "secret-vault-token": ("hvs.", "hvb."),
}
_WEAK_DSN_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "changeme",
        "postgres",
        "mysql",
        "mariadb",
        "mongodb",
        "redis",
        "admin",
        "root",
        "user",
        "guest",
        "test",
        "testing",
        "demo",
        "dev",
        "local",
        "none",
        "null",
        "default",
        "redacted",
        "example",
        "placeholder",
        "dummy",
        "sample",
        "fake",
        "todo",
        "123456",
        "12345678",
        "123456789",
        "qwerty",
        "letmein",
        "welcome",
    }
)
_SIMPLE_WEAK_PW_RE = re.compile(
    r"(?i)(?:password|passwd|secret|pass|test|admin|root|changeme)[0-9!@#$%^&*._-]{0,4}"
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact_secret(raw: str, prefix_len: int) -> str:
    if raw.startswith("-----BEGIN ") and raw.endswith("-----"):
        return raw
    if prefix_len <= 0:
        return "****"
    safe_prefix = min(prefix_len, max(1, len(raw) // 4))
    return f"{raw[:safe_prefix]}****"


def _should_skip_secret_match(rule_id: str, raw: str) -> bool:
    placeholder_re: re.Pattern[str] = _iac_attr("_PLACEHOLDER_RE", _PLACEHOLDER_RE)
    weak_dsn: frozenset[str] = _iac_attr("_WEAK_DSN_PASSWORDS", _WEAK_DSN_PASSWORDS)
    simple_weak_re: re.Pattern[str] = _iac_attr("_SIMPLE_WEAK_PW_RE", _SIMPLE_WEAK_PW_RE)
    new_prefixes: dict[str, tuple[str, ...]] = _iac_attr(
        "_NEW_SECRET_TOKEN_PREFIXES", _NEW_SECRET_TOKEN_PREFIXES
    )
    if rule_id == "secret-openai-api-key":
        return bool(
            placeholder_re.search(raw) or raw.startswith(("sk_live_", "sk_test_", "sk-ant-"))
        )
    if rule_id == "secret-db-dsn-password":
        return bool(
            placeholder_re.search(raw)
            or raw.lower() in weak_dsn
            or raw.startswith(("$", "{", "%("))
            or len(set(raw)) < 3
            or simple_weak_re.fullmatch(raw)
        )
    if rule_id == "secret-azure-storage-key":
        return bool(placeholder_re.search(raw) or len(set(raw.rstrip("="))) < 4)
    if rule_id == "secret-slack-webhook-url":
        secret_seg = raw.rsplit("/", 1)[-1]
        return bool(placeholder_re.search(raw) or len(set(secret_seg)) < 4)
    if rule_id == "secret-discord-webhook-url":
        parts = raw.rsplit("/", 2)
        if len(parts) < 3:
            return True
        id_seg, tok_seg = parts[-2], parts[-1]
        return bool(placeholder_re.search(tok_seg) or "00000000" in id_seg or len(set(tok_seg)) < 4)
    if rule_id == "secret-telegram-bot-token":
        if ":" not in raw:
            return True
        bot_id, bot_secret = raw.split(":", 1)
        body = bot_secret[2:] if bot_secret.startswith("AA") else bot_secret
        return bool(placeholder_re.search(body) or "00000000" in bot_id or len(set(body)) < 4)
    prefixes = new_prefixes.get(rule_id)
    if prefixes is not None:
        if placeholder_re.search(raw):
            return True
        body = raw
        for prefix in prefixes:
            if raw.startswith(prefix):
                body = raw[len(prefix) :]
                if rule_id == "secret-anthropic-api-key" and len(body) > 3 and body[2] == "-":
                    body = body[3:]
                break
        return len(set(body)) < 4
    return False


def redact_secret_text(text: str) -> str:
    """Redact known credential literals and high-entropy secret assignments from a text snippet."""
    if not text:
        return text
    cleaned = text
    secret_patterns: tuple[tuple[str, str, str, re.Pattern[str], int], ...] = _iac_attr(
        "_SECRET_PATTERNS", _SECRET_PATTERNS
    )
    should_skip_fn = _iac_attr("_should_skip_secret_match", _should_skip_secret_match)
    redact_fn = _iac_attr("_redact_secret", _redact_secret)
    placeholder_re: re.Pattern[str] = _iac_attr("_PLACEHOLDER_RE", _PLACEHOLDER_RE)
    uuid_re: re.Pattern[str] = _iac_attr("_UUID_RE", _UUID_RE)
    entropy_re: re.Pattern[str] = _iac_attr("_ENTROPY_ASSIGN_RE", _ENTROPY_ASSIGN_RE)
    entropy_fn = _iac_attr("_shannon_entropy", _shannon_entropy)

    for rule_id, _, _, pattern, prefix_len in secret_patterns:

        def _sub_match(
            m: re.Match[str],
            rid: str = rule_id,
            pl: int = prefix_len,
        ) -> str:
            raw = m.group(1)
            if should_skip_fn(rid, raw):
                return m.group(0)
            redacted = str(redact_fn(raw, pl))
            start_rel = m.start(1) - m.start(0)
            end_rel = m.end(1) - m.start(0)
            return f"{m.group(0)[:start_rel]}{redacted}{m.group(0)[end_rel:]}"

        cleaned = pattern.sub(_sub_match, cleaned)

    def _sub_entropy(m: re.Match[str]) -> str:
        raw_val = m.group(2)
        if placeholder_re.search(raw_val) or uuid_re.match(raw_val):
            return m.group(0)
        if raw_val.startswith(("http://", "https://", "git@", "/")):
            return m.group(0)
        entropy = float(entropy_fn(raw_val))
        if entropy < 4.2:
            return m.group(0)
        return m.group(0).replace(raw_val, f"<redacted:len={len(raw_val)},entropy={entropy:.2f}>")

    return entropy_re.sub(_sub_entropy, cleaned)


def _sanitize_secret_snippet(line: str, raw_secret: str, redacted: str, root: Path) -> str:
    redact_text_fn = _iac_attr("redact_secret_text", redact_secret_text)
    max_chars: int = _iac_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    cleaned = str(redact_text_fn(line.strip().replace(raw_secret, redacted)))
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in cleaned:
            cleaned = cleaned.replace(candidate, "<repo>")
    if raw_secret in cleaned and not raw_secret.startswith("-----BEGIN "):
        return redacted
    return cleaned[:max_chars]


def _scan_secrets_in_text(
    rel_posix: str,
    text: str,
    root: Path,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    secret_patterns: tuple[tuple[str, str, str, re.Pattern[str], int], ...] = _iac_attr(
        "_SECRET_PATTERNS", _SECRET_PATTERNS
    )
    should_skip_fn = _iac_attr("_should_skip_secret_match", _should_skip_secret_match)
    redact_fn = _iac_attr("_redact_secret", _redact_secret)
    sanitize_fn = _iac_attr("_sanitize_secret_snippet", _sanitize_secret_snippet)
    entropy_fn = _iac_attr("_shannon_entropy", _shannon_entropy)
    entropy_re: re.Pattern[str] = _iac_attr("_ENTROPY_ASSIGN_RE", _ENTROPY_ASSIGN_RE)
    placeholder_re: re.Pattern[str] = _iac_attr("_PLACEHOLDER_RE", _PLACEHOLDER_RE)
    uuid_re: re.Pattern[str] = _iac_attr("_UUID_RE", _UUID_RE)

    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        matched_line = False
        for rule_id, title, severity, pattern, prefix_len in secret_patterns:
            match = pattern.search(line)
            if not match:
                continue
            raw_val = match.group(1)
            if should_skip_fn(rule_id, raw_val):
                continue
            dedup = (rel_posix, lineno, rule_id)
            if dedup in seen:
                continue
            seen.add(dedup)
            redacted = str(redact_fn(raw_val, prefix_len))
            snippet = str(sanitize_fn(line, raw_val, redacted, root))
            entropy = round(float(entropy_fn(raw_val)), 2)
            out.append(
                {
                    "rule_id": rule_id,
                    "title": title,
                    "cwe_id": "CWE-798",
                    "severity": severity,
                    "category": "secrets",
                    "file_path": rel_posix,
                    "line": lineno,
                    "match_preview": redacted,
                    "entropy": entropy,
                    "snippet": snippet,
                    "remediation": "Revoke and rotate the exposed credential, then inject it via environment variables or a secret manager.",
                }
            )
            matched_line = True

        if matched_line:
            continue

        for assign in entropy_re.finditer(line):
            key_name, raw_val = assign.group(1), assign.group(2)
            if placeholder_re.search(raw_val) or uuid_re.match(raw_val):
                continue
            if raw_val.startswith(("http://", "https://", "git@", "/")):
                continue
            entropy = float(entropy_fn(raw_val))
            if entropy < 4.2:
                continue
            rule_id = "secret-high-entropy-assignment"
            dedup = (rel_posix, lineno, rule_id)
            if dedup in seen:
                continue
            seen.add(dedup)
            redacted = f"<redacted:len={len(raw_val)},entropy={entropy:.2f}>"
            snippet = str(sanitize_fn(line, raw_val, redacted, root))
            out.append(
                {
                    "rule_id": rule_id,
                    "title": f"High-entropy credential literal assigned to {key_name}",
                    "cwe_id": "CWE-798",
                    "severity": "high",
                    "category": "secrets",
                    "file_path": rel_posix,
                    "line": lineno,
                    "match_preview": redacted,
                    "entropy": round(entropy, 2),
                    "snippet": snippet,
                    "remediation": "Move hardcoded credentials to a secret manager or runtime environment variables and rotate if real.",
                }
            )
