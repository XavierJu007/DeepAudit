"""URL/SSRF validation, Fernet config storage, secret redaction, and blind finding brief."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import posixpath
import re
import socket
import urllib.parse
from collections.abc import Callable, Sequence
from copy import deepcopy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.encryption import decrypt_sensitive_data, encrypt_sensitive_data
from app.models.agent_task import VerificationTier
from app.utils.redaction import redact_secrets

from ..blackboard.models import CandidateFinding

logger = logging.getLogger("app.services.audit_engine.blind_reproducer")


_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


_BURST_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"}
)


_MAX_BURST_CONCURRENCY = 20


_BURST_FORBIDDEN_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|log[-_]?out|sign[-_]?out|revoke[-_]?token|revoke|"
    r"invalidate|change[-_]?password|reset[-_]?password|"
    r"password[-_]?reset|forgot[-_]?password|"
    r"delete[-_]?account|deactivate)(?:/|$)",
    re.IGNORECASE,
)


_RACE_VULN_TYPE_RE = re.compile(
    r"(?:race|toctou|double[-_ ]?spend|coupon|concurrency|state[-_ ]?machine)",
    re.IGNORECASE,
)


_DIRECT_PASS_AUTHZ_VERDICTS: frozenset[str] = frozenset(
    {
        "confirmed_unauth_exposure",
        "confirmed_vertical_privesc",
        "confirmed_horizontal_idor",
        "confirmed_bypass",
        "confirmed_idor",
        "unauth_leak",
    }
)


_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)


_TRUTHY_ENV: frozenset[str] = frozenset({"1", "true", "yes"})


_MAX_BODY_PREVIEW_CHARS = 3500


_MAX_RESPONSE_BYTES = 32_768


_MAX_ENRICH_FILES = 8


_MAX_ENRICH_FILE_BYTES = 16_384


_MAX_STAGING_CRED_KEYS = 32


_MAX_STAGING_CRED_VAL_CHARS = 4096


_SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "build",
        "dist",
        ".audit_artifacts",
    }
)


_IGNORED_UNTRUSTED_INFRA: frozenset[str] = frozenset(
    {
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "dockerfile",
    }
)


_ALLOWED_ROLE_CREDENTIAL_KEYS: frozenset[str] = frozenset({"admin", "user_a", "user_b"})


_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[-_])(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"x[-_]?api[-_]?token|x[-_]?api[-_]?key|x[-_]?auth[-_]?token|x[-_]?access[-_]?token|"
    r"x[-_]?csrf[-_]?token|x[-_]?session[-_]?token|api[-_]?key|apikey|password|passwd|pwd|secret|"
    r"access[-_]?token|refresh[-_]?token|auth[-_]?token|token|session[-_]?id|"
    r"jsessionid|private[-_]?key|credential)(?:$|[-_])",
    re.IGNORECASE,
)


_SENSITIVE_KV_TEXT_RE = re.compile(
    r"""(?i)((?:["']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|"""
    r"""id_token|jwt|api_key|apikey|authorization|proxy-authorization|x-api-token|"""
    r"""x-session-token|cookie|set-cookie|jsessionid|session_id)["']?\s*[:=]\s*)(?:["']?))"""
    r"""((?:(?:Bearer|Basic|Token|Digest)\s+)?(?:(?:[^\s"']{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\](?=$|["'\s,&;}\]])|(?:\[REDACTED(?:\s+len=\d+)?\]|[^"'\s,&;}\]])+))"""
)


_ALREADY_REDACTED_VALUE_RE = re.compile(
    r"^(?:"
    r"\[REDACTED(?:\s+len=\d+)?\]"
    r"|[^\s]{0,3}\.\.\.\[REDACTED(?:\s+len=\d+)?\]"
    r"|[A-Za-z0-9]{1,8}\s+(?:[^\s]{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\]"
    r")$"
)


_REDACTED_LEN_NORM_RE = re.compile(
    r"(?:(?P<scheme>(?i:Bearer|Basic|Token|Digest))\s+)?"
    r"(?:[^\s\"']{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\]"
)


_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|Digest)\s+(.+)$", re.IGNORECASE)


_HARVEST_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:auth|login|signin|sign-in|token|session)(?:/|$)",
    re.IGNORECASE,
)


_HARVEST_ADMIN_USER_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:admin|superadmin|root)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)


_HOST_PATH_RE = re.compile(
    r"(?:(?:/Users|/home|/var/folders|/private/var|/private/tmp|"
    r"/tmp/deepaudit|/tmp/shadowlens|/workspace)/[^\s\"'`<>)\]},;]+|"
    r"[A-Za-z]:\\[^\s\"'`<>)\]},;]+)"
)


_SOURCE_FILE_LINE_RE = re.compile(
    r"(?<!://)(?<![A-Za-z0-9_./\\-])"
    r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\."
    r"(?:py|java|go|js|ts|tsx|jsx|rb|cs|cpp|cc|c|h|hpp|rs|kt|scala|xml|yml|yaml|properties|sql|ftl|vm)"
    r"(?::\d+(?:\s*-\s*\d+)?)?",
    re.IGNORECASE,
)


_FILE_WITH_LINE_RE = re.compile(
    r"(?<!://)(?<![A-Za-z0-9_./\\-])"
    r"[A-Za-z0-9_.-]+\."
    r"(?:py|java|go|js|ts|tsx|jsx|php|rb|cs|cpp|cc|c|h|hpp|rs|kt|scala|xml|yml|yaml|properties|sql|jsp|ftl|vm)"
    r":\d+(?:\s*-\s*\d+)?",
    re.IGNORECASE,
)


_LINE_REF_RE = re.compile(
    r"(?:\blines?\s+\d+(?:\s*[-–]\s*\d+)?\b|\bL\d+(?:-L?\d+)?\b|第\s*\d+(?:\s*[-–]\s*\d+)?\s*行)",
    re.IGNORECASE,
)


_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


_GENERIC_EVIDENCE_WORDS: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "status",
        "code",
        "response",
        "request",
        "endpoint",
        "target",
        "server",
        "client",
        "returned",
        "returns",
        "return",
        "received",
        "observed",
        "confirmed",
        "confirm",
        "reproduced",
        "reproduce",
        "vulnerability",
        "vulnerable",
        "finding",
        "report",
        "probe",
        "step",
        "steps",
        "live",
        "body",
        "header",
        "headers",
        "cookie",
        "cookies",
        "payload",
        "success",
        "successful",
        "successfully",
        "valid",
        "invalid",
        "error",
        "failed",
        "true",
        "false",
        "none",
        "null",
        "with",
        "from",
        "that",
        "this",
        "have",
        "been",
        "were",
        "into",
        "after",
        "before",
        "when",
        "then",
        "than",
        "also",
        "only",
        "using",
        "used",
        "sent",
        "send",
        "made",
        "shows",
        "showed",
        "showing",
        "contains",
        "contained",
        "content",
        "data",
        "text",
        "html",
        "json",
        "plain",
        "application",
        "charset",
        "utf-8",
        "length",
        "date",
        "connection",
        "keep-alive",
        "close",
        "accept",
        "user-agent",
        "host",
        "path",
        "method",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "200",
        "201",
        "204",
        "301",
        "302",
        "400",
        "401",
        "403",
        "404",
        "500",
        "ok",
    }
)


_GENERIC_BARE_BODY_RE = re.compile(
    r"^(?:ok|pong|healthy|alive|success|hello(?:\s+world)?|\{\s*\}|\[\s*\]|"
    r'\{\s*"(?:status|msg|message|code|result|ok)"\s*:\s*'
    r'(?:"?(?:ok|success|healthy|pong|200|true)"?|\d+)'
    r'(?:\s*,\s*"(?:status|msg|message|code|result|ok)"\s*:\s*'
    r'(?:"?(?:ok|success|healthy|pong|200|true)"?|\d+))*\s*\})$',
    re.IGNORECASE,
)


_HIGH_RISK_INJECTION_TYPES: frozenset[str] = frozenset(
    {
        "command_injection",
        "code_injection",
        "ssti",
        "template_injection",
        "xss",
        "expression_injection",
    }
)


def is_private_staging_env_allowed() -> bool:
    """Return True when SHADOWLENS_ALLOW_PRIVATE_STAGING is explicitly enabled."""
    return os.environ.get("SHADOWLENS_ALLOW_PRIVATE_STAGING", "").strip().lower() in _TRUTHY_ENV


def _check_ip_allowed(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        _check_ip_allowed(ip_obj.ipv4_mapped, allow_private=allow_private)
        return
    ip_text = str(ip_obj).lower()
    if ip_obj.is_link_local or ip_text in _METADATA_HOSTS:
        raise ValueError(
            f"Staging URL targets forbidden cloud metadata or link-local address: {ip_text}"
        )
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        raise ValueError(f"Staging URL targets forbidden non-routable address: {ip_text}")
    if (
        not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
    ) and not allow_private:
        raise ValueError(
            f"Staging URL resolves to private/loopback address ({ip_text}); "
            "set allow_private_staging=True or SHADOWLENS_ALLOW_PRIVATE_STAGING=1 to permit"
        )


def _resolve_and_validate_staging_url(
    url: str,
    *,
    allow_private_staging: bool = False,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Validate staging URL against SSRF and return ``(normalized_url, resolved_ips)``."""
    if not isinstance(url, str):
        raise ValueError("staging_url must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("staging_url must not be empty")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", "\t")) or "\\" in cleaned:
        raise ValueError("staging_url contains forbidden control characters or backslashes")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"staging_url must use http or https scheme, got {scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("staging_url must not contain embedded userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("staging_url must not include query string or fragment")
    if not parsed.hostname:
        raise ValueError("staging_url must specify a valid host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"staging_url has invalid port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"staging_url port out of range: {port}")

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host:
        raise ValueError("staging_url hostname is empty")
    if host in _METADATA_HOSTS or host.endswith(".internal") and "metadata" in host:
        raise ValueError(f"staging_url host is forbidden metadata endpoint: {host!r}")

    effective_allow_private = bool(allow_private_staging) or is_private_staging_env_allowed()

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if literal_ip is not None:
        _check_ip_allowed(literal_ip, allow_private=effective_allow_private)
        resolved_ips.append(literal_ip)
    else:
        if (host == "localhost" or host.endswith(".localhost")) and not effective_allow_private:
            raise ValueError(
                "staging_url targets localhost; set allow_private_staging=True or "
                "SHADOWLENS_ALLOW_PRIVATE_STAGING=1 to permit"
            )
        resolve_fn = resolver or socket.getaddrinfo
        lookup_port = port or (443 if scheme == "https" else 80)
        try:
            infos = resolve_fn(host, lookup_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Failed to resolve staging_url host {host!r}: {exc}") from exc
        for entry in infos or []:
            sockaddr = entry[4] if len(entry) >= 5 else None
            if not sockaddr:
                continue
            raw_ip = str(sockaddr[0]).split("%", 1)[0]
            try:
                resolved_ips.append(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
        if not resolved_ips:
            raise ValueError(f"DNS resolution returned no usable IP addresses for {host!r}")
        for resolved_ip in resolved_ips:
            _check_ip_allowed(resolved_ip, allow_private=effective_allow_private)

    netloc_host = f"[{host}]" if ":" in host else host
    netloc = f"{netloc_host}:{port}" if port is not None else netloc_host
    norm_path = parsed.path.rstrip("/")
    return f"{scheme}://{netloc}{norm_path}", resolved_ips


def validate_staging_url(
    url: str,
    *,
    allow_private_staging: bool = False,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Strictly validate an external staging base URL against SSRF and metadata pivoting."""
    normalized, _ = _resolve_and_validate_staging_url(
        url,
        allow_private_staging=allow_private_staging,
        resolver=resolver,
    )
    return normalized


def _validate_kv_dict(
    value: Any, *, field_name: str, reject_control_chars: bool = False
) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a key-value object")
    if len(value) > _MAX_STAGING_CRED_KEYS:
        raise ValueError(f"{field_name} supports at most {_MAX_STAGING_CRED_KEYS} keys")
    cleaned: dict[str, str] = {}
    for k, v in value.items():
        ks = str(k or "").strip()
        if not ks:
            raise ValueError(f"{field_name} keys must be non-empty strings")
        if len(ks) > _MAX_STAGING_CRED_VAL_CHARS:
            raise ValueError(f"{field_name} key {ks!r} exceeds maximum length")
        vs = "" if v is None else str(v)
        if len(vs) > _MAX_STAGING_CRED_VAL_CHARS:
            raise ValueError(f"{field_name} value for {ks!r} exceeds maximum length")
        if reject_control_chars and any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Control character forbidden in {field_name} key/value: {ks!r}")
        cleaned[ks] = vs
    return cleaned or None


class RoleCredentialSpec(BaseModel):
    """Optional per-role credentials (login credentials or pre-issued headers/cookies)."""

    model_config = ConfigDict(extra="ignore")

    username: str | None = None
    email: str | None = None
    password: str | None = None
    headers: dict[str, str] | None = None
    cookies: dict[str, str] | None = None

    @field_validator("username", "email", mode="before")
    @classmethod
    def _clean_identifier(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        if len(text) > _MAX_STAGING_CRED_VAL_CHARS:
            raise ValueError("role credential identifier exceeds maximum length")
        if any(ch in text for ch in ("\r", "\n", "\x00")):
            raise ValueError("Control character forbidden in role credential identifier")
        return text

    @field_validator("password", mode="before")
    @classmethod
    def _clean_password(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value)
        if not text:
            return None
        if len(text) > _MAX_STAGING_CRED_VAL_CHARS:
            raise ValueError("role credential password exceeds maximum length")
        if any(ch in text for ch in ("\r", "\n", "\x00")):
            raise ValueError("Control character forbidden in role credential password")
        return text

    @field_validator("headers", mode="before")
    @classmethod
    def _clean_headers(cls, value: Any) -> dict[str, str] | None:
        return _validate_kv_dict(value, field_name="headers", reject_control_chars=True)

    @field_validator("cookies", mode="before")
    @classmethod
    def _clean_cookies(cls, value: Any) -> dict[str, str] | None:
        return _validate_kv_dict(value, field_name="cookies", reject_control_chars=True)

    @model_validator(mode="after")
    def _require_secret_source(self) -> RoleCredentialSpec:
        if not (self.password or self.headers or self.cookies):
            raise ValueError(
                "RoleCredentialSpec requires at least one of password, headers, or cookies"
            )
        return self


def _default_trigger_severities() -> list[Literal["critical", "high", "medium", "low"]]:
    return ["critical", "high", "medium"]


class LiveVerificationConfig(BaseModel):
    """Configuration schema for Phase 4.5 and on-demand blind live reproduction."""

    model_config = ConfigDict(extra="ignore")

    mode: Literal["disabled", "managed_stack", "external_staging"] = "disabled"
    staging_url: str | None = None
    staging_credentials: dict[str, str] | None = None
    role_credentials: dict[str, RoleCredentialSpec] | None = None
    allow_private_staging: bool = False
    trigger_severities: list[Literal["critical", "high", "medium", "low"]] = Field(
        default_factory=_default_trigger_severities
    )
    allow_dependency_cache: bool = False
    max_steps_per_finding: int = Field(default=6, ge=2, le=16)
    enable_enrichment_retry: bool = True

    @field_validator("staging_credentials", mode="before")
    @classmethod
    def _clean_credentials(cls, value: Any) -> dict[str, str] | None:
        return _validate_kv_dict(value, field_name="staging_credentials")

    @field_validator("role_credentials", mode="before")
    @classmethod
    def _clean_role_credentials(cls, value: Any) -> dict[str, Any] | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("role_credentials must be a role-keyed object")
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            role_key = str(k or "").strip().lower()
            if role_key not in _ALLOWED_ROLE_CREDENTIAL_KEYS:
                raise ValueError(
                    f"Unsupported role key {k!r}; allowed keys are {sorted(_ALLOWED_ROLE_CREDENTIAL_KEYS)}"
                )
            if v is None:
                raise ValueError(f"role_credentials[{role_key!r}] must not be null")
            cleaned[role_key] = v
        return cleaned or None

    @field_validator("trigger_severities", mode="after")
    @classmethod
    def _dedupe_severities(
        cls, value: list[Literal["critical", "high", "medium", "low"]]
    ) -> list[Literal["critical", "high", "medium", "low"]]:
        return list(dict.fromkeys(value))

    @model_validator(mode="after")
    def _validate_mode_and_url(self) -> LiveVerificationConfig:
        if self.staging_url is not None:
            stripped = self.staging_url.strip()
            if not stripped:
                self.staging_url = None
            else:
                self.staging_url = validate_staging_url(
                    stripped, allow_private_staging=self.allow_private_staging
                )
        if self.mode == "external_staging" and not self.staging_url:
            raise ValueError("staging_url is required when mode is 'external_staging'")
        return self


def serialize_live_verification_for_storage(
    cfg: LiveVerificationConfig | dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Validate and serialize LiveVerificationConfig for DB storage (Fernet-encrypting credentials)."""
    if cfg is None:
        return None
    existing_encrypted: str | None = None
    existing_role_encrypted: str | None = None
    existing_configured_roles: list[str] = []
    if isinstance(cfg, dict):
        raw_enc = cfg.get("staging_credentials_encrypted")
        if isinstance(raw_enc, str) and raw_enc.strip():
            existing_encrypted = raw_enc.strip()
        raw_role_enc = cfg.get("role_credentials_encrypted")
        if isinstance(raw_role_enc, str) and raw_role_enc.strip():
            existing_role_encrypted = raw_role_enc.strip()
        raw_roles = cfg.get("configured_roles")
        if isinstance(raw_roles, list):
            existing_configured_roles = sorted(
                {
                    str(r).strip().lower()
                    for r in raw_roles
                    if str(r).strip().lower() in _ALLOWED_ROLE_CREDENTIAL_KEYS
                }
            )
        model = LiveVerificationConfig.model_validate(cfg)
    else:
        model = cfg

    stored: dict[str, Any] = {
        "mode": model.mode,
        "staging_url": model.staging_url,
        "allow_private_staging": bool(model.allow_private_staging),
        "trigger_severities": list(model.trigger_severities),
        "allow_dependency_cache": bool(model.allow_dependency_cache),
        "max_steps_per_finding": int(model.max_steps_per_finding),
        "enable_enrichment_retry": bool(model.enable_enrichment_retry),
    }
    if model.staging_credentials:
        payload_json = json.dumps(model.staging_credentials, ensure_ascii=False, sort_keys=True)
        stored["staging_credentials_encrypted"] = encrypt_sensitive_data(payload_json)
        stored["has_staging_credentials"] = True
    elif existing_encrypted:
        stored["staging_credentials_encrypted"] = existing_encrypted
        stored["has_staging_credentials"] = True
    else:
        stored["has_staging_credentials"] = False

    if model.role_credentials:
        role_payload = {
            role: spec.model_dump(exclude_none=True)
            for role, spec in sorted(model.role_credentials.items())
        }
        stored["role_credentials_encrypted"] = encrypt_sensitive_data(
            json.dumps(role_payload, ensure_ascii=False, sort_keys=True)
        )
        stored["has_role_credentials"] = True
        stored["configured_roles"] = sorted(role_payload.keys())
    elif existing_role_encrypted:
        stored["role_credentials_encrypted"] = existing_role_encrypted
        stored["has_role_credentials"] = True
        stored["configured_roles"] = existing_configured_roles
    else:
        stored["has_role_credentials"] = False
        stored["configured_roles"] = []
    return stored


def deserialize_live_verification_from_storage(
    raw: dict[str, Any] | LiveVerificationConfig | None,
) -> LiveVerificationConfig:
    """Deserialize stored live_verification config, decrypting Fernet credentials in memory only."""
    if raw is None:
        return LiveVerificationConfig(mode="disabled")
    if isinstance(raw, LiveVerificationConfig):
        return raw.model_copy(deep=True)
    if not isinstance(raw, dict):
        raise ValueError("live_verification configuration must be a mapping")

    data = dict(raw)
    encrypted = data.pop("staging_credentials_encrypted", None)
    data.pop("has_staging_credentials", None)
    role_encrypted = data.pop("role_credentials_encrypted", None)
    data.pop("has_role_credentials", None)
    data.pop("configured_roles", None)

    if not data.get("staging_credentials") and isinstance(encrypted, str) and encrypted.strip():
        decrypted_text = decrypt_sensitive_data(encrypted.strip())
        try:
            parsed_creds = json.loads(decrypted_text)
        except json.JSONDecodeError as exc:
            raise ValueError("Failed to decrypt stored staging credentials") from exc
        if not isinstance(parsed_creds, dict):
            raise ValueError("Decrypted staging credentials payload is invalid")
        data["staging_credentials"] = {str(k): str(v) for k, v in parsed_creds.items()}

    if (
        not data.get("role_credentials")
        and isinstance(role_encrypted, str)
        and role_encrypted.strip()
    ):
        decrypted_roles_text = decrypt_sensitive_data(role_encrypted.strip())
        try:
            parsed_role_creds = json.loads(decrypted_roles_text)
        except json.JSONDecodeError as exc:
            raise ValueError("Failed to decrypt stored role credentials") from exc
        if not isinstance(parsed_role_creds, dict):
            raise ValueError("Decrypted role credentials payload is invalid")
        data["role_credentials"] = parsed_role_creds

    return LiveVerificationConfig.model_validate(data)


def sanitize_live_verification_for_response(
    raw: dict[str, Any] | LiveVerificationConfig | None,
) -> dict[str, Any] | None:
    """Return a response-safe live_verification dict with all credentials stripped."""
    if raw is None:
        return None
    if isinstance(raw, LiveVerificationConfig):
        configured_roles = sorted(raw.role_credentials.keys()) if raw.role_credentials else []
        return {
            "mode": raw.mode,
            "staging_url": redact_secrets(raw.staging_url)
            if isinstance(raw.staging_url, str)
            else raw.staging_url,
            "allow_private_staging": bool(raw.allow_private_staging),
            "trigger_severities": list(raw.trigger_severities),
            "allow_dependency_cache": bool(raw.allow_dependency_cache),
            "max_steps_per_finding": int(raw.max_steps_per_finding),
            "enable_enrichment_retry": bool(raw.enable_enrichment_retry),
            "has_staging_credentials": bool(raw.staging_credentials),
            "has_role_credentials": bool(configured_roles),
            "configured_roles": configured_roles,
        }
    if not isinstance(raw, dict):
        return None
    has_creds = bool(
        raw.get("staging_credentials")
        or raw.get("staging_credentials_encrypted")
        or raw.get("has_staging_credentials")
    )
    raw_role_creds = raw.get("role_credentials")
    if isinstance(raw_role_creds, dict) and raw_role_creds:
        configured_roles = sorted(
            {
                str(k).strip().lower()
                for k in raw_role_creds
                if str(k).strip().lower() in _ALLOWED_ROLE_CREDENTIAL_KEYS
            }
        )
    elif isinstance(raw.get("configured_roles"), list):
        configured_roles = sorted(
            {
                str(r).strip().lower()
                for r in raw["configured_roles"]
                if str(r).strip().lower() in _ALLOWED_ROLE_CREDENTIAL_KEYS
            }
        )
    else:
        configured_roles = []
    has_role_creds = bool(
        configured_roles
        or raw_role_creds
        or raw.get("role_credentials_encrypted")
        or raw.get("has_role_credentials")
    )
    raw_staging_url = raw.get("staging_url")
    return {
        "mode": raw.get("mode", "disabled"),
        "staging_url": redact_secrets(raw_staging_url)
        if isinstance(raw_staging_url, str)
        else raw_staging_url,
        "allow_private_staging": bool(raw.get("allow_private_staging", False)),
        "trigger_severities": list(raw.get("trigger_severities") or ["critical", "high", "medium"]),
        "allow_dependency_cache": bool(raw.get("allow_dependency_cache", False)),
        "max_steps_per_finding": int(raw.get("max_steps_per_finding", 6)),
        "enable_enrichment_retry": bool(raw.get("enable_enrichment_retry", True)),
        "has_staging_credentials": has_creds,
        "has_role_credentials": has_role_creds,
        "configured_roles": configured_roles,
    }


def strip_live_verification_secrets(agent_config: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a copy of agent_config with all staging/role credentials and ciphertext stripped."""
    if not isinstance(agent_config, dict):
        return None

    def _clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if k in {
                    "staging_credentials",
                    "staging_credentials_encrypted",
                    "role_credentials",
                    "role_credentials_encrypted",
                }:
                    continue
                if k == "live_verification" and isinstance(v, (dict, LiveVerificationConfig)):
                    out[k] = sanitize_live_verification_for_response(v)
                else:
                    out[k] = _clean(v)
            return out
        if isinstance(obj, list):
            return [_clean(item) for item in obj]
        return obj

    cleaned: dict[str, Any] | None = _clean(deepcopy(agent_config))
    return cleaned


def redact_secret_value(value: str) -> str:
    """Redact a sensitive value while preserving safe scheme/prefix and length hints."""
    raw = str(value or "")
    if not raw:
        return ""
    stripped = raw.strip()
    if _ALREADY_REDACTED_VALUE_RE.match(stripped):
        return raw
    scheme_match = _AUTH_SCHEME_RE.match(stripped)
    if scheme_match:
        scheme, token = scheme_match.group(1), scheme_match.group(2).strip()
        if len(token) <= 8:
            return f"{scheme} [REDACTED len={len(token)}]"
        return f"{scheme} {token[:3]}...[REDACTED len={len(token)}]"
    if len(raw) <= 8:
        return f"[REDACTED len={len(raw)}]"
    return f"{raw[:3]}...[REDACTED len={len(raw)}]"


def _redact_cookie_string(value: str, *, is_set_cookie: bool = False) -> str:
    raw = str(value or "")
    if not raw:
        return ""
    parts = [p.strip() for p in raw.split(";")]
    redacted_parts: list[str] = []
    cookie_attrs = frozenset(
        {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned"}
    )
    for idx, part in enumerate(parts):
        if not part:
            continue
        if "=" not in part:
            redacted_parts.append(part)
            continue
        k, v = part.split("=", 1)
        if is_set_cookie and idx > 0 and k.strip().lower() in cookie_attrs:
            redacted_parts.append(part)
        else:
            redacted_parts.append(f"{k.strip()}={redact_secret_value(v.strip())}")
    return "; ".join(redacted_parts)


def _scrub_extra_secrets(text: str, extra_secrets: Sequence[str]) -> str:
    out = text
    for secret in sorted(
        {str(s) for s in extra_secrets if s and len(str(s)) >= 4}, key=len, reverse=True
    ):
        placeholder = f"[REDACTED len={len(secret)}]"
        if secret in out:
            out = out.replace(secret, placeholder)
        for encoded in (
            urllib.parse.quote(secret, safe=""),
            urllib.parse.quote_plus(secret),
        ):
            if len(encoded) >= 6 and encoded != secret and encoded in out:
                out = out.replace(encoded, placeholder)
    return out


def _redact_text_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    if not text:
        return text
    out = _scrub_extra_secrets(text, extra_secrets)
    out = _SENSITIVE_KV_TEXT_RE.sub(
        lambda m: (
            m.group(0)
            if _ALREADY_REDACTED_VALUE_RE.match(m.group(2))
            else f"{m.group(1)}{redact_secret_value(m.group(2))}"
        ),
        out,
    )
    # app.utils.redaction.redact_secrets only recognizes bare `[REDACTED]`; normalize
    # `[REDACTED len=N]` placeholders first so it never splits off a dangling ` len=N]`.
    out = _REDACTED_LEN_NORM_RE.sub(
        lambda m: f"{m.group('scheme')} [REDACTED]" if m.group("scheme") else "[REDACTED]",
        out,
    )
    return redact_secrets(out)


def _redact_cookie_header_value(key_lower: str, value: Any) -> Any:
    is_set_cookie = key_lower == "set-cookie"
    if is_set_cookie and isinstance(value, list):
        return [_redact_cookie_string(str(item), is_set_cookie=True) for item in value]
    return _redact_cookie_string(str(value), is_set_cookie=is_set_cookie)


def _redact_body_text(body: str, extra_secrets: Sequence[str] = ()) -> str:
    stripped = body.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                return json.dumps(_redact_json_value(parsed, extra_secrets), ensure_ascii=False)
        except ValueError:
            pass
    return _redact_text_secrets(body, extra_secrets)


def _redact_mapping(mapping: dict[str, Any], extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in mapping.items():
        ks = str(k)
        kl = ks.lower()
        if kl in {"cookie", "set-cookie"}:
            out[ks] = _redact_cookie_header_value(kl, v)
        elif _SENSITIVE_KEY_RE.search(ks):
            if isinstance(v, list):
                out[ks] = [redact_secret_value(str(item)) for item in v]
            else:
                out[ks] = redact_secret_value(str(v))
        elif isinstance(v, dict):
            out[ks] = _redact_mapping(v, extra_secrets)
        elif isinstance(v, list):
            out[ks] = [
                _redact_mapping(item, extra_secrets)
                if isinstance(item, dict)
                else _redact_text_secrets(str(item), extra_secrets)
                for item in v
            ]
        elif isinstance(v, str):
            out[ks] = _redact_text_secrets(v, extra_secrets)
        else:
            out[ks] = v
    return out


def _redact_json_value(value: Any, extra_secrets: Sequence[str] = ()) -> Any:
    if isinstance(value, dict):
        return _redact_mapping(value, extra_secrets)
    if isinstance(value, list):
        return [_redact_json_value(item, extra_secrets) for item in value]
    if isinstance(value, str):
        return _redact_text_secrets(value, extra_secrets)
    return value


def _redact_canary_hits(
    hits: Sequence[Any],
    extra_secrets: Sequence[str] = (),
    *,
    canary_token: str | None = None,
) -> list[dict[str, Any]]:
    redacted: list[dict[str, Any]] = []
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        matched_raw = bool(hit.get("token_matched")) or (
            canary_token is not None
            and bool(canary_token)
            and canary_token in f"{hit.get('path') or ''}{hit.get('query') or ''}"
        )
        clean: dict[str, Any] = {}
        for k, v in hit.items():
            clean[str(k)] = (
                _redact_text_secrets(v, extra_secrets)
                if isinstance(v, str)
                else _redact_json_value(v, extra_secrets)
            )
        if matched_raw:
            clean["token_matched"] = True
        redacted.append(clean)
    return redacted


def redact_transcript_entry(
    entry: dict[str, Any],
    *,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Redact credentials, tokens, cookies, and auth headers in one stored HTTP step."""
    copied = deepcopy(entry)
    req = copied.get("request")
    if isinstance(req, dict):
        if isinstance(req.get("headers"), dict):
            req["headers"] = _redact_mapping(req["headers"], extra_secrets)
        if isinstance(req.get("cookies"), dict):
            req["cookies"] = {
                str(k): redact_secret_value(str(v)) for k, v in req["cookies"].items()
            }
        if isinstance(req.get("params"), dict):
            req["params"] = _redact_mapping(req["params"], extra_secrets)
        body = req.get("body")
        if isinstance(body, (dict, list)):
            req["body"] = _redact_json_value(body, extra_secrets)
        elif isinstance(body, str):
            req["body"] = _redact_body_text(body, extra_secrets)
        if isinstance(req.get("path"), str):
            req["path"] = _redact_text_secrets(req["path"], extra_secrets)

    if isinstance(copied.get("headers"), dict):
        copied["headers"] = _redact_mapping(copied["headers"], extra_secrets)
    if isinstance(copied.get("set_cookies"), list):
        copied["set_cookies"] = [
            _redact_cookie_string(str(c), is_set_cookie=True) for c in copied["set_cookies"]
        ]
    if isinstance(copied.get("body_preview"), str):
        copied["body_preview"] = _redact_body_text(copied["body_preview"], extra_secrets)
    if isinstance(copied.get("error"), str):
        copied["error"] = _redact_text_secrets(copied["error"], extra_secrets)
    if isinstance(copied.get("canary_hits"), list):
        copied["canary_hits"] = _redact_canary_hits(copied["canary_hits"], extra_secrets)
    if isinstance(copied.get("burst_summary"), dict):
        copied["burst_summary"] = _redact_json_value(copied["burst_summary"], extra_secrets)
    return copied


def redact_blind_repro_payload(
    payload: dict[str, Any] | None,
    *,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any] | None:
    """Defense-in-depth redaction for persisted or serialized blind_repro metadata."""
    if not isinstance(payload, dict):
        return None
    out = deepcopy(payload)
    if isinstance(out.get("http_transcript"), list):
        out["http_transcript"] = [
            redact_transcript_entry(step, extra_secrets=extra_secrets)
            if isinstance(step, dict)
            else step
            for step in out["http_transcript"]
        ]
    for field in ("evidence_summary", "error", "downgrade_reason"):
        if isinstance(out.get(field), str):
            out[field] = _redact_text_secrets(out[field], extra_secrets)
    out.pop("staging_credentials", None)
    out.pop("staging_credentials_encrypted", None)
    out.pop("role_credentials", None)
    out.pop("role_credentials_encrypted", None)
    return out


def _extract_attr(finding: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(finding, dict):
            val = finding.get(name)
        else:
            val = getattr(finding, name, None)
        if val is not None:
            return val
    return default


def _collect_forbidden_source_literals(finding: Any) -> tuple[list[str], list[str]]:
    """Collect exact repo file paths and evidence_chain snippets to scrub from report text."""
    paths: list[str] = []
    snippets: list[str] = []

    raw_fp = _extract_attr(finding, "file_path")
    if isinstance(raw_fp, str) and raw_fp.strip():
        norm = raw_fp.strip().replace("\\", "/")
        paths.append(norm)
        base = posixpath.basename(norm)
        if "." in base and len(base) >= 4:
            paths.append(base)

    for raw_snip in (
        _extract_attr(finding, "code_snippet"),
        _extract_attr(finding, "code_context"),
    ):
        if isinstance(raw_snip, str) and len(raw_snip.strip()) >= 16:
            snippets.append(raw_snip.strip())

    chain = _extract_attr(finding, "evidence_chain") or []
    if isinstance(chain, str):
        try:
            chain = json.loads(chain)
        except Exception:
            chain = []
    if isinstance(chain, list):
        for step in chain:
            sfp = (
                step.get("file_path")
                if isinstance(step, dict)
                else getattr(step, "file_path", None)
            )
            if isinstance(sfp, str) and sfp.strip():
                norm = sfp.strip().replace("\\", "/")
                paths.append(norm)
                base = posixpath.basename(norm)
                if "." in base and len(base) >= 4:
                    paths.append(base)
            ssnip = (
                step.get("code_snippet")
                if isinstance(step, dict)
                else getattr(step, "code_snippet", None)
            )
            if isinstance(ssnip, str) and len(ssnip.strip()) >= 16:
                snippets.append(ssnip.strip())

    # Deduplicate longest first so full paths replace before basenames.
    uniq_paths = sorted(set(paths), key=len, reverse=True)
    uniq_snippets = sorted(set(snippets), key=len, reverse=True)
    return uniq_paths, uniq_snippets


def _strip_source_leaks(
    text: str,
    *,
    forbidden_paths: Sequence[str],
    forbidden_snippets: Sequence[str],
) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for snippet in forbidden_snippets:
        if snippet in cleaned:
            cleaned = cleaned.replace(snippet, "[REDACTED_SNIPPET]")
        for line in snippet.splitlines():
            stripped_line = line.strip()
            if len(stripped_line) >= 24 and stripped_line in cleaned:
                cleaned = cleaned.replace(stripped_line, "[REDACTED_SNIPPET]")
    cleaned = _HOST_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    for fp in forbidden_paths:
        escaped = re.escape(fp)
        # Strip file:line(-line) and standalone file path mentions (avoid clobbering URL segments).
        cleaned = re.sub(
            rf"(?<!/){escaped}(?::\d+(?:\s*-\s*\d+)?)?",
            "[REDACTED_SOURCE_REF]",
            cleaned,
        )
    cleaned = _SOURCE_FILE_LINE_RE.sub("[REDACTED_SOURCE_REF]", cleaned)
    cleaned = _FILE_WITH_LINE_RE.sub("[REDACTED_SOURCE_REF]", cleaned)
    cleaned = _LINE_REF_RE.sub("[REDACTED_LINE]", cleaned)
    return cleaned.strip()


def build_blind_finding_brief(finding: CandidateFinding | dict[str, Any] | Any) -> dict[str, Any]:
    """Extract ONLY report-facing fields with host paths, source paths, lines, and snippets stripped."""
    forbidden_paths, forbidden_snippets = _collect_forbidden_source_literals(finding)

    def _clean(val: Any) -> str:
        if val is None:
            return ""
        return _strip_source_leaks(
            str(val),
            forbidden_paths=forbidden_paths,
            forbidden_snippets=forbidden_snippets,
        )

    raw_precond = _extract_attr(finding, "attack_preconditions")
    if isinstance(raw_precond, list):
        attack_preconditions: str | list[str] = [
            cleaned for item in raw_precond if (cleaned := _clean(item))
        ]
    elif isinstance(raw_precond, str) and raw_precond.strip():
        attack_preconditions = _clean(raw_precond)
    else:
        attack_preconditions = []

    raw_steps = _extract_attr(finding, "reproduction_steps", "poc_steps")
    if isinstance(raw_steps, str):
        try:
            parsed_steps = json.loads(raw_steps)
            raw_steps = parsed_steps if isinstance(parsed_steps, list) else [raw_steps]
        except Exception:
            raw_steps = [raw_steps]
    reproduction_steps = (
        [cleaned for step in raw_steps if (cleaned := _clean(step))]
        if isinstance(raw_steps, list)
        else []
    )

    meta = _extract_attr(finding, "finding_metadata")
    meta_dict = meta if isinstance(meta, dict) else {}
    raw_expected = _extract_attr(finding, "expected_observation") or meta_dict.get(
        "expected_observation"
    )
    if not raw_expected:
        artifact = _extract_attr(finding, "verification_artifact") or meta_dict.get(
            "verification_artifact"
        )
        if isinstance(artifact, dict):
            raw_expected = artifact.get("expected_observation")

    return {
        "title": _clean(_extract_attr(finding, "title", default="")),
        "severity": str(_extract_attr(finding, "severity", default="medium")).lower(),
        "cwe_id": _extract_attr(finding, "cwe_id"),
        "vulnerability_type": str(_extract_attr(finding, "vulnerability_type", default="other")),
        "summary": _clean(_extract_attr(finding, "summary", "description", default="")),
        "attack_preconditions": attack_preconditions,
        "poc_script": _clean(_extract_attr(finding, "poc_script", "poc_code", default="")),
        "reproduction_steps": reproduction_steps,
        "expected_observation": _clean(raw_expected or ""),
        "reported_verification_tier": str(
            _extract_attr(finding, "verification_tier", default=VerificationTier.UNVERIFIED)
        ),
    }


def _parse_json_object(raw_text: str) -> dict[str, Any] | None:
    text = str(raw_text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            return parsed if isinstance(parsed, dict) else None
        except ValueError:
            return None
    return None
