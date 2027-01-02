"""Compiled built-in masking rules with fast marker pre-checks."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

_ID_CARD_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CARD_CHECK = "10X98765432"
_DUMMY_QUOTED = frozenset({"", "null", "none", "true", "false", "undefined", "[redacted]"})
_DUMMY_UNQUOTED = _DUMMY_QUOTED | frozenset({"str", "string", "bytes", "int", "bool", "any"})
_VERSION_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9])(?:version|release|ver|v)[\s:=_-]{0,3}$", re.I)

_PASSWORD_NAMES = r"(?:password|passwd|pwd|pgpassword|passphrase)"
_CREDENTIAL_NAMES = (
    r"(?:api[-_]key|api[-_]token|access[-_]token|auth[-_]token|secret[-_]key|access[-_]key|"
    r"api[-_]secret|client[-_]secret|signing[-_]secret|webhook[-_]secret|private[-_]token|"
    r"npm[-_]token|gitlab[-_]token|vault[-_]token|github[-_]token|refresh[-_]token|id[-_]token)"
)
_SESSION_NAMES = (
    r"(?:session[-_]id|session[-_]token|jsessionid|phpsessid|connect\.sid|aws[-_]session[-_]token)"
)

SECRET_KINDS = frozenset(
    {
        "PRIVATE_KEY",
        "WEBHOOK_URL",
        "OPENAI_KEY",
        "ANTHROPIC_KEY",
        "OPENROUTER_KEY",
        "AWS_KEY",
        "GITHUB_TOKEN",
        "GITLAB_TOKEN",
        "GOOGLE_API_KEY",
        "GROQ_KEY",
        "XAI_KEY",
        "SLACK_TOKEN",
        "VAULT_TOKEN",
        "ALICLOUD_KEY",
        "TENCENT_KEY",
        "VOLC_KEY",
        "ZHIPU_KEY",
        "PASSWORD",
        "API_KEY",
        "URL_AUTH",
        "BEARER_TOKEN",
        "BASIC_AUTH",
        "DIGEST_AUTH",
        "JWT",
        "COOKIE",
        "SESSION_TOKEN",
    }
)
FORCED_PII_CATEGORIES = frozenset({"email", "phone", "id_card", "bank_card"})
FORCED_PII_KINDS = frozenset({"EMAIL", "PHONE", "ID_CARD", "BANK_CARD"})

JSON_KEY_SECRET_RULES: tuple[tuple[re.Pattern[str], str, str, str, int], ...] = (
    (
        re.compile(rf"(?i)(?:^|[^A-Za-z0-9]){_PASSWORD_NAMES}$"),
        "PASSWORD",
        "credentials",
        "json_password",
        3,
    ),
    (
        re.compile(rf"(?i)(?:^|[^A-Za-z0-9]){_CREDENTIAL_NAMES}$"),
        "API_KEY",
        "credentials",
        "json_credential",
        6,
    ),
    (
        re.compile(rf"(?i)(?:^|[^A-Za-z0-9]){_SESSION_NAMES}$"),
        "SESSION_TOKEN",
        "authorization",
        "json_session",
        6,
    ),
    (
        re.compile(r"(?i)^(?:set-)?cookie$"),
        "COOKIE",
        "authorization",
        "json_cookie",
        1,
    ),
)


@dataclass(frozen=True, slots=True)
class MaskRule:
    rule_id: str
    kind: str
    category: str
    regex: re.Pattern[str]
    group: int = 0
    markers: tuple[str, ...] = ()
    case_sensitive_markers: bool = False
    validator: Callable[[str], bool] | None = None
    skip_dummy: bool = False
    quoted_assignment: bool = False
    is_secret_category: bool = False
    skip_version_prefix: bool = False


def is_dummy_literal(value: str, *, quoted: bool) -> bool:
    low = value.strip().lower()
    if low in (_DUMMY_QUOTED if quoted else _DUMMY_UNQUOTED):
        return True
    return not quoted and low.startswith("${") and low.endswith("}")


def has_version_prefix(text: str, start: int) -> bool:
    return bool(_VERSION_PREFIX_RE.search(text[max(0, start - 16) : start]))


def _is_valid_cn_id_card(raw: str) -> bool:
    total = sum(int(ch) * w for ch, w in zip(raw[:17], _ID_CARD_WEIGHTS, strict=True))
    return raw[17].upper() == _ID_CARD_CHECK[total % 11]


def _is_valid_bank_card(raw: str) -> bool:
    seps = {ch for ch in raw if ch in " -"}
    if len(seps) > 1:
        return False
    digits = raw.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_valid_private_ipv4(raw: str) -> bool:
    parts = raw.split(".")
    return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)


def _quoted_assignment_rule(
    rule_id: str,
    kind: str,
    category: str,
    names: str,
    min_len: int,
    markers: tuple[str, ...],
) -> MaskRule:
    return MaskRule(
        rule_id=rule_id,
        kind=kind,
        category=category,
        regex=re.compile(
            rf"""(?i)(?<![A-Za-z0-9]){names}["'`]?\s*[:=](?![=>])\s*(["'`])((?:\\.|(?!\1)[^\r\n\\]){{{min_len},}}?)\1"""
        ),
        group=2,
        markers=markers,
        skip_dummy=True,
        quoted_assignment=True,
        is_secret_category=True,
    )


def _unquoted_assignment_rule(
    rule_id: str,
    kind: str,
    category: str,
    names: str,
    min_len: int,
    markers: tuple[str, ...],
) -> MaskRule:
    return MaskRule(
        rule_id=rule_id,
        kind=kind,
        category=category,
        regex=re.compile(
            rf"""(?i)(?<![A-Za-z0-9]){names}\s*[:=](?![=>])\s*(?!(?:Optional|Union|Annotated|Literal|SecretStr)\[)([^\s,;&"'`(){{}}\[\]]{{{min_len},}})"""
        ),
        group=1,
        markers=markers,
        skip_dummy=True,
        quoted_assignment=False,
        is_secret_category=True,
    )


_PASSWORD_MARKERS = ("password", "passwd", "pwd", "passphrase")
_CREDENTIAL_MARKERS = (
    "api_key",
    "api-key",
    "api_token",
    "api-token",
    "access_token",
    "access-token",
    "auth_token",
    "auth-token",
    "secret_key",
    "secret-key",
    "access_key",
    "access-key",
    "api_secret",
    "api-secret",
    "client_secret",
    "client-secret",
    "signing_secret",
    "signing-secret",
    "webhook_secret",
    "webhook-secret",
    "private_token",
    "private-token",
    "npm_token",
    "npm-token",
    "gitlab_token",
    "gitlab-token",
    "vault_token",
    "vault-token",
    "github_token",
    "github-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
)
_SESSION_MARKERS = (
    "session_id",
    "session-id",
    "session_token",
    "session-token",
    "jsessionid",
    "phpsessid",
    "connect.sid",
    "aws_session_token",
    "aws-session-token",
)

SECRET_RULES: tuple[MaskRule, ...] = (
    # private_keys
    MaskRule(
        rule_id="private_key_pem",
        kind="PRIVATE_KEY",
        category="private_keys",
        regex=re.compile(
            r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----.*?-----END \1-----",
            re.S,
        ),
        markers=("-----BEGIN ",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="private_key_header",
        kind="PRIVATE_KEY",
        category="private_keys",
        regex=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"),
        markers=("-----BEGIN ",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    # webhooks
    MaskRule(
        rule_id="webhook_feishu",
        kind="WEBHOOK_URL",
        category="webhooks",
        regex=re.compile(
            r"https?://open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[A-Za-z0-9_-]+",
            re.I,
        ),
        markers=("open.feishu.cn", "open.larksuite.com"),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="webhook_wecom",
        kind="WEBHOOK_URL",
        category="webhooks",
        regex=re.compile(
            r"https?://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?"
            r"(?:[^\s\"'`<>)\]},;&]+&)*key=[A-Za-z0-9_-]+(?:&[^\s\"'`<>)\]},;]+)*",
            re.I,
        ),
        markers=("qyapi.weixin.qq.com",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="webhook_dingtalk",
        kind="WEBHOOK_URL",
        category="webhooks",
        regex=re.compile(
            r"https?://oapi\.dingtalk\.com/robot/send\?"
            r"(?:[^\s\"'`<>)\]},;&]+&)*access_token=[A-Za-z0-9_-]+(?:&[^\s\"'`<>)\]},;]+)*",
            re.I,
        ),
        markers=("oapi.dingtalk.com",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="webhook_slack",
        kind="WEBHOOK_URL",
        category="webhooks",
        regex=re.compile(
            r"https?://hooks\.slack\.com/services/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",
            re.I,
        ),
        markers=("hooks.slack.com/services/",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="webhook_discord",
        kind="WEBHOOK_URL",
        category="webhooks",
        regex=re.compile(
            r"https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
            re.I,
        ),
        markers=("discord.com/api/webhooks/", "discordapp.com/api/webhooks/"),
        is_secret_category=True,
    ),
    # credentials - vendor tokens (specific prefixes before generic sk-)
    MaskRule(
        rule_id="anthropic_key",
        kind="ANTHROPIC_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"),
        markers=("sk-ant-",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="openrouter_key",
        kind="OPENROUTER_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])sk-or-v1-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"),
        markers=("sk-or-v1-",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="openai_key",
        kind="OPENAI_KEY",
        category="credentials",
        regex=re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])"
        ),
        markers=("sk-",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="aws_key",
        kind="AWS_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])"),
        markers=("AKIA", "ASIA"),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="github_token",
        kind="GITHUB_TOKEN",
        category="credentials",
        regex=re.compile(
            r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])"
        ),
        markers=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="gitlab_token",
        kind="GITLAB_TOKEN",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
        markers=("glpat-",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="google_api_key",
        kind="GOOGLE_API_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,45}(?![A-Za-z0-9_-])"),
        markers=("AIza",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="groq_key",
        kind="GROQ_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])gsk_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
        markers=("gsk_",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="xai_key",
        kind="XAI_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])xai-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
        markers=("xai-",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="slack_token",
        kind="SLACK_TOKEN",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])xox[bapre][.-][A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
        markers=(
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
        ),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="vault_token",
        kind="VAULT_TOKEN",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_-])hv[sb]\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
        markers=("hvs.", "hvb."),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="alicloud_key",
        kind="ALICLOUD_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_])LTAI[A-Za-z0-9]{12,30}(?![A-Za-z0-9_])"),
        markers=("LTAI",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="tencent_key",
        kind="TENCENT_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_])AKID[A-Za-z0-9]{13,40}(?![A-Za-z0-9_])"),
        markers=("AKID",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="volc_key",
        kind="VOLC_KEY",
        category="credentials",
        regex=re.compile(
            r"(?<![A-Za-z0-9_])(?:AKLT[A-Za-z0-9_-]{16,50}|AKTP[A-Za-z0-9]{20,50})(?![A-Za-z0-9_])"
        ),
        markers=("AKLT", "AKTP"),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="zhipu_key",
        kind="ZHIPU_KEY",
        category="credentials",
        regex=re.compile(r"(?<![A-Za-z0-9_])[0-9a-f]{32}\.[A-Za-z0-9]{8,}(?![A-Za-z0-9_])"),
        markers=(".",),
        is_secret_category=True,
    ),
    # credentials - assignments
    _quoted_assignment_rule(
        "password_quoted", "PASSWORD", "credentials", _PASSWORD_NAMES, 3, _PASSWORD_MARKERS
    ),
    _unquoted_assignment_rule(
        "password_unquoted", "PASSWORD", "credentials", _PASSWORD_NAMES, 3, _PASSWORD_MARKERS
    ),
    _quoted_assignment_rule(
        "credential_quoted", "API_KEY", "credentials", _CREDENTIAL_NAMES, 6, _CREDENTIAL_MARKERS
    ),
    _unquoted_assignment_rule(
        "credential_unquoted", "API_KEY", "credentials", _CREDENTIAL_NAMES, 6, _CREDENTIAL_MARKERS
    ),
    # authorization
    MaskRule(
        rule_id="url_auth",
        kind="URL_AUTH",
        category="authorization",
        regex=re.compile(r"""(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,31}://([^/\s@?#"'`<>]+)@""", re.I),
        group=1,
        markers=("://",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="bearer_token",
        kind="BEARER_TOKEN",
        category="authorization",
        regex=re.compile(
            r"(?i)\bBearer[ \t]+((?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{4,})"
        ),
        group=1,
        markers=("bearer",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="basic_auth",
        kind="BASIC_AUTH",
        category="authorization",
        regex=re.compile(
            r"(?i)\bBasic[ \t]+((?-i:(?![a-z]+(?![A-Za-z0-9+/=_-]))[A-Za-z0-9+/=_-]{6,}))"
        ),
        group=1,
        markers=("basic",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="digest_auth",
        kind="DIGEST_AUTH",
        category="authorization",
        regex=re.compile(
            r"(?i)\bDigest[ \t]+("
            r"(?:[a-z0-9_-]+[ \t]*=[ \t]*(?:\"(?:\\.|[^\"\\])*\"|[^,\r\n]+))"
            r"(?:[ \t]*,[ \t]*[a-z0-9_-]+[ \t]*=[ \t]*(?:\"(?:\\.|[^\"\\])*\"|[^,\r\n]+))*)"
        ),
        group=1,
        markers=("digest",),
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="jwt",
        kind="JWT",
        category="authorization",
        regex=re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        markers=("eyJ",),
        case_sensitive_markers=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="cookie_header_quoted",
        kind="COOKIE",
        category="authorization",
        regex=re.compile(
            r"""(?i)(?<![A-Za-z0-9_-])(?:set-)?cookie["'`][ \t]*:[ \t]*(["'`])((?:\\.|(?!\1)[^\r\n\\])+)\1"""
        ),
        group=2,
        markers=("cookie",),
        skip_dummy=True,
        quoted_assignment=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="cookie_header_curl",
        kind="COOKIE",
        category="authorization",
        regex=re.compile(
            r"""(?i)-H[ \t]+(["'`])(?:set-)?cookie[ \t]*:[ \t]*((?:\\.|(?!\1)[^\r\n\\])+)\1"""
        ),
        group=2,
        markers=("cookie",),
        skip_dummy=True,
        quoted_assignment=True,
        is_secret_category=True,
    ),
    MaskRule(
        rule_id="cookie_header_raw",
        kind="COOKIE",
        category="authorization",
        regex=re.compile(r"(?im)^[ \t]*(?:set-)?cookie[ \t]*:[ \t]*([^\r\n]+)"),
        group=1,
        markers=("cookie",),
        skip_dummy=True,
        quoted_assignment=False,
        is_secret_category=True,
    ),
    _quoted_assignment_rule(
        "session_quoted", "SESSION_TOKEN", "authorization", _SESSION_NAMES, 6, _SESSION_MARKERS
    ),
    _unquoted_assignment_rule(
        "session_unquoted", "SESSION_TOKEN", "authorization", _SESSION_NAMES, 6, _SESSION_MARKERS
    ),
)

PII_RULES: tuple[MaskRule, ...] = (
    MaskRule(
        rule_id="email",
        kind="EMAIL",
        category="email",
        regex=re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])"
        ),
        markers=("@",),
    ),
    MaskRule(
        rule_id="phone_cn",
        kind="PHONE",
        category="phone",
        regex=re.compile(r"(?<![A-Za-z0-9_])(?:\+?86[- ]?)?1[3-9]\d{9}(?![A-Za-z0-9_])"),
        markers=("1",),
    ),
    MaskRule(
        rule_id="id_card_cn",
        kind="ID_CARD",
        category="id_card",
        regex=re.compile(
            r"(?<![A-Za-z0-9_])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![A-Za-z0-9_])"
        ),
        validator=_is_valid_cn_id_card,
    ),
    MaskRule(
        rule_id="bank_card",
        kind="BANK_CARD",
        category="bank_card",
        regex=re.compile(r"(?<![A-Za-z0-9_])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9_])"),
        validator=_is_valid_bank_card,
    ),
    MaskRule(
        rule_id="private_ip",
        kind="PRIVATE_IP",
        category="private_ip",
        regex=re.compile(
            r"(?<![A-Za-z0-9.])(?:10\.(?:\d{1,3}\.){2}\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3})(?![A-Za-z0-9.])"
        ),
        markers=("10.", "172.", "192.168."),
        validator=_is_valid_private_ipv4,
        skip_version_prefix=True,
    ),
)


@lru_cache(maxsize=64)
def compile_custom_words(
    words: tuple[str, ...],
    any_case: bool,
    whole: bool,
) -> re.Pattern[str] | None:
    if not words:
        return None
    ordered = sorted(set(words), key=len, reverse=True)
    body = "|".join(re.escape(word) for word in ordered)
    pattern = rf"(?<![A-Za-z0-9_])(?:{body})(?![A-Za-z0-9_])" if whole else f"(?:{body})"
    return re.compile(pattern, re.I if any_case else 0)


@lru_cache(maxsize=64)
def compile_extra_patterns(
    patterns: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    return tuple((kind, re.compile(pattern)) for kind, pattern in patterns)
