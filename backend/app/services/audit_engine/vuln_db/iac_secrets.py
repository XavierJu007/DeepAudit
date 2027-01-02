"""Deterministic IaC misconfiguration and redacted secret scanner."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_MAX_FILE_BYTES = 512 * 1024
_MAX_SNIPPET_CHARS = 200
_SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_LOCKFILES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "Cargo.lock",
        "composer.lock",
        "go.sum",
        "poetry.lock",
        "uv.lock",
    }
)
_SENSITIVE_PORTS: frozenset[int] = frozenset(
    {22, 23, 3389, 5432, 3306, 6379, 27017, 9200, 2375, 2376, 11211}
)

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

_DOCKER_CURL_PIPE_RE = re.compile(
    r"(?i)^\s*RUN\b.*\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
)
_DOCKER_ADD_HTTP_RE = re.compile(r"(?i)^\s*ADD\s+https?://")
_DOCKER_USER_RE = re.compile(r"(?i)^\s*USER\s+([^\s#]+)")
_DOCKER_FROM_LATEST_RE = re.compile(r"(?i)^\s*FROM\s+\S+:latest(?:\s|$)")
_DOCKER_ENV_ARG_SECRET_RE = re.compile(
    r"""(?i)^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)[A-Za-z0-9_]*)(?:\s*=\s*|\s+)(.+?)\s*$"""
)
_DOCKER_CHMOD_777_RE = re.compile(
    r"(?i)^\s*RUN\b.*\bchmod\b[^#\n]*\s+(?:(?:-R|--recursive)\s+)*0?777\b"
)
_DOCKER_SECRET_PLACEHOLDER_RE = re.compile(
    r"""(?i)^(?:\$|\$\{|["']?\s*["']?$|changeme|placeholder|example|dummy|sample|your[_-]|<[^>]+>|none|null|false|true|test[_-]?key)"""
)

_COMPOSE_PRIV_RE = re.compile(r"(?i)\bprivileged\s*:\s*true\b")
_COMPOSE_SOCK_RE = re.compile(r"/var/run/docker\.sock")
_COMPOSE_HOST_NET_RE = re.compile(r"""(?i)\bnetwork_mode\s*:\s*["']?host["']?\b""")
_COMPOSE_EXPOSED_DB_PORT_RE = re.compile(
    r"""(?:0\.0\.0\.0|\[::\]):\d{1,5}:(?:5432|3306|6379|27017)(?:/(?:tcp|udp))?(?=["'\s#]|$)"""
)

_DOTENV_ASSIGN_RE = re.compile(r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$""")
_DOTENV_SECRET_KEY_RE = re.compile(
    r"(?i)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET|AUTH_?KEY|DB_PASS|SIGNING_KEY|ENCRYPTION_KEY)"
)
_DOTENV_SKIP_KEY_RE = re.compile(
    r"(?i)(?:_MIN_LENGTH|_MAX_LENGTH|_LENGTH|_TTL|_EXPIR\w*|_TIMEOUT|_HEADER|_NAME|_PATH|_FILE|_DIR|_ENABLED|_DISABLE\w*|_MODE|_TYPE|_PREFIX|_COUNT|_SIZE|_PORT|_HOST|_REGION|_ALGO\w*|_FORMAT|_ROUNDS|_VERSION|_POLICY|_SCHEME|_URL|_URI|_ENDPOINT|_ISSUER|_AUDIENCE|_SCOPE|_REALM|_DOMAIN|_CLASS|_KEY_ID|_ID)$"
)
_DOTENV_DSN_KEY_RE = re.compile(
    r"(?i)(?:DATABASE_URL|POSTGRES_URL|MYSQL_URL|MONGO(?:DB)?_URL|REDIS_URL|DSN)$"
)
_DOTENV_EXTRA_PLACEHOLDER_RE = re.compile(r"(?i)(?:redacted|todo|fixme)")

_HELM_SECRET_KEY_RE = re.compile(
    r"""^\s*["']?([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret(?:_?key)?|api_?key|access_?key|private_?key|auth_?token|jwt_?secret|session_?secret|encryption_?key|signing_?key|client_?secret|master_?key|master_?password|token))["']?\s*:\s*(.+?)\s*$""",
    re.IGNORECASE,
)
_HELM_SKIP_KEY_RE = re.compile(
    r"(?i)(?:existing|secretname|secretref|keyref|secretkeyname|fromenv|envname|secretpath|secretfile|passwordfile|tokenfile|mountpath|headername|enabled|create|length|ttl|expiry|header|format|policy)"
)
_HELM_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:placeholder|example|dummy|sample|fake|your[_-]|replace[_-]|test[_-]?key|redacted|todo|fixme|xxxx|00000000|none|null|true|false)"
)

_K8S_RULES: tuple[tuple[str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "iac-k8s-privileged",
        "Kubernetes container runs in privileged mode",
        "CWE-250",
        "critical",
        re.compile(r"(?i)\bprivileged\s*:\s*true\b"),
        "Set securityContext.privileged to false.",
    ),
    (
        "iac-k8s-host-network",
        "Kubernetes pod shares host network namespace",
        "CWE-284",
        "high",
        re.compile(r"(?i)\bhostNetwork\s*:\s*true\b"),
        "Set hostNetwork to false unless strictly required.",
    ),
    (
        "iac-k8s-host-pid",
        "Kubernetes pod shares host PID namespace",
        "CWE-284",
        "high",
        re.compile(r"(?i)\bhostPID\s*:\s*true\b"),
        "Set hostPID to false to maintain container isolation.",
    ),
    (
        "iac-k8s-run-as-root",
        "Kubernetes container configured to run as UID 0 (root)",
        "CWE-250",
        "high",
        re.compile(r"(?i)\brunAsUser\s*:\s*0\b"),
        "Set runAsNonRoot: true and a non-zero runAsUser.",
    ),
    (
        "iac-k8s-privilege-escalation",
        "Kubernetes container allows privilege escalation",
        "CWE-250",
        "high",
        re.compile(r"(?i)\ballowPrivilegeEscalation\s*:\s*true\b"),
        "Set securityContext.allowPrivilegeEscalation to false.",
    ),
)

_GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run)\.[A-Za-z0-9_.\[\]]+)\s*\}\}"
)
_GHA_PR_TARGET_RE = re.compile(r"\bpull_request_target\b")
_GHA_CHECKOUT_REF_RE = re.compile(r"ref\s*:.*github\.event\.pull_request\.head")
_GHA_PERMS_WRITE_ALL_RE = re.compile(
    r"""(?i)^\s*permissions\s*:\s*["']?write-all["']?\s*(?:#.*)?$"""
)
_GHA_USES_RE = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?""")
_GHA_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")

_TF_PUBLIC_ACL_RE = re.compile(r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""")
_TF_UNENCRYPTED_RE = re.compile(
    r"""(?i)\b(?:storage_encrypted|encrypted|enable_encryption)\s*=\s*false\b"""
)
_TF_CIDR_OPEN_RE = re.compile(r"""(?:0\.0\.0\.0/0|::/0)""")
_TF_PORT_RE = re.compile(r"""(?i)\b(from_port|to_port)\s*=\s*(\d+)""")
_TF_RESOURCE_HEADER_RE = re.compile(
    r"""^\s*(?:resource|data)\s+["']([^"']+)["']\s+["'][^"']+["']\s*\{"""
)
_TF_RDS_PUBLIC_RE = re.compile(r"""(?i)\bpublicly_accessible\s*=\s*true\b""")
_TF_IMDSV2_OPTIONAL_RE = re.compile(r"""(?i)\bhttp_tokens\s*=\s*["']optional["']""")
_TF_EBS_BLOCK_RE = re.compile(r"""^\s*(?:ebs_block_device|root_block_device)\s*\{""")
_TF_KMS_DISABLED_RE = re.compile(r"""(?i)\b(?:enable_key_rotation|is_enabled)\s*=\s*false\b""")
_TF_GCS_PUBLIC_RE = re.compile(r"""["'](?:allUsers|allAuthenticatedUsers)["']""")
_TF_AZURE_PUBLIC_BLOB_RE = re.compile(
    r"""(?i)\bcontainer_access_type\s*=\s*["'](?:blob|container)["']"""
)
_TF_IAM_WILDCARD_HCL_RE = re.compile(
    r"""(?i)\b(?:actions?|resources?)\s*=\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\[[^\]]*["']\*["'][^\]]*\])"""
)
_TF_IAM_WILDCARD_JSON_RE = re.compile(
    r"""(?i)["'](?:Action|Resource)["']\s*:\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\[[^\]]*["']\*["'][^\]]*\])"""
)
_TF_IAM_DENY_HCL_RE = re.compile(r"""(?i)\beffect\s*=\s*["']Deny["']""")
_TF_IAM_DENY_JSON_RE = re.compile(r"""(?i)["']Effect["']\s*:\s*["']Deny["']""")
_TF_IAM_POLICY_TYPES: frozenset[str] = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_iam_policy_document",
    }
)
_TF_GCS_IAM_TYPES: frozenset[str] = frozenset(
    {
        "google_storage_bucket_iam_binding",
        "google_storage_bucket_iam_member",
        "google_storage_bucket_iam_policy",
    }
)
_TF_RDS_TYPES: frozenset[str] = frozenset({"aws_db_instance", "aws_rds_cluster_instance"})

_K8S_WORKLOAD_KINDS: frozenset[str] = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
)
_K8S_RBAC_KINDS: frozenset[str] = frozenset({"ClusterRole", "Role"})
_K8S_DANGEROUS_CAPS: frozenset[str] = frozenset({"SYS_ADMIN", "NET_ADMIN", "ALL"})
_K8S_YAML_DOC_SEP_RE = re.compile(r"^\s*---\s*$")
_K8S_KIND_RE = re.compile(r"""^kind\s*:\s*["']?([A-Za-z0-9_]+)["']?\s*$""")
_K8S_AUTOMOUNT_TRUE_RE = re.compile(r"(?i)\bautomountServiceAccountToken\s*:\s*true\b")
_K8S_AUTOMOUNT_FALSE_RE = re.compile(r"(?i)\bautomountServiceAccountToken\s*:\s*false\b")
_K8S_SA_NAME_RE = re.compile(r"""\bserviceAccount(?:Name)?\s*:\s*["']?([^"'\s#]+)["']?""")
_K8S_RO_ROOTFS_TRUE_RE = re.compile(r"(?i)\breadOnlyRootFilesystem\s*:\s*true\b")
_K8S_RO_ROOTFS_FALSE_RE = re.compile(r"(?i)\breadOnlyRootFilesystem\s*:\s*false\b")
_K8S_HOSTPATH_VAL_RE = re.compile(r"""^\s*path\s*:\s*["']?([^"'\s#]+)["']?\s*$""")
_K8S_WILDCARD_INLINE_RE = re.compile(r"""^\s*(resources|verbs)\s*:\s*\[([^\]]*)\]""")
_K8S_WILDCARD_KEY_RE = re.compile(r"^\s*(resources|verbs)\s*:\s*$")
_K8S_LIST_ITEM_RE = re.compile(r"""^\s*-\s*["']?([^"'\s#]+)["']?\s*$""")
_K8S_CAP_ADD_INLINE_RE = re.compile(r"^\s*add\s*:\s*\[([^\]]*)\]")
_K8S_CAP_ADD_KEY_RE = re.compile(r"^\s*add\s*:\s*$")
_K8S_CAP_DROP_KEY_RE = re.compile(r"^\s*drop\s*:")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _safe_rel_path(raw: str, root: Path) -> str:
    text = str(raw or "").replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    for prefix in (
        str(root.resolve(strict=False)).replace("\\", "/").rstrip("/"),
        str(root).replace("\\", "/").rstrip("/"),
    ):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _redact_secret(raw: str, prefix_len: int) -> str:
    if raw.startswith("-----BEGIN ") and raw.endswith("-----"):
        return raw
    if prefix_len <= 0:
        return "****"
    safe_prefix = min(prefix_len, max(1, len(raw) // 4))
    return f"{raw[:safe_prefix]}****"


def _should_skip_secret_match(rule_id: str, raw: str) -> bool:
    if rule_id == "secret-openai-api-key":
        return bool(
            _PLACEHOLDER_RE.search(raw) or raw.startswith(("sk_live_", "sk_test_", "sk-ant-"))
        )
    if rule_id == "secret-db-dsn-password":
        return bool(
            _PLACEHOLDER_RE.search(raw)
            or raw.lower() in _WEAK_DSN_PASSWORDS
            or raw.startswith(("$", "{", "%("))
            or len(set(raw)) < 3
            or _SIMPLE_WEAK_PW_RE.fullmatch(raw)
        )
    if rule_id == "secret-azure-storage-key":
        return bool(_PLACEHOLDER_RE.search(raw) or len(set(raw.rstrip("="))) < 4)
    if rule_id == "secret-slack-webhook-url":
        secret_seg = raw.rsplit("/", 1)[-1]
        return bool(_PLACEHOLDER_RE.search(raw) or len(set(secret_seg)) < 4)
    if rule_id == "secret-discord-webhook-url":
        parts = raw.rsplit("/", 2)
        if len(parts) < 3:
            return True
        id_seg, tok_seg = parts[-2], parts[-1]
        return bool(
            _PLACEHOLDER_RE.search(tok_seg) or "00000000" in id_seg or len(set(tok_seg)) < 4
        )
    if rule_id == "secret-telegram-bot-token":
        if ":" not in raw:
            return True
        bot_id, bot_secret = raw.split(":", 1)
        body = bot_secret[2:] if bot_secret.startswith("AA") else bot_secret
        return bool(_PLACEHOLDER_RE.search(body) or "00000000" in bot_id or len(set(body)) < 4)
    prefixes = _NEW_SECRET_TOKEN_PREFIXES.get(rule_id)
    if prefixes is not None:
        if _PLACEHOLDER_RE.search(raw):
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
    for rule_id, _, _, pattern, prefix_len in _SECRET_PATTERNS:

        def _sub_match(
            m: re.Match[str],
            rid: str = rule_id,
            pl: int = prefix_len,
        ) -> str:
            raw = m.group(1)
            if _should_skip_secret_match(rid, raw):
                return m.group(0)
            redacted = _redact_secret(raw, pl)
            start_rel = m.start(1) - m.start(0)
            end_rel = m.end(1) - m.start(0)
            return f"{m.group(0)[:start_rel]}{redacted}{m.group(0)[end_rel:]}"

        cleaned = pattern.sub(_sub_match, cleaned)

    def _sub_entropy(m: re.Match[str]) -> str:
        raw_val = m.group(2)
        if _PLACEHOLDER_RE.search(raw_val) or _UUID_RE.match(raw_val):
            return m.group(0)
        if raw_val.startswith(("http://", "https://", "git@", "/")):
            return m.group(0)
        entropy = _shannon_entropy(raw_val)
        if entropy < 4.2:
            return m.group(0)
        return m.group(0).replace(raw_val, f"<redacted:len={len(raw_val)},entropy={entropy:.2f}>")

    return _ENTROPY_ASSIGN_RE.sub(_sub_entropy, cleaned)


def _sanitize_secret_snippet(line: str, raw_secret: str, redacted: str, root: Path) -> str:
    cleaned = redact_secret_text(line.strip().replace(raw_secret, redacted))
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in cleaned:
            cleaned = cleaned.replace(candidate, "<repo>")
    if raw_secret in cleaned and not raw_secret.startswith("-----BEGIN "):
        return redacted
    return cleaned[:_MAX_SNIPPET_CHARS]


def _scan_secrets_in_text(
    rel_posix: str,
    text: str,
    root: Path,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        matched_line = False
        for rule_id, title, severity, pattern, prefix_len in _SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            raw_val = match.group(1)
            if _should_skip_secret_match(rule_id, raw_val):
                continue
            dedup = (rel_posix, lineno, rule_id)
            if dedup in seen:
                continue
            seen.add(dedup)
            redacted = _redact_secret(raw_val, prefix_len)
            snippet = _sanitize_secret_snippet(line, raw_val, redacted, root)
            entropy = round(_shannon_entropy(raw_val), 2)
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

        for assign in _ENTROPY_ASSIGN_RE.finditer(line):
            key_name, raw_val = assign.group(1), assign.group(2)
            if _PLACEHOLDER_RE.search(raw_val) or _UUID_RE.match(raw_val):
                continue
            if raw_val.startswith(("http://", "https://", "git@", "/")):
                continue
            entropy = _shannon_entropy(raw_val)
            if entropy < 4.2:
                continue
            rule_id = "secret-high-entropy-assignment"
            dedup = (rel_posix, lineno, rule_id)
            if dedup in seen:
                continue
            seen.add(dedup)
            redacted = f"<redacted:len={len(raw_val)},entropy={entropy:.2f}>"
            snippet = _sanitize_secret_snippet(line, raw_val, redacted, root)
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


def _add_iac(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    rule_id: str,
    title: str,
    cwe_id: str,
    severity: str,
    category: str,
    file_path: str,
    line: int,
    snippet: str,
    remediation: str,
) -> None:
    dedup = (file_path, line, rule_id)
    if dedup in seen:
        return
    seen.add(dedup)
    out.append(
        {
            "rule_id": rule_id,
            "title": title,
            "cwe_id": cwe_id,
            "severity": severity,
            "category": category,
            "file_path": file_path,
            "line": line,
            "snippet": snippet.strip()[:_MAX_SNIPPET_CHARS],
            "remediation": remediation,
        }
    )


def _scan_dockerfile(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    last_user: tuple[int, str] | None = None
    first_from_line = 0
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.upper().startswith("FROM ") and first_from_line == 0:
            first_from_line = lineno
        if _DOCKER_FROM_LATEST_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-docker-latest-tag",
                title="Dockerfile uses mutable :latest base image tag",
                cwe_id="CWE-1104",
                severity="low",
                category="iac_docker",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Pin the base image to an immutable version tag or SHA-256 digest.",
            )
        if _DOCKER_CURL_PIPE_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-docker-curl-pipe-sh",
                title="Dockerfile pipes remote script directly into shell",
                cwe_id="CWE-494",
                severity="high",
                category="iac_docker",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Download artifacts, verify checksums/signatures, and then execute them.",
            )
        if _DOCKER_ADD_HTTP_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-docker-add-http",
                title="Dockerfile uses ADD with remote HTTP/HTTPS URL",
                cwe_id="CWE-494",
                severity="medium",
                category="iac_docker",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Use curl/wget with checksum verification instead of ADD with remote URLs.",
            )
        if _DOCKER_CHMOD_777_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-docker-chmod-777",
                title="Dockerfile sets world-writable permissions (chmod 777)",
                cwe_id="CWE-732",
                severity="high",
                category="iac_docker",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Use least-privilege file modes (e.g. 755/644/600) owned by the runtime non-root user.",
            )
        secret_match = _DOCKER_ENV_ARG_SECRET_RE.match(line)
        if secret_match:
            var_name = secret_match.group(1)
            raw_val = secret_match.group(2).strip().strip("\"'")
            if raw_val and not _DOCKER_SECRET_PLACEHOLDER_RE.match(raw_val):
                keyword = stripped.split(None, 1)[0].upper()
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-docker-env-secret",
                    title=f"Dockerfile hardcodes secret via {keyword} {var_name}",
                    cwe_id="CWE-798",
                    severity="high",
                    category="iac_docker",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=f"{keyword} {var_name}=<redacted>",
                    remediation="Pass secrets at build time via BuildKit --mount=type=secret or inject at runtime via environment/secret manager.",
                )
        user_match = _DOCKER_USER_RE.match(line)
        if user_match:
            last_user = (lineno, user_match.group(1))

    if last_user is not None and last_user[1].lower() in {"root", "0", "0:0"}:
        _add_iac(
            out,
            seen,
            rule_id="iac-docker-root-user",
            title="Dockerfile explicitly configures container to run as root",
            cwe_id="CWE-250",
            severity="high",
            category="iac_docker",
            file_path=rel_posix,
            line=last_user[0],
            snippet=lines[last_user[0] - 1],
            remediation="Create and switch to a non-root USER in the final image stage.",
        )
    elif last_user is None and first_from_line > 0:
        _add_iac(
            out,
            seen,
            rule_id="iac-docker-missing-user",
            title="Dockerfile omits non-root USER instruction",
            cwe_id="CWE-250",
            severity="medium",
            category="iac_docker",
            file_path=rel_posix,
            line=first_from_line,
            snippet=lines[first_from_line - 1],
            remediation="Add a dedicated non-root USER instruction before CMD/ENTRYPOINT.",
        )


def _scan_compose(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for lineno, line in enumerate(lines, start=1):
        uncommented = _strip_yaml_comment(line)
        stripped = uncommented.strip()
        if not stripped:
            continue
        if _COMPOSE_PRIV_RE.search(uncommented):
            _add_iac(
                out,
                seen,
                rule_id="iac-compose-privileged",
                title="Docker Compose service runs in privileged mode",
                cwe_id="CWE-250",
                severity="critical",
                category="iac_compose",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Remove privileged: true and grant only minimal required Linux capabilities.",
            )
        if _COMPOSE_SOCK_RE.search(uncommented):
            _add_iac(
                out,
                seen,
                rule_id="iac-compose-docker-sock",
                title="Docker Compose mounts host docker.sock into container",
                cwe_id="CWE-250",
                severity="critical",
                category="iac_compose",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Avoid mounting /var/run/docker.sock; use a restricted proxy or rootless API.",
            )
        if _COMPOSE_HOST_NET_RE.search(uncommented):
            _add_iac(
                out,
                seen,
                rule_id="iac-compose-host-network",
                title="Docker Compose service uses host network mode",
                cwe_id="CWE-284",
                severity="high",
                category="iac_compose",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Use bridge/overlay networks with explicit port bindings instead of network_mode: host.",
            )
        if _COMPOSE_EXPOSED_DB_PORT_RE.search(uncommented):
            _add_iac(
                out,
                seen,
                rule_id="iac-compose-exposed-db-port",
                title="Docker Compose exposes database port on all interfaces (0.0.0.0 / [::])",
                cwe_id="CWE-284",
                severity="high",
                category="iac_compose",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Bind database ports to 127.0.0.1 or remove host port publishing and use an internal Docker network.",
            )


def _strip_env_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] in {"'", '"'} and val[0] == val[-1]:
        return val[1:-1].strip()
    if val and val[0] in {"'", '"'}:
        quote = val[0]
        end_idx = val.find(quote, 1)
        if end_idx != -1:
            return val[1:end_idx].strip()
    hash_idx = val.find(" #")
    if hash_idx != -1:
        val = val[:hash_idx].rstrip()
    return val


def _scan_dotenv(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _DOTENV_ASSIGN_RE.match(line)
        if not match:
            continue
        var_name = match.group(1)
        val = _strip_env_value(match.group(2))
        if not val:
            continue
        if _DOTENV_DSN_KEY_RE.search(var_name):
            dsn_match = _DB_DSN_PASSWORD_RE.search(val)
            if not dsn_match or _should_skip_secret_match(
                "secret-db-dsn-password", dsn_match.group(1)
            ):
                continue
        elif _DOTENV_SECRET_KEY_RE.search(var_name) and not _DOTENV_SKIP_KEY_RE.search(var_name):
            if (
                _DOCKER_SECRET_PLACEHOLDER_RE.match(val)
                or _PLACEHOLDER_RE.search(val)
                or _DOTENV_EXTRA_PLACEHOLDER_RE.search(val)
            ):
                continue
        else:
            continue
        _add_iac(
            out,
            seen,
            rule_id="iac-dotenv-committed-secret",
            title=f"Committed .env file defines secret literal {var_name}",
            cwe_id="CWE-798",
            severity="high",
            category="iac_dotenv",
            file_path=rel_posix,
            line=lineno,
            snippet=f"{var_name}=<redacted>",
            remediation="Remove committed .env files from version control, add them to .gitignore, rotate exposed credentials, and keep only placeholder .env.example templates.",
        )


def _scan_helm_values(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    for lineno, line in enumerate(lines, start=1):
        uncommented = _strip_yaml_comment(line)
        stripped = uncommented.strip()
        if not stripped:
            continue
        match = _HELM_SECRET_KEY_RE.match(uncommented)
        if not match:
            continue
        key_name = match.group(1)
        if _HELM_SKIP_KEY_RE.search(key_name):
            continue
        raw_val = match.group(2).strip()
        if raw_val in {
            "",
            "{}",
            "[]",
            "|",
            ">",
            "|-",
            ">-",
            "|+",
            ">+",
            "null",
            "~",
            "true",
            "false",
        }:
            continue
        if len(raw_val) >= 2 and raw_val[0] in {"'", '"'} and raw_val[0] == raw_val[-1]:
            val = raw_val[1:-1].strip()
        else:
            val = raw_val
        if len(val) < 3:
            continue
        if val.startswith(
            ("{{", "${", "$", "<", "/", "http://", "https://", "arn:", "vault:", "ssm:", "ref+")
        ):
            continue
        if _HELM_PLACEHOLDER_RE.search(val):
            continue
        _add_iac(
            out,
            seen,
            rule_id="iac-helm-default-secret",
            title=f"Helm values file hardcodes default credential literal for {key_name}",
            cwe_id="CWE-798",
            severity="high",
            category="iac_helm",
            file_path=rel_posix,
            line=lineno,
            snippet=f"{key_name}: <redacted>",
            remediation="Leave credential values empty in values.yaml and reference an existingSecret or inject secrets at deploy time via Helm/Vault/External Secrets.",
        )


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
        elif ch == "#":
            return line[:idx].rstrip()
    return line.rstrip()


def _is_sensitive_hostpath(raw_path: str) -> bool:
    cleaned = raw_path.strip().rstrip("/")
    if raw_path.strip() == "/":
        return True
    if cleaned in {"/var/run/docker.sock", "/etc", "/proc"}:
        return True
    return cleaned.startswith(("/etc/", "/proc/"))


def _scan_k8s_doc(
    rel_posix: str,
    doc_lines: list[tuple[int, str]],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    kind = ""
    kind_line = 0
    has_automount_false = False
    sa_name: str | None = None
    in_hostpath_indent: int | None = None
    in_caps_indent: int | None = None
    in_caps_add_indent: int | None = None
    in_rbac_list: tuple[str, int] | None = None
    in_containers_indent: int | None = None
    containers: list[dict[str, Any]] = []
    cur_container: dict[str, Any] | None = None

    def flush_container() -> None:
        nonlocal cur_container
        if cur_container is not None:
            containers.append(cur_container)
            cur_container = None

    for lineno, raw_line in doc_lines:
        uncommented = _strip_yaml_comment(raw_line)
        stripped = uncommented.strip()
        if not stripped:
            continue
        indent = len(uncommented) - len(uncommented.lstrip(" "))

        for rule_id, title, cwe_id, severity, pattern, remediation in _K8S_RULES:
            if pattern.search(uncommented):
                _add_iac(
                    out,
                    seen,
                    rule_id=rule_id,
                    title=title,
                    cwe_id=cwe_id,
                    severity=severity,
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation=remediation,
                )

        if indent == 0:
            km = _K8S_KIND_RE.match(stripped)
            if km and not kind:
                kind = km.group(1)
                kind_line = lineno

        # automountServiceAccountToken tracking
        if _K8S_AUTOMOUNT_TRUE_RE.search(uncommented):
            _add_iac(
                out,
                seen,
                rule_id="iac-k8s-automount-sa-token",
                title="Kubernetes explicitly enables automountServiceAccountToken",
                cwe_id="CWE-284",
                severity="medium",
                category="iac_kubernetes",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
            )
        if _K8S_AUTOMOUNT_FALSE_RE.search(uncommented):
            has_automount_false = True
        sa_match = _K8S_SA_NAME_RE.search(uncommented)
        if sa_match and sa_name is None:
            sa_name = sa_match.group(1)

        # hostPath sensitive mount check
        if in_hostpath_indent is not None and indent <= in_hostpath_indent:
            in_hostpath_indent = None
        if re.match(r"^\s*hostPath\s*:\s*$", uncommented):
            in_hostpath_indent = indent
        elif in_hostpath_indent is not None:
            hp_m = _K8S_HOSTPATH_VAL_RE.match(uncommented)
            if hp_m and _is_sensitive_hostpath(hp_m.group(1)):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-hostpath-sensitive",
                    title="Kubernetes mounts sensitive host filesystem path",
                    cwe_id="CWE-284",
                    severity="critical",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Avoid mounting /, /etc, /proc, or /var/run/docker.sock via hostPath; use narrow volumes or CSI drivers.",
                )

        # capabilities.add dangerous Linux capabilities (ignore capabilities.drop!)
        if in_caps_add_indent is not None and (
            indent < in_caps_add_indent
            or (indent == in_caps_add_indent and not stripped.startswith("-"))
        ):
            in_caps_add_indent = None
        if in_caps_indent is not None and indent <= in_caps_indent:
            in_caps_indent = None
            in_caps_add_indent = None
        if re.match(r"^\s*capabilities\s*:\s*$", uncommented):
            in_caps_indent = indent
        elif in_caps_indent is not None:
            if _K8S_CAP_DROP_KEY_RE.match(uncommented):
                in_caps_add_indent = None
            else:
                add_inline = _K8S_CAP_ADD_INLINE_RE.match(uncommented)
                if add_inline:
                    items = [
                        tok.strip().strip("\"'").upper()
                        for tok in add_inline.group(1).split(",")
                        if tok.strip()
                    ]
                    if any(cap in _K8S_DANGEROUS_CAPS for cap in items):
                        _add_iac(
                            out,
                            seen,
                            rule_id="iac-k8s-dangerous-capability",
                            title="Kubernetes container adds dangerous Linux capability",
                            cwe_id="CWE-250",
                            severity="high",
                            category="iac_kubernetes",
                            file_path=rel_posix,
                            line=lineno,
                            snippet=stripped,
                            remediation="Drop ALL capabilities and avoid adding SYS_ADMIN, NET_ADMIN, or ALL.",
                        )
                elif _K8S_CAP_ADD_KEY_RE.match(uncommented):
                    in_caps_add_indent = indent
                elif in_caps_add_indent is not None:
                    item_m = _K8S_LIST_ITEM_RE.match(uncommented)
                    if item_m and item_m.group(1).upper() in _K8S_DANGEROUS_CAPS:
                        _add_iac(
                            out,
                            seen,
                            rule_id="iac-k8s-dangerous-capability",
                            title="Kubernetes container adds dangerous Linux capability",
                            cwe_id="CWE-250",
                            severity="high",
                            category="iac_kubernetes",
                            file_path=rel_posix,
                            line=lineno,
                            snippet=stripped,
                            remediation="Drop ALL capabilities and avoid adding SYS_ADMIN, NET_ADMIN, or ALL.",
                        )

        # RBAC wildcard rules inside Role / ClusterRole
        if in_rbac_list is not None:
            _, list_indent = in_rbac_list
            if indent < list_indent or (indent == list_indent and not stripped.startswith("-")):
                in_rbac_list = None
            else:
                item_m = _K8S_LIST_ITEM_RE.match(uncommented)
                if item_m and item_m.group(1) == "*":
                    _add_iac(
                        out,
                        seen,
                        rule_id="iac-k8s-rbac-wildcard",
                        title="Kubernetes RBAC grants wildcard resources or verbs",
                        cwe_id="CWE-250",
                        severity="critical",
                        category="iac_kubernetes",
                        file_path=rel_posix,
                        line=lineno,
                        snippet=stripped,
                        remediation="Scope Role/ClusterRole resources and verbs explicitly to least-privilege operations.",
                    )
        inline_rbac = _K8S_WILDCARD_INLINE_RE.match(uncommented)
        if inline_rbac:
            vals = [tok.strip().strip("\"'") for tok in inline_rbac.group(2).split(",")]
            if "*" in vals:
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-rbac-wildcard",
                    title="Kubernetes RBAC grants wildcard resources or verbs",
                    cwe_id="CWE-250",
                    severity="critical",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Scope Role/ClusterRole resources and verbs explicitly to least-privilege operations.",
                )
        elif wildcard_key := _K8S_WILDCARD_KEY_RE.match(uncommented):
            in_rbac_list = (wildcard_key.group(1), indent)

        # Workload container tracking for readOnlyRootFilesystem
        if (
            in_containers_indent is not None
            and indent <= in_containers_indent
            and not (indent == in_containers_indent and stripped.startswith("-"))
        ):
            flush_container()
            in_containers_indent = None
        if re.match(r"^\s*containers\s*:\s*$", uncommented):
            flush_container()
            in_containers_indent = indent
            continue
        if in_containers_indent is not None:
            if cur_container is None and stripped.startswith("-"):
                cur_container = {
                    "indent": indent,
                    "line": lineno,
                    "snippet": stripped,
                    "ro_true": bool(_K8S_RO_ROOTFS_TRUE_RE.search(uncommented)),
                    "ro_false_line": lineno if _K8S_RO_ROOTFS_FALSE_RE.search(uncommented) else 0,
                    "ro_false_snippet": stripped,
                }
            elif cur_container is not None:
                if indent == cur_container["indent"] and stripped.startswith("-"):
                    flush_container()
                    cur_container = {
                        "indent": indent,
                        "line": lineno,
                        "snippet": stripped,
                        "ro_true": bool(_K8S_RO_ROOTFS_TRUE_RE.search(uncommented)),
                        "ro_false_line": lineno
                        if _K8S_RO_ROOTFS_FALSE_RE.search(uncommented)
                        else 0,
                        "ro_false_snippet": stripped,
                    }
                else:
                    if _K8S_RO_ROOTFS_TRUE_RE.search(uncommented):
                        cur_container["ro_true"] = True
                    if (
                        _K8S_RO_ROOTFS_FALSE_RE.search(uncommented)
                        and not cur_container["ro_false_line"]
                    ):
                        cur_container["ro_false_line"] = lineno
                        cur_container["ro_false_snippet"] = stripped

    flush_container()

    # Keep RBAC findings strictly scoped to Role / ClusterRole documents
    if kind not in _K8S_RBAC_KINDS:
        out[:] = [
            item
            for item in out
            if not (
                item["file_path"] == rel_posix
                and item["rule_id"] == "iac-k8s-rbac-wildcard"
                and item["line"] in {ln for ln, _ in doc_lines}
            )
        ]

    if kind in _K8S_WORKLOAD_KINDS:
        if not has_automount_false and (sa_name is None or sa_name == "default"):
            _add_iac(
                out,
                seen,
                rule_id="iac-k8s-automount-sa-token",
                title="Kubernetes workload uses default service account without disabling token automount",
                cwe_id="CWE-284",
                severity="medium",
                category="iac_kubernetes",
                file_path=rel_posix,
                line=kind_line or doc_lines[0][0],
                snippet=f"kind: {kind} (default serviceAccount without automountServiceAccountToken: false)",
                remediation="Set automountServiceAccountToken: false or assign a dedicated least-privilege ServiceAccount.",
            )
        for container in containers:
            if container["ro_false_line"]:
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-readonly-root-fs",
                    title="Kubernetes workload container explicitly disables readOnlyRootFilesystem",
                    cwe_id="CWE-250",
                    severity="medium",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=container["ro_false_line"],
                    snippet=container["ro_false_snippet"],
                    remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable paths.",
                )
            elif not container["ro_true"]:
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-readonly-root-fs",
                    title="Kubernetes workload container omits readOnlyRootFilesystem: true",
                    cwe_id="CWE-250",
                    severity="medium",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=container["line"],
                    snippet=container["snippet"],
                    remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable paths.",
                )


def _scan_k8s(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    doc_lines: list[tuple[int, str]] = []
    for lineno, line in enumerate(lines, start=1):
        if _K8S_YAML_DOC_SEP_RE.match(line):
            if doc_lines:
                _scan_k8s_doc(rel_posix, doc_lines, out, seen)
                doc_lines = []
            continue
        doc_lines.append((lineno, line))
    if doc_lines:
        _scan_k8s_doc(rel_posix, doc_lines, out, seen)


def _scan_gha(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    has_pr_target = False
    pr_target_line = 0
    checkout_ref_line = 0
    run_block_indent = -1
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if run_block_indent >= 0 and indent <= run_block_indent:
            run_block_indent = -1
        run_m = re.match(r"^\s*(?:-\s+)?(?:run|script)\s*:(.*)$", line)
        if run_m:
            in_run = True
            rhs = run_m.group(1).strip()
            if not rhs or rhs.startswith(("|", ">")):
                run_block_indent = indent
        else:
            in_run = run_block_indent >= 0 and indent > run_block_indent
        if _GHA_PR_TARGET_RE.search(line) and not has_pr_target:
            has_pr_target = True
            pr_target_line = lineno
        if _GHA_CHECKOUT_REF_RE.search(line) and checkout_ref_line == 0:
            checkout_ref_line = lineno
        if in_run and _GHA_UNTRUSTED_EXPR_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-gha-script-injection",
                title="GitHub Actions workflow interpolates untrusted event expression into shell",
                cwe_id="CWE-78",
                severity="high",
                category="iac_ci",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Pass untrusted ${{ github.event.* }} values through env: variables instead of direct shell interpolation.",
            )
        if _GHA_PERMS_WRITE_ALL_RE.match(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-gha-permissions-write-all",
                title="GitHub Actions workflow grants permissions: write-all",
                cwe_id="CWE-250",
                severity="high",
                category="iac_ci",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Set top-level permissions: contents: read and grant minimal write scopes only per job.",
            )
        uses_match = _GHA_USES_RE.match(line)
        if uses_match:
            target = uses_match.group(1)
            if not target.startswith(("./", "docker://")) and "@" in target:
                _, ref = target.rsplit("@", 1)
                if not _GHA_SHA40_RE.match(ref):
                    _add_iac(
                        out,
                        seen,
                        rule_id="iac-gha-unpinned-action",
                        title="GitHub Actions third-party action is not pinned to a 40-char commit SHA",
                        cwe_id="CWE-829",
                        severity="medium",
                        category="iac_ci",
                        file_path=rel_posix,
                        line=lineno,
                        snippet=stripped,
                        remediation="Pin third-party actions to an immutable 40-character commit SHA with a version comment.",
                    )

    if has_pr_target and checkout_ref_line > 0:
        _add_iac(
            out,
            seen,
            rule_id="iac-gha-pull-request-target-checkout",
            title="GitHub Actions pull_request_target checks out untrusted PR head ref",
            cwe_id="CWE-829",
            severity="critical",
            category="iac_ci",
            file_path=rel_posix,
            line=checkout_ref_line,
            snippet=lines[checkout_ref_line - 1],
            remediation="Do not check out PR head code inside pull_request_target workflows; use pull_request without secrets.",
        )
    elif has_pr_target and pr_target_line > 0:
        _add_iac(
            out,
            seen,
            rule_id="iac-gha-pull-request-target",
            title="GitHub Actions workflow uses privileged pull_request_target trigger",
            cwe_id="CWE-250",
            severity="medium",
            category="iac_ci",
            file_path=rel_posix,
            line=pr_target_line,
            snippet=lines[pr_target_line - 1],
            remediation="Prefer pull_request unless elevated repository permissions are strictly necessary and no untrusted code runs.",
        )


def _scan_terraform(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    in_ingress = False
    brace_depth = 0
    ingress_ports: list[int] = []
    ingress_open_line: tuple[int, str] | None = None

    cur_resource_type = ""
    resource_depth = 0
    ebs_block_depth: int | None = None
    in_json_statement_array = False
    iam_stmt_lines: list[tuple[int, str]] | None = None
    iam_stmt_depth = 0

    def flush_iam_statement() -> None:
        nonlocal iam_stmt_lines
        if not iam_stmt_lines:
            return
        joined = "\n".join(txt for _, txt in iam_stmt_lines)
        if _TF_IAM_DENY_HCL_RE.search(joined) or _TF_IAM_DENY_JSON_RE.search(joined):
            iam_stmt_lines = None
            return
        for s_line, s_txt in iam_stmt_lines:
            if _TF_IAM_WILDCARD_HCL_RE.search(s_txt) or _TF_IAM_WILDCARD_JSON_RE.search(s_txt):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-iam-wildcard",
                    title="Terraform IAM policy allows wildcard Action or Resource",
                    cwe_id="CWE-250",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=s_line,
                    snippet=s_txt,
                    remediation="Restrict IAM Allow statements to explicit least-privilege actions and resource ARNs.",
                )
        iam_stmt_lines = None

    def flush_ingress() -> None:
        if ingress_open_line is None:
            return
        sensitive = False
        if not ingress_ports:
            sensitive = True
        elif len(ingress_ports) >= 2:
            lo, hi = min(ingress_ports), max(ingress_ports)
            sensitive = any(lo <= p <= hi for p in _SENSITIVE_PORTS)
        else:
            sensitive = ingress_ports[0] in _SENSITIVE_PORTS
        if sensitive:
            _add_iac(
                out,
                seen,
                rule_id="iac-tf-open-ingress",
                title="Terraform ingress rule exposes sensitive port to 0.0.0.0/0",
                cwe_id="CWE-284",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=ingress_open_line[0],
                snippet=ingress_open_line[1],
                remediation="Restrict ingress cidr_blocks to trusted corporate or VPC CIDR ranges.",
            )

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        # Resource / data block tracking
        if not cur_resource_type:
            rm = _TF_RESOURCE_HEADER_RE.match(line)
            if rm:
                cur_resource_type = rm.group(1)
                resource_depth = line.count("{") - line.count("}")
                ebs_block_depth = None
                if resource_depth <= 0:
                    cur_resource_type = ""
                    resource_depth = 0
                continue
        else:
            if _TF_EBS_BLOCK_RE.match(line) and ebs_block_depth is None:
                ebs_block_depth = resource_depth + 1
            if cur_resource_type in _TF_IAM_POLICY_TYPES:
                if re.search(r"""(?i)["']?Statement["']?\s*[:=]\s*\[""", line):
                    in_json_statement_array = "]" not in line
                if iam_stmt_lines is None:
                    if re.match(r"^\s*statement\s*\{", line):
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                    elif in_json_statement_array and "{" in line:
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                    elif _TF_IAM_WILDCARD_JSON_RE.search(line) and "{" in line:
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                else:
                    iam_stmt_lines.append((lineno, stripped))
                if in_json_statement_array and iam_stmt_lines is None and "]" in line:
                    in_json_statement_array = False

            if cur_resource_type in _TF_RDS_TYPES and _TF_RDS_PUBLIC_RE.search(line):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-rds-public",
                    title="Terraform RDS instance is publicly accessible",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Set publicly_accessible = false and place RDS instances in private VPC subnets.",
                )
            if (cur_resource_type == "aws_ebs_volume" or ebs_block_depth is not None) and re.search(
                r"(?i)\bencrypted\s*=\s*false\b", line
            ):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-ebs-unencrypted",
                    title="Terraform EBS volume disables encryption at rest",
                    cwe_id="CWE-311",
                    severity="medium",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Set encrypted = true and specify a KMS key on EBS volumes and block devices.",
                )
            if cur_resource_type == "aws_kms_key" and _TF_KMS_DISABLED_RE.search(line):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-kms-disabled",
                    title="Terraform KMS key is disabled or disables automatic rotation",
                    cwe_id="CWE-320",
                    severity="medium",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Keep KMS keys enabled and set enable_key_rotation = true.",
                )
            if cur_resource_type in _TF_GCS_IAM_TYPES and _TF_GCS_PUBLIC_RE.search(line):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-public-gcs",
                    title="Terraform GCS bucket grants public access to allUsers/allAuthenticatedUsers",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Remove allUsers/allAuthenticatedUsers bindings and enforce uniform bucket-level access.",
                )
            if cur_resource_type == "azurerm_storage_container" and _TF_AZURE_PUBLIC_BLOB_RE.search(
                line
            ):
                _add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-public-azure-blob",
                    title="Terraform Azure Storage container permits anonymous public read access",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation='Set container_access_type = "private" and disable public blob access at the account level.',
                )

            next_depth = resource_depth + line.count("{") - line.count("}")
            if iam_stmt_lines is not None and next_depth < iam_stmt_depth:
                flush_iam_statement()
            if ebs_block_depth is not None and next_depth < ebs_block_depth:
                ebs_block_depth = None
            resource_depth = next_depth
            if resource_depth <= 0:
                flush_iam_statement()
                cur_resource_type = ""
                resource_depth = 0
                ebs_block_depth = None
                in_json_statement_array = False

        if _TF_IMDSV2_OPTIONAL_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-tf-imdsv2-disabled",
                title='Terraform EC2 metadata allows IMDSv1 (http_tokens = "optional")',
                cwe_id="CWE-918",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation='Enforce IMDSv2 by setting http_tokens = "required" in metadata_options.',
            )
        if _TF_PUBLIC_ACL_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-tf-public-s3-acl",
                title="Terraform configures public S3 bucket ACL",
                cwe_id="CWE-284",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Use private ACLs and enable aws_s3_bucket_public_access_block.",
            )
        if _TF_UNENCRYPTED_RE.search(line):
            _add_iac(
                out,
                seen,
                rule_id="iac-tf-unencrypted-storage",
                title="Terraform explicitly disables storage encryption",
                cwe_id="CWE-311",
                severity="medium",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Enable encryption at rest (encrypted = true / storage_encrypted = true).",
            )

        if not in_ingress and re.match(r"^\s*ingress\s*\{", line):
            in_ingress = True
            brace_depth = line.count("{") - line.count("}")
            ingress_ports = []
            ingress_open_line = None
            if brace_depth <= 0:
                in_ingress = False
            continue

        if in_ingress:
            pm = _TF_PORT_RE.search(line)
            if pm:
                ingress_ports.append(int(pm.group(2)))
            if _TF_CIDR_OPEN_RE.search(line) and ingress_open_line is None:
                ingress_open_line = (lineno, stripped)
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                flush_ingress()
                in_ingress = False
                ingress_ports = []
                ingress_open_line = None

    flush_iam_statement()
    if in_ingress:
        flush_ingress()


def _classify_iac(rel_posix: str, text: str) -> str | None:
    lower_rel = rel_posix.lower()
    name = PurePosixPath(rel_posix).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name.startswith(("docker-compose", "compose")) and name.endswith((".yml", ".yaml")):
        return "compose"
    if ".github/workflows/" in lower_rel and name.endswith((".yml", ".yaml")):
        return "gha"
    if name.endswith(".tf"):
        return "terraform"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        if not any(
            marker in name
            for marker in (".example", ".sample", ".template", ".dist", ".defaults", ".schema")
        ) and not name.startswith(("example.", "sample.", "template.")):
            return "dotenv"
        return None
    if (
        name in {"values.yaml", "values.yml"}
        or (name.startswith(("values-", "values.")) and name.endswith((".yaml", ".yml")))
    ) and not any(marker in name for marker in ("example", "sample", "template")):
        return "helm_values"
    if name.endswith((".yml", ".yaml")) and "apiVersion:" in text and "kind:" in text:
        return "k8s"
    return None


def scan_iac_and_secrets(
    project_root: Path,
    rel_paths: Iterable[str],
    *,
    max_findings: int = 80,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan repository files for IaC misconfigurations and hardcoded secrets (always redacted)."""
    root = Path(project_root).resolve(strict=False)
    if not root.is_dir():
        return [], []
    bound = max(1, max_findings)

    iac_findings: list[dict[str, Any]] = []
    secret_findings: list[dict[str, Any]] = []
    iac_seen: set[tuple[str, int, str]] = set()
    secret_seen: set[tuple[str, int, str]] = set()
    visited: set[str] = set()

    for raw_rel in rel_paths:
        rel_posix = _safe_rel_path(raw_rel, root)
        if not rel_posix or rel_posix in visited:
            continue
        visited.add(rel_posix)
        parts = PurePosixPath(rel_posix).parts
        if any(part in _SKIP_DIRS for part in parts):
            continue
        candidate = root / rel_posix
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(root) or not resolved.is_file():
            continue
        try:
            if resolved.stat().st_size > _MAX_FILE_BYTES:
                continue
            raw_bytes = resolved.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")
        if not text:
            continue

        iac_kind = _classify_iac(rel_posix, text)
        if iac_kind is not None:
            lines = text.splitlines()
            if iac_kind == "dockerfile":
                _scan_dockerfile(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "compose":
                _scan_compose(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "k8s":
                _scan_k8s(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "gha":
                _scan_gha(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "terraform":
                _scan_terraform(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "dotenv":
                _scan_dotenv(rel_posix, lines, iac_findings, iac_seen)
            elif iac_kind == "helm_values":
                _scan_helm_values(rel_posix, lines, iac_findings, iac_seen)

        from .rules_packs.cloud_cicd_and_supply_chain import scan_cloud_cicd_rules

        for cicd_hit in scan_cloud_cicd_rules(rel_posix, text):
            rule_id = str(cicd_hit.get("rule_id") or cicd_hit.get("pattern_id") or "")
            line_no = int(cicd_hit.get("line") or 0)
            key = (rel_posix, line_no, rule_id)
            if key in iac_seen:
                continue
            iac_seen.add(key)
            normalized = dict(cicd_hit)
            normalized.setdefault("rule_id", rule_id)
            normalized.setdefault("severity", "medium")
            iac_findings.append(normalized)

        filename = PurePosixPath(rel_posix).name
        if filename not in _LOCKFILES:
            _scan_secrets_in_text(rel_posix, text, root, secret_findings, secret_seen)

    iac_findings.sort(
        key=lambda f: (
            -_SEVERITY_RANK.get(f["severity"], 0),
            f["file_path"],
            f["line"],
            f["rule_id"],
        )
    )
    secret_findings.sort(
        key=lambda f: (
            -_SEVERITY_RANK.get(f["severity"], 0),
            f["file_path"],
            f["line"],
            f["rule_id"],
        )
    )
    return iac_findings[:bound], secret_findings[:bound]


__all__ = ["redact_secret_text", "scan_iac_and_secrets"]
