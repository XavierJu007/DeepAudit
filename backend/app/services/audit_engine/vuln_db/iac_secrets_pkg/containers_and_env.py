"""Dockerfile, Docker Compose, .env, and Helm values IaC misconfiguration scanners."""

from __future__ import annotations

import re
from typing import Any

from .common import _add_iac, _iac_attr, _strip_yaml_comment
from .secrets import _DB_DSN_PASSWORD_RE, _PLACEHOLDER_RE, _should_skip_secret_match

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


def _scan_dockerfile(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    add_iac = _iac_attr("_add_iac", _add_iac)
    from_latest_re: re.Pattern[str] = _iac_attr("_DOCKER_FROM_LATEST_RE", _DOCKER_FROM_LATEST_RE)
    curl_pipe_re: re.Pattern[str] = _iac_attr("_DOCKER_CURL_PIPE_RE", _DOCKER_CURL_PIPE_RE)
    add_http_re: re.Pattern[str] = _iac_attr("_DOCKER_ADD_HTTP_RE", _DOCKER_ADD_HTTP_RE)
    chmod_777_re: re.Pattern[str] = _iac_attr("_DOCKER_CHMOD_777_RE", _DOCKER_CHMOD_777_RE)
    env_arg_secret_re: re.Pattern[str] = _iac_attr(
        "_DOCKER_ENV_ARG_SECRET_RE", _DOCKER_ENV_ARG_SECRET_RE
    )
    secret_placeholder_re: re.Pattern[str] = _iac_attr(
        "_DOCKER_SECRET_PLACEHOLDER_RE", _DOCKER_SECRET_PLACEHOLDER_RE
    )
    user_re: re.Pattern[str] = _iac_attr("_DOCKER_USER_RE", _DOCKER_USER_RE)

    last_user: tuple[int, str] | None = None
    first_from_line = 0
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.upper().startswith("FROM ") and first_from_line == 0:
            first_from_line = lineno
        if from_latest_re.search(line):
            add_iac(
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
        if curl_pipe_re.search(line):
            add_iac(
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
        if add_http_re.search(line):
            add_iac(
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
        if chmod_777_re.search(line):
            add_iac(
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
        secret_match = env_arg_secret_re.match(line)
        if secret_match:
            var_name = secret_match.group(1)
            raw_val = secret_match.group(2).strip().strip("\"'")
            if raw_val and not secret_placeholder_re.match(raw_val):
                keyword = stripped.split(None, 1)[0].upper()
                add_iac(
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
        user_match = user_re.match(line)
        if user_match:
            last_user = (lineno, user_match.group(1))

    if last_user is not None and last_user[1].lower() in {"root", "0", "0:0"}:
        add_iac(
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
        add_iac(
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
    add_iac = _iac_attr("_add_iac", _add_iac)
    strip_yaml = _iac_attr("_strip_yaml_comment", _strip_yaml_comment)
    priv_re: re.Pattern[str] = _iac_attr("_COMPOSE_PRIV_RE", _COMPOSE_PRIV_RE)
    sock_re: re.Pattern[str] = _iac_attr("_COMPOSE_SOCK_RE", _COMPOSE_SOCK_RE)
    host_net_re: re.Pattern[str] = _iac_attr("_COMPOSE_HOST_NET_RE", _COMPOSE_HOST_NET_RE)
    exposed_db_re: re.Pattern[str] = _iac_attr(
        "_COMPOSE_EXPOSED_DB_PORT_RE", _COMPOSE_EXPOSED_DB_PORT_RE
    )

    for lineno, line in enumerate(lines, start=1):
        uncommented = str(strip_yaml(line))
        stripped = uncommented.strip()
        if not stripped:
            continue
        if priv_re.search(uncommented):
            add_iac(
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
        if sock_re.search(uncommented):
            add_iac(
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
        if host_net_re.search(uncommented):
            add_iac(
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
        if exposed_db_re.search(uncommented):
            add_iac(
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
    add_iac = _iac_attr("_add_iac", _add_iac)
    strip_env = _iac_attr("_strip_env_value", _strip_env_value)
    should_skip = _iac_attr("_should_skip_secret_match", _should_skip_secret_match)
    assign_re: re.Pattern[str] = _iac_attr("_DOTENV_ASSIGN_RE", _DOTENV_ASSIGN_RE)
    dsn_key_re: re.Pattern[str] = _iac_attr("_DOTENV_DSN_KEY_RE", _DOTENV_DSN_KEY_RE)
    dsn_pw_re: re.Pattern[str] = _iac_attr("_DB_DSN_PASSWORD_RE", _DB_DSN_PASSWORD_RE)
    secret_key_re: re.Pattern[str] = _iac_attr("_DOTENV_SECRET_KEY_RE", _DOTENV_SECRET_KEY_RE)
    skip_key_re: re.Pattern[str] = _iac_attr("_DOTENV_SKIP_KEY_RE", _DOTENV_SKIP_KEY_RE)
    docker_placeholder_re: re.Pattern[str] = _iac_attr(
        "_DOCKER_SECRET_PLACEHOLDER_RE", _DOCKER_SECRET_PLACEHOLDER_RE
    )
    placeholder_re: re.Pattern[str] = _iac_attr("_PLACEHOLDER_RE", _PLACEHOLDER_RE)
    extra_placeholder_re: re.Pattern[str] = _iac_attr(
        "_DOTENV_EXTRA_PLACEHOLDER_RE", _DOTENV_EXTRA_PLACEHOLDER_RE
    )

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = assign_re.match(line)
        if not match:
            continue
        var_name = match.group(1)
        val = str(strip_env(match.group(2)))
        if not val:
            continue
        if dsn_key_re.search(var_name):
            dsn_match = dsn_pw_re.search(val)
            if not dsn_match or should_skip("secret-db-dsn-password", dsn_match.group(1)):
                continue
        elif secret_key_re.search(var_name) and not skip_key_re.search(var_name):
            if (
                docker_placeholder_re.match(val)
                or placeholder_re.search(val)
                or extra_placeholder_re.search(val)
            ):
                continue
        else:
            continue
        add_iac(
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
    add_iac = _iac_attr("_add_iac", _add_iac)
    strip_yaml = _iac_attr("_strip_yaml_comment", _strip_yaml_comment)
    helm_secret_re: re.Pattern[str] = _iac_attr("_HELM_SECRET_KEY_RE", _HELM_SECRET_KEY_RE)
    helm_skip_re: re.Pattern[str] = _iac_attr("_HELM_SKIP_KEY_RE", _HELM_SKIP_KEY_RE)
    helm_placeholder_re: re.Pattern[str] = _iac_attr("_HELM_PLACEHOLDER_RE", _HELM_PLACEHOLDER_RE)

    for lineno, line in enumerate(lines, start=1):
        uncommented = str(strip_yaml(line))
        stripped = uncommented.strip()
        if not stripped:
            continue
        match = helm_secret_re.match(uncommented)
        if not match:
            continue
        key_name = match.group(1)
        if helm_skip_re.search(key_name):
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
        if helm_placeholder_re.search(val):
            continue
        add_iac(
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
