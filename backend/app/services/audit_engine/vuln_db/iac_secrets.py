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
        "secret-openai-api-key",
        "OpenAI API secret key detected",
        "critical",
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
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
    r"""(?i)\b([A-Za-z_][A-Za-z0-9_.-]*(?:secret|token|password|passwd|api_?key|access_?key|private_?key|auth_?token|client_?secret|credential)[A-Za-z0-9_.-]*)\s*[:=]\s*["']([^"'\s]{20,160})["']"""
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|placeholder|your[_-]|dummy|changeme|replace[_-]|sample|fake|xxxx|00000000|1234567890|test[_-]?key|\$\{|\{\{)"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_DOCKER_CURL_PIPE_RE = re.compile(
    r"(?i)^\s*RUN\b.*\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
)
_DOCKER_ADD_HTTP_RE = re.compile(r"(?i)^\s*ADD\s+https?://")
_DOCKER_USER_RE = re.compile(r"(?i)^\s*USER\s+([^\s#]+)")
_DOCKER_FROM_LATEST_RE = re.compile(r"(?i)^\s*FROM\s+\S+:latest(?:\s|$)")

_COMPOSE_PRIV_RE = re.compile(r"(?i)\bprivileged\s*:\s*true\b")
_COMPOSE_SOCK_RE = re.compile(r"/var/run/docker\.sock")
_COMPOSE_HOST_NET_RE = re.compile(r"""(?i)\bnetwork_mode\s*:\s*["']?host["']?\b""")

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

_TF_PUBLIC_ACL_RE = re.compile(r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""")
_TF_UNENCRYPTED_RE = re.compile(
    r"""(?i)\b(?:storage_encrypted|encrypted|enable_encryption)\s*=\s*false\b"""
)
_TF_CIDR_OPEN_RE = re.compile(r"""(?:0\.0\.0\.0/0|::/0)""")
_TF_PORT_RE = re.compile(r"""(?i)\b(from_port|to_port)\s*=\s*(\d+)""")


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


def redact_secret_text(text: str) -> str:
    """Redact known credential literals and high-entropy secret assignments from a text snippet."""
    if not text:
        return text
    cleaned = text
    for rule_id, _, _, pattern, prefix_len in _SECRET_PATTERNS:
        if rule_id == "secret-openai-api-key":

            def _sub_openai(m: re.Match[str], pl: int = prefix_len) -> str:
                raw = m.group(1)
                if _PLACEHOLDER_RE.search(raw) or raw.startswith(("sk_live_", "sk_test_")):
                    return raw
                return _redact_secret(raw, pl)

            cleaned = pattern.sub(_sub_openai, cleaned)
        else:
            cleaned = pattern.sub(
                lambda m, pl=prefix_len: _redact_secret(m.group(1), pl),
                cleaned,
            )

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
            if rule_id == "secret-openai-api-key":
                if _PLACEHOLDER_RE.search(raw_val) or raw_val.startswith(("sk_live_", "sk_test_")):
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
    rel_posix: str, lines: list[str], out: list[dict[str, Any]], seen: set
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


def _scan_compose(rel_posix: str, lines: list[str], out: list[dict[str, Any]], seen: set) -> None:
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _COMPOSE_PRIV_RE.search(line):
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
        if _COMPOSE_SOCK_RE.search(line):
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
        if _COMPOSE_HOST_NET_RE.search(line):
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


def _scan_k8s(rel_posix: str, lines: list[str], out: list[dict[str, Any]], seen: set) -> None:
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule_id, title, cwe_id, severity, pattern, remediation in _K8S_RULES:
            if pattern.search(line):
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


def _scan_gha(rel_posix: str, lines: list[str], out: list[dict[str, Any]], seen: set) -> None:
    has_pr_target = False
    pr_target_line = 0
    checkout_ref_line = 0
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _GHA_PR_TARGET_RE.search(line) and not has_pr_target:
            has_pr_target = True
            pr_target_line = lineno
        if _GHA_CHECKOUT_REF_RE.search(line) and checkout_ref_line == 0:
            checkout_ref_line = lineno
        if _GHA_UNTRUSTED_EXPR_RE.search(line):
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


def _scan_terraform(rel_posix: str, lines: list[str], out: list[dict[str, Any]], seen: set) -> None:
    in_ingress = False
    brace_depth = 0
    ingress_ports: list[int] = []
    ingress_open_line: tuple[int, str] | None = None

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
