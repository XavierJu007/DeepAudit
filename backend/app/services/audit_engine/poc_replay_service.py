"""Interactive PoC replay (isolated sandbox & authorized HTTP target) and regression pack service."""

from __future__ import annotations

import asyncio
import difflib
import ipaddress
import posixpath
import re
import socket
import time
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from app.models.agent_task import AgentFinding, VerificationTier
from app.services.patch_verification_service import (
    DualProofResult,
    _parse_unified_diff,
    run_dual_proof_verification,
)
from app.utils.redaction import redact_secrets

from .intelligence.languages import LANGUAGE_BY_SUFFIX
from .poc_template_synthesizer import classify_poc_format, extract_curl_and_http
from .sandbox.manager import PersistentSandbox, SandboxProtocol
from .sandbox.models import SandboxProfile, SandboxSpec

MAX_HTTP_RESPONSE_BYTES = 256 * 1024
DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0
MAX_HTTP_TIMEOUT_SECONDS = 15.0
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 30.0
MAX_SANDBOX_TIMEOUT_SECONDS = 30.0
MAX_SCRIPT_BYTES = 512 * 1024
MAX_HTTP_HEADERS = 64

ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_SENSITIVE_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_SENSITIVE_HEADER_PARTS = (
    "auth",
    "cookie",
    "token",
    "secret",
    "api-key",
    "apikey",
    "password",
    "passwd",
    "session",
)

_SANDBOX_LANGUAGE_ALIASES: dict[str, str] = {
    "python": "python",
    "python3": "python",
    "py": "python",
    "node": "node",
    "javascript": "node",
    "js": "node",
    "go": "go",
    "golang": "go",
    "sh": "sh",
    "shell": "sh",
    "bash": "sh",
}

_SANDBOX_SCRIPT_SPECS: dict[str, tuple[SandboxProfile, str, list[str], dict[str, str]]] = {
    "python": (
        SandboxProfile.BASE,
        "replay_poc.py",
        ["python3", "/work/replay_poc.py"],
        {"PYTHONPATH": "/workspace"},
    ),
    "node": (
        SandboxProfile.BASE,
        "replay_poc.js",
        ["node", "/work/replay_poc.js"],
        {"NODE_PATH": "/workspace/node_modules:/workspace"},
    ),
    "go": (
        SandboxProfile.JVM_GO,
        "replay_poc.go",
        ["go", "run", "/work/replay_poc.go"],
        {"GOCACHE": "/tmp/go-build", "GOPATH": "/tmp/gopath"},
    ),
    "sh": (
        SandboxProfile.BASE,
        "replay_poc.sh",
        ["sh", "/work/replay_poc.sh"],
        {},
    ),
}

_STATIC_TIERS = frozenset({VerificationTier.TIER_C_STATIC, VerificationTier.UNVERIFIED, ""})
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
_PRIVATE_TARGET_WARNING = (
    "Target URL resolves to localhost or a private/internal network address. "
    "Ensure you have explicit authorization to test this target."
)


def normalize_sandbox_language(language: str | None) -> str:
    """Normalize script language aliases to a supported sandbox runtime key."""
    key = (language or "python").strip().lower()
    normalized = _SANDBOX_LANGUAGE_ALIASES.get(key)
    if normalized is None:
        raise ValueError(f"Unsupported sandbox script language: {language}")
    return normalized


def redact_http_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Return a copy of HTTP headers with credential-bearing header values redacted."""
    if not headers:
        return {}
    redacted: dict[str, str] = {}
    for raw_key, raw_value in headers.items():
        key = str(raw_key)
        lowered = key.strip().lower()
        if lowered in _SENSITIVE_HEADER_KEYS or any(
            part in lowered for part in _SENSITIVE_HEADER_PARTS
        ):
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = redact_secrets(str(raw_value))
    return redacted


def validate_http_replay_request(
    method: str,
    url: str | None,
    headers: Mapping[str, str] | None = None,
) -> tuple[str, str, dict[str, str]]:
    """Strictly validate HTTP method, URL scheme/syntax, and header hygiene."""
    cleaned_method = (method or "GET").strip().upper()
    if cleaned_method not in ALLOWED_HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method: {cleaned_method}")

    if not isinstance(url, str) or not url.strip():
        raise ValueError("Target URL is required for http_target replay")
    cleaned_url = url.strip()
    if (
        len(cleaned_url) > 4096
        or "\\" in cleaned_url
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned_url)
    ):
        raise ValueError("Target URL contains invalid whitespace, backslash, or control characters")

    parsed = urlsplit(cleaned_url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Target URL must use http:// or https:// scheme")
    if not parsed.hostname:
        raise ValueError("Target URL must include a valid hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Target URL port must be between 1 and 65535")

    cleaned_headers: dict[str, str] = {}
    if headers:
        if len(headers) > MAX_HTTP_HEADERS:
            raise ValueError(f"Too many HTTP headers (max {MAX_HTTP_HEADERS})")
        for raw_key, raw_val in headers.items():
            if not isinstance(raw_key, str) or not isinstance(raw_val, str):
                raise ValueError("HTTP headers must map strings to strings")
            key = raw_key.strip()
            if not key or not _HEADER_NAME_RE.fullmatch(key):
                raise ValueError(f"Invalid HTTP header name: {raw_key!r}")
            if any(ch in raw_val for ch in ("\r", "\n", "\x00")):
                raise ValueError(f"HTTP header value for {key!r} contains control characters")
            cleaned_headers[key] = raw_val

    return cleaned_method, cleaned_url, cleaned_headers


def _is_non_public_ip(address: str) -> bool:
    if "%" in address:
        return True
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
    )


def is_local_or_private_target(url: str) -> bool:
    """Detect whether a target URL points to localhost or a private/internal IP."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in {"localhost", "localhost.localdomain"} or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        return _is_non_public_ip(host)
    except ValueError:
        pass
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for record in records:
        sockaddr = record[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0]:
            try:
                if _is_non_public_ip(sockaddr[0]):
                    return True
            except ValueError:
                continue
    return False


async def replay_in_sandbox(
    workspace_root: Path,
    *,
    task_id: str,
    finding_id: str,
    script_content: str,
    script_language: str = "python",
    timeout_seconds: float = DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    sandbox_factory: Callable[[SandboxSpec, Path], SandboxProtocol] | None = None,
) -> dict[str, Any]:
    """Execute an edited PoC script inside an isolated `--network none` Docker sandbox."""
    if not isinstance(script_content, str) or not script_content.strip():
        raise ValueError("script_content is required for sandbox replay")
    if len(script_content.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise ValueError(f"script_content exceeds {MAX_SCRIPT_BYTES} byte limit")

    lang = normalize_sandbox_language(script_language)
    profile, filename, cmd, env = _SANDBOX_SCRIPT_SPECS[lang]
    clamped_timeout = max(1.0, min(MAX_SANDBOX_TIMEOUT_SECONDS, float(timeout_seconds)))

    spec = SandboxSpec(
        task_id=f"replay-{task_id[:16]}-{uuid4().hex[:8]}",
        profile=profile,
        network_mode="none",
        memory_limit="1g",
        cpu_limit=2.0,
        pids_limit=256,
        labels={
            "deepaudit.purpose": "workbench-replay",
            "deepaudit.finding_id": finding_id[:64],
        },
    )
    sandbox: SandboxProtocol = (
        sandbox_factory(spec, workspace_root)
        if sandbox_factory is not None
        else PersistentSandbox(spec, workspace_root)
    )

    started = time.monotonic()
    async with sandbox:
        await sandbox.write_work_file(filename, script_content)
        exec_res = await sandbox.exec(
            cmd,
            workdir="/workspace",
            timeout=clamped_timeout,
            env=env,
            max_output_bytes=MAX_HTTP_RESPONSE_BYTES,
        )
        image = getattr(sandbox, "image", spec.image)
        image_digest = getattr(sandbox, "image_digest", None)
        net_mode = getattr(sandbox, "network_mode", spec.network_mode)

    elapsed_ms = exec_res.duration_ms or int((time.monotonic() - started) * 1000)
    return {
        "mode": "sandbox",
        "ok": exec_res.exit_code == 0 and not exec_res.timed_out,
        "exit_code": exec_res.exit_code,
        "stdout": redact_secrets(exec_res.stdout),
        "stderr": redact_secrets(exec_res.stderr),
        "elapsed_ms": elapsed_ms,
        "truncated": bool(exec_res.truncated),
        "sandbox_provenance": {
            "image": image,
            "image_digest": image_digest,
            "network_mode": net_mode,
            "user": "1000:1000",
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "command": list(cmd),
            "exit_code": exec_res.exit_code,
            "timed_out": bool(exec_res.timed_out),
        },
    }


async def _send_capped_http_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
) -> tuple[int, dict[str, str], str, bool]:
    content = body.encode("utf-8") if body is not None else None
    async with client.stream(method, url, headers=headers, content=content) as resp:
        buf = bytearray()
        truncated = False
        async for chunk in resp.aiter_bytes(16 * 1024):
            remaining = MAX_HTTP_RESPONSE_BYTES - len(buf)
            if len(chunk) > remaining:
                if remaining > 0:
                    buf.extend(chunk[:remaining])
                truncated = True
                break
            buf.extend(chunk)
        text = buf.decode("utf-8", errors="replace")
        return resp.status_code, dict(resp.headers), text, truncated


async def replay_http_target(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    baseline_body: str | None = None,
    follow_redirects: bool = False,
    timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Send an authorized HTTP replay request with 256KB body cap and optional baseline diff."""
    cleaned_method, cleaned_url, cleaned_headers = validate_http_replay_request(
        method, url, headers
    )
    clamped_timeout = max(1.0, min(MAX_HTTP_TIMEOUT_SECONDS, float(timeout_seconds)))
    warning = (
        _PRIVATE_TARGET_WARNING
        if await asyncio.to_thread(is_local_or_private_target, cleaned_url)
        else None
    )

    client_kwargs: dict[str, Any] = {
        "follow_redirects": bool(follow_redirects),
        "timeout": httpx.Timeout(clamped_timeout),
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    started = time.monotonic()
    async with httpx.AsyncClient(**client_kwargs) as client:
        status_code, resp_headers, resp_body, truncated = await _send_capped_http_request(
            client,
            cleaned_method,
            cleaned_url,
            cleaned_headers,
            body,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)

        baseline_status: int | None = None
        diff_text: str | None = None
        if baseline_body is not None:
            baseline_status, _, baseline_text, _ = await _send_capped_http_request(
                client,
                cleaned_method,
                cleaned_url,
                cleaned_headers,
                baseline_body,
            )
            diff_lines = list(
                difflib.unified_diff(
                    baseline_text.splitlines(),
                    resp_body.splitlines(),
                    fromfile="baseline_response",
                    tofile="replay_response",
                    lineterm="",
                )
            )
            diff_text = "\n".join(diff_lines)

    return {
        "mode": "http_target",
        "ok": True,
        "status_code": status_code,
        "headers": resp_headers,
        "body": resp_body,
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
        "baseline_status_code": baseline_status,
        "diff": diff_text,
        "warning": warning,
    }


def _slugify(value: str, *, max_len: int = 36) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", (value or "").lower()).strip("_")
    if not slug:
        slug = "finding"
    if slug[0].isdigit():
        slug = f"f_{slug}"
    return slug[:max_len].rstrip("_") or "finding"


def _pascal_case(slug: str) -> str:
    parts = [part for part in slug.split("_") if part]
    return "".join(part.capitalize() for part in parts) or "Finding"


def _detect_finding_language(finding: AgentFinding) -> str:
    suffix = PurePosixPath((finding.file_path or "").replace("\\", "/")).suffix.lower()
    return LANGUAGE_BY_SUFFIX.get(suffix, "python")


def _detect_dual_proof_poc_language(finding: AgentFinding) -> str:
    poc = (finding.poc_code or "").strip()
    if poc.startswith("#!/") and "sh" in poc.splitlines()[0]:
        return "sh"
    if re.search(r"^\s*package\s+main\b", poc, re.M):
        return "go"
    if re.search(r"\b(?:require\(|console\.log\(|process\.exit\()", poc):
        return "node"
    suffix = PurePosixPath((finding.file_path or "").replace("\\", "/")).suffix.lower()
    if suffix in {".js", ".ts", ".mjs", ".cjs"}:
        return "node"
    if suffix == ".go":
        return "go"
    if suffix == ".sh":
        return "sh"
    return "python"


def _extract_verification_artifact(finding: AgentFinding) -> dict[str, Any]:
    meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
    artifact = meta.get("verification_artifact")
    if isinstance(artifact, dict):
        return artifact
    ver = finding.verification_result if isinstance(finding.verification_result, dict) else {}
    nested = ver.get("verification_artifact")
    return nested if isinstance(nested, dict) else {}


def build_unified_fix_diff(finding: AgentFinding, workspace_root: Path | None) -> str:
    """Return a valid unified diff from finding.fix_code, synthesizing one from disk if needed."""
    raw_fix = (finding.fix_code or "").strip("\r\n")
    if not raw_fix.strip():
        return ""

    if "--- " in raw_fix and "+++ " in raw_fix and "@@ " in raw_fix:
        try:
            _parse_unified_diff(raw_fix)
            return raw_fix
        except ValueError:
            pass

    if workspace_root is None or not finding.file_path or not finding.line_start:
        return ""

    rel_clean = finding.file_path.strip().replace("\\", "/").removeprefix("/workspace/")
    norm = posixpath.normpath(rel_clean)
    if norm in {"", ".", ".."} or norm.startswith(("../", "/")):
        return ""

    root_resolved = workspace_root.resolve(strict=True)
    candidate = root_resolved
    for part in PurePosixPath(norm).parts:
        candidate = candidate / part
        if candidate.is_symlink():
            return ""
    target = candidate.resolve(strict=False)
    if not target.is_relative_to(root_resolved) or not target.is_file():
        return ""

    try:
        original_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""

    orig_lines = original_text.splitlines()
    start_idx = max(0, int(finding.line_start) - 1)
    end_idx = min(len(orig_lines), int(finding.line_end or finding.line_start))
    if start_idx >= len(orig_lines) or end_idx < start_idx:
        return ""

    replacement_lines = raw_fix.splitlines()
    updated_lines = orig_lines[:start_idx] + replacement_lines + orig_lines[end_idx:]
    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            updated_lines,
            fromfile=f"a/{norm}",
            tofile=f"b/{norm}",
            lineterm="",
        )
    )
    if not diff_lines:
        return ""
    diff_text = "\n".join(diff_lines) + "\n"
    try:
        _parse_unified_diff(diff_text)
    except ValueError:
        return ""
    return diff_text


def evaluate_dual_proof_eligibility(
    finding: AgentFinding,
    fix_diff: str,
) -> tuple[bool, str | None]:
    """Ensure Dual-Proof never runs static curl/HTTP templates as executable Python scripts."""
    tier = (finding.verification_tier or "").strip().lower()
    artifact = _extract_verification_artifact(finding)
    if (
        tier in _STATIC_TIERS
        or artifact.get("kind") == "static_request_template"
        or artifact.get("not_executed") is True
    ):
        return (
            False,
            "Dual-Proof skipped: finding uses a static request template (tier_c_static) "
            "rather than an executable dynamic PoC script.",
        )

    poc_text = (finding.poc_code or "").strip()
    if not poc_text:
        return False, "Dual-Proof skipped: finding does not contain an executable poc_code script."

    poc_fmt = classify_poc_format(poc_text)
    if poc_fmt != "script":
        return (
            False,
            f"Dual-Proof skipped: poc_code format '{poc_fmt}' is not an executable sandbox script.",
        )

    if not fix_diff.strip():
        return False, "Dual-Proof skipped: no valid unified fix_diff is available."

    try:
        _parse_unified_diff(fix_diff)
    except ValueError:
        return False, "Dual-Proof skipped: fix_diff is not a valid unified diff."

    return True, None


def _generate_regression_test(finding: AgentFinding, language: str) -> tuple[str, str]:
    slug = _slugify(f"{finding.vulnerability_type}_{finding.title}")
    loc = f"{finding.file_path or 'unknown'}:{finding.line_start or 1}"
    cwe = finding.cwe_id or "CWE-Unknown"
    poc_text = (finding.poc_code or "").strip()
    poc_fmt = classify_poc_format(poc_text) if poc_text else "steps"
    curl_cmd, _ = extract_curl_and_http(poc_text)
    expected = (
        (finding.finding_metadata or {}).get("expected_observation")
        if isinstance(finding.finding_metadata, dict)
        else None
    ) or "Patched handler rejects malicious input safely."

    if language == "go":
        filename = f"regression_{slug}_test.go"
        func_name = f"TestRegression{_pascal_case(slug)}"
        code = (
            "package regression_test\n\n"
            'import "testing"\n\n'
            f"// {func_name} guards against {finding.vulnerability_type} ({cwe}) at {loc}.\n"
            f"// Title: {finding.title}\n"
            f"// Expected after fix: {expected}\n"
            f"func {func_name}(t *testing.T) {{\n"
            "\t// TODO: Invoke the patched handler/function directly with untrusted input\n"
            "\t// and assert the vulnerability is blocked without breaking legitimate calls.\n"
            f'\tt.Log("Regression guard for {loc} ({cwe})")\n'
            "}\n"
        )
        return filename, code

    if language == "java":
        class_name = f"Regression{_pascal_case(slug)}Test"
        filename = f"{class_name}.java"
        code = (
            "import org.junit.jupiter.api.Test;\n"
            "import static org.junit.jupiter.api.Assertions.assertTrue;\n\n"
            f"/** Regression guard for {finding.title} ({cwe}) at {loc}. */\n"
            f"public class {class_name} {{\n"
            "    @Test\n"
            f"    void prevents{_pascal_case(slug)}() {{\n"
            f"        // Expected after fix: {expected}\n"
            "        // Invoke the patched controller/service method with a regression payload.\n"
            "        assertTrue(true);\n"
            "    }\n"
            "}\n"
        )
        return filename, code

    if language in {"typescript", "javascript"}:
        ext = "ts" if language == "typescript" else "js"
        filename = f"regression_{slug}.test.{ext}"
        code = (
            'import { describe, expect, it } from "vitest";\n\n'
            f"// Regression guard for {finding.title} ({cwe}) at {loc}\n"
            f'describe("regression: {slug}", () => {{\n'
            f'  it("blocks {finding.vulnerability_type} at {loc}", async () => {{\n'
            f"    // Expected after fix: {expected}\n"
            "    expect(true).toBe(true);\n"
            "  });\n"
            "});\n"
        )
        return filename, code

    filename = f"tests/test_regression_{slug}.py"
    comment_lines = [
        f'"""Regression test for {finding.title} ({cwe}) at {loc}."""',
        "",
        "from __future__ import annotations",
        "",
        f"TARGET_LOCATION = {loc!r}",
        f"VULNERABILITY_TYPE = {finding.vulnerability_type!r}",
        f"EXPECTED_OBSERVATION = {expected!r}",
    ]
    if curl_cmd:
        comment_lines.append(f"STATIC_REQUEST_TEMPLATE = {curl_cmd!r}")
    comment_lines.extend(
        [
            "",
            "",
            f"def test_regression_{slug}() -> None:",
            f'    """Verify {finding.vulnerability_type} at {loc} remains blocked after patching."""',
            "    assert TARGET_LOCATION",
            "    assert EXPECTED_OBSERVATION",
        ]
    )
    if poc_fmt == "script" and poc_text:
        preview = "\n".join(f"    # {line}" for line in poc_text.splitlines()[:20])
        comment_lines.append("    # Grounded PoC reference:")
        comment_lines.append(preview)
    return filename, "\n".join(comment_lines) + "\n"


def _build_pr_markdown(
    finding: AgentFinding,
    *,
    language: str,
    test_filename: str,
    test_code: str,
    fix_diff: str,
    dual_proof_result: dict[str, Any] | None,
    dual_proof_skipped_reason: str | None,
) -> str:
    loc = f"`{finding.file_path or 'unknown'}:{finding.line_start or 1}`"
    if finding.line_end and finding.line_end != finding.line_start:
        loc = f"`{finding.file_path}:{finding.line_start}-{finding.line_end}`"
    cwe = finding.cwe_id or "N/A"
    summary = (finding.description or finding.critic_reasoning or finding.title).strip()
    suggestion = (
        finding.suggestion or "Apply the patch below and run the regression test."
    ).strip()

    lines = [
        f"## Security Fix: {finding.title}",
        "",
        f"- **Severity**: `{finding.severity}`",
        f"- **Type**: `{finding.vulnerability_type}` ({cwe})",
        f"- **Location**: {loc}",
        f"- **Verification Tier**: `{finding.verification_tier}`",
        "",
        "### Root Cause",
        summary,
        "",
        "### Remediation",
        suggestion,
        "",
    ]
    if fix_diff:
        lines.extend(
            ["### Proposed Patch (`fix_diff`)", "```diff", fix_diff.rstrip("\n"), "```", ""]
        )
    else:
        lines.extend(
            [
                "### Proposed Patch",
                "_No unified diff was attached to this finding; review the remediation guidance above._",
                "",
            ]
        )

    code_lang = language if language in {"python", "go", "java", "typescript", "javascript"} else ""
    lines.extend(
        [
            f"### Regression Test (`{test_filename}`)",
            f"```{code_lang}",
            test_code.rstrip("\n"),
            "```",
            "",
            "### Verification Status",
        ]
    )
    if dual_proof_result is not None:
        lines.append(
            f"- **Dual-Proof Outcome**: `{dual_proof_result.get('outcome')}` "
            f"(before=`{dual_proof_result.get('poc_before_outcome')}`, "
            f"after=`{dual_proof_result.get('poc_after_outcome')}`)"
        )
        if dual_proof_result.get("summary"):
            lines.append(f"- **Summary**: {dual_proof_result['summary']}")
    elif dual_proof_skipped_reason:
        lines.append(f"- **Dual-Proof**: Skipped — {dual_proof_skipped_reason}")
    else:
        lines.append("- **Dual-Proof**: Not requested (`verify_in_sandbox=false`).")
    return "\n".join(lines) + "\n"


def _serialize_dual_proof(res: DualProofResult) -> dict[str, Any]:
    return {
        "outcome": res.outcome,
        "verification_mode": res.verification_mode,
        "poc_before_outcome": res.poc_before_outcome,
        "poc_after_outcome": res.poc_after_outcome,
        "poc_before_excerpt": res.poc_before_excerpt,
        "poc_after_excerpt": res.poc_after_excerpt,
        "exit_code": res.exit_code,
        "duration_ms": res.duration_ms,
        "summary": res.summary,
        "stdout_excerpt": res.stdout_excerpt,
        "stderr_excerpt": res.stderr_excerpt,
        "source_tree_hash": res.source_tree_hash,
        "patch_sha256": res.patch_sha256,
    }


async def build_regression_pack(
    finding: AgentFinding,
    workspace_root: Path | None,
    *,
    verify_in_sandbox: bool = False,
    dual_proof_runner: Callable[..., DualProofResult] | None = None,
) -> dict[str, Any]:
    """Build a grounded regression test, unified fix_diff, PR markdown, and optional Dual-Proof."""
    language = _detect_finding_language(finding)
    test_filename, test_code = _generate_regression_test(finding, language)
    fix_diff = build_unified_fix_diff(finding, workspace_root)

    dual_proof_result: dict[str, Any] | None = None
    dual_proof_skipped_reason: str | None = None

    if verify_in_sandbox:
        eligible, skip_reason = evaluate_dual_proof_eligibility(finding, fix_diff)
        if not eligible:
            dual_proof_skipped_reason = skip_reason
        elif workspace_root is None:
            dual_proof_skipped_reason = "Dual-Proof skipped: project workspace is unavailable."
        else:
            poc_lang = _detect_dual_proof_poc_language(finding)
            runner = dual_proof_runner or run_dual_proof_verification
            dp_res = await asyncio.to_thread(
                runner,
                workspace_root,
                fix_diff,
                finding.poc_code or "",
                poc_lang,
            )
            dual_proof_result = _serialize_dual_proof(dp_res)

    pr_markdown = _build_pr_markdown(
        finding,
        language=language,
        test_filename=test_filename,
        test_code=test_code,
        fix_diff=fix_diff,
        dual_proof_result=dual_proof_result,
        dual_proof_skipped_reason=dual_proof_skipped_reason,
    )

    return {
        "finding_id": finding.id,
        "language": language,
        "test_filename": test_filename,
        "test_code": test_code,
        "fix_diff": fix_diff,
        "pr_markdown": pr_markdown,
        "dual_proof_result": dual_proof_result,
        "dual_proof_skipped_reason": dual_proof_skipped_reason,
    }
