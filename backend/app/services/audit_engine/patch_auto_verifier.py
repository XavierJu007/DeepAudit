"""Automated patch verification for top live-confirmed findings.

Reuses the hardened patch validation, workspace permissioning, log redaction,
and isolated Docker execution primitives from ``app.services.patch_verification_service``
(``cap_drop=["ALL"]``, ``no-new-privileges:true``, ``network_mode="none"``,
``read_only=True``, bounded tmpfs, non-root uid 65534, strict path confinement,
and bounded timeouts).
"""

from __future__ import annotations

import inspect
import os
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.patch_verification_service import (
    BUILTIN_TEST_PRESETS,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    _chmod_workspace_copy,
    _parse_unified_diff,
    _run_isolated_container,
    _safe_resolve_under_root,
    _truncate_and_redact_log,
    validate_command_argv,
)
from app.utils.redaction import redact_secrets

PATCH_VERIFIED = "patch_verified"
PATCH_FAILED = "patch_failed"
PATCH_APPLY_ERROR = "patch_apply_error"
PATCH_TESTS_FAILED = "tests_failed"
PATCH_STILL_VULNERABLE = "still_vulnerable"
PATCH_SKIPPED = "skipped"

_LIVE_CONFIRMED_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc"})
_TARGET_SEVERITIES = frozenset({"critical", "high"})
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_TIER_RANK = {"tier_a_live_verified": 2, "tier_a_poc": 1}

_COPY_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)
_DEFAULT_MAX_COPY_FILES = 10_000
_DEFAULT_MAX_COPY_BYTES = 256 * 1024 * 1024  # 256 MiB


@dataclass
class PatchVerificationOutcome:
    """Structured result for automated single-finding patch verification."""

    finding_id: str
    patch_status: str
    before_exploit_succeeded: bool | None = None
    after_exploit_blocked: bool | None = None
    tests_passed: bool | None = None
    duration_ms: int = 0
    summary_excerpt: str = ""
    language: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "patch_status": self.patch_status,
            "before_exploit_succeeded": self.before_exploit_succeeded,
            "after_exploit_blocked": self.after_exploit_blocked,
            "tests_passed": self.tests_passed,
            "duration_ms": self.duration_ms,
            "summary_excerpt": self.summary_excerpt,
            "language": self.language,
        }


def _copy_repo_bounded(
    source_root: Path,
    dest_dir: Path,
    *,
    max_files: int = _DEFAULT_MAX_COPY_FILES,
    max_bytes: int = _DEFAULT_MAX_COPY_BYTES,
) -> None:
    """Copy regular files only, excluding .git/node_modules/__pycache__ and symlinks."""
    root = Path(source_root).resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied_files = 0
    copied_bytes = 0

    for folder, dirs, files, dir_fd in os.fwalk(root, follow_symlinks=False):
        rel = Path(folder).relative_to(root)
        target_dir = dest_dir if rel == Path(".") else dest_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        kept_dirs: list[str] = []
        for dirname in dirs:
            if dirname in _COPY_EXCLUDED_DIRS:
                continue
            try:
                dmeta = os.stat(dirname, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(dmeta.st_mode):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for filename in files:
            if filename == ".git":
                continue
            try:
                meta = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(meta.st_mode):
                continue
            copied_files += 1
            if copied_files > max_files:
                raise ValueError(f"Repository exceeds bounded copy limit ({max_files} files)")
            copied_bytes += meta.st_size
            if copied_bytes > max_bytes:
                raise ValueError(f"Repository exceeds bounded copy limit ({max_bytes} bytes)")
            try:
                fd = os.open(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=dir_fd,
                )
            except OSError:
                continue
            with os.fdopen(fd, "rb") as src:
                fmeta = os.fstat(fd)
                if not stat.S_ISREG(fmeta.st_mode):
                    continue
                dst_path = target_dir / filename
                with dst_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                mode = stat.S_IMODE(fmeta.st_mode)
                exec_bits = 0o111 if (mode & 0o100) else 0
                os.chmod(dst_path, 0o644 | exec_bits)


def _validate_and_apply_git_patch(
    workspace_copy: Path,
    patch_file: Path,
    fix_diff: str,
    *,
    timeout_seconds: int,
    tmp_home: Path,
) -> tuple[bool, str]:
    """Validate unified diff strictly against traversal/symlinks, then git apply --check + apply."""
    copy_root = workspace_copy.resolve(strict=True)
    try:
        file_patches = _parse_unified_diff(fix_diff)
        for fpatch in file_patches:
            if fpatch.old_path is not None:
                _safe_resolve_under_root(copy_root, fpatch.old_path)
            if fpatch.new_path is not None:
                _safe_resolve_under_root(copy_root, fpatch.new_path)
    except ValueError as exc:
        return False, redact_secrets(str(exc))[:240]

    normalized = fix_diff.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    patch_file.write_text(normalized, encoding="utf-8")

    git_env = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "HOME": str(tmp_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    git_timeout = max(5, min(30, timeout_seconds))

    for flags, phase_label in (
        (["--check", "--whitespace=nowarn"], "git apply --check"),
        (["--whitespace=nowarn"], "git apply"),
    ):
        try:
            proc = subprocess.run(
                ["git", "apply", *flags, str(patch_file)],
                cwd=str(copy_root),
                env=git_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=git_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, f"{phase_label} timed out after {git_timeout}s"
        except OSError as exc:
            return False, f"{phase_label} unavailable: {redact_secrets(str(exc))[:200]}"
        if proc.returncode != 0:
            err_detail = _truncate_and_redact_log(proc.stderr or proc.stdout).strip()[:240]
            return False, f"{phase_label} failed: {err_detail or f'exit {proc.returncode}'}"

    return True, f"Patch applied cleanly to {len(file_patches)} file(s)"


def _has_matching_files(
    workspace_dir: Path,
    predicate: Callable[[Path, str], bool],
) -> bool:
    for folder, dirs, files in os.walk(workspace_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _COPY_EXCLUDED_DIRS]
        folder_path = Path(folder)
        for fname in files:
            if predicate(folder_path, fname):
                return True
    return False


def _detect_language_and_test_spec(
    workspace_dir: Path,
    finding: Mapping[str, Any],
    test_command: list[str] | None,
) -> tuple[str | None, str | None, list[str] | None, bool]:
    """Detect language, hardened Docker image, default test argv, and whether tests exist."""
    file_hint = str(finding.get("file_path") or "").strip().lower()

    has_pom = (workspace_dir / "pom.xml").is_file()
    has_gomod = (workspace_dir / "go.mod").is_file()
    has_pkg_json = (workspace_dir / "package.json").is_file()
    has_py_config = any(
        (workspace_dir / marker).is_file()
        for marker in ("pyproject.toml", "pytest.ini", "setup.py", "setup.cfg", "requirements.txt")
    )
    has_any_py = has_py_config or _has_matching_files(
        workspace_dir, lambda _d, f: f.endswith(".py")
    )

    candidates: list[str] = []
    if file_hint.endswith(".java") and has_pom:
        candidates.append("java")
    elif file_hint.endswith(".go") and has_gomod:
        candidates.append("go")
    elif file_hint.endswith(".py") and has_any_py:
        candidates.append("python")
    elif file_hint.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue")) and has_pkg_json:
        candidates.append("node")

    for lang, present in (
        ("java", has_pom),
        ("go", has_gomod),
        ("python", has_py_config),
        ("node", has_pkg_json),
        ("python", has_any_py),
    ):
        if present and lang not in candidates:
            candidates.append(lang)

    language = candidates[0] if candidates else None
    image_by_lang = {
        "python": BUILTIN_TEST_PRESETS["python-pytest"]["docker_image"],
        "go": BUILTIN_TEST_PRESETS["go-test"]["docker_image"],
        "node": BUILTIN_TEST_PRESETS["node-vitest"]["docker_image"],
        "java": BUILTIN_TEST_PRESETS["java-maven"]["docker_image"],
    }
    cmd_by_lang = {
        "python": ["pytest", "-q"],
        "go": ["go", "test", "./..."],
        "node": ["npm", "test"],
        "java": ["mvn", "test", "-o"],
    }

    if test_command is not None:
        validated_cmd = validate_command_argv(list(test_command))
        image = image_by_lang.get(language or "", "python:3.12-slim-bookworm")
        return language, image, validated_cmd, True

    if language is None:
        return None, None, None, False

    if language == "python":
        has_tests = _has_matching_files(
            workspace_dir,
            lambda d, f: (
                f.endswith(".py")
                and (f.startswith("test_") or f.endswith("_test.py") or "tests" in d.parts)
            ),
        )
    elif language == "go":
        has_tests = _has_matching_files(workspace_dir, lambda _d, f: f.endswith("_test.go"))
    elif language == "java":
        test_root = workspace_dir / "src" / "test"
        has_tests = test_root.is_dir() and _has_matching_files(
            test_root, lambda _d, f: f.endswith(".java")
        )
    else:
        has_tests = _has_node_tests(workspace_dir)

    return language, image_by_lang[language], cmd_by_lang[language], has_tests


def _has_node_tests(workspace_dir: Path) -> bool:
    import json

    pkg_path = workspace_dir / "package.json"
    try:
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        test_script = str((pkg.get("scripts") or {}).get("test") or "").strip()
        if test_script and "no test specified" not in test_script.lower():
            return True
    except (OSError, ValueError):
        pass
    return _has_matching_files(
        workspace_dir,
        lambda _d, f: (
            (".test." in f or ".spec." in f) and f.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs"))
        ),
    )


def _invoke_poc_runner(poc_runner: Callable[..., Any], workspace_dir: Path, phase: str) -> bool:
    sig = inspect.signature(poc_runner)
    params = sig.parameters
    if "phase" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return bool(poc_runner(workspace_dir, phase=phase))
    positional = [
        p
        for p in params.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(positional) >= 2:
        return bool(poc_runner(workspace_dir, phase))
    return bool(poc_runner(workspace_dir))


def _run_tests(
    workspace_copy: Path,
    *,
    docker_image: str,
    command_argv: list[str],
    timeout_seconds: int,
    sandbox_runner: Callable[..., Any] | None,
    docker_client_factory: Callable[[], Any] | None,
) -> tuple[str, int | None, str, str, str]:
    """Run validated tests via injected sandbox_runner or hardened Docker container."""
    if sandbox_runner is not None:
        try:
            raw = sandbox_runner(
                workspace_copy,
                command_argv,
                image=docker_image,
                timeout_seconds=timeout_seconds,
            )
        except TimeoutError:
            return "timed_out", None, f"Tests timed out after {timeout_seconds}s", "", ""
        except Exception as exc:
            return "unavailable", None, redact_secrets(str(exc))[:240], "", ""
        if isinstance(raw, Mapping):
            exit_code = int(raw.get("exit_code", -1))
            stdout = _truncate_and_redact_log(raw.get("stdout"))
            stderr = _truncate_and_redact_log(raw.get("stderr"))
        elif isinstance(raw, tuple) and len(raw) == 3:
            exit_code = int(raw[0])
            stdout = _truncate_and_redact_log(raw[1])
            stderr = _truncate_and_redact_log(raw[2])
        else:
            return "unavailable", None, "sandbox_runner returned unsupported result shape", "", ""
        return "ok", exit_code, "", stdout, stderr

    _chmod_workspace_copy(workspace_copy)
    status, exit_code, _dur_ms, msg, stdout, stderr = _run_isolated_container(
        image=docker_image,
        command_argv=command_argv,
        workspace_copy=workspace_copy,
        working_subdir=".",
        timeout_seconds=timeout_seconds,
        docker_client_factory=docker_client_factory or create_docker_client,
        purpose="v14-auto-patch-verify",
    )
    return status, exit_code, msg, stdout, stderr


def verify_single_finding_patch(
    finding: Mapping[str, Any],
    repo_root: Path,
    *,
    poc_runner: Callable[..., Any] | None = None,
    test_command: list[str] | None = None,
    timeout_seconds: int = 120,
    sandbox_runner: Callable[..., Any] | None = None,
    docker_client_factory: Callable[[], Any] | None = None,
) -> PatchVerificationOutcome:
    """Validate and apply ``finding['fix_diff']`` in an isolated copy, run tests, and re-run PoC."""
    started = time.monotonic()
    finding_id = str(finding.get("finding_id") or finding.get("id") or "unknown")
    fix_diff = finding.get("fix_diff")
    if not isinstance(fix_diff, str) or not fix_diff.strip():
        return PatchVerificationOutcome(
            finding_id=finding_id,
            patch_status=PATCH_SKIPPED,
            duration_ms=int((time.monotonic() - started) * 1000),
            summary_excerpt="No fix_diff available for automated patch verification",
        )

    clamped_timeout = max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, int(timeout_seconds)))
    known_live_confirmed = (
        str(finding.get("verification_tier") or "").strip().lower() in _LIVE_CONFIRMED_TIERS
    )
    source_root = Path(repo_root)
    if not source_root.is_dir():
        return PatchVerificationOutcome(
            finding_id=finding_id,
            patch_status=PATCH_SKIPPED,
            duration_ms=int((time.monotonic() - started) * 1000),
            summary_excerpt="Repository root directory does not exist",
        )

    with tempfile.TemporaryDirectory(prefix="shadowlens-v14-pv-") as tmp_root:
        tmp_path = Path(tmp_root)
        patched_copy = tmp_path / "workspace"
        try:
            _copy_repo_bounded(source_root, patched_copy)
        except (OSError, ValueError) as exc:
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_SKIPPED,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=f"Workspace copy skipped: {redact_secrets(str(exc))[:240]}",
            )

        # Optional baseline before-check if not already live-confirmed.
        before_exploit_succeeded: bool | None = True if known_live_confirmed else None
        if poc_runner is not None and not known_live_confirmed:
            before_copy = tmp_path / "before"
            _copy_repo_bounded(source_root, before_copy)
            try:
                before_exploit_succeeded = _invoke_poc_runner(poc_runner, before_copy, "before")
            except Exception as exc:
                return PatchVerificationOutcome(
                    finding_id=finding_id,
                    patch_status=PATCH_FAILED,
                    before_exploit_succeeded=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary_excerpt=f"Baseline PoC execution failed: {redact_secrets(str(exc))[:240]}",
                )
            if not before_exploit_succeeded:
                return PatchVerificationOutcome(
                    finding_id=finding_id,
                    patch_status=PATCH_FAILED,
                    before_exploit_succeeded=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary_excerpt="PoC did not reproduce vulnerability on unpatched source",
                )

        # 1. Validate unified diff strictly and run git apply --check + git apply.
        patch_file = tmp_path / "fix.patch"
        applied, apply_msg = _validate_and_apply_git_patch(
            patched_copy,
            patch_file,
            fix_diff,
            timeout_seconds=clamped_timeout,
            tmp_home=tmp_path,
        )
        if not applied:
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_APPLY_ERROR,
                before_exploit_succeeded=before_exploit_succeeded,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=apply_msg,
            )

        # 2. Detect language and execute tests inside hardened sandbox.
        try:
            language, docker_image, command_argv, has_tests = _detect_language_and_test_spec(
                patched_copy, finding, test_command
            )
        except ValueError as exc:
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_FAILED,
                before_exploit_succeeded=before_exploit_succeeded,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=f"Invalid test command: {redact_secrets(str(exc))[:240]}",
            )

        summary_notes = [apply_msg]
        tests_passed: bool | None = None
        if command_argv and docker_image and has_tests:
            t_status, t_exit, t_msg, t_stdout, t_stderr = _run_tests(
                patched_copy,
                docker_image=docker_image,
                command_argv=command_argv,
                timeout_seconds=clamped_timeout,
                sandbox_runner=sandbox_runner,
                docker_client_factory=docker_client_factory,
            )
            if t_status != "ok":
                return PatchVerificationOutcome(
                    finding_id=finding_id,
                    patch_status=PATCH_FAILED,
                    before_exploit_succeeded=before_exploit_succeeded,
                    tests_passed=None,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary_excerpt=redact_secrets(t_msg or "Test sandbox unavailable")[:300],
                    language=language,
                )
            if language == "python" and command_argv[0] == "pytest" and t_exit == 5:
                tests_passed = None
                summary_notes.append("pytest collected 0 tests (skipped)")
            elif t_exit == 0:
                tests_passed = True
                summary_notes.append(f"Tests passed ({' '.join(command_argv)})")
            else:
                excerpt = _truncate_and_redact_log(t_stderr or t_stdout).strip()[:220]
                detail = f"Tests failed with exit {t_exit}"
                if excerpt:
                    detail = f"{detail}: {excerpt}"
                return PatchVerificationOutcome(
                    finding_id=finding_id,
                    patch_status=PATCH_TESTS_FAILED,
                    before_exploit_succeeded=before_exploit_succeeded,
                    tests_passed=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary_excerpt=redact_secrets(detail)[:320],
                    language=language,
                )
        else:
            summary_notes.append("No tests detected in repository (test run skipped)")

        # 3. Re-run verified PoC / poc_runner against patched build.
        if poc_runner is None:
            summary_notes.append("No poc_runner provided; exploit re-check skipped")
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_SKIPPED,
                before_exploit_succeeded=before_exploit_succeeded,
                after_exploit_blocked=None,
                tests_passed=tests_passed,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=redact_secrets("; ".join(summary_notes))[:320],
                language=language,
            )

        try:
            after_exploit_succeeded = _invoke_poc_runner(poc_runner, patched_copy, "after")
        except Exception as exc:
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_FAILED,
                before_exploit_succeeded=before_exploit_succeeded,
                after_exploit_blocked=None,
                tests_passed=tests_passed,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=f"Patched PoC execution failed: {redact_secrets(str(exc))[:240]}",
                language=language,
            )

        after_exploit_blocked = not after_exploit_succeeded
        if not after_exploit_blocked:
            summary_notes.append("PoC still succeeded after patch")
            return PatchVerificationOutcome(
                finding_id=finding_id,
                patch_status=PATCH_STILL_VULNERABLE,
                before_exploit_succeeded=before_exploit_succeeded,
                after_exploit_blocked=False,
                tests_passed=tests_passed,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary_excerpt=redact_secrets("; ".join(summary_notes))[:320],
                language=language,
            )

        final_status = (
            PATCH_VERIFIED
            if (
                before_exploit_succeeded is True
                and after_exploit_blocked is True
                and tests_passed is not False
            )
            else PATCH_FAILED
        )
        summary_notes.append("PoC blocked after patch")
        return PatchVerificationOutcome(
            finding_id=finding_id,
            patch_status=final_status,
            before_exploit_succeeded=before_exploit_succeeded,
            after_exploit_blocked=after_exploit_blocked,
            tests_passed=tests_passed,
            duration_ms=int((time.monotonic() - started) * 1000),
            summary_excerpt=redact_secrets("; ".join(summary_notes))[:320],
            language=language,
        )


def auto_verify_top_patches(
    findings: Sequence[Mapping[str, Any]],
    repo_root: Path,
    *,
    max_auto: int = 5,
    **kwargs: Any,
) -> dict[str, PatchVerificationOutcome]:
    """Verify patches for the top ``max_auto`` live-confirmed High/Critical findings with fix_diff."""
    if max_auto <= 0:
        return {}

    eligible: list[Mapping[str, Any]] = []
    for finding in findings:
        tier = str(finding.get("verification_tier") or "").strip().lower()
        sev = str(finding.get("severity") or "").strip().lower()
        critic_verdict = str(finding.get("critic_verdict") or "").strip().lower()
        fix_diff = finding.get("fix_diff")
        if (
            tier in _LIVE_CONFIRMED_TIERS
            and sev in _TARGET_SEVERITIES
            and critic_verdict != "rejected_fp"
            and isinstance(fix_diff, str)
            and fix_diff.strip()
        ):
            eligible.append(finding)

    eligible.sort(
        key=lambda f: (
            -_SEVERITY_RANK.get(str(f.get("severity") or "").strip().lower(), 0),
            -_TIER_RANK.get(str(f.get("verification_tier") or "").strip().lower(), 0),
            str(f.get("finding_id") or f.get("id") or ""),
        )
    )

    outcomes: dict[str, PatchVerificationOutcome] = {}
    for finding in eligible:
        if len(outcomes) >= max_auto:
            break
        fid = str(finding.get("finding_id") or finding.get("id") or "unknown")
        if fid in outcomes:
            continue
        outcomes[fid] = verify_single_finding_patch(finding, repo_root, **kwargs)
    return outcomes


__all__ = [
    "PATCH_APPLY_ERROR",
    "PATCH_FAILED",
    "PATCH_SKIPPED",
    "PATCH_STILL_VULNERABLE",
    "PATCH_TESTS_FAILED",
    "PATCH_VERIFIED",
    "PatchVerificationOutcome",
    "auto_verify_top_patches",
    "verify_single_finding_patch",
]
