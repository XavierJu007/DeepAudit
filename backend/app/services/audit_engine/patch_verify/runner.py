"""Git patch validation, isolated test/PoC execution, red-blue verification, and top-patch runner."""

from __future__ import annotations

import ast
import difflib
import hashlib
import inspect
import os
import py_compile
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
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
    _validate_patch_rel_path,
    canonicalize_unified_diff_hunks,
    validate_command_argv,
)
from app.utils.redaction import redact_secrets

from . import _pv_attr
from .diff_normalization import (
    _COPY_EXCLUDED_DIRS,
    _GO_BASE_MOUNT_PATH,
    _LIVE_CONFIRMED_TIERS,
    _PY_MARKER_RE,
    _SCRIPT_FALLBACK_TIERS,
    _SCRIPT_FENCE_RE,
    _SCRIPT_SYNTAX_ERROR_RE,
    _SEVERITY_RANK,
    _SHELL_START_RE,
    _TARGET_SEVERITIES,
    _TIER_RANK,
    PATCH_APPLY_ERROR,
    PATCH_FAILED,
    PATCH_INCONCLUSIVE,
    PATCH_SKIPPED,
    PATCH_STILL_VULNERABLE,
    PATCH_TESTS_FAILED,
    PATCH_VERIFIED,
    PatchVerificationOutcome,
    _all_removed_lines_match_uniquely,
    _collect_session_secrets,
    _copy_repo_bounded,
    _find_go_prewarm_base_volume,
    _is_go_offline_module_unavailable,
    _normalize_unified_diff_for_workspace,
    _resolve_patch_session_auth,
    _resolve_unified_fix_diff,
    _scrub_text_with_sessions,
)
from .fuzzy_apply import _try_fuzzy_unified_diff_apply
from .llm_repair import repair_failed_patch_with_llm, repair_patch_diff_once


def _is_non_retryable_patch_error(err_msg: str) -> bool:
    low = (err_msg or "").lower()
    return any(
        tok in low
        for tok in (
            "escapes workspace",
            "traversal",
            "non-relative",
            "invalid file path",
            "forbidden",
            "symlink",
            "binary",
            "rename",
            "copy from",
            "copy to",
            "duplicate target",
            "maximum allowed size",
            "ambiguously",
        )
    )


def _validate_and_apply_git_patch(workspace_copy: Path, patch_file: Path, fix_diff: str, *, timeout_seconds: int, tmp_home: Path) -> tuple[bool, str]:
    """Normalize and validate unified diff strictly against traversal/symlinks, then git apply --check + apply."""
    copy_root = workspace_copy.resolve(strict=True)
    needs_space_fallback = False
    normalize_err = ''
    try:
        try:
            normalized = _pv_attr('_normalize_unified_diff_for_workspace', _normalize_unified_diff_for_workspace)(copy_root, fix_diff)
        except ValueError as exc:
            if str(exc) != 'Hunk context does not match target file':
                raise
            normalize_err = _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240]
            normalized = _pv_attr('_normalize_unified_diff_for_workspace', _normalize_unified_diff_for_workspace)(copy_root, fix_diff, ignore_space_change=True)
            needs_space_fallback = True
        file_patches = _pv_attr('_parse_unified_diff', _parse_unified_diff)(normalized)
        for fpatch in file_patches:
            if fpatch.old_path is not None:
                _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, fpatch.old_path)
            if fpatch.new_path is not None:
                _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, fpatch.new_path)
    except (UnicodeDecodeError, ValueError) as exc:
        exc_msg = _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240]
        if _pv_attr('_is_non_retryable_patch_error', _is_non_retryable_patch_error)(str(exc)):
            return (False, exc_msg)
        fuzzy_ok, fuzzy_msg = _pv_attr('_try_fuzzy_unified_diff_apply', _try_fuzzy_unified_diff_apply)(copy_root, fix_diff)
        if fuzzy_ok:
            return (True, fuzzy_msg)
        return (False, normalize_err or exc_msg)
    if not normalized.endswith('\n'):
        normalized += '\n'
    patch_file.write_text(normalized, encoding='utf-8')
    git_env = {'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'HOME': str(tmp_home), 'PATH': _pv_attr('os', os).environ.get('PATH', '/usr/bin:/bin')}
    git_timeout = max(5, min(30, timeout_seconds))

    def _run_git_apply(flags: list[str], phase_label: str) -> tuple[bool, str]:
        try:
            proc = _pv_attr('subprocess', subprocess).run(['git', 'apply', *flags, str(patch_file)], cwd=str(copy_root), env=git_env, shell=False, capture_output=True, text=True, timeout=git_timeout, check=False)
        except subprocess.TimeoutExpired:
            return (False, f'{phase_label} timed out after {git_timeout}s')
        except OSError as exc:
            return (False, f"{phase_label} unavailable: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:200]}")
        if proc.returncode != 0:
            err_detail = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(proc.stderr or proc.stdout).strip()[:240]
            return (False, f"{phase_label} failed: {err_detail or f'exit {proc.returncode}'}")
        return (True, '')
    exact_err = normalize_err
    if not needs_space_fallback:
        ok, exact_err = _run_git_apply(['--check', '--unidiff-zero', '--whitespace=nowarn'], 'git apply --check')
        if ok:
            apply_ok, apply_err = _run_git_apply(['--unidiff-zero', '--whitespace=nowarn'], 'git apply')
            if not apply_ok:
                return (False, apply_err)
            return (True, f'Patch applied cleanly to {len(file_patches)} file(s)')
    if _pv_attr('_all_removed_lines_match_uniquely', _all_removed_lines_match_uniquely)(copy_root, file_patches):
        fb_check_ok, fb_check_err = _run_git_apply(['--check', '--unidiff-zero', '--ignore-space-change', '--whitespace=nowarn'], 'git apply --ignore-space-change --check')
        if fb_check_ok:
            fb_apply_ok, fb_apply_err = _run_git_apply(['--unidiff-zero', '--ignore-space-change', '--whitespace=nowarn'], 'git apply --ignore-space-change')
            if fb_apply_ok:
                return (True, f'Patch applied cleanly (ignore-space-change) to {len(file_patches)} file(s)')
            exact_err = exact_err or fb_apply_err
        else:
            exact_err = exact_err or fb_check_err
    else:
        exact_err = exact_err or 'Whitespace fallback rejected: removed lines do not match uniquely in target file'
    fuzzy_ok, fuzzy_msg = _pv_attr('_try_fuzzy_unified_diff_apply', _try_fuzzy_unified_diff_apply)(copy_root, fix_diff)
    if fuzzy_ok:
        return (True, fuzzy_msg)
    return (False, exact_err or fuzzy_msg)


def _has_matching_files(workspace_dir: Path, predicate: Callable[[Path, str], bool]) -> bool:
    for folder, dirs, files in _pv_attr('os', os).walk(workspace_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _pv_attr('_COPY_EXCLUDED_DIRS', _COPY_EXCLUDED_DIRS)]
        folder_path = Path(folder)
        for fname in files:
            if predicate(folder_path, fname):
                return True
    return False


def _detect_language_and_test_spec(workspace_dir: Path, finding: Mapping[str, Any], test_command: list[str] | None) -> tuple[str | None, str | None, list[str] | None, bool]:
    """Detect language, hardened Docker image, default test argv, and whether tests exist."""
    file_hint = str(finding.get('file_path') or '').strip().lower()
    has_pom = (workspace_dir / 'pom.xml').is_file()
    has_gomod = (workspace_dir / 'go.mod').is_file()
    has_pkg_json = (workspace_dir / 'package.json').is_file()
    has_py_config = any((workspace_dir / marker).is_file() for marker in ('pyproject.toml', 'pytest.ini', 'setup.py', 'setup.cfg', 'requirements.txt'))
    has_any_py = has_py_config or _pv_attr('_has_matching_files', _has_matching_files)(workspace_dir, lambda _d, f: f.endswith('.py'))
    candidates: list[str] = []
    if file_hint.endswith('.java') and has_pom:
        candidates.append('java')
    elif file_hint.endswith('.go') and has_gomod:
        candidates.append('go')
    elif file_hint.endswith('.py') and has_any_py:
        candidates.append('python')
    elif file_hint.endswith(('.js', '.jsx', '.ts', '.tsx', '.mjs', '.vue')) and has_pkg_json:
        candidates.append('node')
    for lang, present in (('java', has_pom), ('go', has_gomod), ('python', has_py_config), ('node', has_pkg_json), ('python', has_any_py)):
        if present and lang not in candidates:
            candidates.append(lang)
    language = candidates[0] if candidates else None
    image_by_lang = {'python': _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['python-pytest']['docker_image'], 'go': _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['go-test']['docker_image'], 'node': _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['node-vitest']['docker_image'], 'java': _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['java-maven']['docker_image']}
    cmd_by_lang = {'python': ['pytest', '-q'], 'go': ['go', 'test', './...'], 'node': ['npm', 'test'], 'java': ['mvn', 'test', '-o']}
    if test_command is not None:
        validated_cmd = _pv_attr('validate_command_argv', validate_command_argv)(list(test_command))
        image = image_by_lang.get(language or '', 'python:3.12-slim-bookworm')
        return (language, image, validated_cmd, True)
    if language is None:
        return (None, None, None, False)
    if language == 'python':
        has_tests = _pv_attr('_has_matching_files', _has_matching_files)(workspace_dir, lambda d, f: f.endswith('.py') and (f.startswith('test_') or f.endswith('_test.py') or 'tests' in d.parts))
    elif language == 'go':
        has_tests = _pv_attr('_has_matching_files', _has_matching_files)(workspace_dir, lambda _d, f: f.endswith('_test.go'))
    elif language == 'java':
        test_root = workspace_dir / 'src' / 'test'
        has_tests = test_root.is_dir() and _pv_attr('_has_matching_files', _has_matching_files)(test_root, lambda _d, f: f.endswith('.java'))
    else:
        has_tests = _pv_attr('_has_node_tests', _has_node_tests)(workspace_dir)
    return (language, image_by_lang[language], cmd_by_lang[language], has_tests)


def _has_node_tests(workspace_dir: Path) -> bool:
    import json
    pkg_path = workspace_dir / 'package.json'
    try:
        pkg = json.loads(pkg_path.read_text(encoding='utf-8'))
        test_script = str((pkg.get('scripts') or {}).get('test') or '').strip()
        if test_script and 'no test specified' not in test_script.lower():
            return True
    except (OSError, ValueError):
        pass
    return _pv_attr('_has_matching_files', _has_matching_files)(workspace_dir, lambda _d, f: ('.test.' in f or '.spec.' in f) and f.endswith(('.js', '.jsx', '.ts', '.tsx', '.mjs')))


def _invoke_poc_runner(poc_runner: Callable[..., Any], workspace_dir: Path, phase: str, *, sessions: Any=None, auth_role: str | None=None, auth_headers: Mapping[str, str] | None=None, auth_cookies: Mapping[str, str] | None=None) -> bool:
    sig = _pv_attr('inspect', inspect).signature(poc_runner)
    params = sig.parameters
    has_var_kw = any(p.kind == _pv_attr('inspect', inspect).Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict[str, Any] = {}
    if sessions is not None:
        if 'sessions' in params:
            kwargs['sessions'] = sessions
        if 'headers' in params:
            kwargs['headers'] = dict(auth_headers or {})
        if 'cookies' in params:
            kwargs['cookies'] = dict(auth_cookies or {})
        if 'role' in params and auth_role is not None:
            kwargs['role'] = auth_role
    if 'phase' in params or has_var_kw:
        return bool(poc_runner(workspace_dir, phase=phase, **kwargs))
    positional = [p for p in params.values() if p.kind in (_pv_attr('inspect', inspect).Parameter.POSITIONAL_ONLY, _pv_attr('inspect', inspect).Parameter.POSITIONAL_OR_KEYWORD)]
    if len(positional) >= 2:
        return bool(poc_runner(workspace_dir, phase, **kwargs))
    return bool(poc_runner(workspace_dir, **kwargs))


def _run_tests(workspace_copy: Path, *, docker_image: str, command_argv: list[str], timeout_seconds: int, sandbox_runner: Callable[..., Any] | None, docker_client_factory: Callable[[], Any] | None, language: str | None=None) -> tuple[str, int | None, str, str, str]:
    """Run validated tests via injected sandbox_runner or hardened Docker container."""
    if sandbox_runner is not None:
        try:
            raw = sandbox_runner(workspace_copy, command_argv, image=docker_image, timeout_seconds=timeout_seconds)
        except TimeoutError:
            return ('timed_out', None, f'Tests timed out after {timeout_seconds}s', '', '')
        except Exception as exc:
            return ('unavailable', None, _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240], '', '')
        if isinstance(raw, Mapping):
            exit_code: int | None = int(raw.get('exit_code', -1))
            stdout = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stdout'))
            stderr = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stderr'))
        elif isinstance(raw, tuple) and len(raw) == 3:
            exit_code = int(raw[0])
            stdout = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw[1])
            stderr = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw[2])
        else:
            return ('unavailable', None, 'sandbox_runner returned unsupported result shape', '', '')
        return ('ok', exit_code, '', stdout, stderr)
    client_factory = docker_client_factory or _pv_attr('create_docker_client', create_docker_client)
    extra_ro_volumes: dict[str, str] | None = None
    extra_env: dict[str, str] | None = None
    if language == 'go':
        go_base_vol = _pv_attr('_find_go_prewarm_base_volume', _find_go_prewarm_base_volume)(client_factory)
        if go_base_vol is not None:
            extra_ro_volumes = {go_base_vol: _pv_attr('_GO_BASE_MOUNT_PATH', _GO_BASE_MOUNT_PATH)}
            extra_env = {'GOPROXY': f"file://{_pv_attr('_GO_BASE_MOUNT_PATH', _GO_BASE_MOUNT_PATH)}/cache/download,off", 'GOSUMDB': 'off'}
        else:
            extra_env = {'GOPROXY': 'off', 'GOSUMDB': 'off'}
    _pv_attr('_chmod_workspace_copy', _chmod_workspace_copy)(workspace_copy)
    status, exit_code, _dur_ms, msg, stdout, stderr = _pv_attr('_run_isolated_container', _run_isolated_container)(image=docker_image, command_argv=command_argv, workspace_copy=workspace_copy, working_subdir='.', timeout_seconds=timeout_seconds, docker_client_factory=client_factory, purpose='v14-auto-patch-verify', extra_ro_volumes=extra_ro_volumes, extra_env=extra_env)
    return (status, exit_code, msg, stdout, stderr)


def verify_single_finding_patch(finding: Mapping[str, Any], repo_root: Path, *, poc_runner: Callable[..., Any] | None=None, test_command: list[str] | None=None, timeout_seconds: int=120, sandbox_runner: Callable[..., Any] | None=None, docker_client_factory: Callable[[], Any] | None=None, sessions: Any=None, role: str | None=None, known_live_confirmed: bool | None=None, llm_service: Any=None) -> PatchVerificationOutcome:
    """Validate and apply ``fix_diff`` (or unified-diff ``fix_code``) in an isolated copy, run tests, and re-run PoC.

    If ``poc_runner`` raises an exception in either the ``before`` or ``after`` phase,
    this function fails closed and returns ``PATCH_FAILED`` (never ``PATCH_VERIFIED``).
    """
    started = _pv_attr('time', time).monotonic()
    finding_id = str(finding.get('finding_id') or finding.get('id') or 'unknown')
    session_secrets = _pv_attr('_collect_session_secrets', _collect_session_secrets)(sessions)
    auth_role, auth_headers, auth_cookies = _pv_attr('_resolve_patch_session_auth', _resolve_patch_session_auth)(finding, sessions, role=role)

    def _safe(text: str, limit: int=320) -> str:
        return _pv_attr('_scrub_text_with_sessions', _scrub_text_with_sessions)(text, session_secrets)[:limit]
    fix_diff = _pv_attr('_resolve_unified_fix_diff', _resolve_unified_fix_diff)(finding)
    if not fix_diff:
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='No unified diff available in fix_diff or fix_code for automated patch verification')
    clamped_timeout = max(_pv_attr('MIN_TIMEOUT_SECONDS', MIN_TIMEOUT_SECONDS), min(_pv_attr('MAX_TIMEOUT_SECONDS', MAX_TIMEOUT_SECONDS), int(timeout_seconds)))
    is_live_confirmed = bool(known_live_confirmed) if known_live_confirmed is not None else str(finding.get('verification_tier') or '').strip().lower() in _pv_attr('_LIVE_CONFIRMED_TIERS', _LIVE_CONFIRMED_TIERS)
    source_root = Path(repo_root)
    if not source_root.is_dir():
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='Repository root directory does not exist')
    with _pv_attr('tempfile', tempfile).TemporaryDirectory(prefix='shadowlens-v14-pv-') as tmp_root:
        tmp_path = Path(tmp_root)
        patched_copy = tmp_path / 'workspace'
        try:
            _pv_attr('_copy_repo_bounded', _copy_repo_bounded)(source_root, patched_copy)
        except (OSError, ValueError) as exc:
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f"Workspace copy skipped: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:240]}")
        before_exploit_succeeded: bool | None = True if is_live_confirmed else None
        if poc_runner is not None and (not is_live_confirmed):
            before_copy = tmp_path / 'before'
            _pv_attr('_copy_repo_bounded', _copy_repo_bounded)(source_root, before_copy)
            try:
                before_exploit_succeeded = _pv_attr('_invoke_poc_runner', _invoke_poc_runner)(poc_runner, before_copy, 'before', sessions=sessions, auth_role=auth_role, auth_headers=auth_headers, auth_cookies=auth_cookies)
            except Exception as exc:
                return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(f'Baseline PoC execution failed: {exc}', 240))
            if not before_exploit_succeeded:
                return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='PoC did not reproduce vulnerability on unpatched source')
        patch_file = tmp_path / 'fix.patch'
        active_diff = fix_diff
        was_repaired = False
        applied, apply_msg = _pv_attr('_validate_and_apply_git_patch', _validate_and_apply_git_patch)(patched_copy, patch_file, fix_diff, timeout_seconds=clamped_timeout, tmp_home=tmp_path)
        if not applied and llm_service is not None and (not _pv_attr('_is_non_retryable_patch_error', _is_non_retryable_patch_error)(apply_msg)):
            try:
                repaired_diff = _pv_attr('repair_patch_diff_once', repair_patch_diff_once)(fix_diff, apply_msg, patched_copy, llm_service=llm_service, finding=finding)
            except Exception as exc:
                repaired_diff = None
                detail = str(exc).strip() or type(exc).__name__
                apply_msg = f"{apply_msg}; 1-shot LLM diff repair failed: {_pv_attr('redact_secrets', redact_secrets)(detail)[:140]}"
            if repaired_diff:
                repaired_ok, repaired_msg = _pv_attr('_validate_and_apply_git_patch', _validate_and_apply_git_patch)(patched_copy, patch_file, repaired_diff, timeout_seconds=clamped_timeout, tmp_home=tmp_path)
                if repaired_ok:
                    applied = True
                    active_diff = repaired_diff
                    was_repaired = True
                    apply_msg = f'{repaired_msg} (after 1-shot LLM diff repair)'
                else:
                    apply_msg = f'{apply_msg}; 1-shot LLM diff repair rejected: {repaired_msg}'
        applied_diff_sha256 = _pv_attr('hashlib', hashlib).sha256(active_diff.encode('utf-8')).hexdigest() if applied else None
        if not applied:
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_APPLY_ERROR', PATCH_APPLY_ERROR), before_exploit_succeeded=before_exploit_succeeded, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(apply_msg, 240))
        try:
            language, docker_image, command_argv, has_tests = _pv_attr('_detect_language_and_test_spec', _detect_language_and_test_spec)(patched_copy, finding, test_command)
        except ValueError as exc:
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=before_exploit_succeeded, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(f'Invalid test command: {exc}', 240))
        summary_notes = [apply_msg]
        tests_passed: bool | None = None
        if command_argv and docker_image and has_tests:
            t_status, t_exit, t_msg, t_stdout, t_stderr = _pv_attr('_run_tests', _run_tests)(patched_copy, docker_image=docker_image, command_argv=command_argv, timeout_seconds=clamped_timeout, sandbox_runner=sandbox_runner, docker_client_factory=docker_client_factory, language=language)
            if t_status != 'ok':
                return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=before_exploit_succeeded, tests_passed=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(t_msg or 'Test sandbox unavailable', 300), language=language)
            if language == 'python' and command_argv[0] == 'pytest' and (t_exit == 5):
                tests_passed = None
                summary_notes.append('pytest collected 0 tests (skipped)')
            elif t_exit == 0:
                tests_passed = True
                summary_notes.append(f"Tests passed ({' '.join(command_argv)})")
            elif language == 'go' and test_command is None and _pv_attr('_is_go_offline_module_unavailable', _is_go_offline_module_unavailable)(t_stdout, t_stderr):
                tests_passed = None
                summary_notes.append('Go unit tests skipped (external modules unavailable in offline test container)')
            else:
                excerpt = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(t_stderr or t_stdout).strip()[:220]
                detail = f'Tests failed with exit {t_exit}'
                if excerpt:
                    detail = f'{detail}: {excerpt}'
                return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_TESTS_FAILED', PATCH_TESTS_FAILED), before_exploit_succeeded=before_exploit_succeeded, tests_passed=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(detail, 320), language=language)
        else:
            summary_notes.append('No tests detected in repository (test run skipped)')
        if poc_runner is None:
            summary_notes.append('No poc_runner provided; exploit re-check skipped')
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), before_exploit_succeeded=before_exploit_succeeded, after_exploit_blocked=None, tests_passed=tests_passed, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe('; '.join(summary_notes), 320), language=language)
        try:
            after_exploit_succeeded = _pv_attr('_invoke_poc_runner', _invoke_poc_runner)(poc_runner, patched_copy, 'after', sessions=sessions, auth_role=auth_role, auth_headers=auth_headers, auth_cookies=auth_cookies)
        except Exception as exc:
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=before_exploit_succeeded, after_exploit_blocked=None, tests_passed=tests_passed, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe(f'Patched PoC execution failed: {exc}', 240), language=language)
        after_exploit_blocked = not after_exploit_succeeded
        if not after_exploit_blocked:
            summary_notes.append('PoC still succeeded after patch')
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_STILL_VULNERABLE', PATCH_STILL_VULNERABLE), before_exploit_succeeded=before_exploit_succeeded, after_exploit_blocked=False, tests_passed=tests_passed, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe('; '.join(summary_notes), 320), language=language)
        final_status = _pv_attr('PATCH_VERIFIED', PATCH_VERIFIED) if before_exploit_succeeded is True and after_exploit_blocked is True and (tests_passed is not False) else _pv_attr('PATCH_FAILED', PATCH_FAILED)
        summary_notes.append('PoC blocked after patch')
        clean_applied_diff = _pv_attr('_build_clean_applied_diff', _build_clean_applied_diff)(patched_copy, active_diff, source_root=source_root) if final_status == _pv_attr('PATCH_VERIFIED', PATCH_VERIFIED) else active_diff if was_repaired else None
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=final_status, before_exploit_succeeded=before_exploit_succeeded, after_exploit_blocked=after_exploit_blocked, tests_passed=tests_passed, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_safe('; '.join(summary_notes), 320), language=language, applied_diff=clean_applied_diff, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired)


def _prepare_poc_script(raw_script: Any) -> tuple[str, str, list[str]] | None:
    """Return ``(script_body, suffix, interpreter_argv_prefix)`` for Python/shell PoCs, or None."""
    if not isinstance(raw_script, str) or not raw_script.strip():
        return None
    text = raw_script.strip()
    fence_lang = ''
    match = _pv_attr('_SCRIPT_FENCE_RE', _SCRIPT_FENCE_RE).match(text)
    if match:
        fence_lang = match.group('lang').strip().lower()
        text = match.group('body').strip()
    if not text:
        return None
    first_line = text.splitlines()[0].strip().lower()
    if first_line.startswith('#!') and 'bash' in first_line:
        return (text, '.sh', ['bash'])
    if first_line.startswith('#!') and 'sh' in first_line:
        return (text, '.sh', ['sh'])
    if first_line.startswith('#!') and 'python' in first_line:
        return (text, '.py', [_pv_attr('sys', sys).executable])
    if fence_lang in {'bash', 'sh', 'shell'}:
        return (text, '.sh', ['bash' if fence_lang == 'bash' else 'sh'])
    if fence_lang in {'py', 'python', 'python3'}:
        return (text, '.py', [_pv_attr('sys', sys).executable])
    try:
        _pv_attr('ast', ast).parse(text)
    except SyntaxError:
        if _pv_attr('_SHELL_START_RE', _SHELL_START_RE).search(text) and (not _pv_attr('_PY_MARKER_RE', _PY_MARKER_RE).search(text)):
            return (text, '.sh', ['sh'])
        return (text, '.py', [_pv_attr('sys', sys).executable])
    if _pv_attr('_SHELL_START_RE', _SHELL_START_RE).search(text) and (not _pv_attr('_PY_MARKER_RE', _PY_MARKER_RE).search(text)):
        return (text, '.sh', ['sh'])
    return (text, '.py', [_pv_attr('sys', sys).executable])


def _scrubbed_script_env(copy_root: Path, tmp_home: Path) -> dict[str, str]:
    """Minimal environment for isolated PoC execution (no host tokens or credentials)."""
    return {'PATH': _pv_attr('os', os).environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(tmp_home), 'TMPDIR': str(tmp_home), 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1', 'LANG': 'C.UTF-8', 'TARGET_ROOT': str(copy_root), 'PYTHONPATH': str(copy_root)}


def _collect_modified_rel_paths(fix_diff: str) -> list[str]:
    paths: list[str] = []
    for raw_ln in fix_diff.replace('\r\n', '\n').splitlines():
        if not raw_ln.startswith('+++ '):
            continue
        try:
            rel = _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(raw_ln[4:], strip_prefix='b/')
        except ValueError:
            continue
        if rel is not None and rel not in paths:
            paths.append(rel)
    return paths


def _check_patched_syntax(copy_root: Path, rel_paths: Sequence[str], *, env: dict[str, str], timeout_seconds: int) -> tuple[bool, str]:
    node_bin = _pv_attr('shutil', shutil).which('node')
    for rel in rel_paths:
        try:
            target = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, rel)
        except ValueError as exc:
            return (False, _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240])
        if not target.is_file():
            continue
        suffix = target.suffix.lower()
        if suffix == '.py':
            try:
                _pv_attr('py_compile', py_compile).compile(str(target), doraise=True)
            except (py_compile.PyCompileError, SyntaxError, OSError) as exc:
                return (False, f"Python syntax check failed for {rel}: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:220]}")
        elif suffix in {'.js', '.mjs', '.cjs'} and node_bin:
            try:
                proc = _pv_attr('subprocess', subprocess).run([node_bin, '--check', str(target)], cwd=str(copy_root), env=env, shell=False, capture_output=True, text=True, timeout=max(5, min(15, timeout_seconds)), check=False)
            except (subprocess.TimeoutExpired, OSError) as exc:
                return (False, f"JS syntax check failed for {rel}: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:220]}")
            if proc.returncode != 0:
                detail = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(proc.stderr or proc.stdout).strip()[:220]
                return (False, f"JS syntax check failed for {rel}: {detail or f'exit {proc.returncode}'}")
    return (True, '')


_SANDBOX_UNAVAILABLE_MSG = "Isolated sandbox runner unavailable; skipped host PoC execution"


_RED_BLUE_SANDBOX_IMAGE = "deepaudit/sandbox-base:latest"


_RED_BLUE_SANDBOX_PYTHON = "/opt/audit-venv/bin/python3"


_RED_BLUE_PATH = "/opt/audit-venv/bin:/usr/local/bin:/usr/bin:/bin"


_LOOPBACK_HTTP_PORT_RE = re.compile(r"https?://(?:127\.0\.0\.1|localhost):(\d+)")


_INPROCESS_APP_RE = re.compile(r"\b(?:TestClient|uvicorn\.run|app\.run)\s*\(")


_INT_CONST_RE = re.compile(r"(?m)^\s*([A-Za-z_]\w*)\s*=\s*(\d{1,5})\s*(?:#.*)?$")


_BOUND_PORT_LITERAL_RE = re.compile(
    r"(?:\b(?:HTTPServer|ThreadingHTTPServer|TCPServer)\s*\(|\.bind\s*\()\s*\([^,]+,\s*(\d{1,5})\s*\)"
)


_BOUND_PORT_VAR_RE = re.compile(
    r"(?:\b(?:HTTPServer|ThreadingHTTPServer|TCPServer)\s*\(|\.bind\s*\()\s*\([^,]+,\s*([A-Za-z_]\w*)\s*\)"
)


_HTTP_STATUS_LINE_RE = re.compile(r"(?m)^HTTP/(?:1\.[01]|2(?:\.0)?)\s+([1-5]\d{2})\b")


_NON_ASSERTING_MARKER_RE = re.compile(
    r"(?:VULN_CONFIRMED|VULN_MITIGATED|\bassert\b|\braise\b|\bsys\.exit\b|\bos\._exit\b|"
    r"\bexit\s+|\bset\s+-[a-zA-Z]*e\b|\bcurl\b[^\n]*(?:-[a-zA-Z]*f|--fail)\b|\bgrep\b[^\n]*-[a-zA-Z]*q\b)"
)


def _build_exact_workspace_diff(source_root: Path, patched_copy: Path, candidate_diff: str) -> str | None:
    """Emit an exact unified diff computed directly from source_root vs patched_copy."""
    rel_paths = _pv_attr('_collect_modified_rel_paths', _collect_modified_rel_paths)(candidate_diff)
    if not rel_paths:
        return None
    try:
        src_root = source_root.resolve(strict=True)
        dst_root = patched_copy.resolve(strict=True)
    except OSError:
        return None
    sections: list[str] = []
    for rel in rel_paths:
        try:
            src_file = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(src_root, rel)
            dst_file = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(dst_root, rel)
        except ValueError:
            return None
        orig_exists = src_file.is_file()
        new_exists = dst_file.is_file()
        if not orig_exists and (not new_exists):
            continue
        try:
            orig_bytes = src_file.read_bytes() if orig_exists else b''
            new_bytes = dst_file.read_bytes() if new_exists else b''
            if b'\x00' in orig_bytes or b'\x00' in new_bytes:
                return None
            orig_lines = orig_bytes.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n').splitlines()
            new_lines = new_bytes.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n').splitlines()
        except (OSError, UnicodeDecodeError):
            return None
        if orig_exists == new_exists and orig_lines == new_lines:
            continue
        diff_lines = list(_pv_attr('difflib', difflib).unified_diff(orig_lines, new_lines, fromfile=f'a/{rel}' if orig_exists else '/dev/null', tofile=f'b/{rel}' if new_exists else '/dev/null', lineterm=''))
        if diff_lines:
            sections.append('\n'.join(diff_lines))
    if not sections:
        return None
    rendered = '\n'.join(sections) + '\n'
    try:
        _pv_attr('_parse_unified_diff', _parse_unified_diff)(rendered)
    except ValueError:
        return None
    return rendered


def _passes_git_apply_check(root: Path, patch_text: str) -> bool:
    try:
        resolved = root.resolve(strict=True)
    except OSError:
        return False
    with _pv_attr('tempfile', tempfile).NamedTemporaryFile('w', suffix='.patch', encoding='utf-8', delete=False) as tf:
        tf.write(patch_text if patch_text.endswith('\n') else patch_text + '\n')
        patch_path = tf.name
    try:
        proc = _pv_attr('subprocess', subprocess).run(['git', 'apply', '--check', '--unidiff-zero', '--whitespace=nowarn', patch_path], cwd=str(resolved), env={'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'PATH': _pv_attr('os', os).environ.get('PATH', '/usr/bin:/bin')}, shell=False, capture_output=True, text=True, timeout=10, check=False)
        returncode: int = proc.returncode
        return returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
    finally:
        try:
            _pv_attr('os', os).unlink(patch_path)
        except OSError:
            pass


def _build_clean_applied_diff(copy_root: Path, candidate_diff: str, *, source_root: Path | None=None) -> str | None:
    """Return a strict _parse_unified_diff-valid diff that applies cleanly to source_root.

    Prefers the original/normalized diff verbatim (so unrelated neighboring lines are never
    pulled in) and falls back to difflib against ``source_root`` vs ``copy_root`` only when
    fuzzy anchoring left the diff unapplicable to the unpatched tree.
    """
    candidates: list[Callable[[], str]] = [lambda: candidate_diff if candidate_diff.endswith('\n') else candidate_diff + '\n', lambda: _pv_attr('canonicalize_unified_diff_hunks', canonicalize_unified_diff_hunks)(candidate_diff), lambda: _pv_attr('_normalize_unified_diff_for_workspace', _normalize_unified_diff_for_workspace)(copy_root, candidate_diff), lambda: _pv_attr('_normalize_unified_diff_for_workspace', _normalize_unified_diff_for_workspace)(copy_root, candidate_diff, ignore_space_change=True)]
    if source_root is not None:
        for builder in candidates:
            try:
                clean = builder()
                _pv_attr('_parse_unified_diff', _parse_unified_diff)(clean)
            except (OSError, UnicodeDecodeError, ValueError):
                continue
            if _pv_attr('_passes_git_apply_check', _passes_git_apply_check)(source_root, clean):
                return clean
        exact = _pv_attr('_build_exact_workspace_diff', _build_exact_workspace_diff)(source_root, copy_root, candidate_diff)
        if exact is not None:
            return exact
    for builder in candidates:
        try:
            clean = builder()
            _pv_attr('_parse_unified_diff', _parse_unified_diff)(clean)
            return clean
        except (OSError, UnicodeDecodeError, ValueError):
            continue
    return None


def _script_is_non_asserting(script_body: str) -> bool:
    """Return True when non-comment script lines contain no assertion, failure-exit, or marker."""
    non_comment = '\n'.join(ln for ln in script_body.replace('\r\n', '\n').splitlines() if not ln.lstrip().startswith('#'))
    if not non_comment.strip():
        return True
    return _pv_attr('_NON_ASSERTING_MARKER_RE', _NON_ASSERTING_MARKER_RE).search(non_comment) is None


def _detect_loopback_port(script_body: str) -> int | None:
    """Return the first external loopback HTTP port referenced in non-comment lines of script_body.

    Returns ``None`` when the PoC drives the app in-process (``TestClient`` / ``uvicorn.run`` /
    ``app.run``) or when every referenced loopback port is bound by the PoC itself (e.g. an
    internal SSRF callback listener on a distinct port ``18081`` leaves target port ``18080``
    eligible for bootstrap).
    """
    non_comment_lines = [ln for ln in script_body.replace('\r\n', '\n').splitlines() if not ln.lstrip().startswith('#')]
    non_comment = '\n'.join(non_comment_lines)
    if _pv_attr('_INPROCESS_APP_RE', _INPROCESS_APP_RE).search(non_comment):
        return None
    int_consts = {m.group(1): int(m.group(2)) for m in _pv_attr('_INT_CONST_RE', _INT_CONST_RE).finditer(non_comment)}
    bound_ports: set[int] = set()
    for match in _pv_attr('_BOUND_PORT_LITERAL_RE', _BOUND_PORT_LITERAL_RE).finditer(non_comment):
        port = int(match.group(1))
        if 1 <= port <= 65535:
            bound_ports.add(port)
    for match in _pv_attr('_BOUND_PORT_VAR_RE', _BOUND_PORT_VAR_RE).finditer(non_comment):
        val = int_consts.get(match.group(1))
        if val is not None and 1 <= val <= 65535:
            bound_ports.add(val)
    for ln in non_comment_lines:
        for match in _pv_attr('_LOOPBACK_HTTP_PORT_RE', _LOOPBACK_HTTP_PORT_RE).finditer(ln):
            port = int(match.group(1))
            if 1 <= port <= 65535 and port not in bound_ports:
                return port
    return None


_ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_COMPOUND_RE = re.compile(r"(?:&&|\|\||[;|&<>()])")
_LOOPBACK_BOOTSTRAP_FAILURE_MARKERS = (
    "Loopback app exited early",
    "Loopback app failed readiness check",
)


def _wrap_loopback_start_command(raw_command: str) -> str:
    """Use exec for direct binary invocations; preserve shell syntax for env prefixes/compounds."""
    stripped = str(raw_command or "").strip()
    if not stripped:
        return stripped
    first_token = stripped.split(None, 1)[0]
    if (
        first_token in {"exec", "cd", "export", ".", "source"}
        or _ENV_ASSIGN_TOKEN_RE.match(first_token)
        or _SHELL_COMPOUND_RE.search(stripped)
    ):
        return stripped
    return f"exec {stripped}"


def _build_loopback_bootstrap_script(spec: Any, *, poc_exec_argv: Sequence[str]) -> str:
    """Build a POSIX sh wrapper that boots the detected app on loopback inside an isolated container."""
    port = int(spec.port)
    health_paths = tuple(getattr(spec, 'health_paths', None) or ('/openapi.json', '/health', '/'))
    start_cmd = _wrap_loopback_start_command(spec.start_command)
    q_start = _pv_attr('shlex', shlex).quote(start_cmd)
    q_poc = ' '.join(_pv_attr('shlex', shlex).quote(tok) for tok in poc_exec_argv)
    lines = ['#!/bin/sh', 'export HOST=127.0.0.1', f'export PORT={port}', 'export PYTHONPATH=/workspace:/work', f"export PATH={_pv_attr('shlex', shlex).quote(_pv_attr('_RED_BLUE_PATH', _RED_BLUE_PATH))}", f'sh -c {q_start} >/tmp/sl_rb_app.log 2>&1 </dev/null &', 'APP_PID=$!', 'trap \'RC=$?; kill "$APP_PID" 2>/dev/null || true; wait "$APP_PID" 2>/dev/null || true; exit "$RC"\' EXIT INT TERM', 'READY=0', 'i=0', 'while [ "$i" -lt 20 ]; do', '  if ! kill -0 "$APP_PID" 2>/dev/null; then', '    echo "Loopback app exited early" >&2', '    tail -n 40 /tmp/sl_rb_app.log >&2 2>/dev/null || true', '    exit 125', '  fi']
    for path in health_paths:
        norm_path = path if str(path).startswith('/') else f'/{path}'
        url = f'http://127.0.0.1:{port}{norm_path}'
        q_url = _pv_attr('shlex', shlex).quote(url)
        lines.append(f"  CODE=$(curl -sS -o /dev/null -w '%{{http_code}}' --max-time 2 {q_url} 2>/dev/null || echo 000)")
        lines.append('  case "$CODE" in 2*|3*|401|403|404|405) READY=1; break ;; esac')
    lines.extend(['  i=$((i + 1))', '  sleep 0.5', 'done', 'if [ "$READY" -ne 1 ]; then', '  echo "Loopback app failed readiness check" >&2', '  tail -n 40 /tmp/sl_rb_app.log >&2 2>/dev/null || true', '  exit 125', 'fi', q_poc, ''])
    return '\n'.join(lines)


def _resolve_red_blue_runtime(language: str, interpreter: Sequence[str], docker_client_factory: Callable[[], Any] | None) -> tuple[str, list[str]]:
    fallback_interp = ['python3'] if language == 'python' else list(interpreter)
    fallback = (_pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['python-pytest']['docker_image'], fallback_interp)
    client: Any = None
    try:
        client = (docker_client_factory or _pv_attr('create_docker_client', create_docker_client))()
        client.images.get(_pv_attr('_RED_BLUE_SANDBOX_IMAGE', _RED_BLUE_SANDBOX_IMAGE))
        if language == 'python':
            return (_pv_attr('_RED_BLUE_SANDBOX_IMAGE', _RED_BLUE_SANDBOX_IMAGE), [_pv_attr('_RED_BLUE_SANDBOX_PYTHON', _RED_BLUE_SANDBOX_PYTHON)])
        return (_pv_attr('_RED_BLUE_SANDBOX_IMAGE', _RED_BLUE_SANDBOX_IMAGE), list(interpreter))
    except Exception:
        return fallback
    finally:
        if client is not None and callable(getattr(client, 'close', None)):
            try:
                client.close()
            except Exception:
                pass


def _resolve_red_blue_python_runtime(docker_client_factory: Callable[[], Any] | None) -> tuple[str, list[str]]:
    return _pv_attr('_resolve_red_blue_runtime', _resolve_red_blue_runtime)('python', ['python3'], docker_client_factory)


def _exec_red_blue_script(cmd: list[str], *, cwd: Path, env: dict[str, str], timeout_seconds: int, runner: Callable[..., tuple[int, str, str]] | None, sandbox_runner: Callable[..., Any] | None=None, docker_client_factory: Callable[[], Any] | None=None, poc_dir: Path | None=None, container_cmd: list[str] | None=None, container_env: dict[str, str] | None=None, container_image: str | None=None, workspace_mount_path: str='/workspace', mount_work_tmpfs: bool=False) -> tuple[str, int, str, str]:
    """Return ``(status, exit_code, redacted_stdout, redacted_stderr)``.

    ``status`` is one of ``"ok"``, ``"timed_out"``, ``"unavailable"``, or ``"error"``.
    Never executes untrusted PoC scripts directly via host ``subprocess.run``.
    """
    if runner is not None:
        try:
            exit_code, stdout, stderr = runner(cmd, cwd=cwd, env=env, timeout=timeout_seconds)
            return ('ok', int(exit_code), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stdout), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stderr))
        except (subprocess.TimeoutExpired, TimeoutError):
            return ('timed_out', -1, '', f'Script timed out after {timeout_seconds}s')
        except OSError as exc:
            return ('error', -1, '', _pv_attr('redact_secrets', redact_secrets)(str(exc))[:240])
    image = container_image or _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['python-pytest']['docker_image']
    argv = list(container_cmd or cmd)
    c_env = dict(container_env or {})
    if sandbox_runner is not None:
        try:
            raw = sandbox_runner(cwd, argv, image=image, timeout_seconds=timeout_seconds, poc_dir=poc_dir, env=c_env)
        except TimeoutError:
            return ('timed_out', -1, '', f'Script timed out after {timeout_seconds}s')
        except Exception:
            return ('unavailable', -1, '', _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
        if isinstance(raw, Mapping):
            raw_status = str(raw.get('status') or 'ok')
            if raw_status == 'unavailable':
                return ('unavailable', -1, '', _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
            if raw_status == 'timed_out':
                return ('timed_out', -1, _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stdout')), f'Script timed out after {timeout_seconds}s')
            if raw_status != 'ok':
                return ('error', -1, _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stdout')), _pv_attr('redact_secrets', redact_secrets)(str(raw.get('stderr') or raw.get('message') or ''))[:240])
            exit_code = int(raw.get('exit_code', -1))
            stdout = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stdout'))
            stderr = _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw.get('stderr'))
            return ('ok', exit_code, stdout, stderr)
        if isinstance(raw, tuple) and len(raw) == 3:
            return ('ok', int(raw[0]), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw[1]), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(raw[2]))
        return ('unavailable', -1, '', _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
    try:
        _pv_attr('_chmod_workspace_copy', _chmod_workspace_copy)(cwd)
    except (OSError, ValueError):
        return ('unavailable', -1, '', _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
    status, container_exit_code, _dur_ms, msg, stdout, stderr = _pv_attr('_run_isolated_container', _run_isolated_container)(image=image, command_argv=argv, workspace_copy=cwd, working_subdir='.', timeout_seconds=timeout_seconds, docker_client_factory=docker_client_factory or _pv_attr('create_docker_client', create_docker_client), purpose='v27-red-blue-poc-verify', poc_dir=poc_dir, extra_env=c_env, workspace_mount_path=workspace_mount_path, mount_work_tmpfs=mount_work_tmpfs)
    if status == 'unavailable':
        return ('unavailable', -1, '', _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
    if status == 'timed_out':
        return ('timed_out', -1, _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stdout), f'Script timed out after {timeout_seconds}s')
    if status == 'ok':
        return ('ok', int(container_exit_code if container_exit_code is not None else -1), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stdout), _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stderr))
    return ('error', -1, _pv_attr('_truncate_and_redact_log', _truncate_and_redact_log)(stdout), _pv_attr('redact_secrets', redact_secrets)(msg or stderr)[:240])


def verify_finding_patch_script_red_blue(finding: Mapping[str, Any], project_root: Path, *, timeout_seconds: int=30, runner: Callable[..., tuple[int, str, str]] | None=None, sandbox_runner: Callable[..., Any] | None=None, docker_client_factory: Callable[[], Any] | None=None, llm_service: Any=None, max_repair_rounds: int=1, repair_fn: Callable[..., str | None] | None=None) -> PatchVerificationOutcome:
    """Verify a finding's ``fix_diff`` via isolated Red (pre-patch) + Blue (post-patch) PoC execution.

    When ``llm_service`` or ``repair_fn`` is provided and ``max_repair_rounds >= 1`` (clamped to
    ``0..1``), a single bounded repair attempt is run on ``PATCH_APPLY_ERROR`` or ``PATCH_FAILED``
    against a fresh isolated copy and re-verified through the same isolated Blue runner.
    """
    started = _pv_attr('time', time).monotonic()
    finding_id = str(finding.get('finding_id') or finding.get('id') or 'unknown')
    repair_rounds = max(0, min(1, int(max_repair_rounds)))
    can_repair = repair_rounds >= 1 and (repair_fn is not None or llm_service is not None)
    fix_diff = _pv_attr('_resolve_unified_fix_diff', _resolve_unified_fix_diff)(finding)
    if not fix_diff:
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='No unified diff available in fix_diff or fix_code for red+blue verification')
    prepared = _pv_attr('_prepare_poc_script', _prepare_poc_script)(finding.get('poc_script'))
    if prepared is None:
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='No runnable Python or shell poc_script available for red+blue verification')
    script_body, script_suffix, interpreter = prepared
    language = 'python' if script_suffix == '.py' else 'shell'
    source_root = Path(project_root)
    if not source_root.is_dir():
        return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='Project root directory does not exist', language=language)
    clamped_timeout = max(1, min(_pv_attr('MAX_TIMEOUT_SECONDS', MAX_TIMEOUT_SECONDS), int(timeout_seconds)))
    with _pv_attr('tempfile', tempfile).TemporaryDirectory(prefix='shadowlens-v27-rb-') as tmp_root:
        tmp_path = Path(tmp_root).resolve()
        red_copy = tmp_path / 'red'
        blue_copy = tmp_path / 'blue'
        try:
            _pv_attr('_copy_repo_bounded', _copy_repo_bounded)(source_root, red_copy)
            _pv_attr('_copy_repo_bounded', _copy_repo_bounded)(source_root, blue_copy)
        except (OSError, ValueError) as exc:
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_SKIPPED', PATCH_SKIPPED), duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f"Workspace copy skipped: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:240]}", language=language)
        poc_dir = tmp_path / 'poc'
        poc_dir.mkdir(mode=493)
        poc_filename = f'poc{script_suffix}'
        poc_file = poc_dir / poc_filename
        poc_file.write_text(script_body + '\n', encoding='utf-8')
        _pv_attr('os', os).chmod(poc_dir, 493)
        _pv_attr('os', os).chmod(poc_file, 420)
        if runner is None and sandbox_runner is None:
            container_image, container_interpreter = _pv_attr('_resolve_red_blue_runtime', _resolve_red_blue_runtime)(language, interpreter, docker_client_factory)
        else:
            container_image = _pv_attr('BUILTIN_TEST_PRESETS', BUILTIN_TEST_PRESETS)['python-pytest']['docker_image']
            container_interpreter = ['python3'] if language == 'python' else list(interpreter)
        container_cmd = [*container_interpreter, f'/shadowlens_poc/{poc_filename}']
        if runner is None and sandbox_runner is None:
            loopback_port = _pv_attr('_detect_loopback_port', _detect_loopback_port)(script_body)
            if loopback_port is not None:
                from app.services.audit_engine.verifier_live_session import detect_runnable_http_app
                app_spec = detect_runnable_http_app(source_root, port=loopback_port)
                if app_spec is not None:
                    bootstrap_path = poc_dir / '_rb_bootstrap.sh'
                    bootstrap_path.write_text(_pv_attr('_build_loopback_bootstrap_script', _build_loopback_bootstrap_script)(app_spec, poc_exec_argv=container_cmd), encoding='utf-8')
                    _pv_attr('os', os).chmod(bootstrap_path, 493)
                    container_cmd = ['sh', '/shadowlens_poc/_rb_bootstrap.sh']
        container_env = {'TARGET_ROOT': '/workspace', 'PYTHONPATH': '/workspace:/work', 'PYTHONUNBUFFERED': '1', 'LANG': 'C.UTF-8', 'PATH': _pv_attr('_RED_BLUE_PATH', _RED_BLUE_PATH)}
        red_env = _pv_attr('_scrubbed_script_env', _scrubbed_script_env)(red_copy, tmp_path)
        red_status, red_exit, red_stdout, red_stderr = _pv_attr('_exec_red_blue_script', _exec_red_blue_script)([*interpreter, str(poc_file)], cwd=red_copy, env=red_env, timeout_seconds=clamped_timeout, runner=runner, sandbox_runner=sandbox_runner, docker_client_factory=docker_client_factory, poc_dir=poc_dir, container_cmd=container_cmd, container_env=container_env, container_image=container_image, workspace_mount_path='/workspace', mount_work_tmpfs=True)
        red_combined = f'{red_stdout}\n{red_stderr}'
        if red_status == 'unavailable':
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG), language=language)
        if red_status == 'timed_out':
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'Red phase timed out after {clamped_timeout}s', language=language)
        if red_status != 'ok' or red_exit != 0 or _pv_attr('_SCRIPT_SYNTAX_ERROR_RE', _SCRIPT_SYNTAX_ERROR_RE).search(red_combined):
            excerpt = _pv_attr('redact_secrets', redact_secrets)((red_stderr or red_stdout).strip())[:220]
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=(f'Red phase did not reproduce vulnerability (exit={red_exit})' + (f': {excerpt}' if excerpt else ''))[:320], language=language)
        red_had_confirmed = 'VULN_CONFIRMED' in red_combined
        if 'VULN_MITIGATED' in red_combined and (not red_had_confirmed):
            return _pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt='Red phase reported VULN_MITIGATED before patch was applied', language=language)

        def _run_blue_attempt(target_copy: Path, candidate_diff: str, patch_filename: str, *, is_repair_attempt: bool) -> tuple[PatchVerificationOutcome, str]:
            patch_file = tmp_path / patch_filename
            applied, apply_msg = _pv_attr('_validate_and_apply_git_patch', _validate_and_apply_git_patch)(target_copy, patch_file, candidate_diff, timeout_seconds=clamped_timeout, tmp_home=tmp_path)
            repair_suffix = ' (after 1-round LLM patch repair)' if is_repair_attempt else ''
            if not applied:
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_APPLY_ERROR', PATCH_APPLY_ERROR), before_exploit_succeeded=True, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_pv_attr('redact_secrets', redact_secrets)(f'{apply_msg}{repair_suffix}')[:240], language=language), apply_msg)
            was_repaired = is_repair_attempt or '(fuzzy:' in apply_msg or '(ignore-space-change)' in apply_msg
            applied_diff_sha256 = _pv_attr('hashlib', hashlib).sha256(candidate_diff.encode('utf-8')).hexdigest()
            blue_env = _pv_attr('_scrubbed_script_env', _scrubbed_script_env)(target_copy, tmp_path)
            syntax_ok, syntax_err = _pv_attr('_check_patched_syntax', _check_patched_syntax)(target_copy, _pv_attr('_collect_modified_rel_paths', _collect_modified_rel_paths)(candidate_diff), env=blue_env, timeout_seconds=clamped_timeout)
            if not syntax_ok:
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=True, after_exploit_blocked=None, tests_passed=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_pv_attr('redact_secrets', redact_secrets)(f'{syntax_err}{repair_suffix}')[:320], language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), syntax_err)
            blue_status, blue_exit, blue_stdout, blue_stderr = _pv_attr('_exec_red_blue_script', _exec_red_blue_script)([*interpreter, str(poc_file)], cwd=target_copy, env=blue_env, timeout_seconds=clamped_timeout, runner=runner, sandbox_runner=sandbox_runner, docker_client_factory=docker_client_factory, poc_dir=poc_dir, container_cmd=container_cmd, container_env=container_env, container_image=container_image, workspace_mount_path='/workspace', mount_work_tmpfs=True)
            blue_combined = f'{blue_stdout}\n{blue_stderr}'
            if blue_status == 'unavailable':
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=True, after_exploit_blocked=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=_pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG), language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), _pv_attr('_SANDBOX_UNAVAILABLE_MSG', _SANDBOX_UNAVAILABLE_MSG))
            if blue_status == 'timed_out':
                msg = f'Blue phase timed out after {clamped_timeout}s'
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=True, after_exploit_blocked=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=msg, language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), msg)
            if blue_status != 'ok':
                msg = _pv_attr('redact_secrets', redact_secrets)(blue_stderr)[:320] or 'Blue phase execution error'
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=True, after_exploit_blocked=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=msg, language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), msg)
            if blue_exit == 125 and any(marker in blue_stderr for marker in _LOOPBACK_BOOTSTRAP_FAILURE_MARKERS):
                excerpt = _pv_attr('redact_secrets', redact_secrets)((blue_stderr or blue_stdout).strip())[:220]
                msg = f'Patched loopback app failed to start during Blue phase: {excerpt}'
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=True, after_exploit_blocked=None, tests_passed=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'{msg}{repair_suffix}'[:320], language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
            explicit_mitigated = 'VULN_MITIGATED' in blue_combined
            marker_cleared = red_had_confirmed and 'VULN_CONFIRMED' not in blue_combined
            if blue_exit != 0 or explicit_mitigated or marker_cleared:
                if blue_exit != 0 and (not explicit_mitigated) and (not marker_cleared) and _pv_attr('_SCRIPT_SYNTAX_ERROR_RE', _SCRIPT_SYNTAX_ERROR_RE).search(blue_combined):
                    excerpt = _pv_attr('redact_secrets', redact_secrets)((blue_stderr or blue_stdout).strip())[:220]
                    msg = f'Patched code hit syntax error during Blue phase: {excerpt}'
                    return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=True, after_exploit_blocked=None, tests_passed=False, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'{msg}{repair_suffix}'[:320], language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
                reason = f'Blue phase blocked exploit (exit={blue_exit})' if blue_exit != 0 else 'Blue phase emitted VULN_MITIGATED' if explicit_mitigated else 'Blue phase cleared VULN_CONFIRMED marker'
                clean_applied = _pv_attr('_build_clean_applied_diff', _build_clean_applied_diff)(target_copy, candidate_diff, source_root=source_root)
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_VERIFIED', PATCH_VERIFIED), before_exploit_succeeded=True, after_exploit_blocked=True, tests_passed=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'{apply_msg}; syntax check passed; {reason}{repair_suffix}'[:320], language=language, applied_diff=clean_applied or (candidate_diff if is_repair_attempt else None), applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
            if _pv_attr('_script_is_non_asserting', _script_is_non_asserting)(script_body) and red_stdout.strip() != blue_stdout.strip():
                red_http = _pv_attr('_HTTP_STATUS_LINE_RE', _HTTP_STATUS_LINE_RE).search(red_stdout)
                blue_http = _pv_attr('_HTTP_STATUS_LINE_RE', _HTTP_STATUS_LINE_RE).search(blue_stdout)
                if red_http and blue_http:
                    red_code = int(red_http.group(1))
                    blue_code = int(blue_http.group(1))
                    if 200 <= red_code <= 299 and blue_code in {400, 403, 422}:
                        clean_applied = _pv_attr('_build_clean_applied_diff', _build_clean_applied_diff)(target_copy, candidate_diff, source_root=source_root)
                        return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_VERIFIED', PATCH_VERIFIED), before_exploit_succeeded=True, after_exploit_blocked=True, tests_passed=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'{apply_msg}; syntax check passed; Blue phase HTTP response shifted from {red_code} to {blue_code}{repair_suffix}'[:320], language=language, applied_diff=clean_applied or (candidate_diff if is_repair_attempt else None), applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
                clean_applied = _pv_attr('_build_clean_applied_diff', _build_clean_applied_diff)(target_copy, candidate_diff, source_root=source_root)
                return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_INCONCLUSIVE', PATCH_INCONCLUSIVE), before_exploit_succeeded=True, after_exploit_blocked=None, tests_passed=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=f'{apply_msg}; Non-asserting PoC exited 0 in both Red and Blue while output changed; add explicit assertion or VULN_CONFIRMED/VULN_MITIGATED marker{repair_suffix}'[:320], language=language, applied_diff=clean_applied if not is_repair_attempt else None, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
            excerpt = _pv_attr('redact_secrets', redact_secrets)((blue_stdout or blue_stderr).strip())[:200]
            return (_pv_attr('PatchVerificationOutcome', PatchVerificationOutcome)(finding_id=finding_id, patch_status=_pv_attr('PATCH_FAILED', PATCH_FAILED), before_exploit_succeeded=True, after_exploit_blocked=False, tests_passed=None, duration_ms=int((_pv_attr('time', time).monotonic() - started) * 1000), summary_excerpt=(f'{apply_msg}; PoC still reproduced vulnerability after patch' + (f': {excerpt}' if excerpt else '') + repair_suffix)[:320], language=language, applied_diff_sha256=applied_diff_sha256, repaired=was_repaired), blue_combined)
        outcome, failure_output = _run_blue_attempt(blue_copy, fix_diff, 'fix.patch', is_repair_attempt=False)
        if not can_repair or outcome.patch_status not in {_pv_attr('PATCH_FAILED', PATCH_FAILED), _pv_attr('PATCH_APPLY_ERROR', PATCH_APPLY_ERROR)} or (outcome.patch_status == _pv_attr('PATCH_APPLY_ERROR', PATCH_APPLY_ERROR) and _pv_attr('_is_non_retryable_patch_error', _is_non_retryable_patch_error)(outcome.summary_excerpt)):
            return outcome
        try:
            repaired_diff = _pv_attr('repair_failed_patch_with_llm', repair_failed_patch_with_llm)(fix_diff, outcome.summary_excerpt, source_root, finding=finding, failure_output=failure_output, llm_service=llm_service, repair_fn=repair_fn)
        except Exception as exc:
            detail = str(exc).strip() or type(exc).__name__
            note = f"; 1-round LLM patch repair failed: {_pv_attr('redact_secrets', redact_secrets)(detail)[:120]}"
            outcome.summary_excerpt = f'{outcome.summary_excerpt}{note}'[:320]
            outcome.duration_ms = int((_pv_attr('time', time).monotonic() - started) * 1000)
            return outcome
        if not repaired_diff:
            return outcome
        retry_blue_copy = tmp_path / 'blue_retry'
        try:
            _pv_attr('_copy_repo_bounded', _copy_repo_bounded)(source_root, retry_blue_copy)
        except (OSError, ValueError) as exc:
            note = f"; repair workspace copy skipped: {_pv_attr('redact_secrets', redact_secrets)(str(exc))[:120]}"
            outcome.summary_excerpt = f'{outcome.summary_excerpt}{note}'[:320]
            outcome.duration_ms = int((_pv_attr('time', time).monotonic() - started) * 1000)
            return outcome
        retry_outcome, _retry_output = _run_blue_attempt(retry_blue_copy, repaired_diff, 'fix.repair.patch', is_repair_attempt=True)
        return retry_outcome


def auto_verify_top_patches(findings: Sequence[Mapping[str, Any]], repo_root: Path, *, max_auto: int=5, poc_runner_factory: Callable[[Mapping[str, Any]], Callable[..., bool]] | None=None, allow_script_red_blue: bool=False, llm_service: Any=None, max_repair_rounds: int=1, repair_fn: Callable[..., str | None] | None=None, **kwargs: Any) -> dict[str, PatchVerificationOutcome]:
    """Verify patches for the top ``max_auto`` live-confirmed Critical/High/Medium findings with unified diffs.

    When ``poc_runner_factory`` is supplied (and no explicit ``poc_runner`` is passed in
    ``kwargs``), a per-finding runner is constructed via ``poc_runner_factory(finding)``.
    When ``allow_script_red_blue=True`` and no HTTP ``poc_runner`` / ``poc_runner_factory``
    is supplied, ``tier_b_script``, ``tier_a_poc``, and ``tier_a_live_verified`` findings
    with both ``fix_diff`` and a runnable Python/shell ``poc_script`` fall back to
    :func:`verify_finding_patch_script_red_blue`.
    """
    if max_auto <= 0:
        return {}
    has_http_transport = poc_runner_factory is not None or kwargs.get('poc_runner') is not None
    use_script_fallback = bool(allow_script_red_blue and (not has_http_transport))
    eligible_tiers = _pv_attr('_LIVE_CONFIRMED_TIERS', _LIVE_CONFIRMED_TIERS) | _pv_attr('_SCRIPT_FALLBACK_TIERS', _SCRIPT_FALLBACK_TIERS) if use_script_fallback else _pv_attr('_LIVE_CONFIRMED_TIERS', _LIVE_CONFIRMED_TIERS)
    eligible: list[Mapping[str, Any]] = []
    for finding in findings:
        tier = str(finding.get('verification_tier') or '').strip().lower()
        sev = str(finding.get('severity') or '').strip().lower()
        critic_verdict = str(finding.get('critic_verdict') or '').strip().lower()
        if tier not in eligible_tiers or sev not in _pv_attr('_TARGET_SEVERITIES', _TARGET_SEVERITIES) or critic_verdict == 'rejected_fp' or (_pv_attr('_resolve_unified_fix_diff', _resolve_unified_fix_diff)(finding) is None):
            continue
        if tier == 'tier_b_script' and _pv_attr('_prepare_poc_script', _prepare_poc_script)(finding.get('poc_script')) is None:
            continue
        eligible.append(finding)
    eligible.sort(key=lambda f: (-_pv_attr('_SEVERITY_RANK', _SEVERITY_RANK).get(str(f.get('severity') or '').strip().lower(), 0), -_pv_attr('_TIER_RANK', _TIER_RANK).get(str(f.get('verification_tier') or '').strip().lower(), 0), str(f.get('finding_id') or f.get('id') or '')))
    outcomes: dict[str, PatchVerificationOutcome] = {}
    for finding in eligible:
        if len(outcomes) >= max_auto:
            break
        fid = str(finding.get('finding_id') or finding.get('id') or 'unknown')
        if fid in outcomes:
            continue
        tier = str(finding.get('verification_tier') or '').strip().lower()
        if use_script_fallback and tier in _pv_attr('_SCRIPT_FALLBACK_TIERS', _SCRIPT_FALLBACK_TIERS) and (_pv_attr('_prepare_poc_script', _prepare_poc_script)(finding.get('poc_script')) is not None):
            outcomes[fid] = _pv_attr('verify_finding_patch_script_red_blue', verify_finding_patch_script_red_blue)(finding, repo_root, timeout_seconds=int(kwargs.get('timeout_seconds', 30)), runner=kwargs.get('runner'), sandbox_runner=kwargs.get('sandbox_runner'), docker_client_factory=kwargs.get('docker_client_factory'), llm_service=llm_service, max_repair_rounds=max_repair_rounds, repair_fn=repair_fn)
            continue
        call_kwargs = dict(kwargs)
        if llm_service is not None:
            call_kwargs['llm_service'] = llm_service
        if poc_runner_factory is not None and call_kwargs.get('poc_runner') is None:
            call_kwargs['poc_runner'] = poc_runner_factory(finding)
        outcomes[fid] = _pv_attr('verify_single_finding_patch', verify_single_finding_patch)(finding, repo_root, **call_kwargs)
    return outcomes
