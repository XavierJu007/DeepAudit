"""Patch verification constants, diff normalization, session auth, outcome model, and copy helpers."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import re
import shutil
import stat
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import docker.errors  # type: ignore[import-untyped]
import requests.exceptions  # type: ignore[import-untyped]

from app.services.patch_verification_service import (
    _BENIGN_DIFF_METADATA,
    _FORBIDDEN_PATCH_HEADERS,
    _HUNK_HEADER_RE,
    MAX_PATCH_BYTES,
    _safe_resolve_under_root,
    _validate_patch_rel_path,
)
from app.utils.redaction import redact_secrets

from . import _pv_attr

PATCH_VERIFIED = "patch_verified"


PATCH_FAILED = "patch_failed"


PATCH_APPLY_ERROR = "patch_apply_error"


PATCH_TESTS_FAILED = "tests_failed"


PATCH_STILL_VULNERABLE = "still_vulnerable"


PATCH_INCONCLUSIVE = "inconclusive"


PATCH_SKIPPED = "skipped"


_LIVE_CONFIRMED_TIERS = frozenset({"tier_a_live_verified", "tier_a_poc"})


_SCRIPT_FALLBACK_TIERS = frozenset({"tier_b_script", "tier_a_poc", "tier_a_live_verified"})


_TARGET_SEVERITIES = frozenset({"critical", "high", "medium"})


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_TIER_RANK = {"tier_a_live_verified": 2, "tier_a_poc": 1, "tier_b_script": 0}


_SCRIPT_FENCE_RE = re.compile(
    r"^\s*```(?P<lang>[a-zA-Z0-9_+-]*)\s*\r?\n(?P<body>.*?)\r?\n```\s*$",
    re.DOTALL,
)


_SCRIPT_SYNTAX_ERROR_RE = re.compile(
    r"(?:SyntaxError:|IndentationError:|TabError:|syntax error near unexpected token|line \d+: .*syntax error)",
    re.IGNORECASE,
)


_SHELL_START_RE = re.compile(r"^\s*(?:set\s+-|export\s+\w+=|curl\s+|wget\s+|bash\s+|sh\s+|echo\s+)", re.MULTILINE)


_PY_MARKER_RE = re.compile(r"(?:^\s*(?:import|from|def|class|assert|raise)\b|\bprint\s*\(|\bsys\.)", re.MULTILINE)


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


_DIFF_FENCE_RE = re.compile(
    r"^\s*```(?:diff|patch)?\s*\r?\n(.*?)\r?\n```\s*$",
    re.IGNORECASE | re.DOTALL,
)


_EMBEDDED_DIFF_FENCE_RE = re.compile(
    r"```(?:diff|patch)?\s*\r?\n(.*?)\r?\n```",
    re.IGNORECASE | re.DOTALL,
)


_MAX_REPAIR_FILE_BYTES = 64 * 1024


_MAX_REPAIR_FILES = 5


_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|Digest)\s+(.+)$", re.IGNORECASE)


_UNAUTH_ROLE_RE = re.compile(
    r"\b(?:unauth(?:enticated)?|anonymous|without auth(?:entication)?|no auth(?:entication)?)\b",
    re.IGNORECASE,
)


_ROLE_PICK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "user_b",
        re.compile(r"\b(?:user_b|second user|other user|another user|victim)\b", re.IGNORECASE),
    ),
    (
        "user_a",
        re.compile(
            r"\b(?:authenticated|logged[- ]in|user_a|regular user|member|idor|bola|privilege escalation)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "admin",
        re.compile(r"\b(?:admin|administrator|superuser|privileged|role=admin)\b", re.IGNORECASE),
    ),
)


_PREWARM_BASE_GO_VOLUME = "shadowlens-base-go"


_PREWARM_BASE_LABEL_KEY = "shadowlens.prewarm_base"


_GO_BASE_MOUNT_PATH = "/go-base"


_GO_OFFLINE_FAILURE_EXCLUDE_MARKERS = (
    "--- fail:",
    "fail\t",
    "syntax error",
    "undefined:",
    "cannot use",
    "build failed",
    "[build failed]",
    "compilation failed",
    "type mismatch",
)


_GO_OFFLINE_UNAVAILABLE_MARKERS = (
    "dial tcp",
    "lookup proxy.golang.org",
    "no such host",
    "network is unreachable",
    "disabled by goproxy=off",
    "module lookup disabled",
)


def _find_go_prewarm_base_volume(docker_client_factory: Callable[[], Any]) -> str | None:
    """Return ``shadowlens-base-go`` only if it exists with ``shadowlens.prewarm_base='true'``."""
    client: Any = None
    try:
        client = docker_client_factory()
        vol = client.volumes.get(_pv_attr('_PREWARM_BASE_GO_VOLUME', _PREWARM_BASE_GO_VOLUME))
    except (AttributeError, TypeError, KeyError, docker.errors.DockerException, requests.exceptions.RequestException, OSError):
        return None
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
    attrs = getattr(vol, 'attrs', None)
    labels = attrs.get('Labels') if isinstance(attrs, dict) else None
    if not isinstance(labels, dict) or labels.get(_pv_attr('_PREWARM_BASE_LABEL_KEY', _PREWARM_BASE_LABEL_KEY)) != 'true' or labels.get('shadowlens.managed') == 'true':
        return None
    return _pv_attr('_PREWARM_BASE_GO_VOLUME', _PREWARM_BASE_GO_VOLUME)


def _is_go_offline_module_unavailable(stdout: str, stderr: str) -> bool:
    """Return True only when Go output shows offline module fetch failure with no code/test failure."""
    combined = f'{stdout}\n{stderr}'.lower()
    if any(marker in combined for marker in _pv_attr('_GO_OFFLINE_FAILURE_EXCLUDE_MARKERS', _GO_OFFLINE_FAILURE_EXCLUDE_MARKERS)):
        return False
    return any(marker in combined for marker in _pv_attr('_GO_OFFLINE_UNAVAILABLE_MARKERS', _GO_OFFLINE_UNAVAILABLE_MARKERS))


def _strip_single_diff_fence(text: str) -> str:
    match = _pv_attr('_DIFF_FENCE_RE', _DIFF_FENCE_RE).match(text)
    if match:
        return match.group(1)
    return text


_BARE_HUNK_HEADER_RE = re.compile(r"^@@(?:\s+@@(?:\s.*)?)?\s*$")


def _is_hunk_header_line(line: str) -> bool:
    return line.startswith("@@ ") or line.strip() == "@@"


def _looks_like_unified_diff(text: str) -> bool:
    lines = text.replace('\r\n', '\n').replace('\r', '\n').splitlines()
    has_old = any(ln.startswith('--- ') for ln in lines)
    has_new = any(ln.startswith('+++ ') for ln in lines)
    has_hunk = any(_pv_attr('_is_hunk_header_line', _is_hunk_header_line)(ln) for ln in lines)
    return has_old and has_new and has_hunk or any(ln.startswith('diff --git ') for ln in lines)


def _read_target_file_lines(copy_root: Path, rel_path: str) -> list[str]:
    target = _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, rel_path)
    if not target.exists() or not target.is_file():
        raise ValueError('Target file does not exist')
    raw_bytes = target.read_bytes()
    if b'\x00' in raw_bytes:
        raise ValueError('Binary target files cannot be patched')
    original_text = raw_bytes.decode('utf-8')
    normalized = original_text.replace('\r\n', '\n').replace('\r', '\n')
    orig_lines = normalized.split('\n')
    if normalized.endswith('\n'):
        orig_lines.pop()
    elif normalized == '':
        return []
    return orig_lines


def _normalize_space_change(line: str) -> str:
    normalized: str = _pv_attr('re', re).sub('[ \\t]+', ' ', line.rstrip('\r'))
    return normalized


def _anchor_hunk_lines(orig_lines: Sequence[str], old_lines: Sequence[str], *, search_floor: int, hint_old_start: int | None, ignore_space_change: bool=False) -> int:
    if not old_lines:
        raise ValueError('Hunk has no context or removal lines to anchor')
    old_len = len(old_lines)
    if ignore_space_change:
        norm_orig = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln) for ln in orig_lines]
        target_slice = [_pv_attr('_normalize_space_change', _normalize_space_change)(ln) for ln in old_lines]
    else:
        norm_orig = list(orig_lines)
        target_slice = list(old_lines)
    max_start = len(norm_orig) - old_len
    if max_start < search_floor:
        raise ValueError('Hunk context does not match target file')
    matches = [pos for pos in range(search_floor, max_start + 1) if norm_orig[pos:pos + old_len] == target_slice]
    if not matches:
        raise ValueError('Hunk context does not match target file')
    if len(matches) == 1:
        return matches[0]
    if hint_old_start is None:
        raise ValueError('Bare hunk context matches multiple locations ambiguously')
    hint_idx = max(0, hint_old_start - 1)
    ranked = sorted(matches, key=lambda pos: (abs(pos - hint_idx), pos))
    if abs(ranked[0] - hint_idx) == abs(ranked[1] - hint_idx):
        raise ValueError('Hunk context matches multiple locations ambiguously')
    return ranked[0]


def _normalize_unified_diff_for_workspace(copy_root: Path, fix_diff: str, *, ignore_space_change: bool=False) -> str:
    """Normalize LLM unified diffs against isolated workspace files while keeping all security checks.

    - Synthesizes ``diff --git a/<path> b/<path>`` when ``--- a/...`` + ``+++ b/...`` omit it.
    - Accepts bare ``@@`` hunk headers and inaccurate ``@@ -old,len +new,len @@`` ranges/counts,
      re-anchoring exact context (`` ``) + removal (``-``) lines against the target file copy.
    - Fails closed (raises ``ValueError``) on traversal, symlinks, forbidden headers/modes,
      binary files, empty old lines on existing files, or unmatched/ambiguous context.
    """
    if not isinstance(fix_diff, str) or not fix_diff.strip():
        raise ValueError('Patch is empty')
    if len(fix_diff.encode('utf-8')) > _pv_attr('MAX_PATCH_BYTES', MAX_PATCH_BYTES):
        raise ValueError('Patch exceeds maximum allowed size')
    raw_lines = fix_diff.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    if raw_lines and raw_lines[-1] == '':
        raw_lines.pop()
    out_lines: list[str] = []
    seen_targets: set[str] = set()
    idx = 0
    total = len(raw_lines)
    while idx < total:
        line = raw_lines[idx]
        if not line:
            idx += 1
            continue
        if any(line.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
            raise ValueError('Binary diffs, renames, and copies are not supported')
        has_git_header = False
        git_header_line: str | None = None
        meta_lines: list[str] = []
        if line.startswith('diff --git '):
            parts = line.split()
            if len(parts) != 4:
                raise ValueError('Malformed diff --git header')
            _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(parts[2], strip_prefix='a/')
            _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(parts[3], strip_prefix='b/')
            has_git_header = True
            git_header_line = line
            idx += 1
            while idx < total and (not raw_lines[idx].startswith('--- ')):
                meta = raw_lines[idx]
                if any(meta.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
                    raise ValueError('Binary diffs, renames, and copies are not supported')
                if '120000' in meta and 'mode' in meta:
                    raise ValueError('Symlink mode changes are forbidden in patches')
                if not any(meta.startswith(prefix) for prefix in _pv_attr('_BENIGN_DIFF_METADATA', _BENIGN_DIFF_METADATA)):
                    raise ValueError('Unexpected diff metadata header')
                meta_lines.append(meta)
                idx += 1
            if idx >= total:
                raise ValueError('Incomplete diff header: missing file markers')
            line = raw_lines[idx]
        if not line.startswith('--- '):
            raise ValueError('Malformed unified diff header')
        old_line = line
        old_path = _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(old_line[4:], strip_prefix='a/')
        idx += 1
        if idx >= total or not raw_lines[idx].startswith('+++ '):
            raise ValueError('Malformed unified diff header: missing +++ line')
        new_line = raw_lines[idx]
        new_path = _pv_attr('_validate_patch_rel_path', _validate_patch_rel_path)(new_line[4:], strip_prefix='b/')
        idx += 1
        if old_path is None and new_path is None:
            raise ValueError('Patch entry cannot have /dev/null as both source and target')
        if old_path is not None and new_path is not None and (old_path != new_path):
            raise ValueError('File renames are not supported in patches')
        target = new_path if new_path is not None else old_path
        assert target is not None
        if target in seen_targets:
            raise ValueError('Duplicate target file entry in patch')
        seen_targets.add(target)
        if old_path is not None:
            _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, old_path)
            orig_lines: list[str] | None = _pv_attr('_read_target_file_lines', _read_target_file_lines)(copy_root, old_path)
        else:
            orig_lines = None
        if new_path is not None:
            _pv_attr('_safe_resolve_under_root', _safe_resolve_under_root)(copy_root, new_path)
        if has_git_header:
            assert git_header_line is not None
            out_lines.append(git_header_line)
            out_lines.extend(meta_lines)
        else:
            header_path = new_path if new_path is not None else old_path
            assert header_path is not None
            out_lines.append(f'diff --git a/{header_path} b/{header_path}')
        if old_path is None and (not any(m.startswith('new file mode ') for m in meta_lines)):
            out_lines.append('new file mode 100644')
        if new_path is None and (not any(m.startswith('deleted file mode ') for m in meta_lines)):
            out_lines.append('deleted file mode 100644')
        out_lines.append(old_line)
        out_lines.append(new_line)
        hunk_count = 0
        search_floor = 0
        cumulative_delta = 0
        while idx < total and _pv_attr('_is_hunk_header_line', _is_hunk_header_line)(raw_lines[idx]):
            header_raw = raw_lines[idx]
            match = _pv_attr('_HUNK_HEADER_RE', _HUNK_HEADER_RE).match(header_raw)
            hint_old_start: int | None = None
            section_suffix = ''
            if match:
                hint_old_start = int(match.group(1))
                tail_pos = header_raw.find('@@', 2)
                if tail_pos != -1:
                    section_suffix = header_raw[tail_pos + 2:]
            elif _pv_attr('_BARE_HUNK_HEADER_RE', _BARE_HUNK_HEADER_RE).match(header_raw):
                stripped_tail = header_raw[2:].strip()
                if stripped_tail.startswith('@@'):
                    section_suffix = stripped_tail[2:]
            else:
                raise ValueError('Malformed unified diff hunk header')
            idx += 1
            body_lines: list[str] = []
            while idx < total:
                cur = raw_lines[idx]
                if _pv_attr('_is_hunk_header_line', _is_hunk_header_line)(cur):
                    break
                if cur.startswith('diff --git '):
                    break
                if cur.startswith('--- ') and idx + 1 < total and raw_lines[idx + 1].startswith('+++ '):
                    break
                if any(cur.startswith(prefix) for prefix in _pv_attr('_FORBIDDEN_PATCH_HEADERS', _FORBIDDEN_PATCH_HEADERS)):
                    raise ValueError('Binary diffs, renames, and copies are not supported')
                if cur == '' or cur[0] in {' ', '+', '-'} or cur.startswith('\\ No newline at end of file'):
                    body_lines.append(cur)
                    idx += 1
                    continue
                raise ValueError('Malformed unified diff hunk body')
            while body_lines and body_lines[-1] == '':
                body_lines.pop()
            normalized_body: list[str] = []
            old_lines: list[str] = []
            old_line_count = 0
            new_line_count = 0
            for bline in body_lines:
                if bline.startswith('\\ No newline at end of file'):
                    normalized_body.append(bline)
                    continue
                if bline == '':
                    normalized_body.append(' ')
                    old_lines.append('')
                    old_line_count += 1
                    new_line_count += 1
                    continue
                tag = bline[0]
                text = bline[1:]
                normalized_body.append(bline)
                if tag in {' ', '-'}:
                    old_lines.append(text)
                    old_line_count += 1
                if tag in {' ', '+'}:
                    new_line_count += 1
            if orig_lines is None:
                if old_line_count != 0:
                    raise ValueError('New-file patch cannot contain context or removal lines')
                new_start = 1 if new_line_count > 0 else 0
                out_lines.append(f'@@ -0,0 +{new_start},{new_line_count} @@{section_suffix}')
            else:
                match_idx = _pv_attr('_anchor_hunk_lines', _anchor_hunk_lines)(orig_lines, old_lines, search_floor=search_floor, hint_old_start=hint_old_start, ignore_space_change=ignore_space_change)
                old_start = match_idx + 1
                new_start = match_idx + cumulative_delta if new_line_count == 0 else old_start + cumulative_delta
                cumulative_delta += new_line_count - old_line_count
                search_floor = match_idx + old_line_count
                out_lines.append(f'@@ -{old_start},{old_line_count} +{new_start},{new_line_count} @@{section_suffix}')
            out_lines.extend(normalized_body)
            hunk_count += 1
        if hunk_count == 0:
            raise ValueError('File patch contains no hunks')
    if not out_lines:
        raise ValueError('No valid unified diff hunks found')
    return '\n'.join(out_lines) + '\n'


def _resolve_unified_fix_diff(finding: Mapping[str, Any]) -> str | None:
    """Return unified diff from ``fix_diff``, or unified-diff-formatted ``fix_code`` when ``fix_diff`` is empty/non-diff."""
    raw_diff = finding.get('fix_diff')
    diff_candidate: str | None = None
    if isinstance(raw_diff, str) and raw_diff.strip():
        diff_candidate = _pv_attr('_strip_single_diff_fence', _strip_single_diff_fence)(raw_diff)
        if _pv_attr('_looks_like_unified_diff', _looks_like_unified_diff)(diff_candidate):
            return diff_candidate
    raw_code = finding.get('fix_code')
    if isinstance(raw_code, str) and raw_code.strip():
        code_candidate = _pv_attr('_strip_single_diff_fence', _strip_single_diff_fence)(raw_code)
        if _pv_attr('_looks_like_unified_diff', _looks_like_unified_diff)(code_candidate):
            return code_candidate
    return diff_candidate


def _collect_session_secrets(sessions: Any) -> list[str]:
    if sessions is None:
        return []
    fn = getattr(sessions, 'secret_values', None)
    if not callable(fn):
        return []
    secrets_out: list[str] = []
    for raw in fn() or []:
        text = str(raw or '')
        if len(text) < 4:
            continue
        secrets_out.append(text)
        m = _pv_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(text.strip())
        if m and len(m.group(2).strip()) >= 4:
            secrets_out.append(m.group(2).strip())
    return sorted(set(secrets_out), key=len, reverse=True)


def _scrub_text_with_sessions(text: str, session_secrets: Sequence[str]) -> str:
    out = str(text or '')
    for secret in session_secrets:
        if len(secret) < 4:
            continue
        if secret in out:
            out = out.replace(secret, '[REDACTED]')
        encoded = _pv_attr('urllib', urllib).parse.quote(secret, safe='')
        if len(encoded) >= 6 and encoded != secret and (encoded in out):
            out = out.replace(encoded, '[REDACTED]')
    return _pv_attr('redact_secrets', redact_secrets)(out)


def _resolve_patch_session_auth(finding: Mapping[str, Any], sessions: Any, *, role: str | None=None) -> tuple[str | None, dict[str, str], dict[str, str]]:
    if sessions is None:
        return (None, {}, {})
    roles_fn = getattr(sessions, 'available_roles', None)
    available = [str(r).strip() for r in (roles_fn() if callable(roles_fn) else ()) if str(r).strip()]
    if not available:
        return (None, {}, {})
    available_set = set(available)
    selected: str | None = None
    if role is not None and str(role).strip():
        req_role = str(role).strip()
        if req_role == 'unauth':
            return ('unauth', {}, {})
        if req_role in available_set:
            selected = req_role
    if selected is None:
        explicit = finding.get('role') or finding.get('required_role') or finding.get('auth_role')
        if isinstance(explicit, str) and explicit.strip():
            exp = explicit.strip()
            if exp == 'unauth':
                return ('unauth', {}, {})
            if exp in available_set:
                selected = exp
    if selected is None:
        precond = finding.get('attack_preconditions')
        precond_text = ' '.join(str(x) for x in precond) if isinstance(precond, list) else str(precond or '')
        haystack = ' '.join(str(x or '') for x in (finding.get('title'), finding.get('summary'), precond_text))
        if _pv_attr('_UNAUTH_ROLE_RE', _UNAUTH_ROLE_RE).search(haystack):
            return ('unauth', {}, {})
        for cand_role, pat in _pv_attr('_ROLE_PICK_PATTERNS', _ROLE_PICK_PATTERNS):
            if pat.search(haystack):
                if cand_role in available_set:
                    selected = cand_role
                    break
                if cand_role == 'user_a':
                    for fb in ('user_b', 'member', 'admin'):
                        if fb in available_set:
                            selected = fb
                            break
                    if selected is not None:
                        break
    if selected is None:
        selected = next((r for r in ('user_a', 'user_b', 'admin') if r in available_set), available[0])
    if selected == 'unauth':
        return ('unauth', {}, {})
    as_headers = getattr(sessions, 'as_headers', None)
    as_cookies = getattr(sessions, 'as_cookies', None)
    headers = dict(as_headers(selected) or {}) if callable(as_headers) else {}
    cookies = dict(as_cookies(selected) or {}) if callable(as_cookies) else {}
    return (selected, headers, cookies)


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
    applied_diff: str | None = None
    applied_diff_sha256: str | None = None
    repaired: bool = False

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
            "applied_diff": self.applied_diff,
            "applied_diff_sha256": self.applied_diff_sha256,
            "repaired": self.repaired,
        }


def _copy_repo_bounded(source_root: Path, dest_dir: Path, *, max_files: int=_DEFAULT_MAX_COPY_FILES, max_bytes: int=_DEFAULT_MAX_COPY_BYTES) -> None:
    """Copy regular files only, excluding .git/node_modules/__pycache__ and symlinks."""
    root = Path(source_root).resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied_files = 0
    copied_bytes = 0
    for folder, dirs, files, dir_fd in _pv_attr('os', os).fwalk(root, follow_symlinks=False):
        rel = Path(folder).relative_to(root)
        target_dir = dest_dir if rel == Path('.') else dest_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        kept_dirs: list[str] = []
        for dirname in dirs:
            if dirname in _pv_attr('_COPY_EXCLUDED_DIRS', _COPY_EXCLUDED_DIRS):
                continue
            try:
                dmeta = _pv_attr('os', os).stat(dirname, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if _pv_attr('stat', stat).S_ISDIR(dmeta.st_mode):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for filename in files:
            if filename == '.git':
                continue
            try:
                meta = _pv_attr('os', os).stat(filename, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if not _pv_attr('stat', stat).S_ISREG(meta.st_mode):
                continue
            copied_files += 1
            if copied_files > max_files:
                raise ValueError(f'Repository exceeds bounded copy limit ({max_files} files)')
            copied_bytes += meta.st_size
            if copied_bytes > max_bytes:
                raise ValueError(f'Repository exceeds bounded copy limit ({max_bytes} bytes)')
            try:
                fd = _pv_attr('os', os).open(filename, _pv_attr('os', os).O_RDONLY | _pv_attr('os', os).O_NOFOLLOW | _pv_attr('os', os).O_NONBLOCK, dir_fd=dir_fd)
            except OSError:
                continue
            with _pv_attr('os', os).fdopen(fd, 'rb') as src:
                fmeta = _pv_attr('os', os).fstat(fd)
                if not _pv_attr('stat', stat).S_ISREG(fmeta.st_mode):
                    continue
                dst_path = target_dir / filename
                with dst_path.open('wb') as dst:
                    _pv_attr('shutil', shutil).copyfileobj(src, dst)
                mode = _pv_attr('stat', stat).S_IMODE(fmeta.st_mode)
                exec_bits = 73 if mode & 64 else 0
                _pv_attr('os', os).chmod(dst_path, 420 | exec_bits)


def _all_removed_lines_match_uniquely(copy_root: Path, file_patches: Sequence[Any]) -> bool:
    """Return True iff every hunk on an existing file has non-empty ``-`` lines matching uniquely after space-change normalization."""
    for fpatch in file_patches:
        if fpatch.old_path is None:
            continue
        try:
            orig_lines = _pv_attr('_read_target_file_lines', _read_target_file_lines)(copy_root, fpatch.old_path)
        except (OSError, UnicodeDecodeError, ValueError):
            return False
        counts = Counter(key for ln in orig_lines if (key := _pv_attr('_normalize_space_change', _normalize_space_change)(ln).strip()))
        for hunk in fpatch.hunks:
            removed = [text for tag, text in hunk.lines if tag == '-']
            if not removed:
                return False
            for line in removed:
                key = _pv_attr('_normalize_space_change', _normalize_space_change)(line).strip()
                if not key or counts.get(key, 0) != 1:
                    return False
    return True


def _run_awaitable_sync(awaitable: Any) -> Any:
    try:
        _pv_attr('asyncio', asyncio).get_running_loop()
    except RuntimeError:
        return _pv_attr('asyncio', asyncio).run(awaitable)

    async def _wrap() -> Any:
        return await awaitable
    with _pv_attr('concurrent', concurrent).futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_pv_attr('asyncio', asyncio).run, _wrap()).result()
