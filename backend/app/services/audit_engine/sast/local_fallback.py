"""Opt-in, strictly read-only host static SAST fallback when Docker is unavailable.

HARD SECURITY INVARIANT:
- Disabled by default; requires ``SHADOWLENS_ALLOW_HOST_SAST_FALLBACK`` in
  ``{"true", "1", "yes"}``.
- Probes PATH strictly for read-only static scanners: ``semgrep``,
  ``ast-grep``/``sg``, ``gitleaks``, and ``bandit``.
- Executes ONLY read-only argv subprocess calls with ``shell=False``, strict
  timeout, bounded stdout/stderr, and ``cwd`` confined to
  ``project_root.resolve()`` while skipping symlinks that escape the root.
- NEVER enables ``sandbox_exec``, ``sandbox_http``, ``tier_a_poc``, or
  ``tier_b_script``; zero dynamic code execution ever runs on the host.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import posixpath
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO
from urllib.parse import unquote, urlsplit

from ..blackboard.models import SastSignal
from ..extensions.pack_loader import ExternalRuleFile
from ..intelligence._detection import TEST_PATH
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from ..intelligence.search import ast_match, json_events
from ..sandbox.models import ExecResult
from .normalizer import deduplicate_signals, make_signal, normalize_report
from .runner import (
    REPORT_BYTES,
    SCAN_TIMEOUT,
    SKIP_DIRS,
    BaselineScanReport,
    _diagnostics,
    _sanitize_external_error,
    _sanitize_external_signal,
    check_result,
    filter_baseline_signals,
)

HOST_SAST_FALLBACK_ENV = "SHADOWLENS_ALLOW_HOST_SAST_FALLBACK"
HOST_STATIC_FALLBACK_SOURCE = "host_static_fallback"
HOST_STATIC_FALLBACK_CLUSTER_PREFIX = "host_static_fallback:"
HOST_SEMGREP_RULES_ENV = "SHADOWLENS_HOST_SEMGREP_RULES_DIR"
HOST_AST_GREP_RULES_ENV = "SHADOWLENS_HOST_AST_GREP_RULES_DIR"

ALLOWED_HOST_SCANNERS: tuple[str, ...] = ("semgrep", "ast-grep", "gitleaks", "bandit")
_TRUTHY_VALUES = frozenset({"1", "true", "yes"})
DEFAULT_HOST_TIMEOUT = 60.0
DEFAULT_HOST_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_EXPLICIT_TARGETS = 200
_CHUNK_BYTES = 65_536


@dataclass(slots=True)
class _SafeWorkspace:
    root: Path
    raw_root: Path
    files: list[str] = field(default_factory=list)
    languages: set[str] = field(default_factory=set)
    escaped_paths: set[str] = field(default_factory=set)


def is_host_sast_fallback_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True only when the user explicitly opts into read-only host SAST fallback."""
    source = os.environ if env is None else env
    raw = (source.get(HOST_SAST_FALLBACK_ENV) or "").strip().lower()
    return raw in _TRUTHY_VALUES


def probe_host_scanners(
    which: Callable[[str], str | None] = shutil.which,
) -> dict[str, str]:
    """Probe PATH strictly for the allowlisted read-only static scanners."""
    found: dict[str, str] = {}
    for tool in ALLOWED_HOST_SCANNERS:
        if tool == "ast-grep":
            binary = which("ast-grep") or which("sg")
        else:
            binary = which(tool)
        if isinstance(binary, str) and binary.strip():
            found[tool] = binary.strip()
    return found


def _matches_exclude(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    if not patterns:
        return False
    pure = PurePosixPath(rel_posix)
    for pattern in patterns:
        pat = pattern.strip().replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if (
            fnmatch.fnmatch(rel_posix, pat)
            or fnmatch.fnmatch(pure.name, pat)
            or rel_posix == pat.rstrip("/")
            or rel_posix.startswith(pat.rstrip("/") + "/")
        ):
            return True
    return False


def _symlink_escapes_root(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return True
    return not resolved.is_relative_to(root)


def _collect_safe_workspace(
    project_root: Path,
    exclude_patterns: Iterable[str] | None = None,
) -> _SafeWorkspace:
    raw_root = Path(project_root)
    root = raw_root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    patterns = tuple(exclude_patterns or ())
    workspace = _SafeWorkspace(root=root, raw_root=raw_root)

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            entry = current / dirname
            rel_dir = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                if _symlink_escapes_root(entry, root):
                    workspace.escaped_paths.add(rel_dir)
                # Never traverse directory symlinks in host fallback mode.
                continue
            if dirname in SKIP_DIRS or _matches_exclude(rel_dir, patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            entry = current / filename
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                if _symlink_escapes_root(entry, root):
                    workspace.escaped_paths.add(rel)
                    continue
            if (
                SKIP_DIRS.intersection(PurePosixPath(rel).parts)
                or TEST_PATH.search(rel)
                or rel.endswith(".min.js")
                or _matches_exclude(rel, patterns)
            ):
                continue
            workspace.files.append(rel)
            if lang := LANGUAGE_BY_SUFFIX.get(PurePosixPath(rel).suffix.lower()):
                workspace.languages.add(lang)
    return workspace


def _confine_signal_path(
    raw_path: str,
    workspace: _SafeWorkspace,
) -> str | None:
    text = str(raw_path or "").strip()
    if not text:
        return None
    if text.startswith("file:"):
        text = unquote(urlsplit(text).path)
    text = text.replace("\\", "/")

    candidate = Path(text)
    if candidate.is_absolute():
        rel_obj: Path | None = None
        for base in (workspace.root, workspace.raw_root):
            try:
                rel_obj = candidate.relative_to(base)
                break
            except ValueError:
                continue
        if rel_obj is None:
            return None
        norm = posixpath.normpath(rel_obj.as_posix())
    else:
        norm = posixpath.normpath(text.removeprefix("./"))

    if not norm or norm in {".", ".."} or norm.startswith("../") or norm.startswith("/"):
        return None
    if norm in workspace.escaped_paths:
        return None
    parts = PurePosixPath(norm).parts
    if any(part in ("..", "") for part in parts):
        return None

    # Verify every path segment under root stays confined (no escaping symlink).
    walk = workspace.root
    for part in parts:
        walk = walk / part
        if walk.is_symlink() and _symlink_escapes_root(walk, workspace.root):
            return None
    try:
        resolved = (workspace.root / norm).resolve(strict=False)
    except OSError:
        return None
    if not resolved.is_relative_to(workspace.root):
        return None
    return norm


def _redact_host_root(text: str, workspace: _SafeWorkspace) -> str:
    cleaned = text
    for candidate in (str(workspace.root), str(workspace.raw_root)):
        if candidate and candidate in cleaned:
            cleaned = cleaned.replace(candidate, "<repo>")
    return cleaned


def _confined_signal(signal: SastSignal, workspace: _SafeWorkspace) -> SastSignal | None:
    rel = _confine_signal_path(signal.file_path, workspace)
    if rel is None:
        return None
    message = _redact_host_root(signal.message, workspace)
    snippet = _redact_host_root(signal.snippet, workspace)
    return make_signal(
        signal.tool_name,
        signal.rule_id,
        rel,
        signal.line_start,
        signal.line_end,
        message,
        signal.severity,
        cwe=signal.cwe_id,
        snippet=snippet,
    )


def _exec_readonly_argv(
    argv: list[str],
    *,
    cwd: Path,
    timeout: float,
    max_output_bytes: int,
    env: Mapping[str, str] | None = None,
) -> ExecResult:
    """Run a single read-only argv command with shell=False, strict timeout, and bounded I/O."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("Expected a non-empty argv list")
    if any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in argv):
        raise ValueError("Invalid argument in argv list")
    if timeout <= 0 or max_output_bytes < 0:
        raise ValueError("Expected positive timeout and non-negative output limit")

    run_env = {**os.environ, **(dict(env) if env else {})}
    started = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=run_env,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    state = {"remaining": max_output_bytes, "truncated": False}
    lock = threading.Lock()

    def _drain(pipe: IO[bytes] | None, dest: bytearray) -> None:
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(_CHUNK_BYTES)
                if not chunk:
                    break
                with lock:
                    take = min(state["remaining"], len(chunk))
                    if take:
                        dest.extend(chunk[:take])
                        state["remaining"] -= take
                    if take < len(chunk):
                        state["truncated"] = True
        finally:
            with suppress(OSError):
                pipe.close()

    t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_buf), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_buf), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        exit_code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        exit_code = 124
        with suppress(ProcessLookupError, OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
    t_out.join(timeout=2)
    t_err.join(timeout=2)

    return ExecResult(
        exit_code=exit_code,
        stdout=stdout_buf.decode(errors="replace"),
        stderr=stderr_buf.decode(errors="replace"),
        duration_ms=round((time.monotonic() - started) * 1000),
        timed_out=timed_out,
        truncated=bool(state["truncated"]),
    )


def _discover_semgrep_configs(
    languages: set[str],
    env: Mapping[str, str],
) -> list[str]:
    candidates: list[Path] = []
    override = (env.get(HOST_SEMGREP_RULES_ENV) or "").strip()
    if override:
        candidates.append(Path(override))
    candidates.append(Path("/opt/rules/semgrep"))
    for base in candidates:
        if not base.is_dir():
            continue
        lang_dirs = sorted(
            str(entry) for entry in base.iterdir() if entry.is_dir() and entry.name in languages
        )
        if lang_dirs:
            return lang_dirs
        rule_files = sorted(
            str(entry)
            for entry in base.iterdir()
            if entry.is_file() and entry.suffix in {".yml", ".yaml"}
        )
        if rule_files:
            return rule_files
    return []


def _discover_ast_grep_rules(env: Mapping[str, str]) -> list[Path]:
    override = (env.get(HOST_AST_GREP_RULES_ENV) or "").strip()
    if not override:
        return []
    base = Path(override)
    if base.is_file() and base.suffix in {".yml", ".yaml"}:
        return [base]
    if base.is_dir():
        return sorted(p for p in base.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"})
    return []


def _exclude_flags(flag: str, escaped_paths: set[str]) -> list[str]:
    args: list[str] = []
    for name in sorted(SKIP_DIRS | {"*.min.js"} | escaped_paths):
        args.extend([flag, name])
    return args


def _run_bandit_host(
    binary: str,
    workspace: _SafeWorkspace,
    timeout: float,
    max_output_bytes: int,
) -> tuple[list[SastSignal], list[str], str | None]:
    py_files = [
        f
        for f in workspace.files
        if LANGUAGE_BY_SUFFIX.get(PurePosixPath(f).suffix.lower()) == "python"
    ]
    if not py_files:
        return [], [], "No python source files"
    if len(py_files) <= _MAX_EXPLICIT_TARGETS:
        argv = [binary, "-f", "json", "-q", "--", *py_files]
    else:
        excluded = ",".join(
            [*(f"*/{name}/*" for name in sorted(SKIP_DIRS)), *sorted(workspace.escaped_paths)]
        )
        argv = [binary, "-r", ".", "-f", "json", "-q", "-x", excluded]
    result = _exec_readonly_argv(
        argv,
        cwd=workspace.root,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    check_result("bandit", result, (0, 1))
    data = json.loads(result.stdout)
    return normalize_report("bandit", data), _diagnostics(data), None


def _run_gitleaks_host(
    binary: str,
    workspace: _SafeWorkspace,
    timeout: float,
    max_output_bytes: int,
) -> tuple[list[SastSignal], list[str], str | None]:
    with tempfile.TemporaryDirectory(prefix="shadowlens-host-gitleaks-") as tmp_dir:
        report_path = Path(tmp_dir) / "gitleaks.json"
        report_path.write_text("[]", encoding="utf-8")
        argv = [
            binary,
            "detect",
            "--no-git",
            "--source",
            ".",
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
            "--redact",
        ]
        result = _exec_readonly_argv(
            argv,
            cwd=workspace.root,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
        )
        check_result("gitleaks", result, (0,))
        raw = report_path.read_bytes()
        if len(raw) > max_output_bytes:
            raise RuntimeError("gitleaks report exceeded the host output limit")
        return normalize_report("gitleaks", raw), [], None


def _run_semgrep_host(
    binary: str,
    workspace: _SafeWorkspace,
    languages: set[str],
    external_rules: list[ExternalRuleFile],
    timeout: float,
    max_output_bytes: int,
    env: Mapping[str, str],
) -> tuple[list[SastSignal], list[str], str | None]:
    local_configs = _discover_semgrep_configs(languages, env)
    if not local_configs and not external_rules:
        return [], [], "No local offline Semgrep rules available on host"

    signals: list[SastSignal] = []
    errors: list[str] = []
    targets = (
        workspace.files
        if workspace.files and len(workspace.files) <= _MAX_EXPLICIT_TARGETS
        else ["."]
    )
    base_flags = [
        "--json",
        "--metrics=off",
        "--no-git-ignore",
        "--jobs=1",
        "--no-rewrite-rule-ids",
        "--quiet",
        *_exclude_flags("--exclude", workspace.escaped_paths),
    ]
    run_env = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}

    if local_configs:
        config_args: list[str] = []
        for cfg in local_configs:
            config_args.extend(["--config", cfg])
        result = _exec_readonly_argv(
            [binary, *config_args, *base_flags, "--", *targets],
            cwd=workspace.root,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            env=run_env,
        )
        check_result("semgrep", result, (0,))
        data = json.loads(result.stdout)
        signals.extend(normalize_report("semgrep", data))
        errors.extend(_diagnostics(data))

    if external_rules:
        mask_rule_ids = any(rule.mask_rule_ids for rule in external_rules)
        with tempfile.TemporaryDirectory(prefix="shadowlens-host-semgrep-") as tmp_dir:
            ext_configs: list[str] = []
            for rule in external_rules:
                rule_file = Path(tmp_dir) / f"{rule.content_sha256}.yml"
                rule_file.write_text(rule.content, encoding="utf-8")
                ext_configs.extend(["--config", str(rule_file)])
            try:
                result = _exec_readonly_argv(
                    [binary, *ext_configs, *base_flags, "--", *targets],
                    cwd=workspace.root,
                    timeout=timeout,
                    max_output_bytes=max_output_bytes,
                    env=run_env,
                )
                check_result("semgrep", result, (0,))
                data = json.loads(result.stdout)
                signals.extend(
                    _sanitize_external_signal(sig, engine="semgrep", mask_rule_ids=mask_rule_ids)
                    for sig in normalize_report("semgrep", data)
                )
                if _diagnostics(data):
                    errors.append("external_semgrep: scanner reported rule diagnostics")
            except Exception as exc:
                errors.append(f"external_semgrep: {_sanitize_external_error('semgrep', exc)}")
    return signals, errors, None


def _run_ast_grep_host(
    binary: str,
    workspace: _SafeWorkspace,
    external_rules: list[ExternalRuleFile],
    timeout: float,
    max_output_bytes: int,
    env: Mapping[str, str],
) -> tuple[list[SastSignal], list[str], str | None]:
    local_rule_files = _discover_ast_grep_rules(env)
    if not local_rule_files and not external_rules:
        return [], [], "No local ast-grep rules available on host"

    targets = (
        workspace.files
        if workspace.files and len(workspace.files) <= _MAX_EXPLICIT_TARGETS
        else ["."]
    )
    signals: list[SastSignal] = []
    errors: list[str] = []

    def _exec_rule(rule_path: Path, *, mask_rule_ids: bool, external: bool) -> None:
        result = _exec_readonly_argv(
            [binary, "scan", "--rule", str(rule_path), "--json=stream", "--", *targets],
            cwd=workspace.root,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
        )
        check_result("ast_grep", result, (0, 1))
        if result.exit_code and not result.stdout.strip() and result.stderr.strip():
            raise RuntimeError("ast_grep scan failed")
        for item in json_events(result):
            match = ast_match(item)
            raw_sig = make_signal(
                "ast_grep",
                item["ruleId"],
                match.file_path,
                match.line_start,
                match.line_end,
                item.get("message"),
                item.get("severity"),
                snippet=match.text,
            )
            signals.append(
                _sanitize_external_signal(raw_sig, engine="ast_grep", mask_rule_ids=mask_rule_ids)
                if external
                else raw_sig
            )

    for rule_file in local_rule_files:
        _exec_rule(rule_file, mask_rule_ids=False, external=False)

    if external_rules:
        with tempfile.TemporaryDirectory(prefix="shadowlens-host-astgrep-") as tmp_dir:
            for rule in external_rules:
                rule_file = Path(tmp_dir) / f"{rule.content_sha256}.yml"
                rule_file.write_text(rule.content, encoding="utf-8")
                try:
                    _exec_rule(rule_file, mask_rule_ids=rule.mask_rule_ids, external=True)
                except Exception as exc:
                    errors.append(f"external_ast_grep: {_sanitize_external_error('ast_grep', exc)}")
    return signals, errors, None


def _run_host_static_fallback_sync(
    project_root: Path,
    *,
    languages: Iterable[str] | None,
    exclude_patterns: Iterable[str] | None,
    external_rules: Iterable[ExternalRuleFile] | None,
    timeout_seconds: float,
    max_output_bytes: int,
    env: Mapping[str, str],
    which: Callable[[str], str | None],
) -> BaselineScanReport:
    started = time.monotonic()
    report = BaselineScanReport(source=HOST_STATIC_FALLBACK_SOURCE)
    if not is_host_sast_fallback_enabled(env):
        report.tools_skipped[HOST_STATIC_FALLBACK_SOURCE] = (
            f"Disabled by default (set {HOST_SAST_FALLBACK_ENV}=true to opt in)"
        )
        return report

    workspace = _collect_safe_workspace(project_root, exclude_patterns=exclude_patterns)
    detected = (
        {lang.casefold() for lang in languages}
        if languages is not None
        else set(workspace.languages)
    )
    if "tsx" in detected:
        detected.add("typescript")

    scanners = probe_host_scanners(which=which)
    clamped_timeout = max(1.0, min(float(timeout_seconds), float(SCAN_TIMEOUT)))
    clamped_bytes = max(1, min(int(max_output_bytes), REPORT_BYTES))
    ext_list = list(external_rules or ())
    ext_semgrep = [r for r in ext_list if r.engine == "semgrep"]
    ext_ast_grep = [r for r in ext_list if r.engine == "ast_grep"]

    raw_signals: list[SastSignal] = []
    for tool in ALLOWED_HOST_SCANNERS:
        binary = scanners.get(tool)
        if not binary:
            report.tools_skipped[tool] = f"{tool} not found on host PATH"
            continue
        try:
            if tool == "bandit":
                sigs, errs, skip_reason = _run_bandit_host(
                    binary, workspace, clamped_timeout, clamped_bytes
                )
            elif tool == "gitleaks":
                sigs, errs, skip_reason = _run_gitleaks_host(
                    binary, workspace, clamped_timeout, clamped_bytes
                )
            elif tool == "semgrep":
                sigs, errs, skip_reason = _run_semgrep_host(
                    binary,
                    workspace,
                    detected,
                    ext_semgrep,
                    clamped_timeout,
                    clamped_bytes,
                    env,
                )
            else:
                sigs, errs, skip_reason = _run_ast_grep_host(
                    binary,
                    workspace,
                    ext_ast_grep,
                    clamped_timeout,
                    clamped_bytes,
                    env,
                )
        except Exception as exc:
            report.errors.append(f"{tool}: {_redact_host_root(str(exc), workspace)}")
            report.tools_executed.append(tool)
            continue

        if skip_reason:
            report.tools_skipped[tool] = skip_reason
            continue
        raw_signals.extend(sigs)
        report.errors.extend(f"{tool}: {_redact_host_root(msg, workspace)}" for msg in errs)
        report.tools_executed.append(tool)

    confined = [
        cleaned for sig in raw_signals if (cleaned := _confined_signal(sig, workspace)) is not None
    ]
    filtered = filter_baseline_signals(confined)
    deduped = deduplicate_signals(filtered)
    report.signals = [
        sig.model_copy(
            update={
                "cluster_key": (
                    sig.cluster_key
                    if sig.cluster_key.startswith(HOST_STATIC_FALLBACK_CLUSTER_PREFIX)
                    else f"{HOST_STATIC_FALLBACK_CLUSTER_PREFIX}{sig.cluster_key}"
                )
            }
        )
        for sig in deduped
    ]
    report.tools_executed.sort()
    report.errors.sort()
    report.duration_ms = round((time.monotonic() - started) * 1000)
    return report


async def run_host_static_fallback(
    project_root: Path,
    *,
    languages: Iterable[str] | None = None,
    exclude_patterns: Iterable[str] | None = None,
    external_rules: Iterable[ExternalRuleFile] | None = None,
    timeout_seconds: float = DEFAULT_HOST_TIMEOUT,
    max_output_bytes: int = DEFAULT_HOST_MAX_OUTPUT_BYTES,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> BaselineScanReport:
    """Run opt-in read-only static SAST scanners directly on the host without Docker."""
    effective_env = os.environ if env is None else env
    return await asyncio.to_thread(
        _run_host_static_fallback_sync,
        project_root,
        languages=languages,
        exclude_patterns=exclude_patterns,
        external_rules=external_rules,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        env=effective_env,
        which=which,
    )
