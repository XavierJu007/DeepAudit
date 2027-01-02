"""Deterministic Phase 0 scans in an existing network-isolated task sandbox."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Any, TypedDict

from ..blackboard.models import SastSignal
from ..extensions.pack_loader import ExternalRuleFile
from ..intelligence._detection import TEST_PATH
from ..intelligence.indexer import EXCLUDE_DIRS
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from ..intelligence.search import ast_match, json_events, workspace_files
from ..sandbox import ExecResult, SandboxProtocol
from .normalizer import deduplicate_signals, make_signal, normalize_report

REPORT_BYTES = 16 * 1024 * 1024
SCAN_TIMEOUT = 120


class _ScanLimits(TypedDict):
    timeout: float
    max_output_bytes: int


class _SemgrepExecOptions(_ScanLimits):
    workdir: str
    env: dict[str, str]


_EXT_RULES_REL_DIR = ".ext-rules"
_EXT_RULES_SANDBOX_DIR = "/work/.ext-rules"
_EXT_RULE_PATH_RE = re.compile(r"/work/\.ext-rules/[^\s'\",;:)\]}]+")
_HOST_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|/(?:Users|home|var|tmp|private|etc|opt|mnt|srv|root)/)[^\s'\",;:)\]}]+"
)
SKIP_DIRS = EXCLUDE_DIRS | {"fixtures", "testdata", "tests", "test", "__tests__", "spec", "specs"}
LOCKFILES = {
    "requirements.txt",
    "Pipfile.lock",
    "poetry.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "pom.xml",
    "Cargo.lock",
    "composer.lock",
    "Gemfile.lock",
}
TOOL_LANGUAGES = {
    "bandit": {"python"},
    "gosec": {"go"},
    "cppcheck": {"c", "cpp"},
    "phpstan": {"php"},
}
# Pin Go build/module caches into tmpfs, prevent offline network/toolchain fetches,
# match the container's 2-CPU budget, and skip compiler optimizations/inlining when
# `packages.Load` builds stdlib export data inside a 1 GiB sandbox container.
_GOSEC_ENV = {
    "GOCACHE": "/tmp/gocache",
    "GOMODCACHE": "/tmp/gomodcache",
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOTOOLCHAIN": "local",
    "GOMAXPROCS": "2",
    "GOFLAGS": "'-gcflags=all=-N -l'",
}
_GOSEC_EXCLUDE_DIRS = tuple(sorted(name for name in SKIP_DIRS if not name.startswith(".")))
_GOSEC_OFFLINE_ERR_MARKERS = (
    "missing go.sum",
    "goproxy=off",
    "requires go >=",
    "cannot find module providing package",
    "disabled by goproxy=off",
)


@dataclass(slots=True)
class BaselineScanReport:
    signals: list[SastSignal] = field(default_factory=list)
    tools_executed: list[str] = field(default_factory=list)
    tools_skipped: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0
    source: str = "sandbox"


def filter_baseline_signals(signals: Iterable[SastSignal]) -> list[SastSignal]:
    return [
        item
        for item in signals
        if not (
            SKIP_DIRS.intersection(PurePosixPath(item.file_path).parts)
            or TEST_PATH.search(item.file_path)
            or item.file_path.endswith(".min.js")
        )
    ]


def _diagnostics(report: dict[str, Any]) -> list[str]:
    errors = []
    for error in report.get("errors", ()) or ():
        if isinstance(error, dict):
            error = (
                error.get("message") or error.get("long_msg") or error.get("reason") or str(error)
            )
        errors.append(str(error))
    return errors


def _gosec_first_golang_error(report: dict[str, Any]) -> str | None:
    golang_errors = report.get("Golang errors")
    if not isinstance(golang_errors, dict) or not golang_errors:
        return None
    for entries in golang_errors.values():
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("error"):
                    return str(entry["error"]).strip()
                if entry:
                    return str(entry).strip()
        elif entries:
            return str(entries).strip()
    return None


def check_result(tool: str, result: ExecResult, codes: tuple[int, ...] = (0,)) -> None:
    if result.timed_out:
        raise RuntimeError(f"{tool} timed out")
    if result.truncated:
        raise RuntimeError(f"{tool} report exceeded the sandbox output limit")
    if result.exit_code not in codes:
        message = result.stderr.strip()
        if tool == "semgrep":
            try:
                message = "\n".join(_diagnostics(json.loads(result.stdout))) or message
            except (ValueError, AttributeError):
                pass
        if "panic:" in message and "goroutine " in message:
            panic_lines = [
                line.strip()
                for line in message.splitlines()
                if line.strip() and not line.strip().startswith(("goroutine ", "/"))
            ]
            panic_idx = next((i for i, line in enumerate(panic_lines) if "panic:" in line), 0)
            message = " | ".join(panic_lines[panic_idx : panic_idx + 2])[:300]
        raise RuntimeError(message[:2000] or f"{tool} exited with code {result.exit_code}")


async def run_semgrep(
    sandbox: SandboxProtocol,
    configs: list[str],
    *,
    baseline: bool,
) -> ExecResult:
    args = []
    for config in configs:
        args.extend(["--config", config])
    args.extend(["--json", "--metrics=off", "--no-git-ignore", "--jobs=1", "--no-rewrite-rule-ids"])
    if baseline:
        args.append("--quiet")
        for name in sorted(SKIP_DIRS | {"*.min.js"}):
            args.extend(["--exclude", name])
    args.append("/workspace")
    options: _SemgrepExecOptions = {
        "timeout": SCAN_TIMEOUT,
        "max_output_bytes": REPORT_BYTES,
        "workdir": "/work",
        "env": {"SEMGREP_ENABLE_VERSION_CHECK": "0"},
    }
    result = await sandbox.exec(["semgrep", "--experimental", *args], **options)
    if baseline and result.exit_code and not result.timed_out:
        result = await sandbox.exec(["semgrep", *args], **options)
    return result


class _Skip(Exception):
    pass


def _masked_external_rule_id(engine: str, raw_rule_id: str) -> str:
    digest = sha256(f"{engine}:{raw_rule_id}".encode()).hexdigest()[:12]
    return f"ext:{engine}:{digest}"


def _sanitize_external_message(
    message: str | None,
    *,
    raw_rule_id: str,
    effective_rule_id: str,
    mask_rule_ids: bool,
) -> str:
    text = (message or "").strip()
    if not text:
        return effective_rule_id
    text = _EXT_RULE_PATH_RE.sub("[external-rule]", text)
    text = _HOST_PATH_RE.sub("[redacted-path]", text)
    if mask_rule_ids and raw_rule_id:
        text = text.replace(raw_rule_id, effective_rule_id)
    return text or effective_rule_id


def _sanitize_external_signal(
    signal: SastSignal,
    *,
    engine: str,
    mask_rule_ids: bool,
) -> SastSignal:
    raw_rule_id = signal.rule_id
    effective_rule_id = (
        _masked_external_rule_id(engine, raw_rule_id) if mask_rule_ids else raw_rule_id
    )
    message = _sanitize_external_message(
        signal.message,
        raw_rule_id=raw_rule_id,
        effective_rule_id=effective_rule_id,
        mask_rule_ids=mask_rule_ids,
    )
    return make_signal(
        signal.tool_name,
        effective_rule_id,
        signal.file_path,
        signal.line_start,
        signal.line_end,
        message,
        signal.severity,
        cwe=signal.cwe_id,
        snippet=signal.snippet,
    )


def _sanitize_external_error(engine: str, exc: Exception) -> str:
    detail = str(exc).lower()
    if "timed out" in detail or isinstance(exc, TimeoutError):
        return f"external {engine} scan timed out"
    if "output limit" in detail:
        return f"external {engine} report exceeded the sandbox output limit"
    return f"external {engine} scan failed"


class BaselineSastRunner:
    def __init__(
        self,
        sandbox: SandboxProtocol,
        external_rules: Iterable[ExternalRuleFile] | None = None,
    ):
        self.sandbox = sandbox
        self.external_rules: list[ExternalRuleFile] = list(external_rules or ())
        self._slots = asyncio.Semaphore(2)
        self._gitleaks = asyncio.Lock()
        # Semgrep and gosec each consume ~350-650 MiB (including Go's tmpfs build cache);
        # serialize them so a 1 GiB sandbox container never OOM-thrashes or times out.
        self._heavy_scan = asyncio.Lock()

    @staticmethod
    def _filter_signals(signals: Iterable[SastSignal]) -> list[SastSignal]:
        return filter_baseline_signals(signals)

    async def _cleanup_external_rules(self) -> None:
        task = asyncio.create_task(
            self.sandbox.exec(
                ["rm", "-rf", _EXT_RULES_SANDBOX_DIR],
                workdir="/work",
                timeout=15,
            )
        )
        try:
            await asyncio.shield(task)
        except Exception:
            pass
        except asyncio.CancelledError:
            try:
                await task
            except Exception:
                pass
            raise

    async def _run_external_semgrep(
        self, rules: list[ExternalRuleFile], report: BaselineScanReport
    ) -> None:
        configs: list[str] = []
        mask_rule_ids = any(rule.mask_rule_ids for rule in rules)
        try:
            for rule in rules:
                rel_path = f"{_EXT_RULES_REL_DIR}/{rule.content_sha256}.yml"
                await self.sandbox.write_work_file(rel_path, rule.content)
                configs.append(f"/work/{rel_path}")
            async with self._heavy_scan:
                result = await run_semgrep(self.sandbox, configs, baseline=True)
            check_result("semgrep", result)
            data = json.loads(result.stdout)
            signals = [
                _sanitize_external_signal(sig, engine="semgrep", mask_rule_ids=mask_rule_ids)
                for sig in normalize_report("semgrep", data)
            ]
            if _diagnostics(data):
                report.errors.append("external_semgrep: scanner reported rule diagnostics")
            report.signals.extend(self._filter_signals(signals))
        except Exception as exc:
            report.errors.append(f"external_semgrep: {_sanitize_external_error('semgrep', exc)}")
        report.tools_executed.append("external_semgrep")

    async def _run_external_ast_grep(
        self, rules: list[ExternalRuleFile], report: BaselineScanReport
    ) -> None:
        signals: list[SastSignal] = []
        for rule in rules:
            rel_path = f"{_EXT_RULES_REL_DIR}/{rule.content_sha256}.yml"
            config = f"/work/{rel_path}"
            try:
                await self.sandbox.write_work_file(rel_path, rule.content)
                result = await self.sandbox.exec(
                    ["ast-grep", "scan", "--rule", config, "--json=stream", "--", "/workspace"],
                    workdir="/work",
                    timeout=SCAN_TIMEOUT,
                    max_output_bytes=REPORT_BYTES,
                )
                check_result("ast_grep", result, (0, 1))
                if result.exit_code and not result.stdout.strip() and result.stderr.strip():
                    raise RuntimeError("ast_grep scan failed")
                for item in json_events(result):
                    match = ast_match(item)
                    raw_signal = make_signal(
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
                        _sanitize_external_signal(
                            raw_signal,
                            engine="ast_grep",
                            mask_rule_ids=rule.mask_rule_ids,
                        )
                    )
            except Exception as exc:
                report.errors.append(
                    f"external_ast_grep: {_sanitize_external_error('ast_grep', exc)}"
                )
        if signals:
            report.signals.extend(self._filter_signals(signals))
        report.tools_executed.append("external_ast_grep")

    async def _run_external_rules(self, report: BaselineScanReport) -> None:
        if not self.external_rules:
            return
        semgrep_rules = [rule for rule in self.external_rules if rule.engine == "semgrep"]
        ast_grep_rules = [rule for rule in self.external_rules if rule.engine == "ast_grep"]
        try:
            if semgrep_rules:
                async with self._slots:
                    await self._run_external_semgrep(semgrep_rules, report)
            if ast_grep_rules:
                async with self._slots:
                    await self._run_external_ast_grep(ast_grep_rules, report)
        finally:
            await self._cleanup_external_rules()

    async def _inventory(self) -> tuple[set[str], list[str]]:
        languages, lockfiles = set(), []
        for path in await workspace_files(self.sandbox, SKIP_DIRS):
            if TEST_PATH.search(path):
                continue
            file = PurePosixPath(path)
            if lang := LANGUAGE_BY_SUFFIX.get(file.suffix.lower()):
                languages.add(lang)
            if file.name in LOCKFILES:
                lockfiles.append(file.as_posix())
        return languages, sorted(lockfiles)

    async def _semgrep(self, languages: set[str]) -> ExecResult:
        listing = await self.sandbox.exec(
            ["find", "/opt/rules/semgrep", "-mindepth", "1", "-maxdepth", "1", "-type", "d"]
        )
        if listing.exit_code:
            raise _Skip("Offline Semgrep rule directory unavailable")
        dirs = sorted(
            path for path in listing.stdout.splitlines() if PurePosixPath(path).name in languages
        )
        if not dirs:
            raise _Skip("No bundled Semgrep rules for the detected languages")
        return await run_semgrep(self.sandbox, dirs, baseline=True)

    async def _scan(
        self, tool: str, languages: set[str], lockfiles: list[str]
    ) -> tuple[list[SastSignal], list[str]]:
        required = TOOL_LANGUAGES.get(tool)
        if required and not required.intersection(languages):
            raise _Skip(f"No {'/'.join(sorted(required))} source files")
        if tool == "osv-scanner" and not lockfiles:
            raise _Skip("No supported dependency manifests or lockfiles")
        if tool in {"gosec", "phpstan", "cppcheck"}:
            installed = await self.sandbox.exec(["sh", "-c", 'command -v "$1"', "sh", tool])
            if installed.exit_code:
                raise _Skip(f"{tool} is unavailable in this sandbox image")
        options: _ScanLimits = {"timeout": SCAN_TIMEOUT, "max_output_bytes": REPORT_BYTES}
        if tool == "semgrep":
            async with self._heavy_scan:
                result = await self._semgrep(languages)
        elif tool == "gitleaks":
            async with self._gitleaks:
                await self.sandbox.write_work_file("gitleaks.json", "[]")
                result = await self.sandbox.exec(
                    [
                        "gitleaks",
                        "detect",
                        "--no-git",
                        "--source",
                        "/workspace",
                        "--report-format",
                        "json",
                        "--report-path",
                        "/work/gitleaks.json",
                        "--exit-code",
                        "0",
                        "--redact",
                    ],
                    workdir="/work",
                    **options,
                )
                check_result(tool, result)
                return normalize_report(
                    tool, await self.sandbox.read_work_file("gitleaks.json")
                ), []
        elif tool == "osv-scanner":
            base_cmd = [
                "osv-scanner",
                "scan",
                "--experimental-offline",
                "--skip-git",
                "--format",
                "json",
            ]
            cmd = [*base_cmd]
            for lock in lockfiles:
                cmd.extend(["--lockfile", f"/workspace/{lock}"])
            result = await self.sandbox.exec(cmd, **options)
            if (
                result.exit_code not in (0, 1)
                and "panic:" in result.stderr
                and any(lock.endswith("pnpm-lock.yaml") for lock in lockfiles)
            ):
                safe_locks = [lock for lock in lockfiles if not lock.endswith("pnpm-lock.yaml")]
                if not safe_locks:
                    raise _Skip("osv-scanner skipped unsupported pnpm-lock.yaml format")
                retry_cmd = [*base_cmd]
                for lock in safe_locks:
                    retry_cmd.extend(["--lockfile", f"/workspace/{lock}"])
                result = await self.sandbox.exec(retry_cmd, **options)
            if (
                "could not load db" in result.stderr.lower()
                or "no offline version" in result.stderr.lower()
            ):
                raise _Skip("Offline OSV vulnerability database unavailable")
        elif tool == "bandit":
            excluded = ",".join(f"*/{name}/*" for name in sorted(SKIP_DIRS))
            result = await self.sandbox.exec(
                ["bandit", "-r", "/workspace", "-f", "json", "-q", "-x", excluded], **options
            )
        elif tool == "gosec":
            cmd = [
                "gosec",
                "-fmt=json",
                "-no-fail",
                "-exclude-generated",
                "-tests=false",
                "-concurrency=1",
            ]
            for name in _GOSEC_EXCLUDE_DIRS:
                cmd.extend(["-exclude-dir", name])
            cmd.append("./...")
            async with self._heavy_scan:
                result = await self.sandbox.exec(cmd, env=dict(_GOSEC_ENV), **options)
            if not result.timed_out and not result.stdout.strip():
                stderr_lower = result.stderr.lower()
                if any(marker in stderr_lower for marker in _GOSEC_OFFLINE_ERR_MARKERS):
                    first_line = next(
                        (line.strip() for line in result.stderr.splitlines() if line.strip()),
                        "offline Go module resolution unavailable",
                    )
                    raise _Skip(f"gosec skipped offline: {first_line[:200]}")
        elif tool == "phpstan":
            result = await self.sandbox.exec(
                [
                    "phpstan",
                    "analyse",
                    "--no-progress",
                    "--error-format=json",
                    "--level=0",
                    "/workspace",
                ],
                workdir="/work",
                **options,
            )
        else:
            result = await self.sandbox.exec(
                [
                    "cppcheck",
                    "--enable=warning,style,performance,portability",
                    "--xml",
                    "--xml-version=2",
                    "/workspace",
                ],
                **options,
            )
        # Bandit, OSV, Gosec and PHPStan use exit 1 for a completed scan with findings.
        check_result(tool, result, (0,) if tool in {"semgrep", "cppcheck"} else (0, 1))
        if tool == "cppcheck":
            return normalize_report(tool, result.stderr), []
        data = json.loads(result.stdout)
        if tool == "gosec":
            stats = data.get("Stats") if isinstance(data, dict) else None
            scanned_files = int((stats or {}).get("files", 0)) if isinstance(stats, dict) else 0
            issues = data.get("Issues") if isinstance(data, dict) else None
            if not issues and scanned_files == 0:
                if first_err := _gosec_first_golang_error(data):
                    raise _Skip(f"gosec skipped offline: {first_err[:200]}")
        return normalize_report(tool, data), _diagnostics(data)

    async def run(self, languages: Iterable[str] | None = None) -> BaselineScanReport:
        started = time.monotonic()
        report = BaselineScanReport()
        try:
            detected, lockfiles = await self._inventory()
        except Exception as exc:
            report.errors.append(f"workspace inventory: {exc}")
            detected, lockfiles = set(), []
        if languages is not None:
            detected = {lang.casefold() for lang in languages}
        if "tsx" in detected:
            detected.add("typescript")

        async def scan(tool: str) -> None:
            async with self._slots:
                try:
                    signals, errors = await self._scan(tool, detected, lockfiles)
                except _Skip as exc:
                    report.tools_skipped[tool] = str(exc)
                    return
                except Exception as exc:
                    report.errors.append(f"{tool}: {exc}")
                else:
                    report.signals.extend(self._filter_signals(signals))
                    report.errors.extend(f"{tool}: {msg}" for msg in errors)
                report.tools_executed.append(tool)

        tasks = [scan(tool) for tool in ("semgrep", "gitleaks", "osv-scanner", *TOOL_LANGUAGES)]
        if self.external_rules:
            tasks.append(self._run_external_rules(report))
        await asyncio.gather(*tasks)
        report.signals = deduplicate_signals(report.signals)
        report.tools_executed.sort()
        report.errors.sort()
        report.duration_ms = round((time.monotonic() - started) * 1000)
        return report
