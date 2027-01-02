"""Core scanner configuration, exclusions, task control, exceptions, and pure helpers."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

# isort: split
from app.core.config import settings
from app.models.audit import AuditTask
from app.services.audit_engine.recon_model import format_recon_prompt_context
from app.services.audit_engine.runtime.gateway import estimate_usage_cost_usd

from . import _sc_attr

logger = logging.getLogger("app.services.scanner")
_REAL_ASYNC_CLIENT = httpx.AsyncClient
_ScanOneResult = tuple[list[str], dict[str, Any], list[dict[str, Any]], dict[str, int]]


class FileTooLargeError(ValueError):
    """Raised when a streamed remote file exceeds the configured byte limit."""


class ScanInputError(ValueError):
    """Actionable scanner error suitable for the task owner."""


class ListingTruncatedError(ScanInputError):
    """列表超过页数上限、结果不完整。

    单独的类型让扫描能区分它和"分支不存在"：后者可以降级到其他分支，
    而前者说明分支存在只是太大，换分支会扫描错误的代码。
    """


class _ScanCancelled(Exception):
    pass


MAX_LIST_PAGES = 500
MAX_CONSECUTIVE_FAILURES = 5


def get_analysis_config(user_config: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    获取分析配置参数（优先使用用户配置，然后使用系统配置）

    Returns:
        包含以下字段的字典:
        - max_analyze_files: 最大分析文件数
        - llm_concurrency: LLM 并发数
        - llm_gap_ms: LLM 请求间隔（毫秒）
    """
    cfg = _sc_attr("settings", settings)
    other_config = {
        k: v for k, v in (user_config or {}).get("otherConfig", {}).items() if v is not None
    }

    return {
        "max_analyze_files": other_config.get("maxAnalyzeFiles", cfg.MAX_ANALYZE_FILES),
        "llm_concurrency": other_config.get("llmConcurrency", cfg.LLM_CONCURRENCY),
        "llm_gap_ms": other_config.get("llmGapMs", cfg.LLM_GAP_MS),
    }


# 排除的目录和文件模式
EXCLUDE_PATTERNS = [
    "node_modules/",
    "vendor/",
    "dist/",
    "build/",
    ".git/",
    "__pycache__/",
    ".pytest_cache/",
    "coverage/",
    ".nyc_output/",
    ".vscode/",
    ".idea/",
    ".vs/",
    "target/",
    "out/",
    "__MACOSX/",
    ".DS_Store",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    ".min.js",
    ".min.css",
]


def should_exclude(path: str, exclude_patterns: list[str] | None = None) -> bool:
    """检查是否应该排除该文件"""
    all_patterns = _sc_attr("EXCLUDE_PATTERNS", EXCLUDE_PATTERNS) + (exclude_patterns or [])
    # 源映射按文件后缀判断，包目录和文件名都可能含有 ".mapper"。
    return path.endswith(".map") or any(pattern in path for pattern in all_patterns)


class TaskControlManager:
    """任务控制管理器 - 用于取消运行中的任务"""

    def __init__(self) -> None:
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._active_tasks: set[str] = set()

    def start_task(self, task_id: str) -> None:
        self._active_tasks.add(task_id)

    def is_active(self, task_id: str) -> bool:
        return task_id in self._active_tasks

    def cancel_task(self, task_id: str) -> None:
        """取消任务"""
        self._cancel_events.setdefault(task_id, asyncio.Event()).set()
        print(f"🛑 任务 {task_id} 已标记为取消")

    def is_cancelled(self, task_id: str) -> bool:
        """检查任务是否被取消"""
        event = self._cancel_events.get(task_id)
        return event is not None and event.is_set()

    async def wait_cancelled(self, task_id: str) -> None:
        await self._cancel_events.setdefault(task_id, asyncio.Event()).wait()

    def cleanup_task(self, task_id: str) -> None:
        """清理已完成任务的控制状态"""
        self._cancel_events.pop(task_id, None)
        self._active_tasks.discard(task_id)


# 全局任务控制器
task_control = TaskControlManager()


def record_scan_failure(task: AuditTask, reason: str) -> None:
    try:
        config = json.loads(task.scan_config or "{}")
    except (ValueError, TypeError):
        config = {}
    config = config if isinstance(config, dict) else {}
    task.scan_config = json.dumps({**config, "failure": reason}, ensure_ascii=False)


def _merge_scan_config_json(raw: str | None, updates: dict[str, Any]) -> str:
    try:
        config = json.loads(raw or "{}")
    except (ValueError, TypeError):
        config = {}
    config = config if isinstance(config, dict) else {}
    return json.dumps({**config, **updates}, ensure_ascii=False)


def build_file_audit_prompt_with_recon(
    cross_file_context: str | None,
    recon_model: dict[str, Any] | None,
    file_path: str,
    *,
    max_chars: int = 1800,
) -> str | None:
    """Append compact Phase 0 recon context targeted to file_path onto cross-file context."""
    base = (cross_file_context or "").strip()
    format_recon = _sc_attr("format_recon_prompt_context", format_recon_prompt_context)
    recon_block = (
        format_recon(
            recon_model,
            target_files=[file_path],
            max_chars=max_chars,
        ).strip()
        if recon_model
        else ""
    )
    if base and recon_block:
        return f"{base}\n\n{recon_block}"
    return base or recon_block or None


def scan_quality(result: Mapping[str, Any]) -> float | None:
    raw_score = result.get("quality_score")
    if raw_score is None:
        return None
    score = float(raw_score)
    if not math.isfinite(score) or not 0 <= score <= 100:
        raise ValueError("无效质量评分")
    return score


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _merge_usage(a: Mapping[str, Any] | None, b: Mapping[str, Any] | None) -> dict[str, int]:
    merged = {"prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0, "total_tokens": 0}
    for part in (a, b):
        if not isinstance(part, dict):
            continue
        for key in merged:
            merged[key] += int(part.get(key) or 0)
    merged["total_tokens"] = max(
        merged["total_tokens"], merged["prompt_tokens"] + merged["completion_tokens"]
    )
    return merged


def _read_local_file(root: Path, rel_path: str, limit: int) -> tuple[bool, str | None]:
    """Read a regular file strictly inside root, respecting limit. Returns (found, content)."""
    if not rel_path or "\x00" in rel_path:
        return False, None
    root_resolved = root.resolve(strict=False)
    candidate = (root / rel_path).resolve(strict=False)
    if not candidate.is_relative_to(root_resolved) or not candidate.is_file():
        return False, None
    if candidate.stat().st_size > limit:
        return True, None
    raw = candidate.read_bytes()
    if len(raw) > limit:
        return True, None
    text = raw.decode("utf-8", errors="replace")
    if len(text) > limit or len(text.encode("utf-8")) > limit:
        return True, None
    return True, text


def _service_provenance(
    service: Any,
    task: AuditTask,
    *,
    commit_sha: str | None = None,
    diff_info: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    model = ""
    provider = ""
    masking_enabled = True
    try:
        cfg = getattr(service, "config", None)
        if cfg is not None:
            model = str(getattr(cfg, "model", "") or "")
            prov = getattr(cfg, "provider", None)
            provider = str(getattr(prov, "value", prov) or "")
    except Exception:
        pass
    resolver = getattr(service, "_resolve_masking", None)
    if callable(resolver) and not inspect.iscoroutinefunction(resolver):
        try:
            policy, _forced = resolver()
            masking_enabled = bool(getattr(policy, "enabled", True))
        except Exception:
            pass
    app_settings = _sc_attr("settings", settings)
    provenance: dict[str, Any] = {
        "core_version": app_settings.SHADOWLENS_CORE_VERSION,
        "commit_sha": commit_sha,
        "branch_name": getattr(task, "branch_name", None),
        "diff_base": getattr(task, "diff_base", None),
        "model": model or None,
        "provider": provider or None,
        "masking_enabled": masking_enabled,
        "policy_version": "v1",
    }
    if diff_info is not None:
        provenance["diff_scope"] = diff_info
    return provenance, model


@dataclass(frozen=True)
class _ScanTotals:
    files: int = 0
    lines: int = 0
    issues: int = 0
    score_sum: float = 0
    scored_files: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    tokens_used: int = 0

    def with_file(
        self,
        lines: int,
        issues: int,
        score: float | None,
        usage: Mapping[str, Any] | None = None,
    ) -> _ScanTotals:
        merge_usage = _sc_attr("_merge_usage", _merge_usage)
        u = merge_usage(usage, None)
        return _ScanTotals(
            files=self.files + 1,
            lines=self.lines + lines,
            issues=self.issues + issues,
            score_sum=self.score_sum + (score or 0),
            scored_files=self.scored_files + (score is not None),
            tokens_prompt=self.tokens_prompt + u["prompt_tokens"],
            tokens_completion=self.tokens_completion + u["completion_tokens"],
            tokens_cached=self.tokens_cached + u["cached_tokens"],
            tokens_used=self.tokens_used + u["total_tokens"],
        )

    def update_task(self, task: AuditTask, *, model: str = "", duration_ms: int = 0) -> None:
        task.scanned_files = self.files
        task.total_lines = self.lines
        task.issues_count = self.issues
        task.quality_score = self.score_sum / self.scored_files if self.scored_files else 100.0
        task.tokens_prompt = self.tokens_prompt
        task.tokens_completion = self.tokens_completion
        task.tokens_cached = self.tokens_cached
        task.tokens_used = self.tokens_used
        task.duration_ms = max(0, int(duration_ms))
        if model and self.tokens_used > 0:
            estimate_cost = _sc_attr("estimate_usage_cost_usd", estimate_usage_cost_usd)
            task.estimated_cost_usd = estimate_cost(
                model, self.tokens_prompt, self.tokens_completion, self.tokens_cached
            )


def _normalize_counter_evidence(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    return []


def _repo_issue_fields(issue: dict[str, Any], lines: list[str], line: int | None) -> dict[str, Any]:
    snippet = issue.get("code_snippet")
    if not snippet or len(snippet.strip()) < 5:
        snippet = "\n".join(lines[max(0, line - 3) : line + 2]) if line else ""
    return {
        "message": issue.get("description") or issue.get("title", "Issue"),
        "code_snippet": snippet,
        "ai_explanation": issue.get("ai_explanation"),
    }
