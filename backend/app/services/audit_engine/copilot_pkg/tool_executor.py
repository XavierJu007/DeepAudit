"""Grounded tool execution dispatch for Audit Copilot turns."""

from __future__ import annotations

import asyncio
import json
import math
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import AgentTask
from app.utils.redaction import redact_secrets

from ..call_chain_engine import CallSupergraph
from ..intelligence.indexer import CodeIndex
from ..poc_replay_service import replay_in_sandbox
from ..prompt_defense import generate_fence_nonce, wrap_untrusted_code
from ..sandbox.manager import SandboxProtocol
from ..sandbox.models import SandboxSpec
from ..variant_sweeper import _iter_source_files, _read_text_file, validate_custom_pattern
from . import _copilot_attr
from .constants import _MAX_FENCED_INNER_CHARS
from .context_and_tools import _clip_tool_text
from .finding_promotion import _handle_propose_finding
from .source_files import read_source_file_lines


class CopilotToolExecutor:
    """Stateful dispatcher for Copilot's grounded repository, graph, sandbox, and promotion tools."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        task: AgentTask,
        workspace_root: Path,
        finding_id: str | None,
        allow_sandbox: bool,
        promote_findings: bool,
        sandbox_factory: Callable[[SandboxSpec, Path], SandboxProtocol] | None,
        cited_locations: list[dict[str, Any]],
    ) -> None:
        self._db = db
        self._task = task
        self._workspace_root = workspace_root
        self._finding_id = finding_id
        self._allow_sandbox = allow_sandbox
        self._promote_findings = promote_findings
        self._sandbox_factory = sandbox_factory
        self.cited_locations = cited_locations
        self.promoted_findings: list[dict[str, Any]] = []
        self._seen_promoted_ids: set[str] = set()
        self._supergraph: CallSupergraph | None = None

    def _ensure_supergraph(self) -> CallSupergraph:
        if self._supergraph is None:
            code_index_cls = _copilot_attr("CodeIndex", CodeIndex)
            supergraph_cls = _copilot_attr("CallSupergraph", CallSupergraph)
            with code_index_cls(self._workspace_root) as index:
                index.build()
                self._supergraph = supergraph_cls.from_code_index(index)
        return self._supergraph

    async def execute(self, name: str, raw_args: Any) -> tuple[dict[str, Any], str]:
        """Parse tool arguments and dispatch to the matching Copilot tool handler."""
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError:
                return {"error": "Invalid JSON tool arguments"}, "Invalid JSON arguments"
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            args = {}

        if name == "read_code":
            return await self._exec_read_code(args)
        if name == "search_code":
            return await self._exec_search_code(args)
        if name == "trace_call_chain":
            return await self._exec_trace_call_chain(args)
        if name == "sandbox_verify":
            return await self._exec_sandbox_verify(args)
        if name == "propose_finding":
            return await self._exec_propose_finding(args)
        return {"error": f"Unknown tool: {name}"}, f"Unknown tool {name}"

    async def _exec_read_code(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        read_lines_fn = _copilot_attr("read_source_file_lines", read_source_file_lines)
        clip_fn = _copilot_attr("_clip_tool_text", _clip_tool_text)
        max_inner = _copilot_attr("_MAX_FENCED_INNER_CHARS", _MAX_FENCED_INNER_CHARS)
        wrap_fn = _copilot_attr("wrap_untrusted_code", wrap_untrusted_code)

        try:
            raw_start = args.get("start_line")
            raw_end = args.get("end_line")
            if isinstance(raw_start, bool) or isinstance(raw_end, bool):
                raise ValueError("Line bounds must be integers")
            start_val = 1 if raw_start is None else int(raw_start)
            end_val = (start_val + 119) if raw_end is None else int(raw_end)
        except (TypeError, ValueError):
            return {"error": "start_line and end_line must be integers"}, "Invalid line range"
        try:
            rel, lines = await asyncio.to_thread(
                read_lines_fn, self._workspace_root, str(args.get("file_path") or "")
            )
        except (ValueError, FileNotFoundError, OSError) as exc:
            return {"error": str(exc)}, f"Failed to read {args.get('file_path')}: {exc}"
        start = max(1, start_val)
        end = min(len(lines), min(end_val, start + 199))
        excerpt = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
        excerpt = clip_fn(excerpt, max_inner)
        framed_excerpt = wrap_fn(excerpt, label=f"read_code:{rel}", file_path=rel)
        self.cited_locations.append({"file_path": rel, "line_start": start, "line_end": end})
        return (
            {"file_path": rel, "start_line": start, "end_line": end, "content": framed_excerpt},
            f"Read {rel}:{start}-{end}",
        )

    async def _exec_search_code(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        validate_pattern_fn = _copilot_attr("validate_custom_pattern", validate_custom_pattern)
        nonce_fn = _copilot_attr("generate_fence_nonce", generate_fence_nonce)
        iter_files_fn = _copilot_attr("_iter_source_files", _iter_source_files)
        read_text_fn = _copilot_attr("_read_text_file", _read_text_file)
        wrap_fn = _copilot_attr("wrap_untrusted_code", wrap_untrusted_code)

        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "query is required"}, "Empty search query"
        is_regex = bool(args.get("is_regex", False))
        try:
            raw_limit = args.get("max_results")
            if isinstance(raw_limit, bool):
                raise ValueError("max_results must be an integer")
            limit = max(1, min(40, 20 if raw_limit is None else int(raw_limit)))
        except (TypeError, ValueError):
            return {"error": "max_results must be an integer"}, "Invalid max_results"
        try:
            if is_regex:
                cleaned, _ = validate_pattern_fn(query, allow_ast_grep=False)
                compiled = re.compile(cleaned)
            else:
                compiled = re.compile(re.escape(query))
        except (ValueError, re.error) as exc:
            return {"error": str(exc)}, f"Rejected search regex: {exc}"

        workspace_root = self._workspace_root

        def _do_search() -> list[dict[str, Any]]:
            hits: list[dict[str, Any]] = []
            search_nonce = nonce_fn()
            for rel, abs_path in iter_files_fn(workspace_root):
                src = read_text_fn(abs_path)
                if not src:
                    continue
                for idx, line in enumerate(src, start=1):
                    if compiled.search(line):
                        snippet = wrap_fn(
                            line.strip()[:200],
                            label="search_code",
                            nonce=search_nonce,
                            file_path=rel,
                        )
                        hits.append({"file_path": rel, "line": idx, "text": snippet})
                        if len(hits) >= limit:
                            return hits
            return hits

        hits = await asyncio.to_thread(_do_search)
        return {"matches": hits}, f"Searched '{query[:60]}' -> {len(hits)} hit(s)"

    async def _exec_trace_call_chain(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        symbol_name = str(args.get("symbol_name") or "").strip()
        if not symbol_name:
            return {"error": "symbol_name is required"}, "Missing symbol_name"
        rel_file = str(args.get("file_path") or "").strip() or None
        raw_direction = str(args.get("direction") or "both")
        direction: Literal["incoming", "outgoing", "both"]
        if raw_direction == "incoming":
            direction = "incoming"
        elif raw_direction == "outgoing":
            direction = "outgoing"
        else:
            direction = "both"
        try:
            raw_hops = args.get("max_hops")
            if isinstance(raw_hops, bool):
                raise ValueError("max_hops must be an integer")
            max_hops = max(1, min(6, 4 if raw_hops is None else int(raw_hops)))
        except (TypeError, ValueError):
            return {"error": "max_hops must be an integer"}, "Invalid max_hops"

        def _trace() -> dict[str, Any]:
            graph = self._ensure_supergraph()
            return graph.trace_symbol(
                symbol_name,
                rel_file,
                direction=direction,
                max_hops=max_hops,
                max_nodes=40,
            )

        trace_data = await asyncio.to_thread(_trace)
        node_count = len(trace_data.get("nodes") or [])
        return trace_data, f"Traced {symbol_name} ({direction}) -> {node_count} node(s)"

    async def _exec_sandbox_verify(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        if not self._allow_sandbox:
            return (
                {"error": "Sandbox execution is disabled for this request"},
                "Sandbox disabled",
            )
        replay_fn = _copilot_attr("replay_in_sandbox", replay_in_sandbox)
        redact_fn = _copilot_attr("redact_secrets", redact_secrets)
        nonce_fn = _copilot_attr("generate_fence_nonce", generate_fence_nonce)
        wrap_fn = _copilot_attr("wrap_untrusted_code", wrap_untrusted_code)
        clip_fn = _copilot_attr("_clip_tool_text", _clip_tool_text)
        max_inner = _copilot_attr("_MAX_FENCED_INNER_CHARS", _MAX_FENCED_INNER_CHARS)

        try:
            raw_timeout = args.get("timeout")
            if isinstance(raw_timeout, bool):
                raise ValueError("timeout must be numeric")
            timeout_seconds = 20.0 if raw_timeout in (None, "") else float(raw_timeout)
            if not math.isfinite(timeout_seconds):
                raise ValueError("timeout must be finite")
        except (TypeError, ValueError):
            return {"error": "timeout must be a finite number"}, "Invalid timeout"
        try:
            res = await replay_fn(
                self._workspace_root,
                task_id=self._task.id,
                finding_id=self._finding_id or "copilot",
                script_content=str(args.get("script_content") or ""),
                script_language=str(args.get("script_language") or "python"),
                timeout_seconds=timeout_seconds,
                sandbox_factory=self._sandbox_factory,
            )
        except Exception as exc:
            detail = redact_fn(str(exc))[:240]
            return {"error": f"Sandbox execution failed: {detail}"}, f"Sandbox error: {detail}"
        framed_res = dict(res)
        sb_nonce = nonce_fn()
        for field in ("stdout", "stderr"):
            val = framed_res.get(field)
            if isinstance(val, str) and val.strip():
                framed_res[field] = wrap_fn(
                    clip_fn(val, max_inner // 2),
                    label=f"sandbox_{field}",
                    nonce=sb_nonce,
                )
        return (
            framed_res,
            f"Sandbox ({args.get('script_language', 'python')}) exit={res['exit_code']}",
        )

    async def _exec_propose_finding(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        if not self._promote_findings:
            return (
                {"promoted": False, "error": "Finding promotion is disabled"},
                "Promotion disabled",
            )
        propose_fn = _copilot_attr("_handle_propose_finding", _handle_propose_finding)
        result_payload, promoted_ref, summary = await propose_fn(
            self._db,
            task=self._task,
            workspace_root=self._workspace_root,
            args=args,
        )
        if promoted_ref is not None and promoted_ref["id"] not in self._seen_promoted_ids:
            self._seen_promoted_ids.add(promoted_ref["id"])
            self.promoted_findings.append(promoted_ref)
            self.cited_locations.append(
                {
                    "file_path": promoted_ref["file_path"],
                    "line_start": promoted_ref.get("line_start"),
                    "line_end": promoted_ref.get("line_end"),
                }
            )
        return result_payload, summary


__all__ = ["CopilotToolExecutor"]
