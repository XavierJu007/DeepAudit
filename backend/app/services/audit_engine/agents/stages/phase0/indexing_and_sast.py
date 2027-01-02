"""CodeIndex builders, baseline SAST execution, taint ingestion, and offline signal seeding."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ....blackboard import SastSignal
from ....call_chain_engine import TracedCallChain
from ....intelligence import CodeIndex
from ....intelligence._detection import TEST_PATH
from ....intelligence.backends import TaintBackendResult, create_taint_backend
from ....sast import BaselineSastRunner
from .. import _SEVERITY_RANK
from . import _resolve_phase0_attr
from .contracts import _Phase0HostMixin

_SANDBOX_SUPPLEMENTAL_RULES = frozenset(
    {
        "template-xss-safe-filter",
        "incomplete-file-uri-denylist",
        "headless-browser-unvalidated-url-scheme",
    }
)


def _build_index(
    root: Path,
    database: Path,
    *,
    exclude_patterns: Any,
    target_files: Any,
    cancel_check: Any,
) -> Any:
    """Build a fresh CodeIndex on a writer thread and close it before returning."""
    code_index_cls = _resolve_phase0_attr("CodeIndex", CodeIndex)
    with code_index_cls(root, database) as writer:
        writer._db.set_progress_handler(cancel_check, 1000)
        return writer.build(exclude_patterns=exclude_patterns, target_files=target_files)


def _open_incremental_index(
    root: Path,
    *,
    exclude_patterns: Any,
    target_files: Any,
    cancel_check: Any,
) -> tuple[Any, Path, dict[str, Any] | None]:
    """Open or update an incremental CodeIndex cache and return its map, path, and stats."""
    code_index_cls = _resolve_phase0_attr("CodeIndex", CodeIndex)
    with code_index_cls.open_incremental(
        root,
        exclude_patterns=exclude_patterns,
        target_files=target_files,
        cancel_check=cancel_check,
    ) as writer:
        stats = writer.incremental_stats
        cache_info = (
            {
                "hit_ratio": float(stats.cache_hit_ratio),
                "reused_files": int(stats.reused_files),
                "reparsed_files": int(stats.reparsed_files),
                "removed_files": int(stats.removed_files),
                "elapsed_ms": float(stats.elapsed_ms),
                "total_files": int(stats.total_files),
            }
            if stats is not None
            else None
        )
        return writer.get_repo_map(), writer.db_path, cache_info


class Phase0SastAndTaintMixin(_Phase0HostMixin):
    """Baseline SAST scan runner, taint backend preparation/ingestion, and offline seeding."""

    async def _seed_offline_signals(self, builtin_sinks: Sequence[dict[str, Any]]) -> int:
        if self.baseline_completed or not self.config.use_offline_vuln_db:
            return 0
        has_sandbox = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        test_path_re = _resolve_phase0_attr("TEST_PATH", TEST_PATH)
        sast_signal_cls = _resolve_phase0_attr("SastSignal", SastSignal)
        # In sandboxed runs, avoid duplicating real SAST signals with generic builtin_sinks,
        # but still surface offline rules covering patterns Semgrep misses (templates / file:// denylists).
        existing_signals = (await self.board.to_snapshot()).get("signals") or {}
        seen_locs = {
            (
                str(s.get("file_path") or "").replace("\\", "/"),
                int(s.get("line_start") or 0),
                str(s.get("cwe_id") or s.get("rule_id") or ""),
            )
            for s in existing_signals.values()
        }
        candidates: list[dict[str, Any]] = []
        for hit in (self.recon_model or {}).get("offline_hits") or ():
            pattern_id = str(hit.get("pattern_id") or "offline_pattern")
            if has_sandbox and pattern_id not in _SANDBOX_SUPPLEMENTAL_RULES:
                continue
            file_path = str(hit.get("file_path") or "").replace("\\", "/")
            if not file_path or test_path_re.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            candidates.append(
                {
                    "tool_name": "offline_vuln_db",
                    "rule_id": pattern_id,
                    "cwe_id": hit.get("cwe_id"),
                    "severity": str(hit.get("severity") or "medium").lower(),
                    "file_path": file_path,
                    "line": max(1, int(hit.get("line") or 1)),
                    "message": str(
                        hit.get("title") or pattern_id or "Offline vulnerability match"
                    ),
                    "snippet": str(hit.get("snippet") or "")[:240],
                }
            )
        if has_sandbox and not candidates:
            return 0
        for bs in () if has_sandbox else builtin_sinks:
            file_path = str(bs.get("file_path") or "").replace("\\", "/")
            if not file_path or test_path_re.search(file_path):
                continue
            if self.in_scope_files is not None and file_path not in self.in_scope_files:
                continue
            rule_id = str(bs.get("pattern_id") or "builtin_sink")
            candidates.append(
                {
                    "tool_name": "builtin_sink",
                    "rule_id": rule_id,
                    "cwe_id": bs.get("cwe_id"),
                    "severity": str(bs.get("severity") or "high").lower(),
                    "file_path": file_path,
                    "line": max(1, int(bs.get("line") or 1)),
                    "message": str(bs.get("title") or rule_id or "Built-in dangerous sink"),
                    "snippet": str(bs.get("snippet") or "")[:240],
                }
            )
        candidates.sort(
            key=lambda item: (
                -_SEVERITY_RANK.get(item["severity"], 0),
                0 if item["tool_name"] == "offline_vuln_db" else 1,
                item["file_path"],
                item["line"],
                item["rule_id"],
            )
        )
        added = 0
        tools_used: set[str] = set()
        for item in candidates:
            if added >= 120:
                break
            loc_key = (item["file_path"], item["line"], str(item["cwe_id"] or item["rule_id"]))
            if loc_key in seen_locs:
                continue
            digest = hashlib.sha256(
                f"{item['tool_name']}:{item['rule_id']}:{item['file_path']}:{item['line']}".encode()
            ).hexdigest()[:16]
            signal_id = f"off-{digest}"
            if signal_id in existing_signals:
                continue
            seen_locs.add(loc_key)
            existing_signals[signal_id] = item
            sig = sast_signal_cls(
                signal_id=signal_id,
                tool_name=item["tool_name"],
                rule_id=item["rule_id"],
                cwe_id=item["cwe_id"],
                severity=item["severity"],
                file_path=item["file_path"],
                line_start=item["line"],
                line_end=item["line"],
                message=item["message"],
                snippet=item["snippet"],
                cluster_key=f"{item['cwe_id'] or item['rule_id']}:{item['file_path']}",
            )
            await self.board.add_signal(sig)
            tools_used.add(item["tool_name"])
            added += 1
        if added > 0 and self.repo_stats.get("baseline_scan_source") != "host_static_fallback":
            if has_sandbox:
                baseline_stats = dict(self.repo_stats.get("baseline_sast") or {})
                tools_executed = list(baseline_stats.get("tools_executed") or ())
                if "offline_vuln_db" not in tools_executed:
                    tools_executed.append("offline_vuln_db")
                baseline_stats["tools_executed"] = tools_executed
                self.repo_stats["baseline_sast"] = baseline_stats
            else:
                self.repo_stats["baseline_sast"] = {
                    "tools_executed": sorted(tools_used),
                    "skipped_reason": "No task sandbox (offline fallback signals seeded)",
                }
        return added

    async def _baseline_scans(self, languages: list[str]) -> None:
        external_rules = self.external_pack.external_rules()
        runner_cls = _resolve_phase0_attr("BaselineSastRunner", BaselineSastRunner)
        sast_runner = (
            runner_cls(self.sandbox, external_rules=external_rules)
            if external_rules
            else runner_cls(self.sandbox)
        )
        baseline = await sast_runner.run(languages)
        self.repo_stats["baseline_sast"] = {
            "tools_executed": baseline.tools_executed,
            "tools_skipped": baseline.tools_skipped,
            "errors": baseline.errors,
            "duration_ms": baseline.duration_ms,
        }
        for signal in baseline.signals:
            if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                await self.board.add_signal(signal)
        for warning in baseline.errors:
            await self._warn(warning)
        if self._taint_engine_skipped():
            return
        await self._prepare_taint(languages)
        if self.taint_ready:
            await self._ingest_taint(await self.taint_backend.run_taint_analysis(self.sandbox))

    async def _prepare_taint(self, languages: list[str]) -> None:
        if self._taint_engine_skipped():
            return
        create_backend = _resolve_phase0_attr("create_taint_backend", create_taint_backend)
        self.taint_backend = create_backend(self.config.engine_mode)
        if self.taint_backend is not None:
            build = await self.taint_backend.build(self.sandbox, languages)
            self.taint_ready = build.available and build.built
            for warning in [*build.warnings, *build.errors]:
                await self._warn(warning)

    async def _ingest_taint(self, result: TaintBackendResult, *, custom: bool = False) -> None:
        for warning in [*result.warnings, *result.errors]:
            await self._warn(warning)
        chain_cls = _resolve_phase0_attr("TracedCallChain", TracedCallChain)
        paths: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        lifted = 0
        existing_chain_ids = {c.chain_id for c in self.call_chains}
        for flow in result.flows:
            locations = " -> ".join(
                f"{s['file_path']}:{s['line']} {s['symbol']}" for s in flow.steps
            )
            paths[flow.rule_id, flow.sink_file, flow.sink_line].add(locations)
            flow_files = list(dict.fromkeys(s["file_path"] for s in flow.steps))
            if len(flow.steps) >= 2 and len(flow_files) >= 2:
                chain_id = f"taint-{flow.backend}-{flow.rule_id}-{flow.sink_file}:{flow.sink_line}"
                if chain_id not in existing_chain_ids:
                    hops: list[dict[str, Any]] = [
                        {
                            "symbol_id": f"{s['file_path']}:{s['line']}:{s['symbol']}",
                            "symbol": s["symbol"],
                            "file_path": s["file_path"],
                            "line": s["line"],
                            "line_start": s["line"],
                            "line_end": s["line"],
                            "edge_kind": "entrypoint" if idx == 0 else "direct",
                        }
                        for idx, s in enumerate(flow.steps)
                    ]
                    self.call_chains.insert(
                        0,
                        chain_cls(
                            chain_id=chain_id,
                            entrypoint_id=hops[0]["symbol_id"],
                            entrypoint_label=flow.source_symbol,
                            entrypoint_file=flow.source_file,
                            sink_id=hops[-1]["symbol_id"],
                            sink_label=f"{flow.sink_file}:{flow.sink_line} {flow.rule_id}",
                            sink_file=flow.sink_file,
                            sink_line=flow.sink_line,
                            hops=hops,
                            files=flow_files,
                            edge_kinds=["direct"] * (len(hops) - 1),
                            guards_along_chain=[],
                            hop_count=len(hops),
                            cwe_id=flow.cwe_id,
                            pattern_id=flow.rule_id,
                            severity=(flow.severity or "high").lower(),
                        ),
                    )
                    existing_chain_ids.add(chain_id)
                    lifted += 1
        if lifted:
            self.repo_stats["call_chains"] = [c.to_dict() for c in self.call_chains[:60]]
        known = (await self.board.to_snapshot())["signals"]
        for signal in result.signals:
            if self.in_scope_files is not None and signal.file_path not in self.in_scope_files:
                continue
            evidence = paths[signal.rule_id, signal.file_path, signal.line_start]
            prior = known.get(signal.signal_id)
            previous = prior["message"].splitlines() if prior else []
            if custom and evidence.difference(previous):
                self.p0_signals.add(signal.signal_id)
            if previous or evidence:
                lines = dict.fromkeys([*previous, *signal.message.splitlines(), *sorted(evidence)])
                signal = signal.model_copy(update={"message": "\n".join(lines)})
            await self.board.add_signal(signal)


__all__ = [
    "Phase0SastAndTaintMixin",
    "_build_index",
    "_open_incremental_index",
]
