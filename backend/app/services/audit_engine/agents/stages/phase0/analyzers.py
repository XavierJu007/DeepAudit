"""Phase 0 deterministic Wave 14B, artifact, and interprocedural taint analyzers."""

from __future__ import annotations

import asyncio
import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from ....blackboard import CandidateFinding
from ....business_logic_analyzer import (
    analyze_business_logic_anomalies,
    build_business_logic_slice_seeds,
)
from ....fullstack_analyzer import analyze_fullstack_gaps, build_fullstack_slice_seeds
from ....phase0_scheduler import Phase0BatchResult
from ....reachable_sca import analyze_gadget_reachability
from ....route_matrix import extract_route_matrix
from ....second_order_bridge import build_second_order_bridges
from .. import _HIGH_SEVERITIES, _SEVERITY_RANK, _sanitize_ux_value
from . import _resolve_phase0_attr
from .contracts import _Phase0HostMixin

_ARTIFACT_CWE_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("JVM-JNDI-", "CWE-917"),
    ("JVM-DESER-", "CWE-502"),
    ("JVM-SCA-LOG4J", "CWE-502"),
    ("JVM-GADGET-", "CWE-502"),
    ("DOCKER-EXPOSE-", "CWE-200"),
    ("DOCKER-PIPE-SH-", "CWE-494"),
    ("DOCKER-USER-ROOT-", "CWE-250"),
    ("PY-PTH-EXEC-", "CWE-94"),
    ("PY-PYC-EXEC-", "CWE-94"),
    ("PY-PYC-CMD-", "CWE-78"),
    ("PY-PYC-DESER-", "CWE-502"),
    ("PY-SETUP-HOOK-", "CWE-94"),
)


def _norm_rel(value: Any) -> str:
    text = str(value or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text


class Phase0AnalyzersMixin(_Phase0HostMixin):
    """Wave 14B deterministic analyzers, artifact audit, and interprocedural taint analysis."""

    async def _run_wave14b_analyzers(
        self,
        raw_route_matrix: dict[str, Any] | None = None,
        *,
        phase0_result: Phase0BatchResult | None = None,
    ) -> None:
        """Run deterministic Wave 14B analyzers off the event loop, reusing Phase-0 DAG outputs."""
        sanitize_ux = _resolve_phase0_attr("_sanitize_ux_value", _sanitize_ux_value)
        route_matrix = raw_route_matrix
        if route_matrix is None and phase0_result is not None:
            route_matrix = phase0_result.route_matrix
        if route_matrix is None:
            route_fn = _resolve_phase0_attr("extract_route_matrix", extract_route_matrix)
            route_matrix = await asyncio.to_thread(route_fn, self.root)
        raw_routes = (
            route_matrix.get("routes") if isinstance(route_matrix, Mapping) else route_matrix
        )
        scoped_routes = [
            r
            for r in (raw_routes or ())
            if isinstance(r, Mapping)
            and (
                self.in_scope_files is None or _norm_rel(r.get("file_path")) in self.in_scope_files
            )
        ]
        scoped_matrix: dict[str, Any] = (
            {**route_matrix, "routes": scoped_routes}
            if isinstance(route_matrix, Mapping)
            else {"routes": scoped_routes}
        )

        # 1. Storage-mediated second-order bridges & server-only storage counter-evidence.
        if phase0_result is not None:
            so_report = phase0_result.second_order_report
        else:
            so_fn = _resolve_phase0_attr("build_second_order_bridges", build_second_order_bridges)
            so_report = await asyncio.to_thread(
                so_fn,
                self.root,
                route_matrix=scoped_matrix,
                call_supergraph=self.call_supergraph,
            )
        if so_report is not None and hasattr(so_report, "to_dict"):
            so_dict = so_report.to_dict()
            server_only_facts = sanitize_ux(
                list(so_dict.get("server_only_storage_facts") or ())[:60], self.root
            )
            self._server_only_storage_facts = server_only_facts
            self._second_order_seeds = sanitize_ux(so_report.to_slice_seeds()[:40], self.root)
            self.repo_stats["second_order_bridges"] = sanitize_ux(
                {
                    "summary": dict(so_dict.get("summary") or {}),
                    "second_order_chains": list(so_dict.get("second_order_chains") or ())[:60],
                    "server_only_storage_facts": server_only_facts,
                    "notes": list(so_dict.get("notes") or ())[:20],
                },
                self.root,
            )
            if isinstance(self.recon_model, dict) and server_only_facts:
                self.recon_model["server_only_storage_facts"] = list(server_only_facts)

        # 2. Business logic hypotheses (reuse Phase-0 DAG or recon_model output when available).
        bl_anomalies: list[Any]
        if phase0_result is not None:
            bl_anomalies = list(phase0_result.business_logic_anomalies or ())
        elif isinstance(self.recon_model, dict) and "business_logic_anomalies" in self.recon_model:
            bl_anomalies = list(self.recon_model.get("business_logic_anomalies") or ())
        else:
            bl_fn = _resolve_phase0_attr(
                "analyze_business_logic_anomalies", analyze_business_logic_anomalies
            )
            bl_anomalies = await asyncio.to_thread(bl_fn, self.root, scoped_routes)
            if self.in_scope_files is not None:
                bl_anomalies = [
                    a
                    for a in bl_anomalies
                    if isinstance(a, Mapping)
                    and _norm_rel(a.get("file_path")) in self.in_scope_files
                ]
        bl_seeds_fn = _resolve_phase0_attr(
            "build_business_logic_slice_seeds", build_business_logic_slice_seeds
        )
        bl_seeds = bl_seeds_fn({"business_logic_anomalies": bl_anomalies})
        by_kind: dict[str, int] = defaultdict(int)
        for item in bl_anomalies:
            if isinstance(item, Mapping):
                by_kind[str(item.get("kind") or "unknown")] += 1
        self._business_logic_seeds = sanitize_ux(bl_seeds[:40], self.root)
        self.repo_stats["business_logic_hypotheses"] = sanitize_ux(
            {
                "summary": {
                    "anomalies_count": len(bl_anomalies),
                    "seeds_count": len(bl_seeds),
                    "by_kind": dict(sorted(by_kind.items())),
                },
                "anomalies": bl_anomalies[:40],
                "slice_seeds": self._business_logic_seeds,
            },
            self.root,
        )

        # 3. Gadget-chain reachable SCA.
        if phase0_result is not None:
            gadget_report = phase0_result.gadget_report or {}
        else:
            sast_signals: list[Any] = []
            if hasattr(self, "board"):
                board_snap = await self.board.to_snapshot()
                sast_signals = list((board_snap.get("signals") or {}).values())
            gadget_fn = _resolve_phase0_attr(
                "analyze_gadget_reachability", analyze_gadget_reachability
            )
            gadget_report = await asyncio.to_thread(
                gadget_fn,
                self.root,
                call_supergraph=self.call_supergraph,
                sast_signals=sast_signals,
            )
        self.repo_stats["gadget_reachability"] = sanitize_ux(
            {
                "summary": dict(gadget_report.get("summary") or {}),
                "gadgets": list(gadget_report.get("gadgets") or ())[:60],
                "dependencies_count": len(gadget_report.get("dependencies_scanned") or ()),
            },
            self.root,
        )

        # 4. Fullstack frontend <-> backend gaps.
        if phase0_result is not None:
            fs_report = phase0_result.fullstack_report or {}
        else:
            fs_fn = _resolve_phase0_attr("analyze_fullstack_gaps", analyze_fullstack_gaps)
            fs_report = await asyncio.to_thread(fs_fn, self.root, route_matrix=scoped_matrix)
        fs_seeds_fn = _resolve_phase0_attr("build_fullstack_slice_seeds", build_fullstack_slice_seeds)
        fs_seeds = fs_seeds_fn(fs_report)
        self._fullstack_seeds = sanitize_ux(fs_seeds[:40], self.root)
        self.repo_stats["fullstack_gaps"] = sanitize_ux(
            {
                "summary": dict(fs_report.get("summary") or {}),
                "frontend_only_authz_gaps": list(fs_report.get("frontend_only_authz_gaps") or ())[
                    :40
                ],
                "stored_dom_xss_candidates": list(fs_report.get("stored_dom_xss_candidates") or ())[
                    :40
                ],
                "client_sinks": list(fs_report.get("client_sinks") or ())[:40],
                "slice_seeds": self._fullstack_seeds,
            },
            self.root,
        )

        # 5. Interprocedural cross-function taint analysis (best-effort, off the event loop).
        await self._run_interproc_taint_analysis()

    async def _run_artifact_audit(self) -> None:
        """Lazily scan compiled artifacts and Dockerfiles (non-fatal, skipped when empty)."""
        try:
            from ....artifact_auditor import audit_compiled_artifacts as _audit_compiled_artifacts
        except ImportError:
            return
        audit_fn = _resolve_phase0_attr("audit_compiled_artifacts", _audit_compiled_artifacts)
        try:
            report = await asyncio.to_thread(audit_fn, self.root)
        except Exception as exc:
            await self._warn(f"Artifact audit skipped: {exc}")
            return
        if not isinstance(report, Mapping):
            return
        summary = (
            dict(report.get("summary") or {}) if isinstance(report.get("summary"), Mapping) else {}
        )
        raw_findings = [
            dict(item) for item in (report.get("findings") or ()) if isinstance(item, Mapping)
        ]
        artifacts_scanned = list(report.get("artifacts_scanned") or ())
        if int(summary.get("artifacts_scanned") or 0) == 0 and not raw_findings:
            return
        raw_findings.sort(
            key=lambda item: (
                -_SEVERITY_RANK.get(str(item.get("severity") or "").lower(), 0),
                str(item.get("artifact_path") or ""),
                int(item.get("line_start") or 0),
                str(item.get("rule_id") or ""),
            )
        )
        sanitize_ux = _resolve_phase0_attr("_sanitize_ux_value", _sanitize_ux_value)
        cand_cls = _resolve_phase0_attr("CandidateFinding", CandidateFinding)
        safe_artifact_findings = sanitize_ux(raw_findings[:40], self.root)
        self.repo_stats["artifact_audit"] = sanitize_ux(
            {
                "summary": summary,
                "artifacts_scanned": artifacts_scanned[:50],
                "findings": raw_findings[:40],
            },
            self.root,
        )
        # Promote deterministic critical/high compiled-artifact findings to the blackboard
        # so they surface in Findings API, SARIF, HTML reports, and UI with zero LLM cost.
        board = getattr(self, "board", None)
        if board is not None and isinstance(safe_artifact_findings, list):
            seen_keys: set[tuple[str, str, int, str]] = set()
            promoted = 0
            for item in safe_artifact_findings:
                if promoted >= 12 or not isinstance(item, Mapping):
                    continue
                sev = str(item.get("severity") or "").strip().lower()
                if sev not in {"critical", "high"}:
                    continue
                art_path = str(item.get("artifact_path") or "").strip()
                rule_id = str(item.get("rule_id") or "ARTIFACT-RULE").strip()
                line_start = max(1, int(item.get("line_start") or 1))
                indicator = str(item.get("indicator") or "").strip()
                dedup_key = (art_path, rule_id, line_start, indicator)
                if not art_path or dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                cwe_id = str(item.get("cwe_id") or "").strip().upper() or next(
                    (
                        cwe
                        for prefix, cwe in _ARTIFACT_CWE_BY_PREFIX
                        if rule_id.upper().startswith(prefix)
                    ),
                    "",
                )
                title = str(item.get("title") or f"{rule_id} in {art_path}").strip()
                desc = str(item.get("description") or item.get("detail") or title).strip()
                if indicator and indicator not in title:
                    title = f"{title} ({indicator})"
                fid_hash = hashlib.sha256(
                    f"{art_path}:{rule_id}:{line_start}:{indicator}".encode()
                ).hexdigest()[:12]
                cand = cand_cls(
                    finding_id=f"artifact-{fid_hash}",
                    slice_id=None,
                    author_agent_id="artifact-auditor",
                    title=title[:240],
                    vulnerability_type=rule_id,
                    cwe_id=cwe_id or None,
                    severity=sev,
                    file_path=art_path,
                    line_start=line_start,
                    line_end=line_start,
                    summary=f"{desc} [artifact={art_path}, indicator={indicator}]"[:1000],
                    hard_gate_passed=True,
                    critic_verdict="accepted",
                    critic_confidence=0.95,
                    verification_tier="tier_c_static",
                    verification_status="confirmed",
                    verification_artifact={
                        "artifact_audit": dict(item),
                        "deterministic_artifact_finding": True,
                    },
                )
                try:
                    await board.add_finding(cand)
                    promoted += 1
                except ValueError:
                    continue

    async def _run_interproc_taint_analysis(self) -> None:
        self._interproc_taint_chains = []
        self._interproc_sanitized_paths = []
        self._interproc_seeds = []
        if self.call_supergraph is None:
            return
        try:
            from ....interproc_taint import (
                build_interprocedural_taint_report as _build_interproc_report,
            )
        except ImportError as exc:
            await self._warn(f"Interprocedural taint analysis unavailable: {exc}")
            return
        report_fn = _resolve_phase0_attr(
            "build_interprocedural_taint_report", _build_interproc_report
        )
        try:
            report = await asyncio.to_thread(report_fn, self.root, self.call_supergraph)
        except Exception as exc:
            await self._warn(f"Interprocedural taint analysis failed: {exc}")
            return
        if not isinstance(report, Mapping):
            return

        summary = (
            dict(report.get("summary") or {}) if isinstance(report.get("summary"), Mapping) else {}
        )
        raw_chains = [dict(c) for c in (report.get("chains") or ()) if isinstance(c, Mapping)][:40]
        raw_sanitized = [
            dict(s) for s in (report.get("sanitized_paths") or ()) if isinstance(s, Mapping)
        ][:40]

        sanitize_ux = _resolve_phase0_attr("_sanitize_ux_value", _sanitize_ux_value)
        high_sevs = _resolve_phase0_attr("_HIGH_SEVERITIES", _HIGH_SEVERITIES)
        safe_summary = sanitize_ux(summary, self.root)
        safe_chains = sanitize_ux(raw_chains, self.root)
        safe_sanitized = sanitize_ux(raw_sanitized, self.root)

        self._interproc_taint_chains = safe_chains
        self._interproc_sanitized_paths = safe_sanitized
        self.repo_stats["interproc_taint"] = {
            "summary": safe_summary,
            "chains": safe_chains,
            "sanitized_paths": safe_sanitized,
        }

        seeds: list[dict[str, Any]] = []
        for chain in safe_chains:
            if chain.get("sanitized") is True or chain.get("is_sanitized") is True:
                continue
            hops = chain.get("hops") if isinstance(chain.get("hops"), Sequence) else ()
            files: list[str] = []
            raw_files = chain.get("files") if isinstance(chain.get("files"), Sequence) else ()
            for raw in (
                *raw_files,
                chain.get("source_file"),
                chain.get("sink_file"),
                *(h.get("file_path") for h in hops if isinstance(h, Mapping)),
            ):
                if raw:
                    norm = str(raw).replace("\\", "/").lstrip("./")
                    if norm and norm not in files:
                        files.append(norm)
            hop_count = int(chain.get("hop_count") or len(hops) or len(files) or 0)
            if hop_count < 2 or not files:
                continue
            sev = str(chain.get("severity") or "high").strip().lower()
            cwe = str(chain.get("cwe_id") or chain.get("sink_kind") or "taint").strip()
            sink_label = str(chain.get("sink_label") or chain.get("sink_file") or files[-1]).strip()
            entry_pts = [
                str(ep).strip()
                for ep in (
                    chain.get("entry_point"),
                    chain.get("source_symbol"),
                    chain.get("entrypoint_label"),
                )
                if ep
            ]
            seed_item: dict[str, Any] = {
                "slice_type": "call_chain",
                "priority": "P0" if sev in high_sevs else "P1",
                "title": f"Interproc {cwe}: {sink_label}"[:240],
                "target_files": files[:8],
                "entry_points": entry_pts[:4],
            }
            for v2_key in ("access_path", "dispatch_hops", "closure_hops", "step_locations"):
                if chain.get(v2_key) is not None:
                    if v2_key == "access_path":
                        seed_item[v2_key] = chain.get(v2_key)
                    elif isinstance(chain.get(v2_key), Sequence) and not isinstance(
                        chain.get(v2_key), (str, bytes)
                    ):
                        seed_item[v2_key] = list(chain[v2_key])
            seeds.append(seed_item)
            if len(seeds) >= 20:
                break
        self._interproc_seeds = seeds


__all__ = ["Phase0AnalyzersMixin"]
