"""Stage telemetry aggregation, Phase 0 UX stats sync, and architecture plan merge."""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

from .. import _items_from_collection, _sanitize_ux_string, _sanitize_ux_value
from . import _resolve_mc_attr
from .contracts import _MemoryCheckpointHostMixin


class TelemetryAndUxMixin(_MemoryCheckpointHostMixin):
    """Stage telemetry refresh, Phase 0 UX stats sync, and architect artifact merging."""

    def _refresh_stage_telemetry(self, snapshot: dict[str, Any] | None = None) -> None:
        items_fn = _resolve_mc_attr("_items_from_collection", _items_from_collection)
        sanitize_str_fn = _resolve_mc_attr("_sanitize_ux_string", _sanitize_ux_string)
        if snapshot is not None:
            slices = items_fn(snapshot.get("slices"))
            signals = items_fn(snapshot.get("signals"))
            findings = items_fn(snapshot.get("findings"))
        elif hasattr(self, "board") and hasattr(self.board, "_state"):
            state = self.board._state
            slices = items_fn(state.slices)
            signals = items_fn(state.signals)
            findings = items_fn(state.findings)
        else:
            slices, signals, findings = [], [], []

        root = getattr(self, "root", None)
        if signals:
            scan_breakdown = self.repo_stats.get("scan_breakdown")
            if not isinstance(scan_breakdown, dict):
                scan_breakdown = {
                    "files_scanned": int(self.repo_stats.get("indexed_files") or 0),
                    "entrypoints_total": 0,
                    "entrypoint_dir_count": 0,
                    "entrypoint_dirs": [],
                    "dangerous_ops_total": 0,
                    "dangerous_op_categories": 0,
                    "dangerous_ops": [],
                    "signal_rules": [],
                }
                self.repo_stats["scan_breakdown"] = scan_breakdown
            known_labels: dict[str, str] = {}
            for src_rules in (
                (self.recon_model or {}).get("scan_breakdown", {}).get("signal_rules")
                if isinstance(self.recon_model, dict)
                else (),
                scan_breakdown.get("signal_rules") or (),
            ):
                if isinstance(src_rules, list):
                    for row in src_rules:
                        if isinstance(row, dict) and row.get("rule_id") and row.get("label"):
                            known_labels.setdefault(str(row["rule_id"]), str(row["label"]))

            rule_files: dict[str, set[str]] = defaultdict(set)
            rule_hits: dict[str, int] = defaultdict(int)
            rule_triaged: dict[str, int] = defaultdict(int)
            rule_labels: dict[str, str] = {}
            for sig in signals:
                rid = str(sig.get("rule_id") or sig.get("cwe_id") or "signal")
                rule_hits[rid] += 1
                fp = str(sig.get("file_path") or "").strip()
                if fp:
                    rule_files[rid].add(fp)
                if str(sig.get("triage_status") or "pending") != "pending":
                    rule_triaged[rid] += 1
                if rid not in rule_labels:
                    if rid in known_labels:
                        rule_labels[rid] = known_labels[rid]
                    else:
                        first_line = str(sig.get("message") or "").splitlines()[0:1]
                        raw_label = first_line[0].strip() if first_line else rid
                        rule_labels[rid] = sanitize_str_fn(raw_label or rid, root)[:120]

            scan_breakdown["signal_rules"] = [
                {
                    "rule_id": rid,
                    "label": rule_labels.get(rid) or rid,
                    "files_count": len(rule_files[rid]),
                    "hits": hits,
                    "triaged": rule_triaged[rid],
                }
                for rid, hits in sorted(rule_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:50]
            ]

        completed_durations = [
            int(s.get("duration_ms") or 0)
            for s in slices
            if s.get("status") == "completed" and int(s.get("duration_ms") or 0) > 0
        ]
        remaining_count = sum(1 for s in slices if s.get("status") in {"pending", "running"})
        concurrency = max(1, int(getattr(self.config, "max_concurrency", 1) or 1))
        if self.status != "running" or remaining_count == 0 or not completed_durations:
            eta_seconds: int | None = None
        else:
            median_ms = statistics.median(completed_durations[-20:])
            eta_seconds = int(round((median_ms / 1000.0) * remaining_count / concurrency))

        arbitrations = self._arbitrations or self.repo_stats.get("arbitrations") or ()
        nodes = getattr(self, "nodes", {}) or {}
        progress_sig = (
            self.phase,
            self.status,
            sum(1 for s in slices if s.get("status") == "completed"),
            sum(1 for s in slices if s.get("status") == "running"),
            sum(1 for sig in signals if str(sig.get("triage_status") or "pending") != "pending"),
            len(findings),
            sum(1 for f in findings if f.get("critic_verdict") is not None),
            sum(1 for f in findings if f.get("verification_status") is not None),
            sum(getattr(n, "iterations", 0) for n in nodes.values()),
            sum(getattr(n, "tool_calls", 0) for n in nodes.values()),
            len(arbitrations),
        )
        if progress_sig != getattr(self, "_last_progress_signature", None):
            self._last_progress_signature = progress_sig
            self._last_progress_at = datetime.now(UTC).isoformat()

        critic_candidates = [f for f in findings if f.get("author_agent_id") != "artifact-auditor"]
        critic_funnel = {
            "candidates": len(critic_candidates),
            "hard_gate_passed": sum(
                1 for f in critic_candidates if bool(f.get("hard_gate_passed"))
            ),
            "accepted": sum(1 for f in critic_candidates if f.get("critic_verdict") == "accepted"),
            "downgraded": sum(
                1 for f in critic_candidates if f.get("critic_verdict") == "downgraded"
            ),
            "rejected_fp": sum(
                1 for f in critic_candidates if f.get("critic_verdict") == "rejected_fp"
            ),
            "arbitrated": len(arbitrations),
        }

        tier_a_live_verified = 0
        tier_a_poc = 0
        tier_b_script = 0
        tier_c_static = 0
        unreproducible = 0
        unverified = 0
        for finding in findings:
            if finding.get("critic_verdict") == "rejected_fp":
                continue
            tier = str(finding.get("verification_tier") or "unverified")
            if tier == "tier_a_live_verified":
                tier_a_live_verified += 1
            elif tier == "tier_a_poc":
                tier_a_poc += 1
            elif tier == "tier_b_script":
                tier_b_script += 1
            elif tier == "tier_c_static":
                tier_c_static += 1
            elif tier == "unreproducible":
                unreproducible += 1
            else:
                unverified += 1

        dual_proof_summary = self.repo_stats.get("dual_proof_summary")
        dual_proof_verified = (
            int(dual_proof_summary.get("verified_fix") or 0)
            if isinstance(dual_proof_summary, dict)
            else 0
        )

        verification_breakdown: dict[str, int] = {
            "tier_a_poc": tier_a_poc,
            "tier_b_script": tier_b_script,
            "tier_c_static": tier_c_static,
            "unverified": unverified,
            "dual_proof_verified": dual_proof_verified,
        }
        raw_live_cfg = getattr(getattr(self, "config", None), "live_verification", None)
        live_mode_active = (
            isinstance(raw_live_cfg, dict)
            and str(raw_live_cfg.get("mode") or "disabled") != "disabled"
        )
        if (
            tier_a_live_verified > 0
            or unreproducible > 0
            or live_mode_active
            or "blind_live_reproduction" in self.repo_stats
        ):
            verification_breakdown["tier_a_live_verified"] = tier_a_live_verified
            verification_breakdown["unreproducible"] = unreproducible

        slices_completed = sum(s.get("status") == "completed" for s in slices)
        gate_summary = self._refresh_live_confirmation_gate(
            findings, slices_completed=slices_completed
        )
        tracker = getattr(self, "_kv_cache_tracker", None)
        if tracker is not None and callable(getattr(tracker, "to_dict", None)):
            self.repo_stats["kv_cache_telemetry"] = tracker.to_dict()
        stage_tel: dict[str, Any] = {
            "eta_seconds": eta_seconds,
            "last_progress_at": self._last_progress_at,
            "critic_funnel": critic_funnel,
            "verification_breakdown": verification_breakdown,
            "live_confirmation_gate": gate_summary,
        }
        phase_timings = self.repo_stats.get("phase_timings_ms")
        if isinstance(phase_timings, Mapping):
            stage_tel["phase_timings_ms"] = dict(phase_timings)
        kv_tel = self.repo_stats.get("kv_cache_telemetry")
        if isinstance(kv_tel, Mapping):
            stage_tel["kv_cache_telemetry"] = dict(kv_tel)
        self.repo_stats["stage_telemetry"] = stage_tel

    def _sync_phase0_ux_stats(self) -> None:
        if not isinstance(self.recon_model, dict):
            return
        scan_breakdown = self.recon_model.get("scan_breakdown")
        if isinstance(scan_breakdown, dict) and not isinstance(
            self.repo_stats.get("scan_breakdown"), dict
        ):
            self.repo_stats["scan_breakdown"] = deepcopy(scan_breakdown)
        baseline_map = self.recon_model.get("baseline_project_map")
        if isinstance(baseline_map, dict) and not isinstance(
            self.repo_stats.get("project_map"), dict
        ):
            self.repo_stats["project_map"] = deepcopy(baseline_map)
        summary = self.recon_model.get("summary")
        if isinstance(summary, dict) and "poisoning_alerts_count" in summary:
            raw_count = summary.get("poisoning_alerts_count")
            if isinstance(raw_count, int) and not isinstance(raw_count, bool):
                self.repo_stats["poisoning_alerts_count"] = raw_count

    def _apply_architecture_plan_artifacts(self, plan_artifact: dict[str, Any]) -> None:
        sanitize_str_fn = _resolve_mc_attr("_sanitize_ux_string", _sanitize_ux_string)
        sanitize_val_fn = _resolve_mc_attr("_sanitize_ux_value", _sanitize_ux_value)
        root = getattr(self, "root", None)
        raw_recon = plan_artifact.get("entrypoint_reconciliation")
        if isinstance(raw_recon, dict):
            added_items = [
                sanitize_str_fn(str(item), root).strip()
                for item in (raw_recon.get("added_items") or ())
                if str(item).strip()
            ]
            removed_items = [
                sanitize_str_fn(str(item), root).strip()
                for item in (raw_recon.get("removed_items") or ())
                if str(item).strip()
            ]
            self.repo_stats["entrypoint_reconciliation"] = {
                "scanned_count": int(raw_recon.get("scanned_count") or 0),
                "added_from_code": int(raw_recon.get("added_from_code") or 0),
                "removed_non_entrypoints": int(raw_recon.get("removed_non_entrypoints") or 0),
                "final_audit_count": int(raw_recon.get("final_audit_count") or 0),
                "added_items": added_items,
                "removed_items": removed_items,
            }

        raw_flows = plan_artifact.get("high_risk_flows")
        if isinstance(raw_flows, list):
            flows = [
                sanitize_str_fn(str(flow), root).strip() for flow in raw_flows if str(flow).strip()
            ]
            if flows:
                self.repo_stats["high_risk_flows"] = flows

        raw_map = plan_artifact.get("project_map")
        if isinstance(raw_map, dict):
            recon_base_map = (
                self.recon_model.get("baseline_project_map")
                if isinstance(self.recon_model, dict)
                else None
            )
            repo_proj_map = self.repo_stats.get("project_map")
            baseline: dict[str, Any] = (
                deepcopy(recon_base_map)
                if isinstance(recon_base_map, dict)
                else deepcopy(repo_proj_map)
                if isinstance(repo_proj_map, dict)
                else {}
            )
            raw_arch_cj = raw_map.get("crown_jewels")
            arch_cj: dict[str, Any] = raw_arch_cj if isinstance(raw_arch_cj, dict) else {}
            raw_base_cj = baseline.get("crown_jewels")
            base_cj: dict[str, Any] = raw_base_cj if isinstance(raw_base_cj, dict) else {}
            merged_controls = (
                raw_map.get("security_controls")
                if isinstance(raw_map.get("security_controls"), list)
                and raw_map.get("security_controls")
                else baseline.get("security_controls")
                if isinstance(baseline.get("security_controls"), list)
                and baseline.get("security_controls")
                else [
                    {
                        "name": str(d.get("name") or d.get("category") or "control"),
                        "category": str(d.get("category") or "other"),
                        "scope": str(d.get("scope") or ""),
                        "file_path": str(d.get("file_path") or ""),
                        "line": int(d["line_start"]) if d.get("line_start") else None,
                        "status": "verified",
                    }
                    for d in (plan_artifact.get("defense_primitives") or ())
                    if isinstance(d, dict)
                ]
            )
            merged = {
                "source": str(raw_map.get("source") or "architect"),
                "system_overview": (
                    str(raw_map.get("system_overview") or "").strip()
                    or str(baseline.get("system_overview") or "")
                ),
                "modules": (
                    raw_map["modules"]
                    if isinstance(raw_map.get("modules"), list) and raw_map["modules"]
                    else baseline.get("modules") or []
                ),
                "roles_and_identities": (
                    raw_map["roles_and_identities"]
                    if isinstance(raw_map.get("roles_and_identities"), list)
                    and raw_map["roles_and_identities"]
                    else baseline.get("roles_and_identities") or []
                ),
                "trust_boundaries": (
                    raw_map["trust_boundaries"]
                    if isinstance(raw_map.get("trust_boundaries"), list)
                    and raw_map["trust_boundaries"]
                    else baseline.get("trust_boundaries") or []
                ),
                "crown_jewels": {
                    "data_and_storage": (
                        arch_cj["data_and_storage"]
                        if isinstance(arch_cj.get("data_and_storage"), list)
                        and arch_cj["data_and_storage"]
                        else base_cj.get("data_and_storage") or []
                    ),
                    "credentials_and_secrets": (
                        arch_cj["credentials_and_secrets"]
                        if isinstance(arch_cj.get("credentials_and_secrets"), list)
                        and arch_cj["credentials_and_secrets"]
                        else base_cj.get("credentials_and_secrets") or []
                    ),
                },
                "security_controls": merged_controls,
            }
            self.repo_stats["project_map"] = sanitize_val_fn(merged, root)


__all__ = ["TelemetryAndUxMixin"]
