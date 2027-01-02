"""RiskWeightedSlicer entry point orchestrating slice planning and variant expansion."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable
from typing import TYPE_CHECKING, Any

from ...audit_domain import normalize_audit_domain
from ...blackboard import AuditSlice, SastSignal
from ...intelligence._detection import TEST_PATH
from ...scale_scheduler import compute_dynamic_slice_caps
from . import _sl_attr
from .constants import MAX_VARIANT_SLICES
from .deterministic import (
    _append_deterministic_candidates,
    _assign_and_coalesce_slices,
    _plan_quick_profile,
)
from .helpers import _chunks, _domain_slice_label, _key
from .priorities import _build_planning_context
from .synthesizers import (
    _build_call_chain_slices,
    _build_proposal_candidates,
    _build_wave14b_slices,
)

if TYPE_CHECKING:
    from ...intelligence import CodeIndex


class RiskWeightedSlicer:
    """Deterministic slice planner weighting SAST, recon, call-chain, and domain signals."""

    def __init__(
        self,
        audit_profile: str = "deep",
        *,
        max_slices: int | None = None,
        audit_domain: str = "security",
    ):
        if max_slices is not None and max_slices < 0:
            raise ValueError("max_slices must be non-negative")
        self.audit_profile = (
            audit_profile if audit_profile in {"quick", "standard", "deep", "ensemble"} else "deep"
        )
        self.cap = max_slices
        norm_domain_fn = _sl_attr("normalize_audit_domain", normalize_audit_domain)
        domain: str = norm_domain_fn(audit_domain, "security")
        self.audit_domain = domain

    def plan(
        self,
        index: CodeIndex,
        signals: Iterable[SastSignal],
        proposed: Iterable[AuditSlice] = (),
        *,
        p0_signals: Collection[str] = (),
        target_files: Collection[str] | None = None,
        recon_model: dict[str, Any] | None = None,
        call_chains: Iterable[object] | None = None,
        coverage_ledger: Any = None,
        truth_anomalies: Collection[str] = (),
        second_order_seeds: Iterable[dict[str, Any]] = (),
        business_logic_seeds: Iterable[dict[str, Any]] = (),
        fullstack_seeds: Iterable[dict[str, Any]] = (),
        audit_domain: str | None = None,
    ) -> list[AuditSlice]:
        """Plan prioritized, coalesced, and budget-capped audit slices for *index*."""
        second_order_seed_list = list(second_order_seeds or ())
        business_logic_seed_list = list(business_logic_seeds or ())
        fullstack_seed_list = list(fullstack_seeds or ())
        has_proposed = bool(proposed)
        ctx = _build_planning_context(
            index,
            signals,
            has_proposed=has_proposed,
            audit_profile=self.audit_profile,
            default_domain=self.audit_domain,
            p0_signals=p0_signals,
            target_files=target_files,
            recon_model=recon_model,
            call_chains=call_chains,
            coverage_ledger=coverage_ledger,
            truth_anomalies=truth_anomalies,
            has_wave14b_seeds=bool(
                second_order_seed_list or business_logic_seed_list or fullstack_seed_list
            ),
            audit_domain=audit_domain,
        )
        candidates, proposal_count, proposal_file_sets = _build_proposal_candidates(ctx, proposed)
        call_chain_slices = _build_call_chain_slices(
            ctx, call_chains, proposal_file_sets, self.audit_profile
        )
        wave14b_slices = _build_wave14b_slices(
            ctx,
            second_order_seed_list,
            business_logic_seed_list,
            fullstack_seed_list,
            self.audit_profile,
        )
        label_fn = _sl_attr("_domain_slice_label", _domain_slice_label)
        domain_label: str | None = label_fn(ctx.effective_domain)
        is_security_small_repo = ctx.effective_domain == "security" and domain_label is None
        micro_label = domain_label or (
            "Security review" if is_security_small_repo and recon_model is not None else None
        )

        # Quick profile packs all in-scope non-test source files into compact <=6-file slices,
        # prioritizing P0/P1 recon files first for fast single-pass line-by-line review.
        if self.audit_profile == "quick" and recon_model is not None:
            return _plan_quick_profile(
                ctx,
                candidates,
                proposal_count,
                domain_label=domain_label,
                micro_label=micro_label,
                is_security_small_repo=is_security_small_repo,
                has_proposed=has_proposed,
                cap=self.cap,
            )

        _append_deterministic_candidates(
            ctx,
            candidates,
            audit_profile=self.audit_profile,
            recon_model=recon_model,
            domain_label=domain_label,
        )
        return _assign_and_coalesce_slices(
            ctx,
            candidates,
            proposal_count,
            call_chain_slices,
            wave14b_slices,
            audit_profile=self.audit_profile,
            recon_model=recon_model,
            micro_label=micro_label,
            is_security_small_repo=is_security_small_repo,
            cap=self.cap,
        )

    def variants(
        self,
        snapshot: dict[str, Any],
        initial: list[AuditSlice],
    ) -> list[tuple[str, AuditSlice]]:
        """Attribute new matches to their discovering hunter and account for both budgets."""
        audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)
        caps_fn = _sl_attr("compute_dynamic_slice_caps", compute_dynamic_slice_caps)
        max_variants_default = int(_sl_attr("MAX_VARIANT_SLICES", MAX_VARIANT_SLICES))
        test_re = _sl_attr("TEST_PATH", TEST_PATH)
        chunks_fn = _sl_attr("_chunks", _chunks)
        key_fn = _sl_attr("_key", _key)

        covered = {path for item in initial for path in item.target_files}
        author_files: dict[str, set[str]] = defaultdict(set)
        for item in initial:
            if item.assigned_agent_id:
                author_files[item.assigned_agent_id].update(item.target_files)
        existing: dict[str, AuditSlice] = {
            key: audit_slice_cls.model_validate(value)
            for key, value in snapshot.get("slices", {}).items()
            if value["slice_type"] == "variant_expansion"
        }
        reserved_files = {path for item in existing.values() for path in item.target_files}
        skipped_statuses = {"skipped_budget", "skipped_scope"}
        active_variants = sum(s.status not in skipped_statuses for s in existing.values())
        snapshot_files = {
            sig.get("file_path")
            for sig in (snapshot.get("signals") or {}).values()
            if isinstance(sig, dict) and sig.get("file_path")
        }
        variant_total_files = len(covered | snapshot_files)
        max_variant_slices = (
            int(caps_fn(variant_total_files, depth=self.audit_profile)["variant"])
            if variant_total_files > 1000
            else max_variants_default
        )
        available = max_variant_slices - active_variants
        if self.cap is not None:
            active_count = active_variants + sum(
                item.status not in skipped_statuses
                for item in initial
                if item.slice_id not in existing
            )
            available = min(available, max(0, self.cap - active_count))
        matches: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
        signals_by_file: defaultdict[str, set[str]] = defaultdict(set)
        for note in snapshot["custom_rules"]:
            author = note["author_agent_id"]
            payload = note["payload"]
            excluded = author_files[author] if author in author_files else covered
            for key in payload["signal_ids"]:
                signal = snapshot["signals"].get(key)
                if not isinstance(signal, dict):
                    continue
                if signal.get("triage_status", "pending") != "pending":
                    continue
                path = signal["file_path"]
                if path not in excluded and not test_re.search(path):
                    matches[author, payload["rule_name"]].add(path)
                    signals_by_file[path].add(key)
        assigned_variants: set[str] = set()
        result: list[tuple[str, AuditSlice]] = []
        for (author, rule), files in sorted(matches.items()):
            for chunk in chunks_fn(sorted(files - assigned_variants), signals_by_file):
                assigned_variants.update(chunk)
                variant_id: str = key_fn("variant", author, rule, *chunk)
                prior = existing.get(variant_id)
                if prior is not None:
                    result.append((author, prior))
                    continue
                # Partial triage can change the chunk boundaries on resume.
                chunk = [path for path in chunk if path not in reserved_files]
                if not chunk:
                    continue
                next_variant_id: str = key_fn("variant", author, rule, *chunk)
                sl: AuditSlice = audit_slice_cls(
                    slice_id=next_variant_id,
                    slice_type="variant_expansion",
                    title=f"Variants of {rule}",
                    priority="P1",
                    target_files=chunk,
                    signal_ids=sorted(s for p in chunk for s in signals_by_file[p]),
                    status="pending" if available > 0 else "skipped_budget",
                )
                result.append((author, sl))
                available -= 1
        return result
