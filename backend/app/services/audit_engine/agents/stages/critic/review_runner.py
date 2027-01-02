"""Single-finding, batched Critic, and pooled review/verification loop orchestration."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any

from app.services.llm.types import FatalLLMError

from ....framework_truth import format_truth_prompt_digest
from ....intelligence._detection import TEST_PATH
from ....review_batcher import group_findings_for_critic
from ....runtime import ModelRole
from ....runtime.gateway import is_recoverable_error
from ...prompts import VERIFIER_SYSTEM_PROMPT, is_chinese_output, select_critic_prompt
from .. import (
    _SEVERITY_RANK,
    _VERIFIER_OUTPUT_LIMIT_GUARD,
    _VERIFIER_OUTPUT_LIMIT_GUARD_ZH,
    _candidate_test_files,
    _collect_related_candidates,
    _is_verification_complete,
    _should_fast_path_verifier,
)
from . import _resolve_critic_attr
from .contracts import _CriticHostMixin


class CriticReviewRunnerMixin(_CriticHostMixin):
    """Single-finding review, batched critic review with fallback, and review pool runner."""

    async def _review_one(
        self,
        finding: dict[str, Any],
        *,
        verify: bool,
        candidate_tests: dict[str, list[str]],
    ) -> dict[str, Any] | None:
        should_fast_path = _resolve_critic_attr(
            "_should_fast_path_verifier", _should_fast_path_verifier
        )
        is_zh = _resolve_critic_attr("is_chinese_output", is_chinese_output)
        guard_zh = _resolve_critic_attr(
            "_VERIFIER_OUTPUT_LIMIT_GUARD_ZH", _VERIFIER_OUTPUT_LIMIT_GUARD_ZH
        )
        guard_en = _resolve_critic_attr(
            "_VERIFIER_OUTPUT_LIMIT_GUARD", _VERIFIER_OUTPUT_LIMIT_GUARD
        )
        verifier_prompt = _resolve_critic_attr("VERIFIER_SYSTEM_PROMPT", VERIFIER_SYSTEM_PROMPT)
        model_role = _resolve_critic_attr("ModelRole", ModelRole)
        collect_related = _resolve_critic_attr(
            "_collect_related_candidates", _collect_related_candidates
        )
        format_truth = _resolve_critic_attr(
            "format_truth_prompt_digest", format_truth_prompt_digest
        )
        select_prompt = _resolve_critic_attr("select_critic_prompt", select_critic_prompt)

        ids = [finding["finding_id"]]
        role = "verifier" if verify else "critic"
        if verify and should_fast_path(finding, audit_domain=self.audit_domain):
            fast_res = await self._apply_low_info_static_fast_path(ids[0])
            return fast_res if isinstance(fast_res, dict) else None
        checkpoint = self.finding_checkpoints.get((role, ids[0]))
        if checkpoint:
            submitted = {a.get("finding_id") for a in checkpoint["state"]["submitted_artifacts"]}
            if set(checkpoint["finding_ids"]) - submitted != set(ids):
                checkpoint = None
        files = {step["file_path"] for step in finding["evidence_chain"]}
        digest = await self.board.render_prompt_digest(relevant_files=files)
        prompt_findings = [finding]
        if not verify:
            prompt_findings = await self._annotate_triage_memory_matches([finding])
            finding = prompt_findings[0]
        task = {
            "finding_ids": ids,
            "blackboard_digest": digest,
            "findings": await self._packet(prompt_findings),
        }
        if self.shared_context_prefix and not verify:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if not verify and (template_meta := self._prompt_template_meta()):
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        if verify:
            sandbox_dynamic = (
                self.sandbox is not None and self.config.verification_level == "sandbox"
            )
            task["candidate_test_files"] = candidate_tests.get(finding["file_path"], [])
            task["sandbox_available"] = sandbox_dynamic
            task["sandbox_tests_available"] = sandbox_dynamic
            auth_bootstrap = await self._detect_auth_bootstrap(finding)
            if auth_bootstrap is not None:
                task["auth_bootstrap"] = auth_bootstrap
            shared_app = self._shared_live_app
            if shared_app is not None and shared_app.ready:
                task["SHARED_TARGET_URL"] = shared_app.base_url
                task["shared_live_app"] = {
                    "SHARED_TARGET_URL": shared_app.base_url,
                    "framework": shared_app.framework,
                    "routes_hint": list(shared_app.routes_hint[:20]),
                    "instruction": (
                        f"A live {shared_app.framework} target is already running at "
                        f"{shared_app.base_url}. Issue real HTTP requests against "
                        "SHARED_TARGET_URL (do not launch duplicate servers) and record "
                        "method, URL, headers/body, HTTP status, and response excerpt."
                    ),
                }
            task["verifier_output_limit_guard"] = (
                guard_zh if is_zh(self.config.output_language) else guard_en
            )
            verifier_iters, verifier_ext_iters = self._verifier_iteration_budget(finding)
            resolved = self.external_pack.resolve_prompt("verifier", verifier_prompt)
            await self._agent(
                model_role.VERIFIER,
                "Verify " + ids[0],
                self._localize_prompt(resolved.content, include_template=False),
                task,
                finding_ids=ids,
                iterations=verifier_iters,
                max_extension_iterations=verifier_ext_iters,
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
            )
            if shared_app is not None and shared_app.ready:
                promoted = await self._promote_shared_live_http_finding(ids[0], shared_app)
                if promoted is not None:
                    return promoted
        else:
            live_board = await self.board.to_snapshot()
            live_candidates = sorted(
                (f for f in live_board["findings"].values() if f["hard_gate_passed"]),
                key=lambda f: f["finding_id"],
            )
            task["related_candidates"] = await self._packet(
                collect_related(
                    live_candidates,
                    assigned_ids=ids,
                    files=files,
                    assigned_findings=[finding],
                )
            )
            truth_digest = format_truth(
                getattr(self, "framework_truth", None),
                target_files=files,
                max_chars=2000,
            )
            if truth_digest:
                task["framework_truth_digest"] = truth_digest
            server_only_facts = self._server_only_facts_for_prompt(
                files,
                texts=(str(finding.get("title") or ""), str(finding.get("summary") or "")),
            )
            if server_only_facts:
                task["server_only_storage_facts"] = server_only_facts
            if triage_digest := getattr(self, "_triage_memory_digest", ""):
                task["triage_memory_digest"] = triage_digest
            if guarded_routes := self._live_guarded_routes_for_prompt(files):
                task["live_guarded_routes"] = guarded_routes
            if isinstance(finding.get("ensemble_meta"), dict):
                task["ensemble_consensus"] = finding["ensemble_meta"]
                task["ensemble_review_note"] = (
                    "This finding was consolidated from multiple memory-isolated blind passes. "
                    "Do NOT dismiss single_pass (1/N) findings as false positives solely for low vote count — "
                    "they often represent rare/deep chains caught by one model lens; "
                    "likewise, unanimous (N/N) findings still require strict code-grounded guard/sanitizer verification."
                )
            resolved = self.external_pack.resolve_prompt(
                "critic", select_prompt(getattr(self, "audit_domain", "security"))
            )
            if self._should_use_dual_critic(finding):
                return await self._run_dual_critic(
                    finding,
                    task,
                    live_board,
                    resolved.content,
                )
            critic_gateway = self._gateway_for_adaptive_role(
                model_role.CRITIC,
                severity=str(finding.get("severity") or ""),
            )
            await self._agent(
                model_role.CRITIC,
                "Review " + ", ".join(ids),
                self._localize_prompt(resolved.content),
                task,
                finding_ids=ids,
                iterations=self._critic_iteration_budget(ids),
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
                gateway_override=critic_gateway,
            )
        post_snapshot = await self.board.to_snapshot()
        raw_updated = post_snapshot["findings"].get(ids[0])
        updated: dict[str, Any] | None = raw_updated if isinstance(raw_updated, dict) else None
        if not verify and updated is not None:
            updated = await self._apply_sanitizer_proof(updated)
            should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
            if should_arb:
                updated = await self._arbitrate_finding(updated, support_reason)
        return updated

    async def _review_critic_batch(
        self,
        batch: list[dict[str, Any]],
        *,
        candidate_tests: dict[str, list[str]],
    ) -> list[dict[str, Any]]:
        if len(batch) == 1 or any(self._should_use_dual_critic(f) for f in batch):
            results: list[dict[str, Any]] = []
            for finding in batch:
                updated = await self._review_one(
                    finding, verify=False, candidate_tests=candidate_tests
                )
                if updated is not None:
                    results.append(updated)
            return results

        collect_related = _resolve_critic_attr(
            "_collect_related_candidates", _collect_related_candidates
        )
        format_truth = _resolve_critic_attr(
            "format_truth_prompt_digest", format_truth_prompt_digest
        )
        sev_rank = _resolve_critic_attr("_SEVERITY_RANK", _SEVERITY_RANK)
        model_role = _resolve_critic_attr("ModelRole", ModelRole)
        select_prompt = _resolve_critic_attr("select_critic_prompt", select_critic_prompt)
        fatal_err_cls = _resolve_critic_attr("FatalLLMError", FatalLLMError)
        is_recoverable = _resolve_critic_attr("is_recoverable_error", is_recoverable_error)

        ids = [finding["finding_id"] for finding in batch]
        checkpoint = self.finding_checkpoints.get(("critic", ids[0]))
        if checkpoint:
            submitted = {a.get("finding_id") for a in checkpoint["state"]["submitted_artifacts"]}
            if set(checkpoint["finding_ids"]) - submitted != set(ids):
                checkpoint = None
        files = {
            step["file_path"]
            for finding in batch
            for step in (finding.get("evidence_chain") or ())
            if step.get("file_path")
        } | {finding["file_path"] for finding in batch if finding.get("file_path")}
        batch = await self._annotate_triage_memory_matches(batch)
        digest = await self.board.render_prompt_digest(relevant_files=files)
        task: dict[str, Any] = {
            "finding_ids": ids,
            "blackboard_digest": digest,
            "findings": await self._packet(batch, max_inline_chars=24000),
        }
        if self.shared_context_prefix:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)

        live_board = await self.board.to_snapshot()
        live_candidates = sorted(
            (f for f in live_board["findings"].values() if f["hard_gate_passed"]),
            key=lambda f: f["finding_id"],
        )
        task["related_candidates"] = await self._packet(
            collect_related(
                live_candidates,
                assigned_ids=ids,
                files=files,
                assigned_findings=batch,
            )
        )
        truth_digest = format_truth(
            getattr(self, "framework_truth", None),
            target_files=files,
            max_chars=2000,
        )
        if truth_digest:
            task["framework_truth_digest"] = truth_digest
        server_only_facts = self._server_only_facts_for_prompt(
            files,
            texts=(
                f"{finding.get('title') or ''} {finding.get('summary') or ''}" for finding in batch
            ),
        )
        if server_only_facts:
            task["server_only_storage_facts"] = server_only_facts
        if triage_digest := getattr(self, "_triage_memory_digest", ""):
            task["triage_memory_digest"] = triage_digest
        if guarded_routes := self._live_guarded_routes_for_prompt(files):
            task["live_guarded_routes"] = guarded_routes
        batch_consensus = {
            f["finding_id"]: f["ensemble_meta"]
            for f in batch
            if isinstance(f.get("ensemble_meta"), dict)
        }
        if batch_consensus:
            task["ensemble_consensus_by_finding"] = batch_consensus
            task["ensemble_review_note"] = (
                "Findings were consolidated from multiple memory-isolated blind passes. "
                "Do NOT dismiss single_pass (1/N) findings solely for low vote count, "
                "and still verify guards/sanitizers in code for unanimous (N/N) findings."
            )
        top_sev = max(
            (str(f.get("severity") or "").strip().lower() for f in batch),
            key=lambda s: sev_rank.get(s, -1),
            default="",
        )
        critic_gateway = self._gateway_for_adaptive_role(
            model_role.CRITIC,
            severity=top_sev,
        )
        resolved = self.external_pack.resolve_prompt(
            "critic", select_prompt(getattr(self, "audit_domain", "security"))
        )
        nodes_before = set(self.nodes)
        batch_error: Exception | None = None
        try:
            await self._agent(
                model_role.CRITIC,
                "Review " + ", ".join(ids),
                self._localize_prompt(resolved.content),
                task,
                finding_ids=ids,
                iterations=self._critic_iteration_budget(ids),
                resume_checkpoint=checkpoint,
                is_external_prompt=resolved.is_external,
                gateway_override=critic_gateway,
            )
        except Exception as exc:
            if isinstance(exc, (asyncio.CancelledError, fatal_err_cls)) or (
                not isinstance(exc, TimeoutError) and not is_recoverable(exc)
            ):
                raise
            batch_error = exc
            await self._warn(
                f"Batched Critic failed for {', '.join(ids)} ({exc}); "
                "falling back to per-finding review."
            )
        post_snapshot = await self.board.to_snapshot()
        batch_nodes = [self.nodes[nid] for nid in self.nodes if nid not in nodes_before]
        batch_failed = batch_error is not None or any(
            n.status in {"failed", "max_iterations"} for n in batch_nodes
        )
        unreviewed_ids = [
            fid
            for fid in ids
            if (updated := post_snapshot["findings"].get(fid)) is not None
            and updated.get("critic_verdict") is None
        ]
        fallback_reviewed: dict[str, dict[str, Any]] = {}
        if (
            unreviewed_ids
            and not self.cancel.is_set()
            and not self.budget_limited
            and self.gateway.fatal_error is None
            and (batch_failed or len(unreviewed_ids) < len(ids))
        ):
            findings_by_id = {f["finding_id"]: f for f in batch}
            for fid in unreviewed_ids:
                if (
                    self.cancel.is_set()
                    or self.budget_limited
                    or self.gateway.fatal_error is not None
                ):
                    break
                fallback_src = post_snapshot["findings"].get(fid) or findings_by_id[fid]
                checkpoints = getattr(self, "finding_checkpoints", None)
                if isinstance(checkpoints, dict):
                    checkpoints.pop(("critic", fid), None)
                updated = await self._review_one(
                    fallback_src, verify=False, candidate_tests=candidate_tests
                )
                if updated is not None:
                    fallback_reviewed[fid] = updated
            post_snapshot = await self.board.to_snapshot()
        reviewed: list[dict[str, Any]] = []
        for fid in ids:
            if fid in fallback_reviewed:
                reviewed.append(fallback_reviewed[fid])
                continue
            updated = post_snapshot["findings"].get(fid)
            if updated is not None:
                updated = await self._apply_sanitizer_proof(updated)
                should_arb, support_reason = self._should_arbitrate(updated, post_snapshot)
                if should_arb:
                    updated = await self._arbitrate_finding(updated, support_reason)
                reviewed.append(updated)
        return reviewed

    async def _review(self, *, verify: bool) -> None:
        if verify and not self.config.enable_verifier:
            return
        sev_rank = _resolve_critic_attr("_SEVERITY_RANK", _SEVERITY_RANK)
        is_verif_done = _resolve_critic_attr("_is_verification_complete", _is_verification_complete)
        should_fast_path = _resolve_critic_attr(
            "_should_fast_path_verifier", _should_fast_path_verifier
        )
        test_path_re = _resolve_critic_attr("TEST_PATH", TEST_PATH)
        cand_test_files = _resolve_critic_attr("_candidate_test_files", _candidate_test_files)
        group_fn = _resolve_critic_attr("group_findings_for_critic", group_findings_for_critic)

        snapshot = await self.board.to_snapshot()
        findings = sorted(
            (f for f in snapshot["findings"].values() if f["hard_gate_passed"]),
            key=lambda f: (
                -int((f.get("ensemble_meta") or {}).get("votes") or 0),
                -sev_rank.get(str(f.get("severity") or "").strip().lower(), 0),
                f["finding_id"],
            ),
        )
        size = 1
        if verify:
            pending = [
                f
                for f in findings
                if f["critic_verdict"] in {"accepted", "downgraded"} and not is_verif_done(f)
            ]
            fast_pathed = False
            findings = []
            for f in pending:
                if should_fast_path(f, audit_domain=self.audit_domain):
                    if await self._apply_low_info_static_fast_path(f["finding_id"]) is not None:
                        fast_pathed = True
                else:
                    findings.append(f)
            if fast_pathed:
                await self._save_orchestrator_checkpoint("review", "verify_finding")
        else:
            findings = [f for f in findings if f["critic_verdict"] is None]
        candidate_tests = {}
        if verify and findings:
            tests = [
                PurePosixPath(path) for path in self.index.file_paths() if test_path_re.search(path)
            ]
            candidate_tests = {
                path: cand_test_files(path, tests) for path in {f["file_path"] for f in findings}
            }

        async def review(batch: list[dict[str, Any]]) -> None:
            if verify:
                await self._review_one(batch[0], verify=True, candidate_tests=candidate_tests)
            elif len(batch) == 1:
                await self._review_one(batch[0], verify=False, candidate_tests=candidate_tests)
            else:
                await self._review_critic_batch(batch, candidate_tests=candidate_tests)

        async def review_and_save(batch: list[dict[str, Any]]) -> None:
            try:
                await review(batch)
            finally:
                await self._save_orchestrator_checkpoint(
                    "review", "verify_finding" if verify else "critic_batch"
                )

        if verify:
            if not findings:
                if self._owns_sandbox:
                    await self._release_owned_sandbox()
                return
            await self._ensure_verification_sandbox()
            try:
                await self._pool(
                    (findings[i : i + size] for i in range(0, len(findings), size)),
                    review_and_save,
                )
            finally:
                if self._owns_sandbox:
                    await self._release_owned_sandbox()
                else:
                    await self._stop_shared_live_app()
        else:
            # Batch same-file Medium/Low/Info findings while isolating High/Critical for
            # Dual-Critic consensus, and serialize same-file batches to prevent mutual FP rejection.
            batches = group_fn(
                findings,
                dual_critic_high_severity=bool(
                    getattr(self.config, "dual_critic_high_severity", False)
                ),
                max_batch_size=6,
                audit_domain=self.audit_domain,
                batch_across_slices=self._is_small_security_repo(),
            )
            batches_by_file: dict[str, list[list[dict[str, Any]]]] = defaultdict(list)
            for batch in batches:
                if not batch:
                    continue
                file_key = str(batch[0].get("slice_id") or batch[0].get("file_path") or "")
                batches_by_file[file_key].append(batch)

            async def review_file_batches(file_batches: list[list[dict[str, Any]]]) -> None:
                for batch in file_batches:
                    if self.cancel.is_set() or self.budget_limited:
                        return
                    await review_and_save(batch)

            await self._pool(
                (batches_by_file[path] for path in sorted(batches_by_file)),
                review_file_batches,
            )


__all__ = ["CriticReviewRunnerMixin"]
