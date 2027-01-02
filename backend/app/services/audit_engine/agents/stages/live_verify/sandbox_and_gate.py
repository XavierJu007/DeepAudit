"""Sandbox/shared-app lifecycle, dual-proof execution, live confirmation gate, and budgets."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from docker.errors import DockerException  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets

from ....attack_chain_composer import is_chain_live_confirmed
from ....audit_domain import classify_finding_domain, normalize_audit_domain
from ....blackboard import CandidateFinding
from ....sandbox import PersistentSandbox, SandboxImageRouter, SandboxSpec
from ....verifier_live_session import SharedVerifierAppSession, detect_runnable_http_app
from .. import (
    _DYNAMIC_TIERS,
    _HIGH_SEVERITIES,
    _evaluate_finding_confirmation,
    _LoopBoundSandboxProxy,
    _orch_attr,
)
from . import _lv_attr
from .helpers_and_transports import (
    _VERIFIER_BASE_ITERATIONS,
    _VERIFIER_EXTENSION_ITERATIONS,
    _VERIFIER_HIGH_MULTIHOP_ITERATIONS,
    _LiveVerifyHostMixin,
)


class SandboxAndGateMixin(_LiveVerifyHostMixin):
    """Sandbox and shared target-app lifecycle, dual-proof verification, and confirmation gate."""

    async def _ensure_shared_live_app(self, sandbox: Any) -> SharedVerifierAppSession | None:
        if sandbox is None or self._shared_live_app_attempted:
            return self._shared_live_app
        if self.config.verification_level != "sandbox":
            return None
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_domain in {"quality", "performance"}:
            return None
        if not callable(getattr(sandbox, "exec", None)):
            return None
        async with self._shared_live_app_lock:
            if self._shared_live_app_attempted:
                return self._shared_live_app
            self._shared_live_app_attempted = True
            detect_fn = _orch_attr(
                "detect_runnable_http_app",
                _lv_attr("detect_runnable_http_app", detect_runnable_http_app),
            )
            try:
                spec = await asyncio.to_thread(detect_fn, self.root)
            except Exception as exc:
                self.repo_stats["shared_live_app"] = {
                    "status": "unavailable",
                    "error": redact_secrets(str(exc))[:200],
                }
                await self._warn(
                    redact_secrets(f"Shared verifier app detection failed: {exc}")[:200]
                )
                return None
            if spec is None:
                self.repo_stats["shared_live_app"] = {"status": "not_detected"}
                return None
            proxy_cls = _orch_attr(
                "_LoopBoundSandboxProxy",
                _lv_attr("_LoopBoundSandboxProxy", _LoopBoundSandboxProxy),
            )
            proxy = proxy_cls(sandbox, asyncio.get_running_loop())
            session_cls = _orch_attr(
                "SharedVerifierAppSession",
                _lv_attr("SharedVerifierAppSession", SharedVerifierAppSession),
            )
            session: SharedVerifierAppSession = session_cls(proxy, spec)
            ready = False
            try:
                ready = bool(await asyncio.to_thread(session.start))
            except Exception as exc:
                session.error = redact_secrets(str(exc))[:240]
                ready = False
            if not ready:
                try:
                    await asyncio.to_thread(session.stop)
                except Exception:
                    pass
                err = redact_secrets(str(session.error or "startup failed"))[:240]
                self.repo_stats["shared_live_app"] = {
                    "status": "unavailable",
                    "framework": spec.framework,
                    "entrypoint": spec.entrypoint,
                    "error": err,
                }
                await self._warn(
                    f"Shared verifier app ({spec.framework}) unavailable; continuing without shared target. {err}"
                )
                return None
            self._shared_live_app = session
            if self._resources is not None:
                self._resources.push_async_callback(self._stop_shared_live_app)
            self.repo_stats["shared_live_app"] = {
                "status": "ready",
                "base_url": session.base_url,
                "framework": session.framework,
                "entrypoint": spec.entrypoint,
                "routes_hint": list(session.routes_hint[:20]),
            }
            return self._shared_live_app

    async def _stop_shared_live_app(self) -> None:
        session = self._shared_live_app
        if session is None:
            return
        self._shared_live_app = None
        try:
            await asyncio.to_thread(session.stop)
        except Exception as exc:
            await self._warn(redact_secrets(f"Failed to stop shared verifier app: {exc}")[:200])

    async def _ensure_verification_sandbox(self) -> Any:
        if self.sandbox is not None:
            await self._ensure_shared_live_app(self.sandbox)
            return self.sandbox
        if not self.config.use_sandbox or self.config.verification_level != "sandbox":
            return None
        async with self._sandbox_lock:
            if self.sandbox is not None:
                sandbox = self.sandbox
            else:
                sandbox = self._owned_sandbox
                if sandbox is None:
                    languages = list(self._sandbox_languages)
                    if not languages and isinstance(self.repo_stats.get("languages"), dict):
                        langs_map = self.repo_stats["languages"]
                        languages = sorted(langs_map, key=lambda lang: (-langs_map[lang], lang))
                    router_cls = _orch_attr(
                        "SandboxImageRouter",
                        _lv_attr("SandboxImageRouter", SandboxImageRouter),
                    )
                    sandbox_cls = _orch_attr(
                        "PersistentSandbox",
                        _lv_attr("PersistentSandbox", PersistentSandbox),
                    )
                    try:
                        selection = await asyncio.to_thread(
                            router_cls().route, languages, self.config.engine_mode
                        )
                        sandbox = sandbox_cls(
                            SandboxSpec(
                                task_id=self.config.task_id,
                                profile=selection.profile,
                                image=selection.image,
                                labels={"deepaudit.run_id": self.config.run_id}
                                if self.config.run_id
                                else {},
                                exclude_patterns=self.config.exclude_patterns,
                            )
                        )
                        if self._resources is not None:
                            self._resources.push_async_callback(sandbox.close)
                        self._owned_sandbox = sandbox
                    except (DockerException, OSError, RuntimeError) as exc:
                        await self._warn(
                            f"Verification sandbox unavailable; continuing with static verification. {exc}"
                        )
                        return None
                try:
                    await sandbox.start(self.root)
                except (DockerException, OSError, RuntimeError) as exc:
                    try:
                        await sandbox.close()
                    except Exception:
                        pass
                    await self._warn(
                        f"Verification sandbox failed to start; continuing with static verification. {exc}"
                    )
                    return None
                self.sandbox = sandbox
                self._owns_sandbox = True
                self._sync_intelligence_sandbox(sandbox)
        await self._ensure_shared_live_app(sandbox)
        return sandbox

    async def _release_owned_sandbox(self) -> None:
        async with self._sandbox_lock:
            if not self._owns_sandbox or self.sandbox is None:
                await self._stop_shared_live_app()
                return
            sandbox = self.sandbox
            self.sandbox = None
            self.custom_rules = None
            self._sync_intelligence_sandbox(None)
            try:
                await self._stop_shared_live_app()
            finally:
                try:
                    await sandbox.close()
                except Exception as exc:
                    await self._warn(f"Failed to close owned sandbox: {exc}")

    async def _run_auto_dual_proof(self) -> None:
        cancel_ev = getattr(self, "cancel", None)
        if (
            (cancel_ev is not None and cancel_ev.is_set())
            or getattr(self, "status", None) in {"cancelled", "failed", "timed_out"}
            or not hasattr(self, "board")
        ):
            return
        sandbox_available = self.sandbox is not None or bool(
            getattr(self, "_baseline_had_sandbox", False)
        )
        if not self.config.auto_dual_proof or not sandbox_available:
            return
        cur_audit_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_audit_domain in {"quality", "performance"}:
            return
        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        eligible: list[CandidateFinding] = []
        for raw in raw_findings.values():
            cand = CandidateFinding.model_validate(raw)
            if cur_audit_domain == "all" and (
                classify_finding_domain(cand, default_domain="security") != "security"
            ):
                continue
            artifact = cand.verification_artifact or {}
            if (
                cand.critic_verdict != "rejected_fp"
                and cand.verification_status in {"confirmed", "live_confirmed"}
                and cand.verification_tier in _DYNAMIC_TIERS
                and artifact.get("kind") != "static_request_template"
                and artifact.get("not_executed") is not True
                and (cand.poc_script or "").strip()
                and (cand.fix_diff or "").strip()
            ):
                eligible.append(cand)
        if not eligible:
            return

        from app.services.patch_verification_service import (
            OUTCOME_FIX_INCOMPLETE,
            OUTCOME_PATCH_NOT_APPLICABLE,
            OUTCOME_POC_NOT_REPRODUCED,
            OUTCOME_VERIFIED_FIX,
            run_dual_proof_verification,
        )

        def _detect_poc_language(file_path: str | None) -> str:
            suffix = PurePosixPath(file_path or "").suffix.lower()
            if suffix in {".js", ".ts", ".mjs", ".cjs"}:
                return "node"
            if suffix == ".go":
                return "go"
            if suffix == ".sh":
                return "sh"
            return "python"

        results: list[dict[str, Any]] = []
        for cand in eligible[:5]:
            poc_lang = _detect_poc_language(cand.file_path)
            try:
                res = await asyncio.to_thread(
                    run_dual_proof_verification,
                    self.root,
                    cand.fix_diff or "",
                    cand.poc_script or "",
                    poc_lang,
                )
                results.append(
                    {
                        "finding_id": cand.finding_id,
                        "outcome": res.outcome,
                        "poc_before_outcome": res.poc_before_outcome,
                        "poc_after_outcome": res.poc_after_outcome,
                        "duration_ms": res.duration_ms,
                        "summary": res.summary[:240],
                    }
                )
            except ValueError as exc:
                results.append(
                    {
                        "finding_id": cand.finding_id,
                        "outcome": OUTCOME_PATCH_NOT_APPLICABLE,
                        "poc_before_outcome": None,
                        "poc_after_outcome": None,
                        "duration_ms": 0,
                        "summary": redact_secrets(str(exc))[:240],
                    }
                )

        self.repo_stats["dual_proof_summary"] = {
            "attempted": len(results),
            "verified_fix": sum(1 for r in results if r["outcome"] == OUTCOME_VERIFIED_FIX),
            "fix_incomplete": sum(1 for r in results if r["outcome"] == OUTCOME_FIX_INCOMPLETE),
            "poc_not_reproduced": sum(
                1 for r in results if r["outcome"] == OUTCOME_POC_NOT_REPRODUCED
            ),
            "results": results,
        }

    def _refresh_live_confirmation_gate(
        self,
        findings: Sequence[Mapping[str, Any]],
        *,
        slices_completed: int | None = None,
    ) -> dict[str, Any]:
        finding_states: dict[str, str] = {}
        finding_is_verified: dict[str, bool] = {}
        live_confirmed_count = 0
        high_critical_needs_review_count = 0
        raw_needs_review_penalty = 0
        review_deductions = {"critical": 15, "high": 10}
        eval_confirmation = _orch_attr(
            "_evaluate_finding_confirmation",
            _lv_attr("_evaluate_finding_confirmation", _evaluate_finding_confirmation),
        )
        for finding in findings:
            fid = str(finding.get("finding_id") or "")
            state, is_verified = eval_confirmation(finding)
            if fid:
                finding_states[fid] = state
                finding_is_verified[fid] = is_verified
            if state == "rejected_fp":
                continue
            if is_verified:
                live_confirmed_count += 1
            sev = str(finding.get("severity") or "").strip().lower()
            if sev in _HIGH_SEVERITIES and state == "needs_review":
                high_critical_needs_review_count += 1
                raw_needs_review_penalty += review_deductions.get(sev, 0)
        chains = self.repo_stats.get("composed_attack_chains") or ()
        live_confirmed_chains = sum(
            1 for c in chains if isinstance(c, Mapping) and is_chain_live_confirmed(c)
        )
        static_hypothesis_chains = sum(
            1 for c in chains if isinstance(c, Mapping) and not is_chain_live_confirmed(c)
        )
        deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        headline_score: int | None = None
        needs_review_penalty = 0
        if self.status == "completed" and (slices_completed or 0) > 0:
            confirmed_accepted = [
                f
                for f in findings
                if f.get("critic_verdict") in {"accepted", "downgraded"}
                and eval_confirmation(f)[1]
            ]
            confirmed_deduction = sum(
                deductions.get(str(f.get("severity") or "").lower(), 3)
                for f in confirmed_accepted
            )
            if live_confirmed_count == 0 and high_critical_needs_review_count > 0:
                needs_review_penalty = min(40, raw_needs_review_penalty)
            headline_score = max(0, 100 - confirmed_deduction - needs_review_penalty)
        summary_counts: dict[str, Any] = {
            "live_confirmed_count": live_confirmed_count,
            "high_critical_needs_review_count": high_critical_needs_review_count,
            "needs_review_penalty": needs_review_penalty,
            "live_confirmed_chains_count": live_confirmed_chains,
            "static_hypothesis_chains_count": static_hypothesis_chains,
            "headline_security_score": headline_score,
        }
        self.repo_stats["live_confirmation_gate"] = {
            **summary_counts,
            "finding_states": finding_states,
            "finding_is_verified": finding_is_verified,
        }
        return summary_counts

    async def _detect_auth_bootstrap(self, finding: dict[str, Any]) -> dict[str, Any] | None:
        try:
            from ....auth_poc_harness import detect_auth_bootstrap
        except ImportError:
            return None
        try:
            result = await asyncio.to_thread(
                detect_auth_bootstrap,
                getattr(self, "root", None),
                getattr(self, "recon_model", None),
                finding,
            )
        except Exception as exc:
            await self._warn(f"Auth bootstrap detection skipped: {exc}")
            return None
        return dict(result) if isinstance(result, dict) and result else None

    def _sync_intelligence_sandbox(self, sandbox: Any) -> None:
        intelligence = getattr(self, "intelligence", None)
        if intelligence is None:
            return
        if hasattr(intelligence, "search") and intelligence.search is not None:
            intelligence.search.sandbox = sandbox
        if hasattr(intelligence, "lsp") and intelligence.lsp is not None:
            intelligence.lsp.sandbox = sandbox

    def _verifier_iteration_budget(self, finding: Mapping[str, Any]) -> tuple[int, int]:
        severity = str(finding.get("severity") or "").strip().lower()
        chain = finding.get("evidence_chain") or ()
        files = {
            str(step.get("file_path") or "")
            for step in chain
            if isinstance(step, Mapping) and step.get("file_path")
        }
        is_multihop = len(chain) >= 3 or len(files) >= 2
        base_iters = int(_lv_attr("_VERIFIER_BASE_ITERATIONS", _VERIFIER_BASE_ITERATIONS))
        multihop_iters = int(
            _lv_attr("_VERIFIER_HIGH_MULTIHOP_ITERATIONS", _VERIFIER_HIGH_MULTIHOP_ITERATIONS)
        )
        ext_iters = int(_lv_attr("_VERIFIER_EXTENSION_ITERATIONS", _VERIFIER_EXTENSION_ITERATIONS))
        iterations = (
            multihop_iters if (severity in _HIGH_SEVERITIES and is_multihop) else base_iters
        )
        return iterations, ext_iters

    def _critic_iteration_budget(self, finding_ids: Sequence[str]) -> int:
        if self.audit_domain in {"quality", "performance"}:
            return max(12, 4 * len(finding_ids))
        return max(30, 15 * len(finding_ids))
