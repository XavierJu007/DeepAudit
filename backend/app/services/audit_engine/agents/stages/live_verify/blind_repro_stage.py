"""Phase 4.5 blind live reproduction orchestration (managed_stack and external_staging)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from ....audit_domain import classify_finding_domain, normalize_audit_domain
from ....blackboard import CandidateFinding
from ....blind_reproducer import (
    ExternalStagingHttpTransport,
    ManagedStackHttpTransport,
    deserialize_live_verification_from_storage,
)
from ....live_authz_prober import (
    MultiRoleSessionJar,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from ....route_matrix import extract_route_matrix
from ....rule_distiller import distill_repro_failure_lessons, load_repro_lessons
from ....runtime import ModelRole
from ....sandbox import ManagedLiveStack, detect_stack_blueprint
from .. import _SEVERITY_RANK, _extract_recon_routes, _orch_attr, _project_repro_lessons_path
from . import _lv_attr
from .blind_repro_runners import (
    _execute_against_transport,
    _record_env_error_for_all,
    _run_browser_live_verification_for_stack,
    _run_coverage_fuzz_verification_for_candidates,
    _run_native_live_verification_for_candidates,
    _run_oast_live_verification_for_stack,
    _run_topology_verification_for_candidates,
    _verify_composite_chains_live,
)
from .helpers_and_transports import (
    _C_CPP_SUFFIXES,
    _MAX_MEDIUM_BLIND_REPRO_FINDINGS,
    _finding_file_path,
    _index_direct_pass_evidence,
    _is_http_reproducible_medium,
    _is_login_first_candidate,
    _LiveVerifyHostMixin,
    _LoopBoundStackAdapter,
    _resolve_fallback_repro_llm,
)
from .native_and_oast import _classify_native_verifier_kind
from .protocol_and_browser import _run_modern_protocol_live_probes


class BlindReproStageMixin(_LiveVerifyHostMixin):
    """Phase 4.5 blind live reproduction stage method."""

    async def _run_blind_live_reproduction(self) -> None:
        """Phase 4.5: Zero-source blind live reproduction gated by config.live_verification."""
        if (
            self.cancel.is_set()
            or self.status in {"cancelled", "failed", "timed_out"}
            or not hasattr(self, "board")
        ):
            return

        cur_audit_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_audit_domain in {"quality", "performance"}:
            self.repo_stats["blind_live_reproduction"] = {
                "mode": "skipped",
                "attempted": 0,
                "live_reproduced": 0,
                "skipped": 0,
                "reason": f"Pure static deep analysis for {cur_audit_domain} domain",
            }
            return

        raw_live = getattr(self.config, "live_verification", None)
        if not raw_live:
            return

        deserialize_cfg = _orch_attr(
            "deserialize_live_verification_from_storage",
            _lv_attr(
                "deserialize_live_verification_from_storage",
                deserialize_live_verification_from_storage,
            ),
        )
        try:
            live_cfg = deserialize_cfg(raw_live)
        except Exception as exc:
            err_msg = redact_secrets(f"Invalid live_verification config; skipping Phase 4.5: {exc}")
            await self._warn(err_msg)
            self.repo_stats["blind_live_reproduction"] = {
                "mode": "disabled",
                "attempted": 0,
                "error": err_msg,
            }
            return

        if live_cfg.mode == "disabled":
            return

        is_http_medium = _orch_attr(
            "_is_http_reproducible_medium",
            _lv_attr("_is_http_reproducible_medium", _is_http_reproducible_medium),
        )
        is_login_first = _orch_attr(
            "_is_login_first_candidate",
            _lv_attr("_is_login_first_candidate", _is_login_first_candidate),
        )
        classify_native = _lv_attr("_classify_native_verifier_kind", _classify_native_verifier_kind)

        snapshot = await self.board.to_snapshot()
        raw_findings = snapshot.get("findings") or {}
        trigger_set = {s.lower() for s in live_cfg.trigger_severities}
        high_and_other: list[CandidateFinding] = []
        medium_candidates: list[CandidateFinding] = []
        for raw in raw_findings.values():
            cand = CandidateFinding.model_validate(raw)
            if cur_audit_domain == "all":
                resolved_dom = classify_finding_domain(cand, default_domain="security")
                if resolved_dom != "security":
                    continue
            sev = (cand.severity or "").lower()
            if (
                cand.critic_verdict != "rejected_fp"
                and sev in trigger_set
                and cand.verification_tier != "tier_a_live_verified"
            ):
                if sev == "medium":
                    if (
                        is_http_medium(cand)
                        or classify_native(cand) is not None
                        or PurePosixPath(_finding_file_path(cand)).suffix.lower()
                        in _C_CPP_SUFFIXES
                    ):
                        medium_candidates.append(cand)
                else:
                    high_and_other.append(cand)

        medium_candidates.sort(key=lambda c: (0 if is_login_first(c) else 1, c.finding_id))
        max_medium = int(_lv_attr("_MAX_MEDIUM_BLIND_REPRO_FINDINGS", _MAX_MEDIUM_BLIND_REPRO_FINDINGS))
        eligible = high_and_other + medium_candidates[:max_medium]
        eligible.sort(
            key=lambda c: (-_SEVERITY_RANK.get((c.severity or "").lower(), 0), c.finding_id)
        )
        eligible.sort(key=lambda c: 0 if is_login_first(c) else 1)
        self._live_cfg_last = live_cfg
        self._live_sessions = None
        summary: dict[str, Any] = {
            "mode": live_cfg.mode,
            "attempted": 0,
            "live_reproduced": 0,
            "direct_pass_confirmed": 0,
            "unreproducible_likely_fp": 0,
            "report_incomplete": 0,
            "env_error": 0,
            "skipped": 0,
            "enriched_retries": 0,
            "distilled_lessons": 0,
            "error": None,
        }
        if not eligible:
            self.repo_stats["blind_live_reproduction"] = summary
            return

        repro_llm = getattr(self.config, "reproducer_llm", None) or self.gateway.for_role(
            ModelRole.VERIFIER
        )
        self._repro_llm = repro_llm
        resolve_fallback = _orch_attr(
            "_resolve_fallback_repro_llm",
            _lv_attr("_resolve_fallback_repro_llm", _resolve_fallback_repro_llm),
        )
        fallback_repro_llm = resolve_fallback(
            self.config, getattr(self, "gateway", None), primary_llm=repro_llm
        )
        resolve_lessons_path = _orch_attr(
            "_project_repro_lessons_path",
            _lv_attr("_project_repro_lessons_path", _project_repro_lessons_path),
        )
        lessons_path = resolve_lessons_path(getattr(self.config, "project_id", None))
        load_lessons = _lv_attr("load_repro_lessons", load_repro_lessons)
        prior_lessons: list[dict[str, Any]] = []
        try:
            prior_lessons = load_lessons(lessons_path)
        except Exception as exc:
            await self._warn(redact_secrets(f"Prior repro lessons load skipped: {exc}"))
        collected_repro_records: list[dict[str, Any]] = []

        async def _refresh_if(confirmed: bool) -> None:
            if confirmed:
                refreshed_findings = (await self.board.to_snapshot()).get("findings") or {}
                self._refresh_live_confirmation_gate(list(refreshed_findings.values()))

        jar_cls = _lv_attr("MultiRoleSessionJar", MultiRoleSessionJar)
        extract_routes_fn = _orch_attr(
            "_extract_recon_routes",
            _lv_attr("_extract_recon_routes", _extract_recon_routes),
        )
        run_proto_probes = _orch_attr(
            "_run_modern_protocol_live_probes",
            _lv_attr("_run_modern_protocol_live_probes", _run_modern_protocol_live_probes),
        )
        provision_fn = _orch_attr(
            "provision_multirole_sessions",
            _lv_attr("provision_multirole_sessions", provision_multirole_sessions),
        )

        if live_cfg.mode == "managed_stack":
            detect_bp = _orch_attr(
                "detect_stack_blueprint",
                _lv_attr("detect_stack_blueprint", detect_stack_blueprint),
            )
            framework_truth = getattr(self, "framework_truth", None)
            if framework_truth is not None:
                blueprint = await asyncio.to_thread(
                    detect_bp, self.root, framework_truth=framework_truth
                )
            else:
                blueprint = await asyncio.to_thread(detect_bp, self.root)
            if blueprint is None:
                await _record_env_error_for_all(
                    self,
                    eligible,
                    live_cfg,
                    summary,
                    "Could not detect a supported runnable application stack blueprint",
                )
                return
            stack_kwargs: dict[str, Any] = {
                "task_id": self.config.task_id,
                "allow_dependency_cache": live_cfg.allow_dependency_cache,
            }
            if framework_truth is not None:
                stack_kwargs["framework_truth"] = framework_truth
            stack_cls = _orch_attr(
                "ManagedLiveStack", _lv_attr("ManagedLiveStack", ManagedLiveStack)
            )
            stack = stack_cls(blueprint, self.root, **stack_kwargs)
            try:
                await stack.start()
                transport_cls = _lv_attr("ManagedStackHttpTransport", ManagedStackHttpTransport)
                transport = transport_cls(stack)
                raw_route_matrix = getattr(self, "_raw_route_matrix", None) or extract_routes_fn(
                    getattr(self, "recon_model", None)
                )
                if raw_route_matrix is None:
                    extract_matrix = _orch_attr(
                        "extract_route_matrix",
                        _lv_attr("extract_route_matrix", extract_route_matrix),
                    )
                    raw_route_matrix = await asyncio.to_thread(extract_matrix, self.root)
                    self._raw_route_matrix = raw_route_matrix
                sessions: Any = None
                prov_kwargs: dict[str, Any] = {}
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    prov_kwargs["role_credentials"] = role_creds
                try:
                    sessions = await asyncio.to_thread(
                        provision_fn,
                        stack,
                        framework_truth,
                        raw_route_matrix,
                        **prov_kwargs,
                    )
                except Exception as exc:
                    await self._warn(
                        redact_secrets(f"Multi-role session provisioning skipped: {exc}")
                    )
                    sessions = jar_cls()
                if sessions is None:
                    sessions = jar_cls()
                self._live_sessions = sessions
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                direct_pass_by_id: dict[str, Mapping[str, Any]] = {}
                if raw_route_matrix:
                    probe_authz = _orch_attr(
                        "probe_live_authz_matrix",
                        _lv_attr("probe_live_authz_matrix", probe_live_authz_matrix),
                    )
                    index_direct = _orch_attr(
                        "_index_direct_pass_evidence",
                        _lv_attr("_index_direct_pass_evidence", _index_direct_pass_evidence),
                    )
                    try:
                        probe_report = await asyncio.to_thread(
                            probe_authz,
                            raw_route_matrix,
                            transport,
                            sessions,
                            allow_mutations=True,
                        )
                        self.repo_stats["live_authz_probe"] = probe_report
                        direct_pass_by_id = index_direct(probe_report, eligible)
                    except Exception as exc:
                        await self._warn(redact_secrets(f"Live authz probe skipped: {exc}"))
                try:
                    proto_report = await run_proto_probes(
                        self.root,
                        raw_route_matrix,
                        transport,
                        mode=live_cfg.mode,
                    )
                    if proto_report is not None:
                        self.repo_stats["modern_protocol_probes"] = proto_report
                except Exception as exc:
                    await self._warn(redact_secrets(f"Modern protocol probes skipped: {exc}"))
                await _execute_against_transport(
                    self,
                    eligible,
                    live_cfg,
                    summary,
                    collected_repro_records,
                    repro_llm=repro_llm,
                    fallback_repro_llm=fallback_repro_llm,
                    prior_lessons=prior_lessons,
                    transport=transport,
                    runtime_credentials=stack.runtime_credentials,
                    runtime_notes=stack.runtime_notes,
                    sessions=sessions,
                    direct_pass_by_id=direct_pass_by_id,
                )
                await _refresh_if(
                    await _run_browser_live_verification_for_stack(
                        self, eligible, live_cfg, summary, stack, route_matrix_hint=raw_route_matrix
                    )
                )
                await _refresh_if(
                    await _run_oast_live_verification_for_stack(
                        self, eligible, summary, stack, transport
                    )
                )
                await _refresh_if(
                    await _run_native_live_verification_for_candidates(
                        self, eligible, summary, docker_enabled=True
                    )
                )
                await _refresh_if(
                    await _run_coverage_fuzz_verification_for_candidates(
                        self, eligible, summary, docker_enabled=True
                    )
                )
                await _refresh_if(
                    await _run_topology_verification_for_candidates(self, eligible, summary)
                )
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                await _verify_composite_chains_live(self, transport, sessions=sessions)
            except Exception as exc:
                await _record_env_error_for_all(
                    self, eligible, live_cfg, summary, f"ManagedLiveStack failed: {exc}"
                )
                return
            finally:
                cleanup = asyncio.create_task(stack.close())
                try:
                    await asyncio.shield(cleanup)
                finally:
                    await cleanup
        elif live_cfg.mode == "external_staging":
            ext_cls = _orch_attr(
                "ExternalStagingHttpTransport",
                _lv_attr("ExternalStagingHttpTransport", ExternalStagingHttpTransport),
            )
            try:
                transport = ext_cls(
                    live_cfg.staging_url or "",
                    allow_private_staging=live_cfg.allow_private_staging,
                )
            except Exception as exc:
                await _record_env_error_for_all(
                    self, eligible, live_cfg, summary, f"Invalid external_staging target: {exc}"
                )
                return
            async with transport:
                raw_route_matrix = getattr(self, "_raw_route_matrix", None) or extract_routes_fn(
                    getattr(self, "recon_model", None)
                )
                self._raw_route_matrix = raw_route_matrix
                sessions = jar_cls()
                role_creds = getattr(live_cfg, "role_credentials", None)
                if role_creds is not None:
                    adapter_cls = _orch_attr(
                        "_LoopBoundStackAdapter",
                        _lv_attr("_LoopBoundStackAdapter", _LoopBoundStackAdapter),
                    )
                    adapter = adapter_cls(transport, asyncio.get_running_loop())
                    try:
                        provisioned = await asyncio.to_thread(
                            provision_fn,
                            adapter,
                            None,
                            raw_route_matrix,
                            seed_accounts=False,
                            role_credentials=role_creds,
                        )
                        if provisioned is not None:
                            sessions = provisioned
                    except Exception as exc:
                        await self._warn(
                            redact_secrets(f"External staging session provisioning skipped: {exc}")
                        )
                self._live_sessions = sessions
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                try:
                    proto_report = await run_proto_probes(
                        self.root,
                        raw_route_matrix,
                        transport,
                        mode=live_cfg.mode,
                    )
                    if proto_report is not None:
                        self.repo_stats["modern_protocol_probes"] = proto_report
                except Exception as exc:
                    await self._warn(redact_secrets(f"Modern protocol probes skipped: {exc}"))
                await _execute_against_transport(
                    self,
                    eligible,
                    live_cfg,
                    summary,
                    collected_repro_records,
                    repro_llm=repro_llm,
                    fallback_repro_llm=fallback_repro_llm,
                    prior_lessons=prior_lessons,
                    transport=transport,
                    sessions=sessions,
                )
                if hasattr(sessions, "to_public_dict"):
                    summary["sessions"] = sessions.to_public_dict()
                await _verify_composite_chains_live(self, transport, sessions=sessions)

        if collected_repro_records:
            distill_fn = _lv_attr(
                "distill_repro_failure_lessons", distill_repro_failure_lessons
            )
            try:
                distilled = distill_fn(
                    collected_repro_records,
                    storage_path=lessons_path,
                )
                summary["distilled_lessons"] = int(distilled.get("total_lessons") or 0)
            except Exception as exc:
                await self._warn(redact_secrets(f"Repro lesson distillation skipped: {exc}"))
        self.repo_stats["blind_live_reproduction"] = summary
