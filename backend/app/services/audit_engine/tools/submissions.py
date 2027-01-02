"""Role-specific submissions and deterministic validation before publishing evidence."""

import asyncio
import json
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from pydantic import ConfigDict, Field, ValidationInfo, field_validator, model_validator

from ..audit_domain import classify_finding_domain, normalize_audit_domain
from ..blackboard import (
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    DefensePrimitive,
    EvidenceStep,
    SastSignal,
    canonical_cwe,
)
from ..blackboard.models import _CandidateFindingCore
from ..prompt_defense import has_non_comment_code_evidence
from ..runtime.tool_protocol import ToolExecutionResult
from ._base import AuditTool, NonEmpty, ToolArgs
from .blackboard import SignalTriage

if TYPE_CHECKING:
    from .registry import AuditToolContext


class EntrypointReconciliation(ToolArgs):
    scanned_count: int = 0
    added_from_code: int = 0
    removed_non_entrypoints: int = 0
    final_audit_count: int = 0
    added_items: list[str] = Field(default_factory=list)
    removed_items: list[str] = Field(default_factory=list)

    @field_validator("added_items", "removed_items", mode="before")
    @classmethod
    def _none_list_to_empty(cls, value: Any) -> Any:
        return [] if value is None else value


class ProjectSecurityMap(ToolArgs):
    source: str = "architect"
    system_overview: str = ""
    modules: list[dict[str, Any]] = Field(default_factory=list)
    roles_and_identities: list[dict[str, Any]] = Field(default_factory=list)
    trust_boundaries: list[dict[str, Any]] = Field(default_factory=list)
    crown_jewels: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    security_controls: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator(
        "modules",
        "roles_and_identities",
        "trust_boundaries",
        "security_controls",
        mode="before",
    )
    @classmethod
    def _none_list_to_empty(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("crown_jewels", mode="before")
    @classmethod
    def _none_crown_jewels_to_empty(cls, value: Any) -> Any:
        if value is None:
            return {}
        if isinstance(value, dict):
            return {k: ([] if v is None else v) for k, v in value.items()}
        return value

    @field_validator("source", "system_overview", mode="before")
    @classmethod
    def _none_str_to_default(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None:
            return "architect" if info.field_name == "source" else ""
        return value


class ArchitecturePlan(ToolArgs):
    defense_primitives: list[DefensePrimitive]
    taint_spec: CustomTaintSpec
    entry_points: list[NonEmpty]
    slices: list[AuditSlice]
    summary: NonEmpty
    entrypoint_reconciliation: EntrypointReconciliation | None = None
    high_risk_flows: list[str] = Field(default_factory=list)
    project_map: ProjectSecurityMap | None = None

    @field_validator("high_risk_flows", mode="before")
    @classmethod
    def _none_flows_to_empty(cls, value: Any) -> Any:
        return [] if value is None else value


class FindingInput(_CandidateFindingCore):
    model_config = ConfigDict(extra="forbid")
    finding_id: NonEmpty
    author_agent_id: str = Field("", description="Assigned from the calling agent.")
    evidence_chain: list[EvidenceStep] = Field(default_factory=list)
    issue_domain: Literal["security", "quality", "performance"] | None = None
    domain_metrics: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _require_evidence_for_explicit_security(self) -> "FindingInput":
        if self.issue_domain == "security" and not self.evidence_chain:
            raise ValueError("evidence_chain must contain at least 1 step for security findings")
        return self

    @field_validator("evidence_chain")
    @classmethod
    def unique_steps(cls, steps: list[EvidenceStep]) -> list[EvidenceStep]:
        if len({s.step for s in steps}) != len(steps):
            raise ValueError("Each evidence step needs a distinct step number")
        return steps

    @field_validator("domain_metrics")
    @classmethod
    def _validate_domain_metrics(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > _MAX_DOMAIN_METRICS_KEYS:
            raise ValueError(
                f"domain_metrics must contain at most {_MAX_DOMAIN_METRICS_KEYS} keys"
            )
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"domain_metrics must be valid finite JSON: {exc}") from exc
        if len(encoded.encode("utf-8")) > _MAX_DOMAIN_METRICS_BYTES:
            raise ValueError(
                f"domain_metrics must not exceed {_MAX_DOMAIN_METRICS_BYTES} bytes"
            )
        return value


class SliceComplete(ToolArgs):
    slice_id: NonEmpty
    summary: NonEmpty
    triaged_signals: list[SignalTriage] = Field(default_factory=list)


class CriticReview(ToolArgs):
    finding_id: NonEmpty
    verdict: Literal["accepted", "downgraded", "rejected_fp"]
    confidence: float = Field(ge=0, le=1)
    calibrated_severity: NonEmpty | None = None
    duplicate_of_finding_id: str | None = None
    reasoning: NonEmpty
    counter_evidence: list[dict[str, Any]] = Field(default_factory=list)
    attack_preconditions: str | list[str] | None = None
    caller_checked: bool = False
    defense_checked: bool = False
    reachability: (
        Literal["external_proven", "internal_unproven", "unreachable_or_guarded"] | None
    ) = None
    remediation_guide: str | None = None
    fix_diff: str | None = None

    @field_validator("counter_evidence", mode="before")
    @classmethod
    def _coerce_counter_evidence(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [{"evidence": value}] if value.strip() else []
        if isinstance(value, list):
            return [{"evidence": item} if isinstance(item, str) else item for item in value]
        return value


class VerificationRecord(ToolArgs):
    finding_id: NonEmpty
    verification_tier: Literal["tier_a_poc", "tier_b_script", "tier_c_static"]
    verification_status: NonEmpty
    poc_script: str | None = None
    poc_output: str | None = None
    reproduction_steps: list[str] = Field(default_factory=list)
    expected_observation: str | None = None
    verification_artifact: dict[str, Any] | None = None
    remediation_guide: str | None = None
    fix_diff: str | None = None

    @field_validator("reproduction_steps", mode="before")
    @classmethod
    def _none_steps_to_empty(cls, value: Any) -> Any:
        return [] if value is None else value


class ArchitectSubmission(ToolArgs):
    artifact_type: Literal["architecture_plan"]
    payload: ArchitecturePlan


class HunterSubmission(ToolArgs):
    artifact_type: Literal["candidate_finding", "slice_complete"]
    payload: FindingInput | SliceComplete

    @field_validator("payload", mode="before")
    @classmethod
    def validate_selected_type(cls, value: Any, info: ValidationInfo) -> Any:
        model = (
            FindingInput if info.data.get("artifact_type") == "candidate_finding" else SliceComplete
        )
        return model.model_validate(value)


class CriticSubmission(ToolArgs):
    artifact_type: Literal["critic_review"]
    payload: CriticReview


class VerifierSubmission(ToolArgs):
    artifact_type: Literal["verification_record"]
    payload: VerificationRecord


Submission = ArchitectSubmission | HunterSubmission | CriticSubmission | VerifierSubmission

_SCHEMAS: dict[str, type[Submission]] = {
    "architect": ArchitectSubmission,
    "hunter": HunterSubmission,
    "critic": CriticSubmission,
    "verifier": VerifierSubmission,
}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_MAX_DOMAIN_METRICS_KEYS = 32
_MAX_DOMAIN_METRICS_BYTES = 8192
_TIER_B_FRAMEWORK_CAVEAT_REASON = (
    "Isolated module/script execution bypassed full-stack framework middleware, "
    "filters, and live DB config."
)
_PRESERVED_VERIFICATION_ARTIFACT_KEYS = (
    "artifact_audit",
    "deterministic_artifact_finding",
    "sanitizer_proof",
    "symbolic_proof",
)


def merge_preserved_verification_artifact(
    existing_artifact: Mapping[str, Any] | None,
    new_artifact: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Preserve orthogonal proof/audit metadata across verification_artifact rebuilds."""
    if not isinstance(existing_artifact, Mapping):
        return new_artifact
    preserved = {
        key: existing_artifact[key]
        for key in _PRESERVED_VERIFICATION_ARTIFACT_KEYS
        if key in existing_artifact
    }
    if not preserved:
        return new_artifact
    if new_artifact is None:
        return preserved
    return {**preserved, **new_artifact}
# CandidateFinding is also the persisted record. Only these fields originate
# with the hunter. Gate, review, verification and author metadata have other owners.
_CANDIDATE_FIELDS = {
    "finding_id",
    "slice_id",
    "signal_id",
    "title",
    "vulnerability_type",
    "cwe_id",
    "severity",
    "file_path",
    "line_start",
    "line_end",
    "symbol_name",
    "summary",
    "evidence_chain",
    "attack_preconditions",
    "remediation_guide",
    "fix_diff",
    "reachability",
    "issue_domain",
    "domain_metrics",
}


def _submitted(kind: str, data: dict, *, terminal: bool = False) -> ToolExecutionResult:
    identifier = data.get("finding_id") or data.get("slice_id") or ""
    return ToolExecutionResult(
        content=f"Recorded {kind} {identifier}".rstrip() + ".",
        artifact={"artifact_type": kind, **data},
        terminal=terminal,
    )


def authored_custom_signal_ids(snapshot: dict, agent_id: str) -> set[str]:
    return {
        sid
        for note in snapshot.get("custom_rules", ())
        if note.get("author_agent_id") == agent_id
        for sid in (note.get("payload") or {}).get("signal_ids", ())
    }


class SubmitArtifactTool(AuditTool[Submission]):
    name = "submit_artifact"
    description = "Submit a structured artifact for your role. Candidate evidence is checked against the cited source."
    read_only = False

    def __init__(self, ctx: "AuditToolContext") -> None:
        super().__init__(ctx)
        self.args_model = _SCHEMAS[ctx.role]

    async def execute(self, args: Submission) -> ToolExecutionResult:
        if not isinstance(args, self.args_model):
            return ToolExecutionResult.failure(
                "role_forbidden", "Choose an artifact allowed for this role."
            )
        payload = args.payload
        if isinstance(payload, FindingInput):
            return await self._candidate(payload)
        async with self.write_lock:
            if isinstance(payload, ArchitecturePlan):
                return await self._plan(payload)
            if isinstance(payload, SliceComplete):
                return await self._complete(payload)
            finding = await self.board.get_finding(payload.finding_id)
            if finding is None:
                return ToolExecutionResult.failure(
                    "finding_not_found",
                    "Unknown finding in this task.",
                    finding_id=payload.finding_id,
                )
            if isinstance(payload, CriticReview):
                return await self._critic(finding, payload)
            preserved_artifact: dict[str, Any] | None = None
            if finding.verification_tier != payload.verification_tier:
                preserved_artifact = merge_preserved_verification_artifact(
                    finding.verification_artifact, None
                )
                finding.poc_script = None
                finding.poc_output = None
                finding.reproduction_steps = []
                finding.expected_observation = None
                finding.verification_artifact = preserved_artifact
            update = payload.model_dump(exclude={"finding_id"}, exclude_unset=True)
            if (
                preserved_artifact
                and isinstance(update.get("verification_artifact"), dict)
            ):
                update["verification_artifact"] = merge_preserved_verification_artifact(
                    preserved_artifact, update["verification_artifact"]
                )
            if payload.verification_tier == "tier_c_static":
                update["poc_output"] = None
            if payload.verification_tier == "tier_b_script":
                base_artifact = (
                    update["verification_artifact"]
                    if "verification_artifact" in update
                    else finding.verification_artifact
                )
                artifact = dict(base_artifact) if isinstance(base_artifact, dict) else {}
                artifact["framework_caveat"] = True
                if not artifact.get("framework_caveat_reason"):
                    artifact["framework_caveat_reason"] = _TIER_B_FRAMEWORK_CAVEAT_REASON
                update["verification_artifact"] = artifact
            elif isinstance(update.get("verification_artifact"), dict) and (
                "framework_caveat" in update["verification_artifact"]
                or "framework_caveat_reason" in update["verification_artifact"]
            ):
                cleaned_artifact = dict(update["verification_artifact"])
                cleaned_artifact.pop("framework_caveat", None)
                cleaned_artifact.pop("framework_caveat_reason", None)
                update["verification_artifact"] = cleaned_artifact
            finding = finding.model_copy(update=update)
            await self.board.add_finding(finding)
        submitted = payload.model_dump(exclude_unset=True)
        if "verification_artifact" in update:
            submitted["verification_artifact"] = update["verification_artifact"]
        return _submitted(args.artifact_type, submitted)

    async def _critic(
        self, finding: CandidateFinding, payload: CriticReview
    ) -> ToolExecutionResult:
        if payload.verdict == "rejected_fp" and payload.duplicate_of_finding_id:
            retained = await self.board.get_finding(payload.duplicate_of_finding_id)
            if (
                retained is None
                or retained.finding_id == finding.finding_id
                or retained.critic_verdict == "rejected_fp"
            ):
                return ToolExecutionResult.failure(
                    "invalid_duplicate_reference",
                    f"Cannot reject as duplicate of '{payload.duplicate_of_finding_id}' because "
                    "that finding does not exist, matches this finding, or is already rejected_fp. "
                    "Evaluate this finding independently.",
                )
        if payload.verdict == "rejected_fp":
            evidence_to_check = [
                *payload.counter_evidence,
                *([payload.reasoning] if payload.reasoning else []),
            ]
            if evidence_to_check:
                has_code, reason = await asyncio.to_thread(
                    has_non_comment_code_evidence,
                    self.ctx.project_root,
                    evidence_to_check,
                )
                if not has_code:
                    return ToolExecutionResult.failure(
                        "comment_only_counter_evidence",
                        reason,
                        finding_id=payload.finding_id,
                    )
        finding.original_severity = finding.original_severity or finding.severity
        finding.critic_verdict = payload.verdict
        finding.critic_confidence = payload.confidence
        finding.critic_reasoning = payload.reasoning
        finding.counter_evidence = payload.counter_evidence
        if payload.calibrated_severity is not None:
            finding.severity = payload.calibrated_severity.lower()
        elif payload.verdict == "downgraded":
            step_down = {
                "critical": "high",
                "high": "medium",
                "medium": "low",
                "low": "info",
            }
            finding.severity = step_down.get(
                (finding.severity or "medium").lower(), finding.severity
            )
        if payload.attack_preconditions is not None:
            finding.attack_preconditions = payload.attack_preconditions
        if "caller_checked" in payload.model_fields_set:
            finding.caller_checked = payload.caller_checked
        if "defense_checked" in payload.model_fields_set:
            finding.defense_checked = payload.defense_checked
        if payload.reachability is not None:
            finding.reachability = payload.reachability
        if payload.remediation_guide is not None:
            finding.remediation_guide = payload.remediation_guide
        if payload.fix_diff is not None:
            finding.fix_diff = payload.fix_diff
        await self.board.add_finding(finding)
        if (
            payload.verdict == "rejected_fp"
            and payload.duplicate_of_finding_id
            and payload.calibrated_severity
        ):
            retained = await self.board.get_finding(payload.duplicate_of_finding_id)
            severity = payload.calibrated_severity.strip().lower()
            if (
                retained
                and retained.critic_verdict != "rejected_fp"
                and retained.severity.lower() in _SEVERITY_RANK
                and _SEVERITY_RANK.get(severity, -1) > _SEVERITY_RANK[retained.severity.lower()]
            ):
                retained.original_severity = retained.original_severity or retained.severity
                retained.severity = severity
                await self.board.add_finding(retained)
        return _submitted("critic_review", payload.model_dump(exclude_unset=True))

    async def _candidate(self, payload: FindingInput) -> ToolExecutionResult:
        if payload.file_path is not None and not self.ctx.includes_file(payload.file_path):
            return ToolExecutionResult.failure(
                "outside_scope", "Choose a primary location in the task's file scope."
            )
        candidate_kwargs = {
            key: value
            for key, value in payload.model_dump(include=_CANDIDATE_FIELDS).items()
            if key in CandidateFinding.model_fields
            and not (key == "issue_domain" and value is None)
        }
        finding = CandidateFinding(**candidate_kwargs, author_agent_id=self.ctx.agent_id)
        if payload.issue_domain is None:
            hg_domain = normalize_audit_domain(
                getattr(self.ctx.hard_gate, "audit_domain", None), "security"
            )
            default_dom = hg_domain if hg_domain != "all" else "security"
            finding.issue_domain = classify_finding_domain(finding, default_domain=default_dom)
        if not (finding.cwe_id or "").strip():
            extracted_cwe = canonical_cwe(finding.cwe_id, finding.title)
            if extracted_cwe:
                finding.cwe_id = extracted_cwe
        passed, errors, repairs = await asyncio.to_thread(
            self.ctx.hard_gate.validate_aligned, finding
        )
        if not passed:
            return ToolExecutionResult.failure(
                "hard_gate_failed",
                "Read the cited lines with read_code, correct the listed evidence and resubmit.",
                finding_id=finding.finding_id,
                errors=errors,
            )
        for step in finding.evidence_chain:
            if step.step in repairs:
                step.line_start, step.line_end, step.code_snippet = repairs[step.step]
        async with self.write_lock:
            existing = await self.board.get_finding(finding.finding_id)
            if existing and existing.evidence_chain == finding.evidence_chain:
                # Replaying a validated candidate must preserve a subsequent review.
                downstream = existing.model_dump(
                    exclude=_CANDIDATE_FIELDS
                    | {
                        "code_context",
                        "grounding_status",
                        "hard_gate_passed",
                        "hard_gate_errors",
                        "fingerprint",
                    }
                )
                if existing.critic_verdict is not None:
                    downstream.update(
                        severity=existing.severity,
                        attack_preconditions=existing.attack_preconditions,
                    )
                    if existing.reachability is not None:
                        downstream["reachability"] = existing.reachability
                for field_name in ("remediation_guide", "fix_diff"):
                    existing_value = getattr(existing, field_name)
                    if existing_value is not None and (
                        existing.verification_status is not None
                        or existing.critic_verdict is not None
                        or getattr(finding, field_name) is None
                    ):
                        downstream[field_name] = existing_value
                if (
                    "issue_domain" in CandidateFinding.model_fields
                    and payload.issue_domain is None
                    and getattr(existing, "issue_domain", None)
                ):
                    downstream["issue_domain"] = existing.issue_domain
                if (
                    "domain_metrics" in CandidateFinding.model_fields
                    and payload.domain_metrics is None
                    and getattr(existing, "domain_metrics", None) is not None
                ):
                    downstream["domain_metrics"] = existing.domain_metrics
                finding = finding.model_copy(update=downstream)
            try:
                stored = await self.board.add_finding(finding)
            except ValueError as exc:
                return ToolExecutionResult.failure("finding_conflict", str(exc))
            possible_duplicate = await self.board.possible_duplicate_of(stored)
        resolved_issue_domain = getattr(stored, "issue_domain", None) or payload.issue_domain
        resolved_domain_metrics = (
            getattr(stored, "domain_metrics", None)
            if getattr(stored, "domain_metrics", None) is not None
            else payload.domain_metrics
        )
        return _submitted(
            "candidate_finding",
            {
                "finding_id": stored.finding_id,
                "title": stored.title,
                "severity": stored.severity,
                "slice_id": stored.slice_id,
                "hard_gate_passed": stored.hard_gate_passed,
                **(
                    {"issue_domain": resolved_issue_domain}
                    if resolved_issue_domain is not None
                    else {}
                ),
                **(
                    {"domain_metrics": resolved_domain_metrics}
                    if resolved_domain_metrics is not None
                    else {}
                ),
                **({"possible_duplicate_of": possible_duplicate} if possible_duplicate else {}),
            },
        )

    async def _plan(self, plan: ArchitecturePlan) -> ToolExecutionResult:
        snapshot = await self.board.to_snapshot()
        if self.ctx.in_scope_files is not None:
            # Scope provisional assignments before their first durable checkpoint.
            # Located entrypoints use path:line; route names may also be free text.
            def includes_entry(entry: str) -> bool:
                location = re.match(r"^(.+?):\d+\b", entry)
                return location is None or self.ctx.includes_file(location[1])

            plan = plan.model_copy(deep=True)
            plan.entry_points = [e for e in plan.entry_points if includes_entry(e)]
            for item in plan.slices:
                item.target_files = [p for p in item.target_files if self.ctx.includes_file(p)]
                item.signal_ids = [key for key in item.signal_ids if key in snapshot["signals"]]
                item.entry_points = [e for e in item.entry_points if includes_entry(e)]
            plan.slices = [s for s in plan.slices if s.target_files or s.signal_ids]
        for defense in plan.defense_primitives:
            await self.board.add_defense_primitive(defense)
        await self.board.set_taint_spec(plan.taint_spec)
        for entry in plan.entry_points:
            await self.board.add_entry_point(entry)
        for item in plan.slices:
            if prior := snapshot["slices"].get(item.slice_id):
                progress = {
                    k: prior[k]
                    for k in ("status", "assigned_agent_id", "findings_count", "duration_ms")
                }
                item = item.model_copy(update=progress)
            await self.board.add_slice(item)
        return _submitted("architecture_plan", plan.model_dump(), terminal=True)

    async def _complete(self, payload: SliceComplete) -> ToolExecutionResult:
        snapshot = await self.board.to_snapshot()
        prior = snapshot["slices"].get(payload.slice_id)
        if prior is None:
            return ToolExecutionResult.failure(
                "slice_not_found", "Unknown slice in this task.", slice_id=payload.slice_id
            )
        if prior["assigned_agent_id"] not in (None, self.ctx.agent_id):
            return ToolExecutionResult.failure(
                "slice_assignment", "This slice is assigned to another agent."
            )
        try:
            signals = [t.apply(snapshot["signals"]) for t in payload.triaged_signals]
        except ValueError as exc:
            return ToolExecutionResult.failure("invalid_triage", str(exc))
        explicit_ids = {s.signal_id for s in signals}
        slice_findings = [
            f for f in snapshot["findings"].values() if f["slice_id"] == payload.slice_id
        ]
        count = len(slice_findings)
        finding_files = {f["file_path"] for f in slice_findings}
        target_files = set(prior.get("target_files") or ())
        for sid in sorted(authored_custom_signal_ids(snapshot, self.ctx.agent_id) - explicit_ids):
            raw_sig = snapshot["signals"].get(sid)
            if (
                raw_sig
                and raw_sig.get("triage_status", "pending") == "pending"
                and raw_sig.get("file_path") in target_files
            ):
                signals.append(
                    SastSignal.model_validate(
                        {
                            **raw_sig,
                            "triage_status": (
                                "confirmed"
                                if raw_sig.get("file_path") in finding_files
                                else "false_positive"
                            ),
                            "triage_notes": "Auto-triaged with slice completion.",
                        }
                    )
                )
        completed = AuditSlice.model_validate(
            {
                **prior,
                "status": "completed",
                "assigned_agent_id": self.ctx.agent_id,
                "findings_count": count,
            }
        )
        for signal in signals:
            await self.board.add_signal(signal)
        await self.board.add_slice(completed)
        return _submitted(
            "slice_complete", {**payload.model_dump(), "findings_count": count}, terminal=True
        )
