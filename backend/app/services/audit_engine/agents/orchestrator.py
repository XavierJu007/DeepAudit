"""Six-phase, task-local coordination of the v2 source audit (thin stage-mixin facade)."""

import asyncio
import logging
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import TYPE_CHECKING, Any, Literal, cast

from app.services.code_stats import compute_code_stats
from app.services.llm import LLMService
from app.services.llm.factory import LLMFactory
from app.services.llm.prompt_cache import build_stable_shared_prefix
from app.services.llm.tiered_routing import KVCacheSavingsTracker, select_hunter_tier
from app.services.llm.types import FatalLLMError
from app.utils.async_utils import prepare_in_thread
from app.utils.redaction import redact_secrets

from ..attack_chain_composer import compose_attack_chains, is_chain_live_confirmed
from ..audit_domain import classify_finding_domain, normalize_audit_domain
from ..blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    DefensePrimitive,
    FunctionSummary,
    HardGateValidator,
    SastSignal,
    canonical_cwe,
)
from ..blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ..blackboard.store import blackboard_delta
from ..blind_reproducer import (
    BlindReproResult,
    ExternalStagingHttpTransport,
    ManagedStackHttpTransport,
    apply_blind_repro_to_candidate,
    build_direct_pass_repro_result,
    deserialize_live_verification_from_storage,
    run_blind_reproduction_for_finding,
    run_composite_chain_live_verification,
)
from ..business_logic_analyzer import (
    analyze_business_logic_anomalies,
    build_business_logic_slice_seeds,
)
from ..call_chain_engine import (
    CallSupergraph,
    CompositionalSummaryRecord,
    TracedCallChain,
    _merge_llm_summary,
)
from ..coverage_ledger import build_coverage_ledger
from ..ensemble import (
    EnsemblePassOutcome,
    merge_ensemble_pass_findings,
    order_slices_for_pass,
)
from ..evidence_prefetch import ToolResultMemo, build_slice_prefetch_packet
from ..extensions.pack_loader import (
    ExternalPack,
    load_external_pack,
    redact_checkpoint_history,
)
from ..framework_truth import (
    FrameworkTruthTable,
    extract_framework_truth,
    format_truth_prompt_digest,
)
from ..fullstack_analyzer import analyze_fullstack_gaps, build_fullstack_slice_seeds
from ..grounding import (
    RepoSymbolIndex,
    _line_is_entrypoint,
    _resolve_safe_path,
    anchor_finding_to_disk,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
    expand_diff_with_callers,
)
from ..impact_cone import compute_impact_cone
from ..intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from ..intelligence._detection import TEST_PATH
from ..intelligence.backends import ProjectTaintSpec, TaintBackendResult, create_taint_backend
from ..intelligence.hybrid_joern import run_hybrid_joern_enrichment
from ..live_authz_prober import (
    MultiRoleSessionJar,
    extract_confirmed_authz_direct_pass,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from ..patch_auto_verifier import (
    _prepare_poc_script,
    _resolve_unified_fix_diff,
    auto_verify_top_patches,
)
from ..pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    CheckpointSaver,
    Phase,
    StateSync,
    SteeringCheck,
    _compact_agent_checkpoint,
    _steering_callback_var,
    build_adaptive_tier_llms,
    build_ensemble_pass_llms,
    build_role_llm_overrides,
    select_adaptive_role_llm,
)
from ..poc_template_synthesizer import (
    build_verification_artifact,
    synthesize_static_verification_template,
)
from ..project_security_memory import ProjectSecurityMemory
from ..protocol_probes import (
    probe_graphql_live,
    probe_grpc_reflection_live,
    probe_mcp_sandbox_live,
    probe_websocket_live,
)
from ..reachable_sca import analyze_gadget_reachability
from ..recon_model import build_recon_model, format_recon_prompt_context
from ..review_batcher import (
    effective_finding_domain,
    group_findings_for_critic,
    should_use_adaptive_dual_critic,
)
from ..route_matrix import extract_route_matrix
from ..rule_distiller import distill_repro_failure_lessons, load_repro_lessons
from ..runtime import (
    AgentConfig,
    AgentRunner,
    ContextManager,
    ModelRole,
    RuntimeEvent,
    TaskEventBus,
)
from ..runtime.events import EventType
from ..runtime.gateway import is_context_poisoning_error, is_recoverable_error
from ..runtime.loop import blackboard_arguments
from ..runtime.tool_protocol import BaseAuditTool, ToolExecutionResult
from ..sandbox import (
    ManagedLiveStack,
    PersistentSandbox,
    SandboxImageRouter,
    SandboxSpec,
    detect_stack_blueprint,
)
from ..sandbox.client import create_docker_client
from ..sast import BaselineSastRunner, CustomRuleRunner
from ..sast.local_fallback import is_host_sast_fallback_enabled, run_host_static_fallback
from ..second_order_bridge import build_second_order_bridges
from ..semantic_cache import SemanticCache
from ..tools import AuditToolContext
from ..tools._base import NonEmpty, ToolArgs
from ..tools.source import CodeSearchTool, ReadCodeTool, SymbolNavTool, TraceCallChainTool
from ..verifier_live_session import (
    SharedVerifierAppSession,
    build_burp_and_curl_evidence,
    detect_runnable_http_app,
)
from ..vuln_db.iac_secrets import redact_secret_text
from ..workspace_loader import DiffScope, resolve_git_diff_scope
from .assignments import _AssignedSubmission, assignment_tools
from .budget import AuditGateway, AuditTokenBudget
from .prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    QUICK_REVIEW_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
    apply_output_language_directive,
    apply_prompt_template_guidance,
    is_chinese_output,
    select_architect_prompt,
    select_critic_prompt,
    select_hunter_prompt,
)
from .slicer import MAX_VARIANT_SLICES, RiskWeightedSlicer
from .stages import (
    _AUTO_PATCH_SEVERITIES,
    _DEFAULT_PERSISTENT_SANDBOX,
    _DYNAMIC_TIERS,
    _FAILED_ATTEMPTS,
    _HIGH_SEVERITIES,
    _LIVE_CONFIRMED_TIERS,
    _LOW_INFO_SEVERITIES,
    _MAX_POISONING_IN_NODE_RETRIES,
    _MAX_POISONING_TOTAL_RETRIES,
    _PUBLIC_RULE_PREFIXES,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    _SEVERITY_STEP_DOWN,
    _STATIC_TIERS,
    _TERMINAL_VERIFICATION_STATUSES,
    _TEST_FILENAME,
    _TRUTH_ANOMALY_AUTH_FRAMEWORKS,
    _VERIFIER_OUTPUT_LIMIT_GUARD,
    _VERIFIER_OUTPUT_LIMIT_GUARD_ZH,
    _append_reasoning_notes,
    _build_role_overrides,
    _candidate_test_files,
    _collect_related_candidates,
    _evaluate_finding_confirmation,
    _extract_recon_routes,
    _extract_truth_anomalies,
    _finding_sink_file,
    _is_recoverable_ephemeral_sandbox_checkpoint,
    _is_recoverable_poisoning_checkpoint,
    _is_verification_complete,
    _items_from_collection,
    _LoopBoundRepairLLM,
    _LoopBoundSandboxProxy,
    _project_repro_lessons_path,
    _sanitize_ux_string,
    _sanitize_ux_value,
    _should_fast_path_low_info_verifier,
    _should_fast_path_verifier,
)
from .stages.critic_stage import (
    _ARBITER_SYSTEM_PROMPT,
    _MAX_ARBITRATIONS,
    _MAX_DUAL_CRITIC_ARBITRATIONS,
    CriticStageMixin,
    _ArbiterDecisionArgs,
    _ArbiterDecisionTool,
    _lower_severity,
    _merge_counter_evidence,
)
from .stages.hunter_stage import (
    _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT,
    _FULL_SLICE_INTERVAL,
    _STANDARD_EXTERNAL_HUNTER_ROLES,
    HunterStageMixin,
)
from .stages.live_verify_stage import (
    _CWE_PREFIX_RE,
    _HTTP_ROUTE_HINT_RE,
    _LOGIN_CRED_RE,
    _LOGIN_ENDPOINT_RE,
    _MAX_MEDIUM_BLIND_REPRO_FINDINGS,
    _NON_HTTP_STATIC_CWES,
    _NON_HTTP_STATIC_TYPES,
    _SHARED_ALLOWED_METHODS,
    _SHARED_CURL_DATA_RE,
    _SHARED_CURL_HEADER_RE,
    _SHARED_CURL_METHOD_RE,
    _SHARED_HTTP_STATUS_RE,
    _SHARED_JSON_STATUS_RE,
    _SHARED_LABEL_STATUS_RE,
    _SHARED_RAW_HTTP_REQ_RE,
    _SHARED_RESPONSE_STATUS_LINE_RE,
    _VERIFIER_BASE_ITERATIONS,
    _VERIFIER_EXTENSION_ITERATIONS,
    _VERIFIER_HIGH_MULTIHOP_ITERATIONS,
    LiveVerifyStageMixin,
    _append_repro_lesson_hints,
    _index_direct_pass_evidence,
    _is_http_reproducible_medium,
    _is_login_first_candidate,
    _llm_endpoint_identity,
    _LoopBoundStackAdapter,
    _ManagedToHttpxTransport,
    _resolve_fallback_repro_llm,
    _run_modern_protocol_live_probes,
)
from .stages.memory_checkpoint import (
    _SLICE_MEMORY_REVIEW_FIELDS,
    MemoryCheckpointMixin,
    _compute_file_hashes,
    _strip_review_fields_for_slice_memory,
)
from .stages.patch_stage import (
    _SCRIPT_RED_BLUE_TIERS,
    PatchStageMixin,
    _format_counter_evidence,
    _merge_missing_roles,
)
from .stages.phase0_recon import Phase0ReconMixin, _build_index

logger = logging.getLogger(__name__)

__all__ = [
    'AgentConfig',
    'AgentRunner',
    'AgentTreeNodeRecord',
    'AsyncExitStack',
    'AuditBlackboard',
    'AuditCoverage',
    'AuditGateway',
    'AuditOrchestrator',
    'AuditPipelineConfig',
    'AuditPipelineResult',
    'AuditSlice',
    'AuditTokenBudget',
    'AuditToolContext',
    'BaseAuditTool',
    'BaselineSastRunner',
    'BlindReproResult',
    'CRITIC_SKEPTIC_ADDENDUM',
    'CallSupergraph',
    'CandidateFinding',
    'CheckpointSaver',
    'CodeIndex',
    'CodeIntelligenceService',
    'CodeSearchTool',
    'CompositionalSummaryRecord',
    'ContextManager',
    'CriticStageMixin',
    'CustomRuleRunner',
    'CustomTaintSpec',
    'DefensePrimitive',
    'DiffScope',
    'EnsemblePassOutcome',
    'ExternalPack',
    'ExternalStagingHttpTransport',
    'FatalLLMError',
    'FrameworkTruthTable',
    'FunctionSummary',
    'HardGateValidator',
    'HunterStageMixin',
    'KVCacheSavingsTracker',
    'LLMFactory',
    'LLMService',
    'LSPBridge',
    'Literal',
    'LiveVerifyStageMixin',
    'MAX_INLINE_CHARS',
    'MAX_INLINE_LINES',
    'MAX_VARIANT_SLICES',
    'ManagedLiveStack',
    'ManagedStackHttpTransport',
    'MemoryCheckpointMixin',
    'ModelRole',
    'MultiRoleSessionJar',
    'NonEmpty',
    'PatchStageMixin',
    'PersistentSandbox',
    'Phase',
    'Phase0ReconMixin',
    'ProjectSecurityMemory',
    'ProjectTaintSpec',
    'QUICK_REVIEW_SYSTEM_PROMPT',
    'ReadCodeTool',
    'RepoSymbolIndex',
    'RiskWeightedSlicer',
    'RuntimeEvent',
    'SandboxImageRouter',
    'SandboxSpec',
    'SastSignal',
    'SemanticCache',
    'SharedVerifierAppSession',
    'StateSync',
    'SteeringCheck',
    'SymbolNavTool',
    'TEST_PATH',
    'TaintBackendResult',
    'TaskCompleteEvent',
    'TaskEventBus',
    'TemporaryDirectory',
    'ToolArgs',
    'ToolExecutionResult',
    'ToolResultMemo',
    'TraceCallChainTool',
    'TracedCallChain',
    'UTC',
    'VERIFIER_SYSTEM_PROMPT',
    '_ARBITER_SYSTEM_PROMPT',
    '_AUTO_PATCH_SEVERITIES',
    '_ArbiterDecisionArgs',
    '_ArbiterDecisionTool',
    '_AssignedSubmission',
    '_CWE_PREFIX_RE',
    '_DEFAULT_PERSISTENT_SANDBOX',
    '_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT',
    '_DYNAMIC_TIERS',
    '_FAILED_ATTEMPTS',
    '_FULL_SLICE_INTERVAL',
    '_HIGH_SEVERITIES',
    '_HTTP_ROUTE_HINT_RE',
    '_LIVE_CONFIRMED_TIERS',
    '_LOGIN_CRED_RE',
    '_LOGIN_ENDPOINT_RE',
    '_LOW_INFO_SEVERITIES',
    '_LoopBoundRepairLLM',
    '_LoopBoundSandboxProxy',
    '_LoopBoundStackAdapter',
    '_MAX_ARBITRATIONS',
    '_MAX_DUAL_CRITIC_ARBITRATIONS',
    '_MAX_MEDIUM_BLIND_REPRO_FINDINGS',
    '_MAX_POISONING_IN_NODE_RETRIES',
    '_MAX_POISONING_TOTAL_RETRIES',
    '_ManagedToHttpxTransport',
    '_NON_HTTP_STATIC_CWES',
    '_NON_HTTP_STATIC_TYPES',
    '_PUBLIC_RULE_PREFIXES',
    '_REACHABILITY_RANK',
    '_SCRIPT_RED_BLUE_TIERS',
    '_SEVERITY_RANK',
    '_SEVERITY_STEP_DOWN',
    '_SHARED_ALLOWED_METHODS',
    '_SHARED_CURL_DATA_RE',
    '_SHARED_CURL_HEADER_RE',
    '_SHARED_CURL_METHOD_RE',
    '_SHARED_HTTP_STATUS_RE',
    '_SHARED_JSON_STATUS_RE',
    '_SHARED_LABEL_STATUS_RE',
    '_SHARED_RAW_HTTP_REQ_RE',
    '_SHARED_RESPONSE_STATUS_LINE_RE',
    '_SLICE_MEMORY_REVIEW_FIELDS',
    '_STANDARD_EXTERNAL_HUNTER_ROLES',
    '_STATIC_TIERS',
    '_TERMINAL_VERIFICATION_STATUSES',
    '_TEST_FILENAME',
    '_TRUTH_ANOMALY_AUTH_FRAMEWORKS',
    '_VERIFIER_BASE_ITERATIONS',
    '_VERIFIER_EXTENSION_ITERATIONS',
    '_VERIFIER_HIGH_MULTIHOP_ITERATIONS',
    '_VERIFIER_OUTPUT_LIMIT_GUARD',
    '_VERIFIER_OUTPUT_LIMIT_GUARD_ZH',
    '_append_reasoning_notes',
    '_append_repro_lesson_hints',
    '_build_index',
    '_build_role_overrides',
    '_candidate_test_files',
    '_collect_related_candidates',
    '_compact_agent_checkpoint',
    '_compute_file_hashes',
    '_evaluate_finding_confirmation',
    '_extract_recon_routes',
    '_extract_truth_anomalies',
    '_finding_sink_file',
    '_format_counter_evidence',
    '_index_direct_pass_evidence',
    '_is_http_reproducible_medium',
    '_is_login_first_candidate',
    '_is_recoverable_ephemeral_sandbox_checkpoint',
    '_is_recoverable_poisoning_checkpoint',
    '_is_verification_complete',
    '_items_from_collection',
    '_line_is_entrypoint',
    '_llm_endpoint_identity',
    '_lower_severity',
    '_merge_counter_evidence',
    '_merge_llm_summary',
    '_merge_missing_roles',
    '_prepare_poc_script',
    '_project_repro_lessons_path',
    '_resolve_fallback_repro_llm',
    '_resolve_safe_path',
    '_resolve_unified_fix_diff',
    '_run_modern_protocol_live_probes',
    '_sanitize_ux_string',
    '_sanitize_ux_value',
    '_should_fast_path_low_info_verifier',
    '_should_fast_path_verifier',
    '_steering_callback_var',
    '_strip_review_fields_for_slice_memory',
    'analyze_business_logic_anomalies',
    'analyze_fullstack_gaps',
    'analyze_gadget_reachability',
    'anchor_finding_to_disk',
    'apply_blind_repro_to_candidate',
    'apply_output_language_directive',
    'apply_prompt_template_guidance',
    'assignment_tools',
    'asyncio',
    'auto_verify_top_patches',
    'blackboard_arguments',
    'blackboard_delta',
    'build_adaptive_tier_llms',
    'build_burp_and_curl_evidence',
    'build_business_logic_slice_seeds',
    'build_coverage_ledger',
    'build_direct_pass_repro_result',
    'build_ensemble_pass_llms',
    'build_fullstack_slice_seeds',
    'build_recon_model',
    'build_role_llm_overrides',
    'build_second_order_bridges',
    'build_slice_prefetch_packet',
    'build_stable_shared_prefix',
    'build_verification_artifact',
    'canonical_cwe',
    'classify_finding_domain',
    'compose_attack_chains',
    'compute_code_stats',
    'compute_impact_cone',
    'create_docker_client',
    'create_taint_backend',
    'datetime',
    'deserialize_live_verification_from_storage',
    'detect_runnable_http_app',
    'detect_stack_blueprint',
    'distill_repro_failure_lessons',
    'effective_finding_domain',
    'ensure_remediation_and_diff',
    'evaluate_balanced_fp_gate',
    'expand_diff_with_callers',
    'extract_confirmed_authz_direct_pass',
    'extract_framework_truth',
    'extract_route_matrix',
    'format_recon_prompt_context',
    'format_truth_prompt_digest',
    'group_findings_for_critic',
    'is_chain_live_confirmed',
    'is_chinese_output',
    'is_context_poisoning_error',
    'is_host_sast_fallback_enabled',
    'is_recoverable_error',
    'load_external_pack',
    'load_repro_lessons',
    'logger',
    'logging',
    'merge_ensemble_pass_findings',
    'monotonic',
    'normalize_audit_domain',
    'order_slices_for_pass',
    'prepare_in_thread',
    'probe_graphql_live',
    'probe_grpc_reflection_live',
    'probe_live_authz_matrix',
    'probe_mcp_sandbox_live',
    'probe_websocket_live',
    'provision_multirole_sessions',
    'redact_checkpoint_history',
    'redact_secret_text',
    'redact_secrets',
    'resolve_git_diff_scope',
    'run_blind_reproduction_for_finding',
    'run_composite_chain_live_verification',
    'run_host_static_fallback',
    'run_hybrid_joern_enrichment',
    'select_adaptive_role_llm',
    'select_architect_prompt',
    'select_critic_prompt',
    'select_hunter_prompt',
    'select_hunter_tier',
    'should_use_adaptive_dual_critic',
    'synthesize_static_verification_template',
]

class TaskCompleteEvent(RuntimeEvent):
    if TYPE_CHECKING:
        event_type: Any = "task_complete"
    else:
        event_type: Literal["task_complete"] = "task_complete"


class AuditOrchestrator(
    Phase0ReconMixin,
    MemoryCheckpointMixin,
    HunterStageMixin,
    CriticStageMixin,
    LiveVerifyStageMixin,
    PatchStageMixin,
):
    """Thin coordinator inheriting cohesive audit stages from ``agents/stages/``."""

    def __init__(
        self,
        config: AuditPipelineConfig,
        llm_service: LLMService,
        *,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        on_state_sync: StateSync | None = None,
        on_checkpoint: CheckpointSaver | None = None,
        on_steering_check: SteeringCheck | None = None,
    ):
        self.config = config
        self.root = config.project_root.resolve(strict=True)
        self.external_pack: ExternalPack = load_external_pack()
        self.bus = event_bus if event_bus is not None else TaskEventBus(config.task_id)
        if self.bus.task_id != config.task_id:
            raise ValueError("Event bus and pipeline must belong to the same task")
        self.cancel = cancel_event if cancel_event is not None else asyncio.Event()
        self.on_state_sync = on_state_sync
        self.on_checkpoint = on_checkpoint
        if on_steering_check is None:
            bound = _steering_callback_var.get()
            if bound is not None and bound[0] == config.task_id:
                on_steering_check = bound[1]
        self.on_steering_check = on_steering_check
        self.steering_directives: list[str] = []
        self.engine_overrides: dict[str, str] = {}
        self._paused = False
        self._pause_poll_interval = 0.2
        self.checkpoint_lock = asyncio.Lock()
        self._last_checkpoint_board: dict | None = None
        self._checkpoint_warning_count = 0
        self.agent_checkpoints: dict[str, dict] = {}
        self.slice_checkpoints: dict[str, dict] = {}
        self.finding_checkpoints: dict[tuple[str, str], dict] = {}
        self.baseline_completed = False
        self.architect_completed = False
        role_overrides = _build_role_overrides(llm_service, config.role_routing)
        self._secondary_critic_llm = getattr(config, "secondary_critic_llm", None)
        raw_role_overrides = getattr(config, "role_overrides", None)
        if isinstance(raw_role_overrides, dict):
            for key, svc in raw_role_overrides.items():
                role_key = key if isinstance(key, ModelRole) else ModelRole(str(key))
                role_overrides[role_key] = svc
        elif getattr(config, "role_models", None):
            extra_overrides, secondary_llm = build_role_llm_overrides(
                llm_service,
                role_models=config.role_models,
                legacy_role_routing=config.role_routing,
            )
            role_overrides.update(extra_overrides)
            if self._secondary_critic_llm is None and secondary_llm is not None:
                self._secondary_critic_llm = secondary_llm
        self.budget = AuditTokenBudget(
            config.token_budget or None,
            max_cost_usd=config.max_cost_usd,
        )
        self._role_overrides = role_overrides
        self._default_llm = llm_service
        self._tier_llms = build_adaptive_tier_llms(
            llm_service,
            role_models=getattr(config, "role_models", None),
            legacy_role_routing=getattr(config, "role_routing", None),
        )
        self.gateway = AuditGateway(
            llm_service,
            self.budget,
            role_overrides=role_overrides,
            cancel_event=self.cancel,
        )
        self.slots = asyncio.Semaphore(config.max_concurrency)
        self.audit_domain = normalize_audit_domain(getattr(config, "audit_domain", None))
        self.slicer = RiskWeightedSlicer(config.audit_profile, audit_domain=self.audit_domain)
        self.framework_truth: FrameworkTruthTable | None = None
        self.hard_gate = HardGateValidator(
            self.root,
            framework_truth=self.framework_truth,
            audit_domain=self.audit_domain,
        )
        self._second_order_seeds: list[dict[str, Any]] = []
        self._business_logic_seeds: list[dict[str, Any]] = []
        self._fullstack_seeds: list[dict[str, Any]] = []
        self._server_only_storage_facts: list[dict[str, Any]] = []
        self._triage_memory_digest: str = ""
        self._raw_route_matrix: dict[str, Any] | None = None
        self._live_cfg_last: Any = None
        self._live_sessions: Any = None
        self._repro_llm: Any = None
        self.root_node = AgentTreeNodeRecord(
            agent_id="orchestrator", role="orchestrator", name="Audit orchestrator"
        )
        self.nodes = {self.root_node.agent_id: self.root_node}
        self.phase: Phase = "baseline"
        self.status = "running"
        self.error: str | None = None
        self.warnings: list[str] = []
        self.repo_stats = {"commit_sha": config.commit_sha} if config.commit_sha else {}
        self._effective_target_files: list[str] | None = (
            list(config.target_files) if config.target_files is not None else None
        )
        self.in_scope_files: set[str] | None = None
        self.recon_model: dict | None = None
        self.sandbox = None
        self._owns_sandbox: bool = False
        self._owned_sandbox = None
        self._sandbox_languages: list[str] = []
        self._baseline_had_sandbox: bool = False
        self._sandbox_lock = asyncio.Lock()
        self._shared_live_app: SharedVerifierAppSession | None = None
        self._shared_live_app_attempted: bool = False
        self._shared_live_app_lock = asyncio.Lock()
        self._resources: AsyncExitStack | None = None
        self.custom_rules = None
        self.taint_backend = None
        self.taint_ready = False
        self.engine_selection: dict | None = None
        self.degraded = False
        self.degraded_reason: str | None = None
        self.p0_signals: set[str] = set()
        self.budget_limited = False
        self.partial = False
        self.started = False
        self._run_started: float | None = None
        self._prior_duration_ms = 0
        self.coverage_ledger: Any = None
        self.call_supergraph: CallSupergraph | None = None
        self._diff_scope: DiffScope | None = None
        self.call_chains: list[TracedCallChain] = []
        self.compositional_summaries: dict[str, Any] = {}
        self._hybrid_joern_flows_by_slice: dict[str, list[dict[str, Any]]] = {}
        self._hybrid_joern_flows: list[dict[str, Any]] = []
        self.tool_memo = ToolResultMemo()
        self.shared_context_prefix: str = ""
        self._arbitrations: list[dict] = []
        self._dual_critic_decisions: list[dict] = []
        self._dual_critic_arbitrations: int = 0
        self._scope_file_hashes: dict[str, str] = {}
        self._auth_config_fp: str | None = None
        self._streaming_critic_locks: dict[str, asyncio.Lock] = {}
        self._streaming_active = False
        self._used_streaming = False
        self._ensemble_state: dict[str, Any] = {}
        self._last_progress_signature: tuple | None = None
        self._last_progress_at: str = datetime.now(UTC).isoformat()
        self._kv_cache_tracker = KVCacheSavingsTracker()
        self._slice_tier_by_id: dict[str, str] = {}

    def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str:
        effective = (
            apply_prompt_template_guidance(
                prompt,
                self.config.prompt_template_content,
                self.config.prompt_template_name,
                audit_domain=getattr(self, "audit_domain", "security"),
            )
            if include_template
            else prompt
        )
        return apply_output_language_directive(effective, self.config.output_language)

    def _prompt_template_meta(self) -> dict[str, str | None] | None:
        if not self.config.prompt_template_id and not self.config.prompt_template_name:
            return None
        return {
            "id": self.config.prompt_template_id,
            "name": self.config.prompt_template_name,
        }

    async def _event(self, kind: str, message: str, **payload: Any) -> None:
        await self.bus.publish(
            RuntimeEvent(
                task_id=self.config.task_id,
                agent_id=self.root_node.agent_id,
                agent_role="orchestrator",
                phase=self.phase,
                event_type=cast(EventType, kind),
                message=message,
                payload=payload,
            )
        )

    async def _warn(self, text: str) -> None:
        self.warnings.append(text)
        await self._event("warning", text)

    def _mark_superseded(self, slices: list[dict[str, Any]]) -> None:
        if not any(node.status in _FAILED_ATTEMPTS for node in self.nodes.values()):
            return
        completed_slices = {
            s["slice_id"]: s["assigned_agent_id"] for s in slices if s["status"] == "completed"
        }
        reviewed: dict[str, set[str]] = {"critic": set(), "verifier": set()}
        # A later failed re-verification of an inconclusive result is still outstanding.
        for node in reversed(self.nodes.values()):
            if node.role in reviewed and node.status == "completed":
                reviewed[node.role].update(node.checkpoint_state.get("finding_ids", ()))
            if node.status not in _FAILED_ATTEMPTS:
                continue
            if node.role == "hunter":
                covered = (
                    node.slice_id in completed_slices
                    and completed_slices[node.slice_id] != node.agent_id
                )
            else:
                ids = node.checkpoint_state.get("finding_ids", ())
                covered = node.role in reviewed and ids and reviewed[node.role].issuperset(ids)
            if covered:
                node.status = "superseded"
                node.checkpoint_state = _compact_agent_checkpoint(
                    node.checkpoint_state, node.status
                )

    def _has_unrecovered_partial_work(self, board_snap: dict) -> bool:
        slices = list(board_snap.get("slices", {}).values())
        self._mark_superseded(slices)
        if any(s.get("status") not in {"completed", "skipped_scope"} for s in slices):
            return True
        if any(
            node.role != "orchestrator" and node.status in _FAILED_ATTEMPTS
            for node in self.nodes.values()
        ):
            return True
        if self.config.audit_profile != "quick" and any(
            bool(f.get("hard_gate_passed")) and f.get("critic_verdict") is None
            for f in board_snap.get("findings", {}).values()
        ):
            return True
        return False

    @staticmethod
    def _norm_rel_path(raw: Any) -> str:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        return norm

    def _is_engine_skipped(self, *names: str) -> bool:
        if not self.engine_overrides:
            return False
        return any(self.engine_overrides.get(name.lower()) == "SKIP_ENGINE" for name in names)

    def _taint_engine_skipped(self) -> bool:
        return self._is_engine_skipped("taint", "deep", "joern", "codeql", self.config.engine_mode)

    async def _poll_steering(self, phase: Phase) -> None:
        if self.on_steering_check is None:
            return
        while True:
            events = await self.on_steering_check(phase)
            for event in events or ():
                if not isinstance(event, dict):
                    continue
                action = str(event.get("action") or "").strip().upper()
                raw_payload = event.get("payload")
                payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else {}
                if action == "PAUSE":
                    self._paused = True
                    await self._event("note_recorded", "Audit paused by operator", action="PAUSE")
                elif action == "RESUME":
                    if self._paused:
                        self._paused = False
                        await self._event(
                            "note_recorded", "Audit resumed by operator", action="RESUME"
                        )
                elif action == "STEER":
                    directive = str(payload.get("directive") or payload.get("reason") or "").strip()
                    if directive:
                        directive = redact_secrets(directive)[:2000]
                        self.steering_directives.append(directive)
                        await self._event(
                            "note_recorded",
                            f"Steering directive: {directive[:120]}",
                            action="STEER",
                            directive=directive,
                        )
                elif action in {"RUN_ENGINE", "SKIP_ENGINE"}:
                    engine = str(payload.get("engine") or "").strip().lower()
                    if engine:
                        self.engine_overrides[engine] = action
                        await self._event(
                            "note_recorded",
                            f"Engine override {action}: {engine}",
                            action=action,
                            engine=engine,
                        )
                elif action == "CANCEL":
                    self._paused = False
                    self.cancel.set()
                    await self._event(
                        "note_recorded", "Audit cancelled by operator", action="CANCEL"
                    )
                    return
            if not self._paused or self.cancel.is_set():
                return
            await asyncio.sleep(self._pause_poll_interval)

    async def _phases(self, stack: AsyncExitStack, scratch: Path) -> None:
        if not self.cancel.is_set():
            for warning in self.external_pack.warnings:
                if warning not in self.warnings:
                    await self._warn(warning)
        phases: tuple[Phase, ...] = (
            ("baseline", "hunting")
            if self.config.audit_profile == "quick"
            else ("baseline", "architect", "hunting", "critic", "verification")
        )
        for phase in phases:
            if self.cancel.is_set():
                self.status = "cancelled"
                return
            self.phase = phase
            await self._poll_steering(phase)
            if self.cancel.is_set():
                self.status = "cancelled"
                return
            await self._event("progress", phase)
            if phase == "baseline":
                await self._baseline(stack, scratch)
            elif phase == "architect":
                await self._architect()
            elif phase == "hunting":
                if self.config.audit_profile == "quick":
                    snapshot = await self.board.to_snapshot()
                    if snapshot["slices"]:
                        await self._restore_resume_slices(snapshot)
                    else:
                        await self._plan_slices(snapshot)
                pending_count = sum(s.status == "pending" for s in self.slices)
                if self.config.audit_profile == "ensemble":
                    self._streaming_active = False
                    self._used_streaming = False
                    await self._run_ensemble_hunters()
                else:
                    use_streaming = (
                        self.config.streaming_pipeline
                        and self.config.audit_profile != "quick"
                        and pending_count >= 2
                    )
                    self._streaming_active = use_streaming
                    self._used_streaming = use_streaming
                    await self._hunters()
            else:
                await self._review(verify=phase == "verification")
                if self.on_state_sync and self._used_streaming:
                    await self._sync()
            if self.on_checkpoint and phase in {"hunting", "critic", "verification"}:
                await self._save_orchestrator_checkpoint("phase", f"{phase}_complete")
        if self.partial and not self.budget_limited and not self.cancel.is_set():
            final_board = await self.board.to_snapshot()
            ensemble_incomplete = (
                self.config.audit_profile == "ensemble"
                and not bool((self._ensemble_state or {}).get("merged"))
            )
            if not ensemble_incomplete and not self._has_unrecovered_partial_work(final_board):
                self.partial = False
        self.status = (
            "budget_exhausted"
            if self.budget_limited
            else "partial"
            if self.partial
            else "completed"
        )

    async def _drive(self, stack: AsyncExitStack, scratch: Path) -> None:
        if self.cancel.is_set():
            self.status = "cancelled"
            return
        work = asyncio.create_task(self._phases(stack, scratch))
        stop = asyncio.create_task(self.cancel.wait())
        try:
            done, _ = await asyncio.wait(
                (work, stop),
                timeout=self.config.timeout_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if work in done:
                work.result()
            if self.cancel.is_set():
                self.status = "cancelled"
            elif not done:
                self.status, self.error = "timed_out", "Task time limit exceeded"
        finally:
            work.cancel()
            stop.cancel()
            await asyncio.gather(work, stop, return_exceptions=True)

    async def run(self) -> AuditPipelineResult:
        if self.started:
            raise RuntimeError("An audit orchestrator owns a single task run")
        self.started = True
        self._run_started = monotonic()
        with TemporaryDirectory(prefix="deepaudit-pipeline-") as temp:
            scratch = Path(temp)
            self.task_dir = self.config.task_dir or scratch
            self.board = AuditBlackboard(self.config.task_id, self.task_dir)
            if self.config.resume_state:
                await self._restore(self.config.resume_state)
            if self.config.commit_sha and "commit_sha" not in self.repo_stats:
                self.repo_stats["commit_sha"] = self.config.commit_sha
            await self._apply_diff_scope()
            self._prior_duration_ms = self.root_node.duration_ms
            if self.on_checkpoint or self.config.resume_state:
                self.board.artifacts.checkpoint_outputs = {}
            resources = AsyncExitStack()
            try:
                try:
                    await self._drive(resources, scratch)
                finally:
                    cleanup = asyncio.create_task(resources.aclose())
                    try:
                        await asyncio.shield(cleanup)
                    finally:
                        await cleanup
            except asyncio.CancelledError:
                self.status = "cancelled"
                raise
            except Exception as exc:
                self.status, self.error = "failed", str(exc) or type(exc).__name__
                if not (self.config.raise_on_error and isinstance(exc, FatalLLMError)):
                    await self._event("error", self.error)
                if self.config.raise_on_error:
                    raise
            finally:
                if self.budget_limited:
                    snapshot = await self.board.to_snapshot()
                    for item in snapshot["slices"].values():
                        if item["status"] == "pending":
                            await self.board.add_slice(
                                AuditSlice.model_validate({**item, "status": "skipped_budget"})
                            )
                            if self.coverage_ledger is not None:
                                for rel_path in item.get("target_files", ()):
                                    self.coverage_ledger.mark_deferred(
                                        rel_path, "DEFERRED_BY_BUDGET"
                                    )
                if self.coverage_ledger is not None:
                    self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
                await self._postprocess_findings()
                await self._run_blind_live_reproduction()
                self.phase = "reporting"
                await self._persist_project_security_memory()
                await self._run_auto_dual_proof()
                await self._run_auto_patch_verification()
                self.root_node.status = self.status
                self.root_node.duration_ms = self._prior_duration_ms + round(
                    (monotonic() - self._run_started) * 1000
                )
                self._run_started = None
                kind = {
                    "failed": "error",
                    "partial": "error",
                    "timed_out": "error",
                    "budget_exhausted": "budget_exhausted",
                    "cancelled": "cancelled",
                }.get(self.status, "final")
                checkpoint_result = await self._save_orchestrator_checkpoint(kind, self.status)
                result: AuditPipelineResult = (
                    checkpoint_result
                    if isinstance(checkpoint_result, AuditPipelineResult)
                    else await self._snapshot()
                )
                if self.status != "failed" or not self.config.raise_on_error:
                    await self.bus.publish(
                        TaskCompleteEvent(
                            task_id=self.config.task_id,
                            agent_id=self.root_node.agent_id,
                            agent_role="orchestrator",
                            phase=self.phase,
                            message=self.root_node.result_summary,
                            payload={
                                "status": self.status,
                                "coverage": result.coverage.model_dump(),
                                "usage": result.usage.model_dump(),
                                "security_score": result.security_score,
                            },
                        )
                    )
        return result
