"""Architecture, parity, monkeypatch propagation, and Tarjan cycle invariants for ShadowLens v32.0."""

from __future__ import annotations

import ast
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.services import html_report_generator
from app.services.audit_engine import persistence
from app.services.audit_engine.persistence_store import _ps_attr
from app.services.audit_engine.persistence_store import helpers as ps_helpers
from app.services.html_report import _hr_attr
from app.services.html_report import diff_and_charts as hr_diff
from app.services.html_report import proof_cards as hr_proof
from app.services.html_report import renderer as hr_renderer
from app.services.html_report import styles_and_scripts as hr_styles

_BACKEND_APP = Path(__file__).resolve().parents[1] / "app"
_SERVICES_ROOT = _BACKEND_APP / "services"

_EXPECTED_HTML_SYMBOLS: tuple[str, ...] = (
    "Any",
    "CWE_TOP_25_2024",
    "Counter",
    "DiffLexer",
    "HTML_REPORT_CSP",
    "ISSUE_DOMAINS",
    "Mapping",
    "OWASP_2021_CATEGORIES",
    "SEVERITY_ORDER",
    "Sequence",
    "Token",
    "UTC",
    "_CANONICAL_TIER_FILTERS",
    "_CWE_RE",
    "_CWE_TO_OWASP",
    "_DOMAIN_LABELS_EN",
    "_DOMAIN_LABELS_ZH",
    "_DOMAIN_TITLES",
    "_EDGE_COLORS",
    "_SCORE_HEX",
    "_SEVERITY_RANK",
    "_UNCATEGORIZED_OWASP",
    "_UNIFIED_HUNK_RE",
    "_VULN_TYPE_TO_CWE",
    "__all__",
    "_build_dual_proof_index",
    "_build_patch_verification_index",
    "_edge_style",
    "_esc",
    "_extract_browser_live_proof",
    "_extract_dual_proof_outcome",
    "_extract_external_verification",
    "_extract_native_proof",
    "_extract_oast_proof",
    "_extract_optional_count",
    "_extract_proof_mapping",
    "_extract_reachability",
    "_extract_regression_summary",
    "_extract_sanitizer_proof",
    "_extract_symbolic_proof",
    "_extract_verification_status",
    "_i18n",
    "_normalize_finding_record",
    "_parse_chain_steps",
    "_parse_json_list",
    "_patch_status_badge_class",
    "_register_owasp",
    "_render_attack_path_svg",
    "_render_call_chain_dag",
    "_render_evidence_chain_dag",
    "_render_finding_card",
    "_render_redos_sparkline_svg",
    "_truncate",
    "apply_translation_overlay",
    "build_compliance_matrix",
    "build_domain_severity_matrix",
    "build_remediation_roadmap",
    "classify_finding_domain",
    "datetime",
    "domain_display_title",
    "domain_label",
    "extract_curl_and_http",
    "extract_domain_metrics",
    "extract_hotspots_data",
    "extract_issue_domain",
    "extract_patch_status",
    "extract_poc_commands",
    "extract_reachable_sca_summary",
    "extract_score_value",
    "extract_suppression_info",
    "generate_interactive_html_report",
    "highlight_diff_pygments",
    "html",
    "infer_cwe",
    "is_english_locale",
    "json",
    "lex",
    "map_cwe_to_owasp",
    "norm_severity",
    "normalize_audit_domain",
    "normalize_cwe_id",
    "normalize_issue_domain",
    "re",
    "redact_secrets",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "render_side_by_side_diff",
    "resolve_finding_priority",
    "resolve_generated_timestamp",
    "safe_json_for_script",
    "safe_redact",
)

_EXPECTED_HTML_ALL: tuple[str, ...] = (
    "CWE_TOP_25_2024",
    "HTML_REPORT_CSP",
    "OWASP_2021_CATEGORIES",
    "REPORT_CSS",
    "REPORT_JS",
    "SEVERITY_ORDER",
    "_hr_attr",
    "build_compliance_matrix",
    "build_domain_severity_matrix",
    "build_remediation_roadmap",
    "domain_display_title",
    "domain_label",
    "extract_domain_metrics",
    "extract_hotspots_data",
    "extract_issue_domain",
    "extract_patch_status",
    "extract_poc_commands",
    "extract_reachable_sca_summary",
    "extract_score_value",
    "extract_suppression_info",
    "generate_interactive_html_report",
    "highlight_diff_pygments",
    "infer_cwe",
    "is_english_locale",
    "map_cwe_to_owasp",
    "norm_severity",
    "normalize_cwe_id",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "render_side_by_side_diff",
    "resolve_finding_priority",
    "resolve_generated_timestamp",
    "safe_json_for_script",
    "safe_redact",
)

_EXPECTED_PERSISTENCE_SYMBOLS: tuple[str, ...] = (
    "AgentCheckpoint",
    "AgentEvent",
    "AgentFinding",
    "AgentTask",
    "AgentTaskStatus",
    "AgentTreeNode",
    "AgentTreeNodeRecord",
    "Any",
    "AsyncIterator",
    "AsyncSession",
    "AuditBlackboardNote",
    "AuditPipelineConfig",
    "AuditPipelineResult",
    "AuditSastSignal",
    "AuditSlice",
    "AuditTokenBudget",
    "Callable",
    "CriticVerdict",
    "FatalLLMError",
    "FindingStatus",
    "GitSSHOperations",
    "LLMError",
    "LLMFactory",
    "LLMService",
    "Literal",
    "Path",
    "Project",
    "ProjectPermission",
    "PromptTemplate",
    "ReportLocale",
    "RuntimeEvent",
    "SENSITIVE_LLM_FIELDS",
    "SENSITIVE_OTHER_FIELDS",
    "Sequence",
    "TaskEventBus",
    "UTC",
    "UserConfig",
    "VerificationTier",
    "_DOMAIN_REPORT_TITLES",
    "_EVENT_EXPORT_BATCH_SIZE",
    "_INTERRUPTED_AGENT_STATUSES",
    "_InactiveRun",
    "_LIVE_CHECKPOINT_TYPES",
    "_LIVE_ONLY_EVENTS",
    "_MAX_INTERRUPTION_REASON_CHARS",
    "_PRESENCE_LOCK",
    "_ROLE_LABELS",
    "_STATUS_MAP",
    "_TERMINAL_EVENTS",
    "_VALID_AUDIT_DOMAINS",
    "_VALID_ISSUE_DOMAINS",
    "_activity_log_query",
    "_add_checkpoint",
    "_authorized_worker_project",
    "_backticks",
    "_cancel_events",
    "_checkpoint_node",
    "_checkpoint_task",
    "_claim_run",
    "_clamp",
    "_clean_pg_value",
    "_collect_interruption_reasons",
    "_compact_agent_checkpoint",
    "_decrypt_role_models",
    "_dispatch_task_alerts_safely",
    "_encrypt_role_models",
    "_format_partial_error_message",
    "_humanize_interruption_reason",
    "_is_candidate_verified",
    "_keep_committed_progress",
    "_last_write_budget",
    "_load_user_config_bundle",
    "_lock_task_row",
    "_log_inline",
    "_markdown_log_event",
    "_partition_report_findings",
    "_pin_source",
    "_process_nonce",
    "_run_match",
    "_running_asyncio_tasks",
    "_should_auto_resume_partial",
    "_state_from_tables",
    "_sync_notes",
    "_task_buses",
    "_write_node",
    "_write_slice",
    "and_",
    "apply_blackboard_delta",
    "asynccontextmanager",
    "asyncio",
    "board_models",
    "build_ensemble_pass_llms",
    "build_json_report",
    "build_markdown_report",
    "build_role_llm_overrides",
    "build_role_llm_service",
    "classify_finding_domain",
    "cleanup_workspace",
    "compute_finding_fingerprint",
    "compute_verification_breakdown",
    "datetime",
    "decrypt_config",
    "decrypt_ensemble_config",
    "decrypt_sensitive_data",
    "defaultdict",
    "delete",
    "deque",
    "encrypt_sensitive_data",
    "extract_domain_hotspots",
    "func",
    "get_active_suppression_map",
    "get_audit_engine_provider",
    "get_task_bus",
    "insert",
    "is_chinese_output",
    "is_recoverable_error",
    "is_task_cancelled",
    "json",
    "literal",
    "load_project_workspace",
    "load_resume_state",
    "load_runtime_allowed_endpoints",
    "localized_finding_attr",
    "locked_run_task",
    "logger",
    "logging",
    "merge_role_models",
    "normalize_audit_domain",
    "normalize_issue_domain",
    "normalize_output_language",
    "or_",
    "os",
    "partial",
    "persist_checkpoint",
    "persist_runtime_event",
    "publish_nornelle_event_sync_or_async",
    "re",
    "redact_blind_repro_payload",
    "redact_log_value",
    "redact_secrets",
    "repository_token",
    "request_task_cancel",
    "resolve_effective_policy",
    "resolve_git_commit_sha",
    "run_standalone_audit",
    "run_v2_task_worker",
    "runtime_event_to_sse_dict",
    "sanitize_agent_config",
    "sanitize_ensemble_config",
    "sanitize_live_verification_for_response",
    "sanitize_role_models",
    "select",
    "settings",
    "stream_activity_log",
    "strip_live_verification_secrets",
    "sync_pipeline_state",
    "task_timeout_seconds",
    "update",
    "user_has_project_permission_by_id",
    "uuid4",
    "worker_identity",
    "worker_instance_id",
    "worker_presence",
    "workspace_fingerprint",
)


def _module_name_for(path: Path) -> str:
    rel = path.relative_to(_BACKEND_APP).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(["app", *parts])


def _is_type_checking_guard(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _iter_module_level_imports(stmts: list[ast.stmt]):
    for node in stmts:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif isinstance(node, ast.If) and not _is_type_checking_guard(node):
            yield from _iter_module_level_imports(node.body)
            yield from _iter_module_level_imports(node.orelse)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            yield from _iter_module_level_imports(node.body)
            for handler in node.handlers:
                yield from _iter_module_level_imports(handler.body)
            yield from _iter_module_level_imports(node.orelse)
            yield from _iter_module_level_imports(node.finalbody)


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    sys.setrecursionlimit(max(10000, len(graph) * 10 + 1000))
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index
        indices[node] = lowlink[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)

        for dep in sorted(graph[node]):
            if dep not in indices:
                strongconnect(dep)
                lowlink[node] = min(lowlink[node], lowlink[dep])
            elif dep in on_stack:
                lowlink[node] = min(lowlink[node], indices[dep])

        if lowlink[node] == indices[node]:
            scc: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                scc.append(member)
                if member == node:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for mod in sorted(graph):
        if mod not in indices:
            strongconnect(mod)
    return cycles


def test_app_services_has_zero_import_cycles() -> None:
    files = sorted(_SERVICES_ROOT.rglob("*.py"))
    modules = {_module_name_for(f): f for f in files}
    graph: dict[str, set[str]] = {mod: set() for mod in modules}

    for mod, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        is_pkg = path.name == "__init__.py"
        pkg_parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
        for node in _iter_module_level_imports(tree.body):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in modules and alias.name != mod:
                        graph[mod].add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base_parts = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                    target = ".".join(
                        base_parts + (node.module.split(".") if node.module else [])
                    )
                else:
                    target = node.module or ""
                needs_target = False
                for alias in node.names:
                    if alias.name == "*":
                        needs_target = True
                        continue
                    sub = f"{target}.{alias.name}" if target else alias.name
                    if sub in modules:
                        if sub != mod:
                            graph[mod].add(sub)
                    else:
                        needs_target = True
                if needs_target and target in modules and target != mod:
                    graph[mod].add(target)

    cycles = _tarjan_sccs(graph)
    assert cycles == [], f"Unexpected non-trivial import cycles across app/services/**: {cycles}"


def test_v32_facade_loc_ceilings_and_submodule_isolation() -> None:
    specs = [
        (
            _SERVICES_ROOT / "html_report_generator.py",
            500,
            _SERVICES_ROOT / "html_report",
            (
                "__init__.py",
                "styles_and_scripts.py",
                "proof_cards.py",
                "diff_and_charts.py",
                "renderer.py",
            ),
            "html_report_generator",
        ),
        (
            _SERVICES_ROOT / "audit_engine" / "persistence.py",
            500,
            _SERVICES_ROOT / "audit_engine" / "persistence_store",
            (
                "__init__.py",
                "helpers.py",
                "task_state.py",
                "findings_store.py",
                "events_and_artifacts.py",
            ),
            "persistence",
        ),
    ]

    for facade_path, max_loc, pkg_dir, expected_files, facade_name in specs:
        loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert loc < max_loc, f"{facade_path.name} exceeded {max_loc} LOC ceiling: {loc}"

        for filename in expected_files:
            sub = pkg_dir / filename
            assert sub.is_file(), f"Missing submodule: {sub}"
            tree = ast.parse(sub.read_text(encoding="utf-8"), filename=str(sub))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.endswith(f".{facade_name}"), (
                            f"{sub} imports facade {facade_name}"
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert mod != facade_name and not mod.endswith(f".{facade_name}"), (
                        f"{sub} imports facade {facade_name}"
                    )


def test_v32_reexport_and_all_parity() -> None:
    for sym in _EXPECTED_HTML_SYMBOLS:
        assert hasattr(html_report_generator, sym), f"html_report_generator missing {sym}"
    assert set(_EXPECTED_HTML_ALL).issubset(set(html_report_generator.__all__))
    assert "_hr_attr" in html_report_generator.__all__
    assert html_report_generator.generate_interactive_html_report is hr_renderer.generate_interactive_html_report
    assert html_report_generator.render_side_by_side_diff is hr_diff.render_side_by_side_diff
    assert html_report_generator._render_finding_card is hr_proof._render_finding_card
    assert html_report_generator.HTML_REPORT_CSP == hr_styles.HTML_REPORT_CSP

    persistence_all = set(persistence.__all__)
    assert "_ps_attr" in persistence_all
    for sym in _EXPECTED_PERSISTENCE_SYMBOLS:
        assert hasattr(persistence, sym), f"persistence missing {sym}"
    # Every public non-external function defined by persistence_store must be in __all__.
    for required_public in (
        "worker_instance_id",
        "worker_identity",
        "worker_presence",
        "normalize_audit_domain",
        "normalize_issue_domain",
        "extract_domain_hotspots",
        "is_task_cancelled",
        "get_task_bus",
        "task_timeout_seconds",
        "request_task_cancel",
        "locked_run_task",
        "runtime_event_to_sse_dict",
        "persist_checkpoint",
        "persist_runtime_event",
        "sanitize_agent_config",
        "compute_verification_breakdown",
        "sync_pipeline_state",
        "load_resume_state",
        "run_v2_task_worker",
        "stream_activity_log",
        "build_json_report",
        "build_markdown_report",
        "_EVENT_EXPORT_BATCH_SIZE",
        "_dispatch_task_alerts_safely",
        "_load_user_config_bundle",
        "_decrypt_role_models",
        "_running_asyncio_tasks",
        "_task_buses",
        "_cancel_events",
    ):
        assert required_public in persistence_all, f"persistence.__all__ missing {required_public}"


def test_v32_html_report_monkeypatch_propagation(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel_csp = "default-src 'none'; sandbox"
    monkeypatch.setattr(html_report_generator, "HTML_REPORT_CSP", sentinel_csp)
    monkeypatch.setattr(
        html_report_generator,
        "extract_patch_status",
        lambda *_a, **_kw: "patch_verified",
    )
    monkeypatch.setattr(
        html_report_generator,
        "safe_redact",
        lambda v: f"SENTINEL[{v}]" if isinstance(v, str) and v == "raw-val" else str(v or ""),
    )

    assert _hr_attr("HTML_REPORT_CSP", None) == sentinel_csp
    norm = hr_proof._normalize_finding_record(
        {"id": "f1", "title": "raw-val", "severity": "high", "file_path": "a.py"},
        0,
        {},
        locale="zh",
    )
    assert norm["title"] == "SENTINEL[raw-val]"
    assert norm["patch_status"] == "patch_verified"

    rendered = html_report_generator.generate_interactive_html_report(
        {"id": "t1", "project_name": "p1"},
        [{"id": "f1", "title": "raw-val", "severity": "high", "file_path": "a.py"}],
        locale="en-US",
    )
    assert f'content="{sentinel_csp}"' in rendered
    assert "SENTINEL[raw-val]" in rendered


def test_v32_persistence_monkeypatch_propagation(monkeypatch: pytest.MonkeyPatch) -> None:
    # Mutable registries share the exact object identity until replaced.
    assert persistence._running_asyncio_tasks is ps_helpers._running_asyncio_tasks
    assert persistence._task_buses is ps_helpers._task_buses
    assert persistence._cancel_events is ps_helpers._cancel_events

    fixed = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)

    class _FakeClock:
        @staticmethod
        def now(_tz=None):
            return fixed

    sentinel_fn = lambda *_a, **_kw: "sentinel"  # noqa: E731
    monkeypatch.setattr(persistence, "datetime", _FakeClock)
    monkeypatch.setattr(persistence, "_EVENT_EXPORT_BATCH_SIZE", 11)
    monkeypatch.setattr(persistence, "LLMService", sentinel_fn)
    monkeypatch.setattr(persistence, "get_audit_engine_provider", sentinel_fn)
    monkeypatch.setattr(persistence, "resolve_git_commit_sha", sentinel_fn)
    monkeypatch.setattr(persistence, "run_standalone_audit", sentinel_fn)
    monkeypatch.setattr(persistence, "publish_nornelle_event_sync_or_async", sentinel_fn)
    monkeypatch.setattr(persistence, "_dispatch_task_alerts_safely", sentinel_fn)
    monkeypatch.setattr(persistence, "_load_user_config_bundle", sentinel_fn)
    monkeypatch.setattr(persistence, "load_resume_state", sentinel_fn)
    monkeypatch.setattr(persistence, "persist_checkpoint", sentinel_fn)
    monkeypatch.setattr(persistence, "persist_runtime_event", sentinel_fn)

    assert _ps_attr("_EVENT_EXPORT_BATCH_SIZE", 250) == 11
    for key in (
        "LLMService",
        "get_audit_engine_provider",
        "resolve_git_commit_sha",
        "run_standalone_audit",
        "publish_nornelle_event_sync_or_async",
        "_dispatch_task_alerts_safely",
        "_load_user_config_bundle",
        "load_resume_state",
        "persist_checkpoint",
        "persist_runtime_event",
    ):
        assert _ps_attr(key, None) is sentinel_fn

    fake_event = persistence.RuntimeEvent.model_construct(
        task_id="t-clock",
        agent_id="a1",
        agent_role="hunter",
        phase="hunting",
        event_type="heartbeat",
        message="",
        payload={},
        sequence=1,
        timestamp=None,
    )
    event_payload = persistence.runtime_event_to_sse_dict(fake_event)
    assert event_payload["timestamp"] == fixed.isoformat()

    # Replacing the facade registry dict is also observed by helpers.
    ev = asyncio.Event()
    monkeypatch.setattr(persistence, "_cancel_events", {"t-swap": ev})
    assert persistence.is_task_cancelled("t-swap") is False
    ev.set()
    assert persistence.is_task_cancelled("t-swap") is True
