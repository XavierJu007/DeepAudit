"""Wave 7 behavioral & security coverage tests for Python bridges, OAST/native, live runners, and chain runner."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import types
from collections.abc import Awaitable
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine import blind_reproducer
from app.services.audit_engine.agents.stages import live_verify_stage
from app.services.audit_engine.agents.stages.live_verify.blind_repro_runners import (
    _execute_against_transport,
    _is_non_http_for_blind_repro,
    _record_env_error_for_all,
    _run_browser_live_verification_for_stack,
    _run_coverage_fuzz_verification_for_candidates,
    _run_native_live_verification_for_candidates,
    _run_oast_live_verification_for_stack,
    _run_topology_verification_for_candidates,
    _verify_composite_chains_live,
)
from app.services.audit_engine.agents.stages.live_verify.native_and_oast import (
    _build_oast_http_trigger,
    _classify_blind_oast_vuln_kind,
    _classify_native_verifier_kind,
    _extract_native_source_harness,
    _extract_redos_pattern,
    run_native_live_verification_for_finding,
    run_oast_live_verification_for_finding,
)
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.blackboard.models import EvidenceStep
from app.services.audit_engine.blind_repro.chain_runner import (
    _parse_deterministic_step_request,
    _scrub_chain_evidence,
    run_composite_chain_live_verification,
    run_single_finding_blind_reproduction,
)
from app.services.audit_engine.blind_repro.config_and_redaction import (
    LiveVerificationConfig,
    RoleCredentialSpec,
)
from app.services.audit_engine.blind_repro.transports import ManagedStackHttpTransport
from app.services.audit_engine.blind_repro.verdict_and_enrichment import BlindReproResult
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain.models import _SymbolNode
from app.services.audit_engine.call_chain_bridges.python_bridges import (
    _extract_balanced,
    _parse_base_names,
    _parse_perm_list,
    _resolve_py_symbol,
    _split_top_level_args,
    apply_python_bridges,
)
from app.services.audit_engine.jwt_forge import (
    decode_jwt_unverified,
    forge_hs256_jwt,
    require_managed_target_context,
)

# ===========================================================================
# Shared helpers
# ===========================================================================


def _make_finding(
    finding_id: str = "F-1",
    *,
    vulnerability_type: str = "idor",
    cwe_id: str | None = "CWE-639",
    severity: str = "high",
    file_path: str | None = "app/views.py",
    title: str = "Test finding",
    summary: str = "Summary",
    poc_script: str | None = None,
    code_context: str | None = None,
    verification_tier: str = "unverified",
    verification_artifact: dict[str, Any] | None = None,
    evidence_chain: list[EvidenceStep] | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=title,
        vulnerability_type=vulnerability_type,
        cwe_id=cwe_id,
        severity=severity,
        file_path=file_path,
        line_start=1,
        line_end=5,
        summary=summary,
        poc_script=poc_script,
        code_context=code_context,
        verification_tier=verification_tier,  # type: ignore[arg-type]
        verification_artifact=verification_artifact,
        evidence_chain=evidence_chain or [],
    )


def _add_sym(
    graph: CallSupergraph,
    *,
    symbol_id: str,
    file_path: str,
    name: str,
    kind: str = "function",
    parent_name: str | None = None,
    signature: str = "",
    line_start: int = 1,
    line_end: int = 5,
    decorators: list[str] | None = None,
    language: str = "python",
    family: str = "python",
    is_entrypoint: bool = False,
) -> _SymbolNode:
    qname = f"{parent_name}.{name}" if parent_name else name
    node = _SymbolNode(
        symbol_id=symbol_id,
        file_path=file_path,
        name=name,
        qualified_name=qname,
        kind=kind,
        parent_name=parent_name,
        signature=signature or f"def {name}():",
        line_start=line_start,
        line_end=line_end,
        decorators=list(decorators or []),
        language=language,
        family=family,
        is_declaration=False,
        is_entrypoint=is_entrypoint,
    )
    graph.symbols[symbol_id] = node
    graph.by_file[file_path].append(symbol_id)
    graph.by_name[name].append(symbol_id)
    if kind in {"class", "interface", "struct"}:
        graph.classes_by_name[name].append(symbol_id)
    elif parent_name:
        for cid in graph.classes_by_name.get(parent_name, ()):
            if graph.symbols[cid].file_path == file_path:
                graph.methods_by_class[cid][name].append(symbol_id)
    return node


def _edges_of(graph: CallSupergraph, src_id: str, kind: str | None = None) -> list[Any]:
    return [e for e in graph.out_edges.get(src_id, ()) if kind is None or e.edge_kind == kind]


class _FakeRoleJar:
    def __init__(self, roles: dict[str, dict[str, Any]]) -> None:
        self._roles = dict(roles)

    def available_roles(self) -> list[str]:
        return list(self._roles.keys())

    def get_session(self, role: str) -> dict[str, Any] | None:
        return self._roles.get(role)

    def as_headers(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("headers") or {})

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("cookies") or {})

    def secret_values(self) -> list[str]:
        out: list[str] = []
        for data in self._roles.values():
            for bucket in (data.get("headers") or {}, data.get("cookies") or {}):
                out.extend(str(v) for v in bucket.values() if v)
        return out


class _LiveRunnerHost:
    def __init__(self, root: Path, task_id: str = "task-w7") -> None:
        self.root = root
        self.config = SimpleNamespace(task_id=task_id, run_id=f"{task_id}-run", output_language="en")
        self.board = AuditBlackboard(task_id, root / ".board")
        self.repo_stats: dict[str, Any] = {}
        self.cancel = asyncio.Event()
        self.warnings: list[str] = []
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.gate_refreshes: list[int] = []
        self._raw_route_matrix: Any = None
        self.recon_model: Any = None
        self._oast_trigger_fn: Any = None
        self._topology_instance: Any = None

    async def _warn(self, text: str) -> None:
        self.warnings.append(text)

    async def _event(self, kind: str, message: str, **payload: Any) -> None:
        self.events.append((kind, message, payload))

    def _refresh_live_confirmation_gate(
        self,
        findings: Any,
        *,
        slices_completed: int | None = None,
    ) -> dict[str, Any]:
        self.gate_refreshes.append(len(list(findings)))
        return {"count": len(self.gate_refreshes), "slices_completed": slices_completed}


# ===========================================================================
# 1. Python call-graph bridges (python_bridges.py)
# ===========================================================================


def test_python_bridge_parsing_helpers_and_empty_noop(tmp_path: Path) -> None:
    assert _extract_balanced("abc", -1) == ""
    assert _extract_balanced("abc", 0) == ""
    assert _extract_balanced("fn(a, b='x\\')y', c=\"\"\"(nested)\"\"\", d=(1, 2))", 2) == (
        "a, b='x\\')y', c=\"\"\"(nested)\"\"\", d=(1, 2)"
    )
    assert _extract_balanced('fn("""unterminated)', 2) == '"""unterminated)'
    assert _split_top_level_args("a, 'b, c\\'', d=[1, 2], e={'k': (3, 4)},") == [
        "a",
        "'b, c\\''",
        "d=[1, 2]",
        "e={'k': (3, 4)}",
    ]
    assert _parse_base_names("def foo():") == []
    assert _parse_base_names(
        "class Sub(object, ABC, Protocol, Generic[T], drf.ModelViewSet[Item], metaclass=Meta):"
    ) == ["ModelViewSet"]
    assert _parse_perm_list("[perms.IsAuthenticated, IsAdminUser(), IsAuthenticated]") == [
        "IsAuthenticated",
        "IsAdminUser",
    ]
    assert _parse_perm_list("(AllowAny,)") == ["AllowAny"]

    graph = CallSupergraph(tmp_path)
    apply_python_bridges(graph, file_lines={"README.md": ["hello"]}, syms_by_file={})
    assert graph.out_edges == {}


def test_python_bridge_resolve_symbol_variants(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    # Classes and methods for self/DI/local inference
    _add_sym(
        graph,
        symbol_id="cls_base",
        file_path="svc/base.py",
        name="BaseRepo",
        kind="class",
        signature="class BaseRepo:",
    )
    _add_sym(
        graph,
        symbol_id="cls_sub",
        file_path="svc/impl.py",
        name="SqlRepo",
        kind="class",
        signature="class SqlRepo(BaseRepo):",
    )
    m_sub_save = _add_sym(
        graph,
        symbol_id="m_sub_save",
        file_path="svc/impl.py",
        name="persist",
        kind="method",
        parent_name="SqlRepo",
    )
    m_sub_alt = _add_sym(
        graph,
        symbol_id="m_sub_alt",
        file_path="svc/impl.py",
        name="lookup",
        kind="method",
        parent_name="SqlRepo",
    )
    _add_sym(
        graph,
        symbol_id="cls_direct",
        file_path="svc/direct.py",
        name="DirectSvc",
        kind="class",
        signature="class DirectSvc:",
    )
    m_direct = _add_sym(
        graph,
        symbol_id="m_direct",
        file_path="svc/direct.py",
        name="run_job",
        kind="method",
        parent_name="DirectSvc",
    )
    _add_sym(
        graph,
        symbol_id="cls_ctrl",
        file_path="app/ctrl.py",
        name="Ctrl",
        kind="class",
        signature="class Ctrl:",
    )
    m_self = _add_sym(
        graph,
        symbol_id="m_self",
        file_path="app/ctrl.py",
        name="helper",
        kind="method",
        parent_name="Ctrl",
    )
    caller = _add_sym(
        graph,
        symbol_id="m_caller",
        file_path="app/ctrl.py",
        name="handle",
        kind="method",
        parent_name="Ctrl",
        signature="def handle(self, svc: DirectSvc):",
        line_start=10,
        line_end=15,
    )
    mod_fn = _add_sym(
        graph,
        symbol_id="fn_mod",
        file_path="app/util.py",
        name="verify_sig",
        kind="function",
    )
    aliased_fn = _add_sym(
        graph,
        symbol_id="fn_alias",
        file_path="app/auth.py",
        name="check_tok",
        kind="function",
    )
    js_fn = _add_sym(
        graph,
        symbol_id="fn_js",
        file_path="web/a.js",
        name="js_only",
        kind="function",
        language="javascript",
        family="js",
    )

    graph.class_impls["cls_base"].append("cls_sub")
    graph._di_field_types[("cls_ctrl", "repo")].append("BaseRepo")
    graph._di_field_types[("cls_ctrl", "direct")].append("DirectSvc")
    graph.imports_by_file["app/ctrl.py"].extend(
        [
            ("app.util", "util", "u", "app/util.py"),
            ("app.auth", "check_tok", "aliased_check", "app/auth.py"),
        ]
    )
    lines = [""] * 9 + [
        "def handle(self, svc: DirectSvc):",
        "    repo = BaseRepo()",
        "    item = get_object_or_404(SqlRepo, pk=1)",
        "    svc.run_job()",
        "    repo.persist()",
        "    item.lookup()",
    ]

    assert _resolve_py_symbol(graph, "app/ctrl.py", "") is None
    assert _resolve_py_symbol(graph, "app/ctrl.py", "123invalid!") is None
    assert _resolve_py_symbol(graph, "app/ctrl.py", "log") is None
    assert _resolve_py_symbol(graph, "app/ctrl.py", "self.helper", caller=caller) == m_self.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "self.direct.run_job", caller=caller) == m_direct.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "self.repo.persist", caller=caller) == m_sub_save.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "u.verify_sig") == mod_fn.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "svc.run_job", caller=caller, lines=lines) == m_direct.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "repo.persist", caller=caller, lines=lines) == m_sub_save.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "item.lookup", caller=caller, lines=lines) == m_sub_alt.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "aliased_check") == aliased_fn.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "DirectSvc", prefer_kinds={"class"}) == "cls_direct"
    assert _resolve_py_symbol(graph, "app/ctrl.py", "verify_sig") == mod_fn.symbol_id
    assert _resolve_py_symbol(graph, "app/ctrl.py", "verify_sig", prefer_kinds={"class"}) is None
    assert _resolve_py_symbol(graph, "app/ctrl.py", js_fn.name) is None


def test_python_bridges_fastapi_and_flask_wiring(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    main_lines = [
        "from fastapi import FastAPI, Depends, APIRouter",
        "from app import users",
        "def global_dep(): return True",
        "def router_dep(): return True",
        "def local_dep(): return True",
        "def route_dep(): return True",
        "class CustomMW:",
        "    def dispatch(self, req): return req",
        "class RawMW:",
        "    pass",
        "app = FastAPI(dependencies=[Depends(global_dep)])",
        "app.add_middleware(CustomMW)",
        "app.add_middleware(RawMW)",
        "app.add_middleware()",
        "app.include_router()",
        "app.include_router(router=users.router, dependencies=[Depends(router_dep)])",
        "app.include_router(missing_mod.router, dependencies=[Depends(router_dep)])",
        "local_r = APIRouter(dependencies=[Depends(local_dep)])",
        "app.include_router(local_r)",
        "@app.middleware('http')",
        "async def http_mw(req, call_next):",
        "    return await call_next(req)",
        "@local_r.get('/local', dependencies=[Depends(route_dep)])",
        "@some_extra_dec",
        "def local_ep():",
        "    return {'ok': True}",
    ]
    users_lines = [
        "from fastapi import APIRouter",
        "def router_local_dep(): return True",
        "router = APIRouter()",
        "@router.get('/users')",
        "def list_users():",
        "    return []",
    ]
    flask_lines = [
        "from flask import Flask",
        "app = Flask(__name__)",
        "@app.before_request",
        "def check_session():",
        "    return None",
        "",
        "",
        "",
        "",
        "@app.route('/profile')",
        "def profile():",
        "    return 'ok'",
    ]

    _add_sym(graph, symbol_id="g_dep", file_path="app/main.py", name="global_dep", line_start=3, line_end=3)
    _add_sym(graph, symbol_id="r_dep", file_path="app/main.py", name="router_dep", line_start=4, line_end=4)
    _add_sym(graph, symbol_id="l_dep", file_path="app/main.py", name="local_dep", line_start=5, line_end=5)
    _add_sym(graph, symbol_id="rt_dep", file_path="app/main.py", name="route_dep", line_start=6, line_end=6)
    _add_sym(graph, symbol_id="mw_cls", file_path="app/main.py", name="CustomMW", kind="class", line_start=7, line_end=8)
    _add_sym(graph, symbol_id="mw_dispatch", file_path="app/main.py", name="dispatch", kind="method", parent_name="CustomMW", line_start=8, line_end=8)
    _add_sym(graph, symbol_id="raw_mw", file_path="app/main.py", name="RawMW", kind="class", line_start=9, line_end=10)
    _add_sym(graph, symbol_id="http_mw", file_path="app/main.py", name="http_mw", line_start=21, line_end=22, decorators=["@app.middleware('http')"])
    local_ep = _add_sym(graph, symbol_id="local_ep", file_path="app/main.py", name="local_ep", line_start=25, line_end=26)

    list_users = _add_sym(graph, symbol_id="list_users", file_path="app/users.py", name="list_users", line_start=5, line_end=6, decorators=["@router.get('/users')"])
    _add_sym(graph, symbol_id="before_req", file_path="app/flask_app.py", name="check_session", line_start=4, line_end=5, decorators=["@app.before_request"])
    flask_ep = _add_sym(graph, symbol_id="flask_ep", file_path="app/flask_app.py", name="profile", line_start=11, line_end=12, is_entrypoint=True)

    graph.imports_by_file["app/main.py"].append(("app", "users", None, "app/users.py"))
    file_lines = {
        "app/main.py": main_lines,
        "app/users.py": users_lines,
        "app/flask_app.py": flask_lines,
        "app/empty.py": [],
    }
    syms_by_file = {fp: [graph.symbols[s] for s in sids] for fp, sids in graph.by_file.items()}

    apply_python_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)

    assert local_ep.is_entrypoint is True
    assert list_users.is_entrypoint is True

    local_targets = {e.dst_id for e in _edges_of(graph, "local_ep", "middleware")}
    assert {"g_dep", "l_dep", "rt_dep", "mw_dispatch", "raw_mw", "http_mw"} <= local_targets

    user_targets = {e.dst_id for e in _edges_of(graph, "list_users", "middleware")}
    assert {"g_dep", "r_dep", "mw_dispatch", "raw_mw", "http_mw"} <= user_targets

    flask_targets = {e.dst_id for e in _edges_of(graph, flask_ep.symbol_id, "middleware")}
    assert "before_req" in flask_targets
    assert _edges_of(graph, "before_req", "middleware") == []


def test_python_bridges_django_drf_cbv_inheritance_and_middleware(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    settings_lines = [
        "MIDDLEWARE = [",
        "    'app.mw.AuthMiddleware',",
        "    'app.mw.MissingMiddleware',",
        "    'django.utils.get',",
        "]",
    ]
    mw_lines = [
        "class AuthMiddleware:",
        "    def process_request(self, request):",
        "        return None",
    ]
    views_lines = [
        "class CustomPerm:",
        "    def has_permission(self, req, view):",
        "        return True",
        "class BarePerm:",
        "    pass",
        "class BaseViewSet(LoginRequiredMixin, ModelViewSet):",
        "    permission_classes = [CustomPerm, BarePerm, AllowAny]",
        "    def list(self, req):",
        "        permission_classes = [AllowAny]",
        "        return []",
        "@method_decorator(login_required, name='dispatch')",
        "class ChildViewSet(BaseViewSet):",
        "    def helper_noop(self):",
        "        return None",
        "",
        "",
        "    @action(detail=True, permission_classes=[AllowAny])",
        "    def public_ping(self, req):",
        "        return 'pong'",
        "    @action(detail=True, permission_classes=[CustomPerm])",
        "    def secret_export(self, req):",
        "        return 'data'",
        "    def custom_mapped(self, req):",
        "        return 'mapped'",
        "@api_view(['GET'])",
        "@permission_classes([IsAuthenticated, AllowAny])",
        "def drf_fbv(req):",
        "    return {}",
        "@login_required",
        "def django_fbv(req):",
        "    return {}",
    ]
    urls_lines = [
        "from django.urls import path, include",
        "from app import views",
        "urlpatterns = [",
        "    path('inc/', include('other.urls')),",
        "    path('child/', views.ChildViewSet.as_view({'post': 'custom_mapped'})),",
        "    path('fbv/', views.django_fbv),",
        "    path('missing/', views.MissingView),",
        "]",
        "router.register('base', views.BaseViewSet)",
    ]

    _add_sym(graph, symbol_id="mw_cls", file_path="app/mw.py", name="AuthMiddleware", kind="class", line_start=1, line_end=3)
    _add_sym(graph, symbol_id="mw_proc", file_path="app/mw.py", name="process_request", kind="method", parent_name="AuthMiddleware", line_start=2, line_end=3)

    _add_sym(graph, symbol_id="perm_cls", file_path="app/views.py", name="CustomPerm", kind="class", line_start=1, line_end=3)
    _add_sym(graph, symbol_id="perm_fn", file_path="app/views.py", name="has_permission", kind="method", parent_name="CustomPerm", line_start=2, line_end=3)
    _add_sym(graph, symbol_id="bare_perm", file_path="app/views.py", name="BarePerm", kind="class", line_start=4, line_end=5)

    _add_sym(graph, symbol_id="base_vs", file_path="app/views.py", name="BaseViewSet", kind="class", signature="class BaseViewSet(LoginRequiredMixin, ModelViewSet):", line_start=6, line_end=10)
    base_list = _add_sym(graph, symbol_id="base_list", file_path="app/views.py", name="list", kind="method", parent_name="BaseViewSet", line_start=8, line_end=10)

    _add_sym(graph, symbol_id="child_vs", file_path="app/views.py", name="ChildViewSet", kind="class", signature="class ChildViewSet(BaseViewSet):", line_start=12, line_end=24, decorators=["@method_decorator(login_required, name='dispatch')"])
    pub_ping = _add_sym(graph, symbol_id="pub_ping", file_path="app/views.py", name="public_ping", kind="method", parent_name="ChildViewSet", line_start=18, line_end=19, decorators=["@action(detail=True, permission_classes=[AllowAny])"])
    sec_exp = _add_sym(graph, symbol_id="sec_exp", file_path="app/views.py", name="secret_export", kind="method", parent_name="ChildViewSet", line_start=21, line_end=22, decorators=["@action(detail=True, permission_classes=[CustomPerm])"])
    mapped = _add_sym(graph, symbol_id="mapped", file_path="app/views.py", name="custom_mapped", kind="method", parent_name="ChildViewSet", line_start=23, line_end=24)
    drf_fbv = _add_sym(graph, symbol_id="drf_fbv", file_path="app/views.py", name="drf_fbv", line_start=27, line_end=28, decorators=["@api_view(['GET'])", "@permission_classes([IsAuthenticated, AllowAny])"])
    django_fbv = _add_sym(graph, symbol_id="django_fbv", file_path="app/views.py", name="django_fbv", line_start=30, line_end=31, decorators=["@login_required"])

    graph.class_impls["base_vs"].append("child_vs")
    graph.imports_by_file["app/urls.py"].append(("app", "views", None, "app/views.py"))

    file_lines = {
        "app/settings.py": settings_lines,
        "app/mw.py": mw_lines,
        "app/views.py": views_lines,
        "app/urls.py": urls_lines,
        "app/empty.py": [],
    }
    syms_by_file = {fp: [graph.symbols[s] for s in sids] for fp, sids in graph.by_file.items()}

    apply_python_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)

    assert base_list.is_entrypoint is True
    assert pub_ping.is_entrypoint is True
    assert sec_exp.is_entrypoint is True
    assert mapped.is_entrypoint is True
    assert drf_fbv.is_entrypoint is True
    assert django_fbv.is_entrypoint is True

    # BaseViewSet.list has active permission_classes=[CustomPerm, BarePerm] (AllowAny excluded)
    base_guards = graph._bridge_guards["base_list"]
    assert any("CustomPerm" in g["detail"] and "AllowAny" not in g["detail"] for g in base_guards)
    assert any("LoginRequiredMixin" in g["detail"] for g in base_guards)

    # ChildViewSet.public_ping overrides permission_classes=[AllowAny] -> no permission_classes guard
    ping_guards = graph._bridge_guards["pub_ping"]
    assert not any("permission_classes=" in g["detail"] for g in ping_guards)
    # ChildViewSet.secret_export links to CustomPerm.has_permission and Django MIDDLEWARE
    sec_targets = {e.dst_id for e in _edges_of(graph, "sec_exp", "middleware")}
    assert {"perm_fn", "mw_proc"} <= sec_targets

    # ChildViewSet.custom_mapped inherits BaseViewSet permission_classes and mixin
    mapped_guards = graph._bridge_guards["mapped"]
    assert any("CustomPerm" in g["detail"] for g in mapped_guards)
    assert any("django_auth_mixin" in g["detail"] for g in mapped_guards)
    assert any("permission_classes=[IsAuthenticated]" in g["detail"] for g in graph._bridge_guards["drf_fbv"])


def test_python_bridges_django_signals(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    sig_lines = [
        "from django.dispatch import receiver",
        "@receiver(post_save, sender=Order)",
        "def on_order_save(sender, instance, **kwargs):",
        "    pass",
        "@receiver([pre_save, post_delete], sender=None)",
        "def on_any_change(sender, **kwargs):",
        "    pass",
        "@receiver()",
        "def ignored_empty(): pass",
        "def on_custom_conn(sender, **kwargs): pass",
        "def on_kw_conn(sender, **kwargs): pass",
        "custom_evt.connect(on_custom_conn, sender=Order)",
        "custom_evt.connect(receiver=on_kw_conn)",
        "socket.connect(('127.0.0.1', 80))",
        "custom_evt.connect()",
        "custom_evt.connect(only_kw=1)",
    ]
    emit_lines = [
        "class Order:",
        "    def persist_self(self):",
        "        self.save()",
        "        self.delete()",
        "def create_order():",
        "    Order.objects.create(total=10)",
        "    custom_evt.send(sender=Order)",
        "    custom_evt.send(Invoice)",
        "def save_untyped(serializer):",
        "    # mentions Order",
        "    serializer.save()",
        "    Order.objects.delete()",
    ]
    unmentioned_lines = [
        "def save_blind(obj):",
        "    obj.save()",
    ]

    _add_sym(graph, symbol_id="on_order", file_path="app/signals.py", name="on_order_save", line_start=3, line_end=4)
    _add_sym(graph, symbol_id="on_any", file_path="app/signals.py", name="on_any_change", line_start=6, line_end=7)
    _add_sym(graph, symbol_id="on_conn", file_path="app/signals.py", name="on_custom_conn", line_start=10, line_end=10)
    _add_sym(graph, symbol_id="on_kw", file_path="app/signals.py", name="on_kw_conn", line_start=11, line_end=11)

    _add_sym(graph, symbol_id="order_cls", file_path="app/emit.py", name="Order", kind="class", line_start=1, line_end=4)
    _add_sym(graph, symbol_id="persist_self", file_path="app/emit.py", name="persist_self", kind="method", parent_name="Order", line_start=2, line_end=4)
    _add_sym(graph, symbol_id="create_order", file_path="app/emit.py", name="create_order", line_start=5, line_end=8)
    _add_sym(graph, symbol_id="save_untyped", file_path="app/emit.py", name="save_untyped", line_start=9, line_end=12)
    _add_sym(graph, symbol_id="save_blind", file_path="app/other.py", name="save_blind", line_start=1, line_end=2)

    file_lines = {
        "app/signals.py": sig_lines,
        "app/emit.py": emit_lines,
        "app/other.py": unmentioned_lines,
        "app/empty.py": [],
    }
    syms_by_file = {fp: [graph.symbols[s] for s in sids] for fp, sids in graph.by_file.items()}

    apply_python_bridges(graph, file_lines=file_lines, syms_by_file=syms_by_file)

    assert {"on_order", "on_any"} <= {e.dst_id for e in _edges_of(graph, "persist_self", "event_topic")}
    create_targets = {e.dst_id for e in _edges_of(graph, "create_order", "event_topic")}
    assert {"on_order", "on_any", "on_conn", "on_kw"} <= create_targets
    untyped_targets = {e.dst_id for e in _edges_of(graph, "save_untyped", "event_topic")}
    assert {"on_order", "on_any"} <= untyped_targets
    blind_edges = _edges_of(graph, "save_blind", "event_topic")
    assert {"on_order", "on_any"} <= {e.dst_id for e in blind_edges}
    assert any("approximate" in e.detail.lower() for e in blind_edges)


def test_python_bridges_async_tasks_and_direct_upgrade(tmp_path: Path) -> None:
    graph = CallSupergraph(tmp_path)

    worker_lines = [
        "def celery_job(): pass",
        "def bg_job(): pass",
        "def coro_job(): pass",
        "def exec_job(): pass",
        "def thread_job(): pass",
        "def pos_thread_job(): pass",
        "def dispatch_all(bg, loop, pool):",
        "    celery_job.delay(1)",
        "    bg.add_task(bg_job)",
        "    coro = coro_job()",
        "    asyncio.create_task(coro)",
        "    asyncio.ensure_future(functools.partial(functools.partial(exec_job)))",
        "    asyncio.create_task(lambda: bg_job())",
        "    asyncio.create_task(lambda: 1 + 1)",
        "    asyncio.create_task()",
        "    loop.run_in_executor(None, exec_job)",
        "    loop.run_in_executor(None)",
        "    asyncio.to_thread(bg_job)",
        "    pool.submit()",
        "    threading.Thread(target=thread_job).start()",
        "    Process(None, pos_thread_job).start()",
        "    asyncio.ensure_future(partial())",
    ]
    for idx, fn in enumerate(
        ("celery_job", "bg_job", "coro_job", "exec_job", "thread_job", "pos_thread_job"), 1
    ):
        _add_sym(graph, symbol_id=fn, file_path="app/workers.py", name=fn, line_start=idx, line_end=idx)
    caller = _add_sym(
        graph,
        symbol_id="dispatch_all",
        file_path="app/workers.py",
        name="dispatch_all",
        line_start=7,
        line_end=22,
    )
    # Seed a direct edge that should be upgraded to async_task
    graph.add_bridge_edge(caller.symbol_id, "celery_job", "direct", 8, confidence=0.5)

    apply_python_bridges(
        graph,
        file_lines={"app/workers.py": worker_lines, "app/empty.py": []},
        syms_by_file={"app/workers.py": [graph.symbols[s] for s in graph.by_file["app/workers.py"]]},
    )

    async_targets = {e.dst_id for e in _edges_of(graph, "dispatch_all", "async_task")}
    assert async_targets == {
        "celery_job",
        "bg_job",
        "coro_job",
        "exec_job",
        "thread_job",
        "pos_thread_job",
    }
    upgraded = [e for e in _edges_of(graph, "dispatch_all", "async_task") if e.dst_id == "celery_job"]
    assert upgraded[0].confidence >= 0.88


# ===========================================================================
# 2. OAST & native live verifiers (native_and_oast.py)
# ===========================================================================


@pytest.mark.parametrize(
    ("finding_kwargs", "expected"),
    [
        ({"vulnerability_type": "", "title": "", "summary": "", "cwe_id": None}, None),
        ({"vulnerability_type": "log4shell", "title": "JNDI lookup"}, "blind_jndi"),
        ({"vulnerability_type": "blind rmi deserialization"}, "blind_rmi"),
        ({"vulnerability_type": "rmi info"}, None),
        ({"vulnerability_type": "ldap injection", "cwe_id": "CWE-90"}, "blind_ldap"),
        ({"vulnerability_type": "blind smtp header injection"}, "blind_smtp"),
        ({"vulnerability_type": "xxe", "summary": "external entity DTD"}, "blind_xxe"),
        ({"vulnerability_type": "ssrf", "cwe_id": "CWE-918"}, "blind_ssrf"),
        ({"vulnerability_type": "blind command injection", "cwe_id": "CWE-78"}, "blind_rce"),
        ({"vulnerability_type": "xss", "cwe_id": "CWE-79"}, None),
    ],
)
def test_classify_blind_oast_vuln_kind(finding_kwargs: dict[str, Any], expected: str | None) -> None:
    assert _classify_blind_oast_vuln_kind(_make_finding(**finding_kwargs)) == expected


@pytest.mark.parametrize(
    ("finding_kwargs", "expected"),
    [
        ({"vulnerability_type": "ReDoS CWE-1333", "file_path": "a.py"}, "redos"),
        ({"vulnerability_type": "data race CWE-362", "file_path": "srv.go"}, "go_race"),
        ({"vulnerability_type": "data race", "file_path": "srv.py"}, None),
        ({"vulnerability_type": "unsafe panic CWE-787", "file_path": "lib.rs"}, "rust_safety"),
        ({"vulnerability_type": "heap buffer overflow", "file_path": "buf.cpp"}, "c_cpp_asan"),
        ({"vulnerability_type": "sql_injection", "file_path": "buf.c"}, None),
    ],
)
def test_classify_native_verifier_kind(finding_kwargs: dict[str, Any], expected: str | None) -> None:
    assert _classify_native_verifier_kind(_make_finding(**finding_kwargs)) == expected


def test_extract_redos_pattern_and_native_harness(tmp_path: Path) -> None:
    assert _extract_redos_pattern({"verification_artifact": {"redos_pattern": "(a+)+$"}}) == "(a+)+$"
    assert _extract_redos_pattern(_make_finding(code_context="re.compile(r'(x+x+)+y')")) == "(x+x+)+y"
    step = EvidenceStep(
        step=1,
        role="sink",
        file_path="app.js",
        line_start=1,
        line_end=1,
        code_snippet="new RegExp('(a|aa)+$')",
        explanation="regex",
    )
    assert _extract_redos_pattern(_make_finding(evidence_chain=[step])) == "(a|aa)+$"
    assert _extract_redos_pattern({"evidence_chain": [{"code_snippet": "re.search('(z+)+', s)"}]}) == "(z+)+"
    assert _extract_redos_pattern(_make_finding(summary="no regex here")) is None

    # Native harness extraction & repo traversal guard
    (tmp_path / "src.c").write_text("#include <stdio.h>\nint main(){return 0;}\n", encoding="utf-8")
    assert _extract_native_source_harness(
        {"verification_artifact": {"native_harness": "int main(){}"}}, tmp_path
    ) == "int main(){}"
    assert _extract_native_source_harness(
        _make_finding(file_path="main.c", poc_script="#include <stdlib.h>\nint main(){}"), tmp_path
    ) is not None
    assert _extract_native_source_harness(
        _make_finding(file_path="lib.rs", poc_script="fn main() { panic!(); }"), tmp_path
    ) is not None
    assert _extract_native_source_harness(
        _make_finding(file_path="race.go", poc_script="package p\nfunc TestRace(t *testing.T){}"), tmp_path
    ) is not None
    assert _extract_native_source_harness(_make_finding(file_path="src.c"), tmp_path) is not None
    assert _extract_native_source_harness(_make_finding(file_path="../secret.c"), tmp_path) is None


@pytest.mark.asyncio
async def test_run_oast_live_verification_for_finding_branches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    non_blind = _make_finding(vulnerability_type="xss", cwe_id="CWE-79")
    assert await run_oast_live_verification_for_finding(non_blind, trigger_fn=lambda _u: None) is None

    ssrf = _make_finding(vulnerability_type="blind_ssrf", cwe_id="CWE-918")
    assert await run_oast_live_verification_for_finding(ssrf, trigger_fn=None) is None

    # ImportError fallback
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.oast_canary_server", None)
    assert await run_oast_live_verification_for_finding(ssrf, trigger_fn=lambda _u: None) is None

    # Runtime exception handling
    fake_mod = types.ModuleType("app.services.audit_engine.oast_canary_server")

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("boom api_key=sk-secret123456")

    fake_mod.verify_blind_finding_with_oast = _boom  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.oast_canary_server", fake_mod)
    assert await run_oast_live_verification_for_finding(ssrf, trigger_fn=lambda _u: None) is None

    # Verified callback promotes finding to tier_a_live_verified
    class _Proof:
        def to_dict(self) -> dict[str, Any]:
            return {"verified": True, "token": "oast-1234567890ab", "hit_count": 1}

    fake_mod.verify_blind_finding_with_oast = lambda *_a, **_kw: _Proof()  # type: ignore[attr-defined]
    res = await run_oast_live_verification_for_finding(
        ssrf, trigger_fn=lambda _u: None, project_root=tmp_path
    )
    assert res is not None and res["verified"] is True
    assert ssrf.verification_tier == "tier_a_live_verified"
    assert ssrf.verification_status == "live_confirmed"
    assert ssrf.verification_artifact is not None
    assert ssrf.verification_artifact["oast_proof"]["hit_count"] == 1


@pytest.mark.asyncio
async def test_run_native_live_verification_for_finding_branches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    non_native = _make_finding(vulnerability_type="idor", file_path="a.py")
    assert await run_native_live_verification_for_finding(non_native) is None

    redos_no_pat = _make_finding(vulnerability_type="redos", cwe_id="CWE-1333", summary="bad")
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.native_live_verifier", None)
    assert await run_native_live_verification_for_finding(redos_no_pat) is None

    calls: list[tuple[str, dict[str, Any]]] = []
    fake_native = types.ModuleType("app.services.audit_engine.native_live_verifier")
    fake_native.verify_redos_backtracking = lambda pat, **kw: (  # type: ignore[attr-defined]
        calls.append(("redos", {"pat": pat, **kw})) or {"verified": True, "elapsed_ms": 2500}
    )
    fake_native.verify_c_cpp_memory_safety = lambda src, **kw: (  # type: ignore[attr-defined]
        calls.append(("c_cpp", {"src": src, **kw})) or {"verified": True, "sanitizer": "ASan"}
    )
    fake_native.verify_rust_safety = lambda src, **kw: (  # type: ignore[attr-defined]
        calls.append(("rust", {"src": src, **kw})) or {"verified": False}
    )
    fake_native.verify_go_data_race = lambda src, **kw: (  # type: ignore[attr-defined]
        calls.append(("go", {"src": src, **kw})) or {"verified": True}
    )
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.native_live_verifier", fake_native)

    assert await run_native_live_verification_for_finding(redos_no_pat) is None

    redos_ok = _make_finding(
        vulnerability_type="redos",
        cwe_id="CWE-1333",
        verification_artifact={"redos_pattern": "(a+)+$"},
    )
    out = await run_native_live_verification_for_finding(
        redos_ok, project_root=tmp_path, use_docker=False, timeout_s=30.0
    )
    assert out is not None and out[0] == "redos_proof" and out[1]["verified"] is True
    assert redos_ok.verification_tier == "tier_a_live_verified"
    assert calls[-1][1]["total_timeout_s"] == 12.0

    # Non-redos requires Docker and harness source
    cpp = _make_finding(
        vulnerability_type="heap buffer overflow",
        file_path="vuln.cpp",
        poc_script="#include <string>\nint main(){}",
    )
    assert await run_native_live_verification_for_finding(cpp, use_docker=False) is None
    missing_src = _make_finding(vulnerability_type="heap buffer overflow", file_path="missing.c")
    assert await run_native_live_verification_for_finding(missing_src, use_docker=True) is None
    cpp_out = await run_native_live_verification_for_finding(cpp, use_docker=True)
    assert cpp_out is not None and cpp_out[0] == "native_crash_proof"
    assert calls[-1][1]["language"] == "cpp"

    rs = _make_finding(vulnerability_type="panic CWE-787", file_path="lib.rs", poc_script="fn main(){}")
    rs_out = await run_native_live_verification_for_finding(rs, use_docker=True)
    assert rs_out is not None and rs_out[1]["verified"] is False
    assert rs.verification_tier == "unverified"

    go = _make_finding(
        vulnerability_type="data race",
        file_path="srv.go",
        poc_script="package main\nfunc TestRace(t *testing.T){}",
    )
    go_out = await run_native_live_verification_for_finding(go, use_docker=True)
    assert go_out is not None and go_out[1]["verified"] is True

    # Verifier exception handled safely
    fake_native.verify_go_data_race = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("docker down"))  # type: ignore[attr-defined]
    assert await run_native_live_verification_for_finding(go, use_docker=True) is None


@pytest.mark.asyncio
async def test_build_oast_http_trigger_gating_and_modes() -> None:
    seen: list[str] = []

    class _SyncTransport:
        def probe_http(self, *, method: str, path: str, timeout: float) -> dict[str, Any]:
            seen.append(f"{method} {path}")
            return {"status_code": 200}

    assert _build_oast_http_trigger(_make_finding(summary="no route"), _SyncTransport()) is None
    assert _build_oast_http_trigger(_make_finding(summary="GET /plain/path"), _SyncTransport()) is None
    assert _build_oast_http_trigger(_make_finding(summary="GET /oast/hook"), object()) is None

    trig_append = _build_oast_http_trigger(_make_finding(summary="POST /oast/hook"), _SyncTransport())
    assert trig_append is not None
    trig_append({"http": ""})  # no-op on empty URL
    assert seen == []
    trig_append({"http": "http://oast.test/abc"})
    assert seen[-1] == "POST /oast/hook?url=http%3A%2F%2Foast.test%2Fabc"

    trig_tok1 = _build_oast_http_trigger(
        _make_finding(summary="GET /callback/{{OAST_URL}}"), _SyncTransport()
    )
    assert trig_tok1 is not None
    trig_tok1({"http": "http://oast.test/1"})
    assert seen[-1] == "GET /callback/http%3A%2F%2Foast.test%2F1"

    trig_tok2 = _build_oast_http_trigger(
        _make_finding(summary="GET /webhook/{oast_url}"), _SyncTransport()
    )
    assert trig_tok2 is not None
    trig_tok2({"dns": "dns.oast.test"})
    assert seen[-1] == "GET /webhook/dns.oast.test"

    # Async coroutine transport with running loop via thread
    loop = asyncio.get_running_loop()

    class _AsyncTransport:
        async def probe_http(self, *, method: str, path: str, timeout: float) -> dict[str, Any]:
            seen.append(f"ASYNC {method} {path}")
            return {"status_code": 200}

    trig_async = _build_oast_http_trigger(
        _make_finding(summary="GET /oast/cb"), _AsyncTransport(), loop=loop
    )
    assert trig_async is not None
    await asyncio.to_thread(trig_async, {"http": "http://oast.test/async"})
    assert seen[-1] == "ASYNC GET /oast/cb?url=http%3A%2F%2Foast.test%2Fasync"

    # Generic awaitable (non-coroutine) with loop=None
    class _CustomAwaitable(Awaitable[dict[str, Any]]):
        def __await__(self):
            async def _inner() -> dict[str, Any]:
                seen.append("AWAITABLE")
                return {"status_code": 200}

            return _inner().__await__()

    class _AwaitableTransport:
        def probe_http(self, *, method: str, path: str, timeout: float) -> Awaitable[dict[str, Any]]:
            return _CustomAwaitable()

    trig_aw = _build_oast_http_trigger(
        _make_finding(summary="GET /oast/aw"), _AwaitableTransport(), loop=None
    )
    assert trig_aw is not None
    await asyncio.to_thread(trig_aw, {"http": "http://oast.test/aw"})
    assert seen[-1] == "AWAITABLE"


# ===========================================================================
# 3. Live verify blind repro runners (blind_repro_runners.py)
# ===========================================================================


def test_is_non_http_for_blind_repro() -> None:
    assert _is_non_http_for_blind_repro(
        _make_finding(verification_artifact={"deterministic_artifact_finding": True})
    )
    assert _is_non_http_for_blind_repro(_make_finding(file_path="Dockerfile"))
    assert _is_non_http_for_blind_repro(_make_finding(file_path="deploy/Containerfile.prod"))
    assert _is_non_http_for_blind_repro(_make_finding(file_path="dist/app.jar"))
    assert _is_non_http_for_blind_repro(_make_finding(file_path="native/lib.c"))
    assert not _is_non_http_for_blind_repro(
        _make_finding(file_path="native/srv.go", poc_script="curl http://127.0.0.1:8080/x")
    )
    assert not _is_non_http_for_blind_repro(
        _make_finding(file_path="native/srv.c", verification_artifact={"endpoint": "/api"})
    )
    assert not _is_non_http_for_blind_repro(_make_finding(file_path="app/views.py"))


@pytest.mark.asyncio
async def test_record_env_error_and_execute_against_transport(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    host = _LiveRunnerHost(tmp_path)
    cfg = LiveVerificationConfig(
        mode="external_staging",
        staging_url="http://127.0.0.1:18080",
        allow_private_staging=True,
    )
    f_env = _make_finding("F-ENV")
    await host.board.add_finding(f_env)
    summary_env = {"env_error": 0}
    await _record_env_error_for_all(
        host, [f_env], cfg, summary_env, "deploy failed token=super_secret_token_999"
    )
    assert summary_env["env_error"] == 1
    assert "super_secret_token_999" not in summary_env["error"]
    assert host.board._state.findings["F-ENV"].blind_repro is not None
    assert host.repo_stats["blind_live_reproduction"] is summary_env

    # _execute_against_transport covers non-http skip, direct pass, enrichment, error, and cancel
    host2 = _LiveRunnerHost(tmp_path, task_id="task-exec")
    f_skip = _make_finding("F-SKIP", file_path="Dockerfile")
    f_direct = _make_finding("F-DIRECT")
    f_enrich = _make_finding("F-ENRICH")
    f_err = _make_finding("F-ERR")
    f_cancel = _make_finding("F-CANCEL")
    for f in (f_skip, f_direct, f_enrich, f_err, f_cancel):
        await host2.board.add_finding(f)

    async def _fake_repro(cand: CandidateFinding, **kwargs: Any) -> BlindReproResult:
        assert "fallback_llm_service" in kwargs
        if cand.finding_id == "F-ERR":
            raise RuntimeError("llm exploded password=mysecretpw")
        host2.cancel.set()
        return BlindReproResult(
            verdict="live_reproduced",
            mode="external_staging",
            enrichment_used=True,
            evidence_summary="Confirmed leaked record ORD-42",
            http_transcript=[{"status_code": 200, "body_preview": "ORD-42"}],
            previous_verification_tier=cand.verification_tier,
            resulting_verification_tier="tier_a_live_verified",
        )

    monkeypatch.setattr(live_verify_stage, "run_blind_reproduction_for_finding", _fake_repro)
    summary = {
        "attempted": 0,
        "skipped": 0,
        "direct_pass_confirmed": 0,
        "enriched_retries": 0,
        "live_reproduced": 0,
        "env_error": 0,
    }
    records: list[dict[str, Any]] = []
    direct_map = {
        "F-DIRECT": {
            "verdict": "confirmed_unauth_exposure",
            "method": "GET",
            "probed_path": "/api/secret",
            "status_code": 200,
            "body_preview": "secret data exposed",
        }
    }
    await _execute_against_transport(
        host2,
        [f_skip, f_direct, f_enrich, f_cancel],
        cfg,
        summary,
        records,
        repro_llm=object(),
        fallback_repro_llm=object(),
        prior_lessons=[{"failure_category": "auth", "poc_template_hints": ["add header"]}],
        transport=SimpleNamespace(base_url="https://example.test"),
        direct_pass_by_id=direct_map,
    )
    assert summary["skipped"] == 2  # Dockerfile + cancelled
    assert summary["direct_pass_confirmed"] == 1
    assert summary["enriched_retries"] == 1
    assert summary["live_reproduced"] == 2
    assert len(records) == 1

    host2.cancel.clear()
    await _execute_against_transport(
        host2,
        [f_err],
        cfg,
        summary,
        records,
        repro_llm=object(),
        fallback_repro_llm=None,
        prior_lessons=[],
        transport=SimpleNamespace(base_url="https://example.test"),
    )
    assert summary["env_error"] == 1
    assert "mysecretpw" not in str(records[-1]["error"])


@pytest.mark.asyncio
async def test_run_browser_live_verification_for_stack_branches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    host = _LiveRunnerHost(tmp_path)
    cfg = LiveVerificationConfig(mode="managed_stack")
    summary: dict[str, Any] = {"live_reproduced": 0}
    f_done = _make_finding("F-DONE", verification_tier="tier_a_live_verified")
    f_skip = _make_finding("F-SKIP", vulnerability_type="sql_injection")
    f_err = _make_finding("F-BERR", vulnerability_type="xss")
    f_ok = _make_finding("F-BOK", vulnerability_type="xss")
    f_no = _make_finding("F-BNO", vulnerability_type="xss")
    for f in (f_done, f_skip, f_err, f_ok, f_no):
        await host.board.add_finding(f)

    assert not await _run_browser_live_verification_for_stack(
        host, [f_ok], cfg, summary, SimpleNamespace(network_name=None, base_url=None)
    )

    stack = SimpleNamespace(network_name="sl-net", app_internal_url="http://app:8000")
    fake_browser = types.ModuleType("app.services.audit_engine.browser_live_verifier")
    fake_browser.is_browser_sandbox_available = lambda: (_ for _ in ()).throw(RuntimeError("no docker"))  # type: ignore[attr-defined]
    fake_browser.is_browser_verifiable_finding = lambda p: p["vulnerability_type"] == "xss"  # type: ignore[attr-defined]
    fake_browser.run_browser_live_verification = lambda *_a, **_kw: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.browser_live_verifier", fake_browser)
    assert not await _run_browser_live_verification_for_stack(host, [f_ok], cfg, summary, stack)
    assert host.warnings

    fake_browser.is_browser_sandbox_available = lambda: False  # type: ignore[attr-defined]
    assert not await _run_browser_live_verification_for_stack(host, [f_ok], cfg, summary, stack)

    class _BrowserProof:
        def __init__(self, confirmed: bool, out: str = "") -> None:
            self.confirmed = confirmed
            self.evidence_summary = "XSS dialog triggered"
            self.probe_output = out

        def to_dict(self) -> dict[str, Any]:
            return {"confirmed": self.confirmed, "dialog": "alert(1)"}

    def _run_browser(payload: dict[str, Any], **_kw: Any) -> Any:
        if payload["finding_id"] == "F-BERR":
            raise RuntimeError("playwright crash")
        return _BrowserProof(payload["finding_id"] == "F-BOK", out="alerted")

    fake_browser.is_browser_sandbox_available = lambda: True  # type: ignore[attr-defined]
    fake_browser.run_browser_live_verification = _run_browser  # type: ignore[attr-defined]
    confirmed = await _run_browser_live_verification_for_stack(
        host, [f_done, f_skip, f_err, f_ok, f_no], cfg, summary, stack
    )
    assert confirmed is True
    assert summary["browser_live_attempted"] == 2
    assert summary["browser_live_confirmed"] == 1
    assert summary["live_reproduced"] == 1
    assert f_ok.verification_tier == "tier_a_live_verified"
    assert f_ok.poc_output == "alerted"
    assert f_no.verification_tier == "unverified"


@pytest.mark.asyncio
async def test_oast_native_fuzz_topology_and_chain_runners(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    host = _LiveRunnerHost(tmp_path)
    summary: dict[str, Any] = {"live_reproduced": 0}
    f_oast = _make_finding("F-OAST", vulnerability_type="blind_ssrf", summary="GET /oast/hook")
    f_redos = _make_finding("F-REDOS", vulnerability_type="redos", cwe_id="CWE-1333")
    f_c = _make_finding("F-C", vulnerability_type="heap overflow", file_path="main.c")
    f_py = _make_finding(
        "F-PY",
        vulnerability_type="crash",
        file_path="parse.py",
        verification_artifact={"fuzz_python_source": "def f(x): pass"},
    )
    f_js = _make_finding("F-JS", file_path="app.js")
    f_topo = _make_finding("F-TOPO", verification_artifact={"topology_spec": {"nodes": []}})
    for f in (f_oast, f_redos, f_c, f_py, f_js, f_topo):
        await host.board.add_finding(f)

    # 1. OAST env disabled & missing trigger/network
    monkeypatch.setenv("SHADOWLENS_ENABLE_OAST", "0")
    assert not await _run_oast_live_verification_for_stack(
        host, [f_oast], summary, SimpleNamespace(network_name="n"), None
    )
    monkeypatch.setenv("SHADOWLENS_ENABLE_OAST", "1")
    assert not await _run_oast_live_verification_for_stack(
        host, [f_oast], summary, SimpleNamespace(network_name=None), None
    )
    host._oast_trigger_fn = lambda _cand, _urls: None
    monkeypatch.setattr(
        live_verify_stage,
        "run_oast_live_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result={"verified": True}),
    )
    assert await _run_oast_live_verification_for_stack(
        host, [f_oast], summary, SimpleNamespace(network_name=None), None
    )
    assert summary["oast_live_attempted"] == 1 and summary["oast_live_confirmed"] == 1

    # Non-injected OAST path exercises build_trigger + skip branches (tier_a, non-blind, None trigger, None proof)
    f_oast_tier = _make_finding("F-OAST-A", vulnerability_type="blind_ssrf", verification_tier="tier_a_live_verified")
    f_oast_no_route = _make_finding("F-OAST-NR", vulnerability_type="blind_ssrf", summary="no callback")
    f_oast_none = _make_finding("F-OAST-NP", vulnerability_type="blind_ssrf", summary="GET /oast/none")
    host._oast_trigger_fn = None
    monkeypatch.setattr(
        live_verify_stage,
        "run_oast_live_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result=None),
    )
    assert not await _run_oast_live_verification_for_stack(
        host,
        [f_oast_tier, f_js, f_oast_no_route, f_oast_none],
        summary,
        SimpleNamespace(network_name="sl-net"),
        SimpleNamespace(probe_http=lambda **_kw: {"status_code": 200}),
    )

    # 2. Native gating (env disabled, redos local opt-in, docker required for C)
    monkeypatch.setenv("SHADOWLENS_ENABLE_NATIVE_VERIFY", "0")
    assert not await _run_native_live_verification_for_candidates(
        host, [f_redos, f_c], summary, docker_enabled=True
    )
    monkeypatch.setenv("SHADOWLENS_ENABLE_NATIVE_VERIFY", "1")
    monkeypatch.setenv("SHADOWLENS_NATIVE_REDOS_LOCAL", "0")
    assert not await _run_native_live_verification_for_candidates(
        host, [f_redos, f_c], summary, docker_enabled=False
    )

    async def _fake_native(cand: CandidateFinding, **_kw: Any) -> tuple[str, dict[str, Any]]:
        if cand.finding_id == "F-REDOS":
            return "redos_proof", {"verified": True}
        return "native_crash_proof", {"verified": True}

    monkeypatch.setattr(live_verify_stage, "run_native_live_verification_for_finding", _fake_native)
    monkeypatch.setenv("SHADOWLENS_NATIVE_REDOS_LOCAL", "1")
    assert await _run_native_live_verification_for_candidates(
        host, [f_redos, f_c], summary, docker_enabled=False
    )
    assert summary["redos_live_confirmed"] == 1
    assert summary.get("native_live_attempted") is None
    assert await _run_native_live_verification_for_candidates(
        host, [f_c], summary, docker_enabled=True
    )
    assert summary["native_live_confirmed"] == 1
    monkeypatch.setattr(
        live_verify_stage,
        "run_native_live_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result=None),
    )
    assert not await _run_native_live_verification_for_candidates(
        host,
        [_make_finding("F-C-A", vulnerability_type="heap overflow", file_path="a.c", verification_tier="tier_a_live_verified"), f_js, f_c],
        summary,
        docker_enabled=True,
    )

    # 3. Coverage fuzz gating
    monkeypatch.setenv("SHADOWLENS_ENABLE_COVERAGE_FUZZ", "0")
    assert not await _run_coverage_fuzz_verification_for_candidates(
        host, [f_c, f_py], summary, docker_enabled=True
    )
    monkeypatch.setenv("SHADOWLENS_ENABLE_COVERAGE_FUZZ", "1")
    monkeypatch.setattr(
        live_verify_stage,
        "run_coverage_fuzz_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result={"verified": True}),
    )
    assert await _run_coverage_fuzz_verification_for_candidates(
        host, [f_c, f_py, f_js], summary, docker_enabled=False
    )
    assert summary["fuzz_live_attempted"] == 1  # only f_py ran without docker
    monkeypatch.setattr(
        live_verify_stage,
        "run_coverage_fuzz_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result=None),
    )
    assert not await _run_coverage_fuzz_verification_for_candidates(
        host,
        [_make_finding("F-PY-A", file_path="p.py", verification_tier="tier_a_live_verified"), f_py],
        summary,
        docker_enabled=False,
    )

    # 4. Topology gating
    monkeypatch.setenv("SHADOWLENS_ENABLE_TOPOLOGY_VERIFY", "0")
    assert not await _run_topology_verification_for_candidates(host, [f_topo], summary)
    monkeypatch.setenv("SHADOWLENS_ENABLE_TOPOLOGY_VERIFY", "1")
    host._topology_instance = object()
    monkeypatch.setattr(
        live_verify_stage,
        "run_topology_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result={"verified": True}),
    )
    assert await _run_topology_verification_for_candidates(host, [f_js, f_topo], summary)
    assert summary["topology_live_confirmed"] == 1
    monkeypatch.setattr(
        live_verify_stage,
        "run_topology_verification_for_finding",
        lambda *_a, **_kw: asyncio.sleep(0, result=None),
    )
    assert not await _run_topology_verification_for_candidates(
        host,
        [_make_finding("F-TOPO-A", verification_tier="tier_a_live_verified"), f_topo],
        summary,
    )

    # 5. Composite chains runner
    await _verify_composite_chains_live(host, transport=None)
    assert host.gate_refreshes == []

    host.repo_stats["composed_attack_chains"] = [
        {"id": "C-LOW", "composite_severity": "low", "steps": []},
        {"id": "C-HIGH", "composite_severity": "high", "steps": [{"finding_id": "F-OAST"}]},
        {"id": "C-ERR", "composite_severity": "critical", "steps": [{"finding_id": "F-C"}]},
    ]

    async def _fake_chain(chain: Any, *_a: Any, **_kw: Any) -> dict[str, Any]:
        if chain["id"] == "C-ERR":
            raise RuntimeError("chain failed")
        return {**chain, "live_verified": True}

    monkeypatch.setattr(live_verify_stage, "run_composite_chain_live_verification", _fake_chain)
    await _verify_composite_chains_live(host, transport=object())
    assert host.repo_stats["composed_attack_chains"][1]["live_verified"] is True
    assert host.repo_stats["composed_attack_chains"][0]["composite_severity"] == "low"
    assert len(host.warnings) >= 1 and len(host.gate_refreshes) == 1


# ===========================================================================
# 4. Composite chain & single-finding runner (chain_runner.py)
# ===========================================================================


def test_parse_deterministic_step_request_and_scrub() -> None:
    assert _parse_deterministic_step_request(
        {"request": {"method": "put", "url": "/a", "headers": {"X": "1"}, "json_body": {"k": 1}}},
        {},
    ) == {
        "method": "PUT",
        "path": "/a",
        "headers": {"X": "1"},
        "params": None,
        "body": {"k": 1},
        "cookies": None,
    }
    assert _parse_deterministic_step_request(
        {"method": "post", "path": "/b", "params": {"p": "1"}, "cookies": {"c": "2"}}, {}
    ) == {
        "method": "POST",
        "path": "/b",
        "headers": None,
        "params": {"p": "1"},
        "body": None,
        "cookies": {"c": "2"},
    }
    curl_json = _parse_deterministic_step_request(
        {
            "poc_script": (
                "curl -X POST https://app.test/api/x?foo=1 -H 'X-Tok: v' "
                '-d \'{"n": 2}\''
            )
        },
        {},
    )
    assert curl_json is not None and curl_json["path"] == "/api/x?foo=1" and curl_json["body"] == {"n": 2}
    curl_raw = _parse_deterministic_step_request(
        {"poc_script": "curl https://app.test/api/y -d 'raw=body'"}, {}
    )
    assert curl_raw is not None and curl_raw["method"] == "POST" and curl_raw["body"] == "raw=body"
    assert _parse_deterministic_step_request({"poc_script": "curl --silent"}, {}) is None
    raw_http = _parse_deterministic_step_request(
        {"poc_script": "DELETE /items/9 HTTP/1.1"}, {}
    )
    assert raw_http is not None and raw_http["method"] == "DELETE" and raw_http["path"] == "/items/9"
    assert _parse_deterministic_step_request({}, {}) is None

    scrubbed = _scrub_chain_evidence(
        {"Authorization": "Bearer TOP_SECRET_JWT", "items": ["leak TOP_SECRET_JWT", 7, True]},
        ["TOP_SECRET_JWT"],
    )
    assert "TOP_SECRET_JWT" not in json.dumps(scrubbed)
    assert isinstance(scrubbed["items"], list) and len(scrubbed["items"]) == 3
    assert scrubbed["items"][2] == "True" or scrubbed["items"][2] is True
    assert _scrub_chain_evidence(7, []) == 7
    assert _scrub_chain_evidence("hello TOP_SECRET_JWT", ["TOP_SECRET_JWT"]) != "hello TOP_SECRET_JWT"
    assert _scrub_chain_evidence(["a"], []) == ["a"]


@pytest.mark.asyncio
async def test_chain_runner_budget_and_forge_jwt_gating() -> None:
    class _NoopTransport:
        base_url = "http://127.0.0.1:9999"

        async def probe_http(self, **_kw: Any) -> dict[str, Any]:
            return {"status_code": 200, "body_preview": "ok"}

    empty = await run_composite_chain_live_verification({"steps": []}, {}, _NoopTransport())
    assert empty["verification_status"] == "static_hypothesis"
    assert "no steps" in empty["live_chain_evidence"]["reason"]

    over = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": f"F-{i}"} for i in range(3)]},
        {},
        _NoopTransport(),
        max_steps=2,
    )
    assert over["verification_status"] == "static_hypothesis"
    assert "max_steps=2" in over["live_chain_evidence"]["reason"]

    # Non-managed transport MUST refuse forge_jwt
    refused = await run_composite_chain_live_verification(
        {"steps": [{"action": "forge_jwt", "variant": "alg_none", "claims": {"sub": "admin"}}]},
        {},
        _NoopTransport(),
    )
    assert refused["live_verified"] is False
    assert refused["live_chain_evidence"]["step_results"][0]["verdict"] == "env_error"

    # Optional refused forge_jwt does not crash and continues
    opt_refused = await run_composite_chain_live_verification(
        {
            "steps": [
                {
                    "action": "forge_jwt",
                    "required": False,
                    "variant": "alg_none",
                    "claims": {"sub": "admin"},
                }
            ]
        },
        {},
        _NoopTransport(),
    )
    assert opt_refused["verification_status"] == "static_hypothesis"
    assert opt_refused["live_chain_evidence"]["step_results"][0]["verdict"] == "env_error"

    # Real ManagedStackHttpTransport instance allows offline forge_jwt variants and redacts token
    fake_stack = SimpleNamespace(base_url="http://127.0.0.1:18080")
    managed_transport = ManagedStackHttpTransport(fake_stack)  # type: ignore[arg-type]
    require_managed_target_context(True)
    sample = forge_hs256_jwt({"sub": "alice", "role": "user"}, "sample-secret-key")
    forged_chain = await run_composite_chain_live_verification(
        {
            "steps": [
                {
                    "forge_jwt": {
                        "variant": "alg_none",
                        "sample_token": sample,
                        "output_var": "tok_none",
                    }
                },
                {
                    "forge_jwt": {
                        "variant": "hs256",
                        "claims": {"sub": "admin"},
                        "secret": "weak-hmac-secret",
                        "output_var": "tok_hs",
                    }
                },
            ]
        },
        {},
        managed_transport,
    )
    # Offline-only chain without any HTTP proof must NOT be promoted to confirmed.
    assert forged_chain["live_verified"] is False
    assert forged_chain["verification_status"] == "static_hypothesis"
    assert [sr["verdict"] for sr in forged_chain["live_chain_evidence"]["step_results"]] == [
        "offline_prepared",
        "offline_prepared",
    ]
    assert sample not in json.dumps(forged_chain["live_chain_evidence"])

    # Invalid sample token / missing hs256 secret / unsupported variant fail closed
    bad_sample = await run_composite_chain_live_verification(
        {"steps": [{"forge_jwt": {"variant": "alg_none", "sample_token": "not-a-jwt"}}]},
        {},
        managed_transport,
    )
    assert bad_sample["live_chain_evidence"]["step_results"][0]["verdict"] == "report_incomplete"

    bad_secret = await run_composite_chain_live_verification(
        {"steps": [{"forge_jwt": {"variant": "hs256", "claims": {"sub": "a"}}}]},
        {},
        managed_transport,
    )
    assert bad_secret["live_chain_evidence"]["step_results"][0]["verdict"] == "report_incomplete"

    bad_var = await run_composite_chain_live_verification(
        {"steps": [{"forge_jwt": {"variant": "rs999", "claims": {"sub": "a"}}}]},
        {},
        managed_transport,
    )
    assert bad_var["live_chain_evidence"]["step_results"][0]["verdict"] == "report_incomplete"
    # Sanity-check decode_jwt_unverified works with real sample token
    assert decode_jwt_unverified(sample)["payload"]["sub"] == "alice"


@pytest.mark.asyncio
async def test_chain_runner_role_isolation_cookie_cleanup() -> None:
    """Switching explicit roles must drop prior role cookies/headers while keeping extracted values."""
    seen_requests: list[dict[str, Any]] = []

    class _RoleIsolationTransport:
        base_url = "http://127.0.0.1:18081"

        async def probe_http(
            self,
            *,
            method: str,
            path: str,
            headers: dict[str, str] | None = None,
            params: dict[str, Any] | None = None,
            body: Any = None,
            cookies: dict[str, str] | None = None,
            timeout: float = 10.0,
        ) -> dict[str, Any]:
            seen_requests.append(
                {
                    "method": method,
                    "path": path,
                    "headers": dict(headers or {}),
                    "cookies": dict(cookies or {}),
                }
            )
            if path == "/step1":
                return {
                    "status_code": 200,
                    "headers": {"X-Trace": "TRACE_A_SECRET"},
                    "set_cookies": ["session=COOKIE_A_FROM_SETCOOKIE; Path=/; HttpOnly"],
                    "body_preview": json.dumps({"order_id": "ORD-9001"}),
                }
            if path.startswith("/step2/"):
                return {
                    "status_code": 200,
                    "headers": {},
                    "body_preview": json.dumps({"seen": "ORD-9001", "role_check": "USER_B_OK"}),
                }
            return {
                "status_code": 200,
                "headers": {},
                "body_preview": json.dumps({"public": "UNAUTH_OK"}),
            }

    sessions = _FakeRoleJar(
        {
            "user_a": {
                "headers": {"Authorization": "Bearer TOK_USER_A_SECRET"},
                "cookies": {"sid": "SID_USER_A_SECRET"},
            },
            "user_b": {
                "headers": {"Authorization": "Bearer TOK_USER_B_SECRET"},
                "cookies": {"sid": "SID_USER_B_SECRET"},
            },
        }
    )
    chain = {
        "id": "chain-role-iso",
        "steps": [
            {
                "finding_id": "F1",
                "role": "user_a",
                "method": "POST",
                "path": "/step1",
                "extract": {"order_id": "order_id"},
                "expected_observation": "ORD-9001",
            },
            {
                "finding_id": "F2",
                "role": "user_b",
                "method": "GET",
                "path": "/step2/{{order_id}}",
                "expected_observation": "USER_B_OK",
            },
            {
                "finding_id": "F3",
                "role": "unauth",
                "method": "GET",
                "path": "/public/{{order_id}}",
                "expected_observation": "UNAUTH_OK",
            },
        ],
    }
    findings = {
        "F1": {"vulnerability_type": "idor"},
        "F2": {"vulnerability_type": "idor"},
        "F3": {"vulnerability_type": "info_disclosure"},
    }
    out = await run_composite_chain_live_verification(
        chain, findings, _RoleIsolationTransport(), sessions=sessions
    )
    assert out["live_verified"] is True
    assert out["verification_status"] == "confirmed"
    assert "verification_status" not in chain  # input chain never mutated

    # Step 2 (user_b) MUST NOT inherit user_a's Set-Cookie or Authorization header,
    # yet MUST receive the propagated value order_id=ORD-9001!
    req1, req2, req3 = seen_requests
    assert req1["headers"]["Authorization"] == "Bearer TOK_USER_A_SECRET"
    assert req2["path"] == "/step2/ORD-9001"
    assert req2["headers"]["Authorization"] == "Bearer TOK_USER_B_SECRET"
    assert req2["cookies"] == {"sid": "SID_USER_B_SECRET"}
    assert "session" not in req2["cookies"]
    assert "COOKIE_A_FROM_SETCOOKIE" not in json.dumps(req2)

    # Step 3 (unauth) MUST carry zero auth headers or cookies.
    assert req3["path"] == "/public/ORD-9001"
    assert "Authorization" not in req3["headers"]
    assert req3["cookies"] == {}

    # Evidence must scrub all session & captured secrets.
    ev_dump = json.dumps(out["live_chain_evidence"])
    for secret in (
        "TOK_USER_A_SECRET",
        "SID_USER_A_SECRET",
        "TOK_USER_B_SECRET",
        "SID_USER_B_SECRET",
        "COOKIE_A_FROM_SETCOOKIE",
    ):
        assert secret not in ev_dump


@pytest.mark.asyncio
async def test_chain_runner_deterministic_errors_and_llm_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _StatusTransport:
        base_url = "http://127.0.0.1:18082"

        def __init__(self, responses: dict[str, dict[str, Any]]) -> None:
            self._responses = responses

        async def probe_http(self, *, path: str, **_kw: Any) -> dict[str, Any]:
            return self._responses[path]

    tr = _StatusTransport(
        {
            "/deny": {"status_code": 403, "body_preview": "forbidden"},
            "/fail": {"status_code": 0, "error": "connection refused"},
            "/bare": {"status_code": 200, "body_preview": "ok"},
        }
    )

    # Missing finding (required vs optional) + no HTTP request
    miss_req = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "MISSING"}]}, {}, tr
    )
    assert miss_req["verification_status"] == "static_hypothesis"
    assert miss_req["live_chain_evidence"]["step_results"][0]["verdict"] == "report_incomplete"

    miss_opt_noreq = await run_composite_chain_live_verification(
        {
            "steps": [
                {"finding_id": "MISSING", "required": False},
                {"finding_id": "NOREQ"},
            ]
        },
        {"NOREQ": {"vulnerability_type": "other"}},
        tr,
    )
    assert miss_opt_noreq["live_verified"] is False
    assert [sr["verdict"] for sr in miss_opt_noreq["live_chain_evidence"]["step_results"]] == [
        "report_incomplete",
        "report_incomplete",
    ]

    # 403 -> unreproducible
    denied = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "F1", "method": "GET", "path": "/deny"}]},
        {"F1": {"vulnerability_type": "idor"}},
        tr,
    )
    assert denied["verification_status"] == "unreproducible"

    # Transport error -> env_error
    errored = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "F1", "method": "GET", "path": "/fail"}]},
        {"F1": {"vulnerability_type": "idor"}},
        tr,
    )
    assert errored["live_chain_evidence"]["step_results"][0]["verdict"] == "env_error"

    # Bare 200 without expected_observation or extracted keys cannot confirm
    bare = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "F1", "method": "GET", "path": "/bare"}]},
        {"F1": {"vulnerability_type": "idor"}},
        tr,
    )
    assert bare["live_verified"] is False

    # LLM mode branch with _ChainStateTransport
    seen_notes: list[str | None] = []

    async def _fake_attempt(**kwargs: Any) -> tuple[str, str, list[str], str | None, list[dict[str, Any]]]:
        seen_notes.append(kwargs.get("runtime_notes"))
        if kwargs["suggested_role"] == "user_a":
            await kwargs["transport"].probe_http(method="GET", path="/bare")
            return "live_reproduced", "step1 ok", [], None, [{"status_code": 200, "body_preview": "ok"}]
        return "unreproducible_likely_fp", "step2 denied", [], None, [{"status_code": 403, "body_preview": "no"}]

    monkeypatch.setattr(blind_reproducer, "_run_single_blind_attempt", _fake_attempt)
    llm_chain = await run_composite_chain_live_verification(
        {
            "steps": [
                {"finding_id": "F1", "role": "user_a"},
                {"finding_id": "F2", "role": "user_b"},
            ]
        },
        {
            "F1": {"vulnerability_type": "idor", "title": "f1"},
            "F2": {"vulnerability_type": "idor", "title": "f2"},
        },
        tr,
        llm_service=object(),
    )
    assert llm_chain["verification_status"] == "unreproducible"
    assert llm_chain["live_verified"] is False
    assert len(seen_notes) == 2


@pytest.mark.asyncio
async def test_run_single_finding_blind_reproduction_all_modes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    finding = _make_finding("F-SINGLE")

    # 1. disabled mode
    res_dis = await run_single_finding_blind_reproduction(
        finding, config=LiveVerificationConfig(mode="disabled"), llm_service=object(), task_id="t1"
    )
    assert res_dis.verdict == "skipped" and res_dis.mode == "disabled"

    # 2. external_staging missing URL & invalid SSRF URL
    res_no_url = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig.model_construct(mode="external_staging", staging_url=None),
        llm_service=object(),
        task_id="t1",
    )
    assert res_no_url.verdict == "env_error" and "staging_url" in str(res_no_url.error)

    res_ssrf = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig.model_construct(
            mode="external_staging",
            staging_url="http://169.254.169.254/latest/meta-data",
            allow_private_staging=True,
        ),
        llm_service=object(),
        task_id="t1",
    )
    assert res_ssrf.verdict == "env_error" and "Invalid staging target" in str(res_ssrf.error)

    # 3. external_staging valid loopback with role provisioning error handled gracefully
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        async def _fake_run_repro(*_a: Any, **kw: Any) -> BlindReproResult:
            return BlindReproResult(
                verdict="live_reproduced",
                mode=kw["config"].mode,
                evidence_summary="ok",
                previous_verification_tier="unverified",
                resulting_verification_tier="tier_a_live_verified",
            )

        monkeypatch.setattr(blind_reproducer, "run_blind_reproduction_for_finding", _fake_run_repro)
        fake_prober = types.ModuleType("app.services.audit_engine.live_authz_prober")
        fake_prober.LoopBoundStackAdapter = lambda transport, loop: (transport, loop)  # type: ignore[attr-defined]
        fake_prober.provision_multirole_sessions = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("login down"))  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.services.audit_engine.live_authz_prober", fake_prober)

        res_ext = await run_single_finding_blind_reproduction(
            finding,
            config=LiveVerificationConfig(
                mode="external_staging",
                staging_url=f"http://127.0.0.1:{port}",
                allow_private_staging=True,
                role_credentials={
                    "user_a": RoleCredentialSpec(headers={"Authorization": "Bearer tok-abc"})
                },
            ),
            llm_service=object(),
            task_id="t1",
        )
        assert res_ext.verdict == "live_reproduced" and res_ext.mode == "external_staging"
    finally:
        with suppress(Exception):
            server.shutdown()
            server.server_close()

    # 4. managed_stack missing root & undetected blueprint
    res_no_root = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig(mode="managed_stack"),
        llm_service=object(),
        task_id="t1",
        project_root=tmp_path / "does-not-exist",
    )
    assert res_no_root.verdict == "env_error" and "unavailable" in str(res_no_root.error)

    monkeypatch.setattr(blind_reproducer, "detect_stack_blueprint", lambda _root: None)
    res_no_bp = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig(mode="managed_stack"),
        llm_service=object(),
        task_id="t1",
        project_root=tmp_path,
    )
    assert res_no_bp.verdict == "env_error" and "blueprint" in str(res_no_bp.error)

    # 5. managed_stack happy path + guaranteed cleanup + route_matrix/session error fallback
    closed_count = 0

    class _FakeStack:
        base_url = "http://127.0.0.1:19999"
        runtime_credentials = {"user": "demo"}
        runtime_notes = "note"

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.fail_start = False

        async def start(self) -> None:
            if self.fail_start:
                raise RuntimeError("docker fail token=secret_stack_tok")

        async def close(self) -> None:
            nonlocal closed_count
            closed_count += 1

    monkeypatch.setattr(blind_reproducer, "detect_stack_blueprint", lambda _root: object())
    monkeypatch.setattr(blind_reproducer, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(blind_reproducer, "ManagedStackHttpTransport", lambda s: s)
    fake_rm = types.ModuleType("app.services.audit_engine.route_matrix")
    fake_rm.extract_route_matrix = lambda _p: (_ for _ in ()).throw(RuntimeError("rm fail"))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "app.services.audit_engine.route_matrix", fake_rm)

    res_mgd = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig(mode="managed_stack"),
        llm_service=object(),
        task_id="t1",
        project_root=tmp_path,
    )
    assert res_mgd.verdict == "live_reproduced" and closed_count == 1

    # 6. managed_stack startup failure still closes stack and redacts secret
    class _FailingStack(_FakeStack):
        async def start(self) -> None:
            raise RuntimeError("startup failed token=secret_stack_tok")

    monkeypatch.setattr(blind_reproducer, "ManagedLiveStack", _FailingStack)
    res_fail = await run_single_finding_blind_reproduction(
        finding,
        config=LiveVerificationConfig(mode="managed_stack"),
        llm_service=object(),
        task_id="t1",
        project_root=tmp_path,
    )
    assert res_fail.verdict == "env_error"
    assert "secret_stack_tok" not in str(res_fail.error)
    assert closed_count == 2
