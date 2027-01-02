"""Regression tests for ShadowLens v33.0 Wave 8 audit findings (`w8-rev-4` P1-1, P1-3, P2-2, P2-3)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditSlice
from app.services.audit_engine.blind_repro.chain_runner import (
    run_composite_chain_live_verification,
)
from app.services.audit_engine.blind_repro.transports import (
    ExternalStagingHttpTransport,
    _ChainStateTransport,
)
from app.services.audit_engine.call_chain.graph_builder import CallSupergraph
from app.services.audit_engine.call_chain_bridges.python_bridges import (
    _DJANGO_URL_RE,
    _contiguous_decorator_lines,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.symbolic_constraint_prover import prove_code_path_constraints
from app.services.audit_engine.symbolic_prover.models import ConstraintPredicate
from app.services.audit_engine.symbolic_prover.regex_engine import (
    _eval_parsed_regex,
    _parse_regex_predicate,
    _regex_is_strictly_anchored,
)
from app.services.llm.types import LLMConfig, LLMProvider


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _build_supergraph(root: Path) -> CallSupergraph:
    idx = CodeIndex(root, root / ".code_index.sqlite")
    idx.build()
    try:
        return CallSupergraph.from_code_index(idx)
    finally:
        idx.close()


class _ScriptedLLM:
    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float = 0.0,
        max_tokens: int = 1024,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        del temperature, max_tokens
        self.calls.append({"messages": list(messages), "tools": tools})
        if not self._turns:
            return {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "No turns left",
                    }
                )
            }
        return self._turns.pop(0)


class _StaticRoleJar:
    def __init__(self, roles: dict[str, dict[str, Any]]) -> None:
        self._roles = roles

    def available_roles(self) -> list[str]:
        return list(self._roles.keys())

    def get_session(self, role: str) -> dict[str, Any] | None:
        return self._roles.get(role)

    def as_headers(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("headers") or {})

    def as_cookies(self, role: str) -> dict[str, str]:
        return dict((self._roles.get(role) or {}).get("cookies") or {})

    def secret_values(self) -> list[str]:
        vals: list[str] = []
        for entry in self._roles.values():
            for mapping in (entry.get("headers") or {}, entry.get("cookies") or {}):
                vals.extend(str(v) for v in mapping.values() if v)
        return vals


# ===========================================================================
# 1. w8-rev-4 P1-1: python_bridges contiguous decorator helper + _DJANGO_URL_RE
# ===========================================================================


def test_contiguous_decorator_lines_handles_blocks_comments_and_non_bleed() -> None:
    lines = [
        "@app.before_request",
        "def hook():",
        "    return helper(",
        "        arg='value )',",
        "    )",
        "# comment between body and undecorated fn",
        "def plain_after_multiline_call():",
        "    return 1",
        "",
        "@outer(",
        "    # comment inside multiline decorator",
        "    dependencies=[",
        "        Depends(auth),",
        "    ],  # trailing comment )",
        ")",
        "# comment between stacked decorators",
        "@inner",
        "def decorated_fn():",
        "    pass",
        "",
        "@app.route('/at-start')",
        "def at_start_fn():",
        "    pass",
    ]
    assert _contiguous_decorator_lines(lines, 1) == []
    assert _contiguous_decorator_lines([], 5) == []
    # Body call `helper(...)` right above `def plain_after_multiline_call` must be discarded.
    assert _contiguous_decorator_lines(lines, 7) == []
    # Stacked single-line + multi-line decorator drops `#` comments and keeps source order.
    assert _contiguous_decorator_lines(lines, 18) == [
        "@outer(",
        "    dependencies=[",
        "        Depends(auth),",
        "    ],  # trailing comment )",
        ")",
        "@inner",
    ]
    # CodeIndex anchors sym.line_start on the topmost `@decorator` line -> return [].
    assert _contiguous_decorator_lines(lines, 21) == []


def test_django_url_re_does_not_swallow_as_view() -> None:
    m1 = _DJANGO_URL_RE.search("path('child/', views.ChildViewSet.as_view({'post': 'custom_mapped'}))")
    assert m1 is not None
    assert m1.group(1) == "views.ChildViewSet"
    assert m1.group(2) == "{'post': 'custom_mapped'}"

    m2 = _DJANGO_URL_RE.search("path('solo/', StandaloneView.as_view({'post': 'custom_mapped'}))")
    assert m2 is not None
    assert m2.group(1) == "StandaloneView"
    assert m2.group(2) == "{'post': 'custom_mapped'}"

    m3 = _DJANGO_URL_RE.search("path('helper/', views.as_view_helper)")
    assert m3 is not None
    assert m3.group(1) == "views.as_view_helper"
    assert m3.group(2) is None


def test_python_bridges_real_code_index_adversarial_non_bleed_and_as_view(
    tmp_path: Path,
) -> None:
    _write(tmp_path, "app/__init__.py", "")
    # 1. Flask @before_request separated by 1 blank line from @app.route('/profile')
    _write(
        tmp_path,
        "app/flask_app.py",
        "\n".join(
            [
                "from flask import Flask",
                "app = Flask(__name__)",
                "",
                "@app.before_request",
                "def check_session():",
                "    return None",
                "",
                "@app.route('/profile')",
                "def profile():",
                "    return 'ok'",
            ]
        )
        + "\n",
    )
    # 2. Django @method_decorator non-bleed onto methods or adjacent unprotected class
    # 3. Django @action non-bleed onto adjacent CBV method (with trailing multi-line body call)
    # 4. Standalone class (no CBV base) wired via `.as_view({'post': 'custom_mapped'})`
    _write(
        tmp_path,
        "app/views.py",
        "\n".join(
            [
                "from rest_framework.viewsets import ModelViewSet",
                "from rest_framework.decorators import action",
                "from rest_framework.permissions import IsAdminUser",
                "from django.utils.decorators import method_decorator",
                "from django.contrib.auth.decorators import login_required",
                "",
                "@method_decorator(login_required, name='dispatch')",
                "class SecViewSet(ModelViewSet):",
                "    def get(self, request):",
                "        return None",
                "@method_decorator(login_required, name='dispatch')",
                "class TinySecViewSet(ModelViewSet):",
                "    pass",
                "class OpenViewSet(ModelViewSet):",
                "    @action(detail=True, permission_classes=[IsAdminUser])",
                "    def secret_op(self, request):",
                "        return helper(",
                "            ok=True,",
                "        )",
                "    def retrieve(self, request):",
                "        return None",
                "",
                "class StandaloneView:",
                "    def custom_mapped(self, request):",
                "        return None",
                "    def internal_helper(self):",
                "        return None",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path,
        "app/urls.py",
        "\n".join(
            [
                "from django.urls import path",
                "from app import views",
                "urlpatterns = [",
                "    path('standalone/', views.StandaloneView.as_view({'post': 'custom_mapped'})),",
                "]",
            ]
        )
        + "\n",
    )

    sg = _build_supergraph(tmp_path)
    by_qname = {sym.qualified_name: sym for sym in sg.symbols.values() if sym.kind != "module"}

    # Flask @before_request: profile is entrypoint wired to check_session; check_session is not.
    check_sym = by_qname["check_session"]
    profile_sym = by_qname["profile"]
    assert profile_sym.is_entrypoint is True
    assert check_sym.is_entrypoint is False
    profile_mw = {
        e.dst_id for e in sg.out_edges.get(profile_sym.symbol_id, ()) if e.edge_kind == "middleware"
    }
    assert check_sym.symbol_id in profile_mw
    assert [
        e for e in sg.out_edges.get(check_sym.symbol_id, ()) if e.edge_kind == "middleware"
    ] == []

    # Django @method_decorator: SecViewSet.get gets method_decorator_auth only (no bogus class header guard).
    sec_get = by_qname["SecViewSet.get"]
    sec_guards = sg._bridge_guards.get(sec_get.symbol_id, [])
    assert any("method_decorator_auth" in g["detail"] for g in sec_guards)
    assert not any(g["detail"].startswith("class SecViewSet") for g in sec_guards)

    # Adjacent unprotected OpenViewSet within 3 lines of TinySecViewSet's @method_decorator must NOT bleed.
    # And OpenViewSet.retrieve within 3 lines of @action + trailing body call must NOT bleed @action guard.
    secret_op = by_qname["OpenViewSet.secret_op"]
    open_retrieve = by_qname["OpenViewSet.retrieve"]
    assert any("IsAdminUser" in g["detail"] for g in sg._bridge_guards.get(secret_op.symbol_id, []))
    assert sg._bridge_guards.get(open_retrieve.symbol_id, []) == []

    # StandaloneView.custom_mapped wired via .as_view({'post': 'custom_mapped'}) is marked entrypoint.
    assert by_qname["StandaloneView.custom_mapped"].is_entrypoint is True
    assert by_qname["StandaloneView.internal_helper"].is_entrypoint is False


# ===========================================================================
# 2. w8-rev-4 P1-3: _ChainStateTransport.probe_http_with_role auth persistence
# ===========================================================================


@pytest.mark.asyncio
async def test_chain_state_transport_probe_http_with_role_update_auth_matrix() -> None:
    class _DummyInner:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **kw: Any) -> dict[str, Any]:
            del kw
            return {
                "status_code": 200,
                "headers": {"X-CSRF-Token": "csrf_from_resp"},
                "set_cookies": ["sid=cookie_from_resp; Path=/; HttpOnly"],
                "body_preview": '{"access_token":"bearer_from_resp"}',
                "duration_ms": 1,
                "error": None,
            }

    # Unauth step (e.g. POST /login) persists minted cookie/headers even with effective_role="unauth".
    state_unauth: dict[str, Any] = {"cookies": {}, "headers": {}, "values": {}}
    proxy_unauth = _ChainStateTransport(
        _DummyInner(),
        state_unauth,
        [],
        allow_chain_auth=False,
        step_role="unauth",
        has_sessions=True,
    )
    await proxy_unauth.probe_http_with_role("POST", "/login", effective_role="unauth")
    assert state_unauth["cookies"].get("sid") == "cookie_from_resp"
    assert state_unauth["headers"].get("X-CSRF-Token") == "csrf_from_resp"
    assert state_unauth["headers"].get("Authorization") == "Bearer bearer_from_resp"

    # Ad-hoc role="unauth" inside an authenticated step must NOT overwrite existing chain_state.
    state_auth: dict[str, Any] = {
        "cookies": {"sid": "user_a_cookie"},
        "headers": {"X-CSRF-Token": "user_a_csrf", "Authorization": "Bearer user_a_tok"},
        "values": {},
    }
    for has_sessions in (True, False):
        proxy_auth = _ChainStateTransport(
            _DummyInner(),
            state_auth,
            [],
            allow_chain_auth=True,
            step_role="user_a",
            has_sessions=has_sessions,
        )
        await proxy_auth.probe_http_with_role("GET", "/public", effective_role="unauth")
        assert state_auth["cookies"]["sid"] == "user_a_cookie"
        assert state_auth["headers"]["X-CSRF-Token"] == "user_a_csrf"
        assert state_auth["headers"]["Authorization"] == "Bearer user_a_tok"

    # Cross-role probe inside unauth step must NOT clobber chain_state either.
    state_cross: dict[str, Any] = {"cookies": {}, "headers": {}, "values": {}}
    proxy_cross = _ChainStateTransport(
        _DummyInner(),
        state_cross,
        [],
        allow_chain_auth=False,
        step_role="unauth",
        has_sessions=True,
    )
    await proxy_cross.probe_http_with_role("GET", "/other", effective_role="user_b")
    assert state_cross["cookies"] == {}
    assert state_cross["headers"] == {}


@pytest.mark.asyncio
async def test_composite_chain_llm_unauth_step_mints_session_while_adhoc_unauth_does_not_clobber() -> (
    None
):
    recorded: list[dict[str, str]] = []

    class _AuthChainHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _send(
            self, code: int, payload: dict[str, Any], headers: dict[str, str] | None = None
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            recorded.append({"method": "POST", "path": self.path})
            if self.path == "/api/login":
                self._send(
                    200,
                    {"ok": True},
                    {
                        "Set-Cookie": "sid=minted_sess_SECRET; Path=/; HttpOnly",
                        "Authorization": "Bearer minted_bearer_SECRET",
                        "X-CSRF-Token": "minted_csrf_SECRET",
                    },
                )
                return
            self._send(404, {"error": "not_found"})

        def do_GET(self) -> None:  # noqa: N802
            cookie = self.headers.get("Cookie", "")
            auth = self.headers.get("Authorization", "")
            csrf = self.headers.get("X-CSRF-Token", "")
            recorded.append(
                {"method": "GET", "path": self.path, "cookie": cookie, "auth": auth, "csrf": csrf}
            )
            if self.path == "/api/public":
                # Ad-hoc unauth probe returns a decoy cookie/token that must NOT overwrite chain_state.
                self._send(
                    200,
                    {"public": True},
                    {
                        "Set-Cookie": "sid=decoy_anon_SECRET; Path=/",
                        "X-CSRF-Token": "decoy_csrf_SECRET",
                    },
                )
                return
            if (
                self.path == "/api/me"
                and "sid=minted_sess_SECRET" in cookie
                and auth == "Bearer minted_bearer_SECRET"
                and csrf == "minted_csrf_SECRET"
            ):
                self._send(200, {"profile": "MINTED_CHAIN_VERIFIED"})
                return
            self._send(401, {"error": "unauthorized"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthChainHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        jar = _StaticRoleJar({"user_a": {"headers": {"Authorization": "Bearer static_user_a"}}})
        findings = {
            "f-login": {"finding_id": "f-login", "poc_script": "POST /api/login"},
            "f-me": {
                "finding_id": "f-me",
                "poc_script": "GET /api/me",
                "expected_observation": "MINTED_CHAIN_VERIFIED",
            },
        }
        chain = {
            "chain_id": "comp-unauth-login-then-me",
            "steps": [
                {"step": 1, "finding_id": "f-login", "role": "unauth"},
                {"step": 2, "finding_id": "f-me"},
            ],
        }
        llm = _ScriptedLLM(
            [
                # Step 1: explicit role="unauth" on POST /api/login mints session/auth/csrf into chain_state.
                {
                    "content": json.dumps(
                        {
                            "action": "http",
                            "method": "POST",
                            "path": "/api/login",
                            "role": "unauth",
                        }
                    )
                },
                {
                    "content": json.dumps(
                        {
                            "action": "verdict",
                            "verdict": "live_reproduced",
                            "evidence_summary": "Login minted session and CSRF token",
                        }
                    )
                },
                # Step 2: ad-hoc role="unauth" probe hits /api/public (decoy cookie), then GET /api/me still uses minted auth.
                {
                    "content": json.dumps(
                        {
                            "action": "http",
                            "method": "GET",
                            "path": "/api/public",
                            "role": "unauth",
                        }
                    )
                },
                {"content": json.dumps({"action": "http", "method": "GET", "path": "/api/me"})},
                {
                    "content": json.dumps(
                        {
                            "action": "verdict",
                            "verdict": "live_reproduced",
                            "evidence_summary": "Verified MINTED_CHAIN_VERIFIED on /api/me",
                        }
                    )
                },
            ]
        )
        async with ExternalStagingHttpTransport(base_url, allow_private_staging=True) as tr:
            res = await run_composite_chain_live_verification(
                chain, findings, tr, sessions=jar, llm_service=llm
            )
        assert res["live_verified"] is True
        assert res["verification_status"] == "confirmed"
        assert res["live_chain_evidence"]["steps_verified"] == 2
        assert recorded[-1] == {
            "method": "GET",
            "path": "/api/me",
            "cookie": "sid=minted_sess_SECRET",
            "auth": "Bearer minted_bearer_SECRET",
            "csrf": "minted_csrf_SECRET",
        }
    finally:
        server.shutdown()
        server.server_close()


# ===========================================================================
# 3. w8-rev-4 P2-3: Per-branch \z / \Z handling in regex_engine.py
# ===========================================================================


@pytest.mark.parametrize("force_fallback,expected_solver", [(False, "z3"), (True, "python_fallback")])
def test_regex_mixed_dollar_and_strict_z_per_branch(
    force_fallback: bool, expected_solver: str
) -> None:
    # PHP without /D: branch 1 (`^[a-z]+$`) allows trailing `\n` even though branch 2 uses `\z`.
    for php_code in (
        'preg_match("/^[a-z]+$|^[0-9]+\\z/", $s);',
        'preg_match("/^[0-9]+\\z|^[a-z]+$/", $s);',
        'preg_match("/^[a-z]+$|^[0-9]+\\Z/", $s);',
    ):
        res = prove_code_path_constraints(
            php_code,
            "regex_validation",
            language="php",
            force_fallback=force_fallback,
        )
        assert res.status == "sat_bypass_proven"
        assert res.solver == expected_solver
        assert isinstance(res.witness_input, str)
        assert res.witness_input.endswith("\n")
        assert res.witness_input[:-1].isalpha()

    # When both branches use \z, or /D is present, trailing `\n` bypass is eliminated.
    for strict_code in (
        'preg_match("/^[a-z]+\\z|^[0-9]+\\z/", $s);',
        'preg_match("/^[a-z]+$|^[0-9]+\\z/D", $s);',
    ):
        res_strict = prove_code_path_constraints(
            strict_code,
            "regex_validation",
            language="php",
            force_fallback=force_fallback,
        )
        assert res_strict.status == "unsat_guarded"
        assert res_strict.solver == expected_solver


def test_regex_parser_preserves_strict_dollar_per_branch() -> None:
    mixed = _parse_regex_predicate(
        ConstraintPredicate("p1", "regex_search", "s", r"^[a-z]+$|^[0-9]+\z"),
        "php",
    )
    assert mixed.strict_dollar is False
    assert _regex_is_strictly_anchored(mixed, "regex_search") is False
    assert _eval_parsed_regex(mixed, "regex_search", "abc\n") is True
    assert _eval_parsed_regex(mixed, "regex_search", "123\n") is False

    both_z = _parse_regex_predicate(
        ConstraintPredicate("p2", "regex_search", "s", r"^[a-z]+\z|^[0-9]+\z"),
        "php",
    )
    assert both_z.strict_dollar is False
    assert _regex_is_strictly_anchored(both_z, "regex_search") is True
    assert _eval_parsed_regex(both_z, "regex_search", "abc\n") is False
    assert _eval_parsed_regex(both_z, "regex_search", "123\n") is False


# ===========================================================================
# 4. w8-rev-4 P2-2: MemoryCheckpointMixin._save_slice_state None guards
# ===========================================================================


@pytest.mark.asyncio
async def test_save_slice_state_guards_none_checkpoint_and_none_run_started(
    tmp_path: Path,
) -> None:
    class _StubLLM:
        def __init__(self) -> None:
            self.config = LLMConfig(
                provider=LLMProvider.OPENAI,
                api_key="test-key",
                model="stub-model",
                timeout=10,
            )

    slice_ = AuditSlice(
        slice_id="slice-1",
        slice_type="entrypoint_module",
        title="Slice 1",
        priority="P1",
        target_files=["app.py"],
        status="completed",
    )
    cfg = AuditPipelineConfig(project_root=tmp_path, task_id="task-ckpt", use_sandbox=False)

    # 1. on_checkpoint is None -> returns cleanly without asserting.
    orch_no_cb = AuditOrchestrator(cfg, _StubLLM(), on_checkpoint=None)  # type: ignore[arg-type]
    await orch_no_cb._save_slice_state(slice_)

    # 2. on_checkpoint set, _run_started is None -> falls back to 0 elapsed instead of asserting.
    recorded: list[dict[str, Any]] = []

    async def _on_ckpt(payload: dict[str, Any]) -> None:
        recorded.append(payload)

    orch_no_start = AuditOrchestrator(cfg, _StubLLM(), on_checkpoint=_on_ckpt)  # type: ignore[arg-type]
    orch_no_start._prior_duration_ms = 320
    orch_no_start._last_checkpoint_board = {"slices": {}}
    assert orch_no_start._run_started is None

    await orch_no_start._save_slice_state(slice_)
    assert len(recorded) == 1
    assert recorded[0]["checkpoint_type"] == "slice_state"
    assert recorded[0]["metadata"]["active_duration_ms"] == 320
    assert orch_no_start._last_checkpoint_board["slices"]["slice-1"]["status"] == "completed"

    # 3. With _run_started set, elapsed accumulates monotonically on top of _prior_duration_ms.
    orch_no_start._run_started = 0.0
    await orch_no_start._save_slice_state(slice_)
    assert len(recorded) == 2
    assert recorded[1]["metadata"]["active_duration_ms"] > 320
