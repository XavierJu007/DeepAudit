"""Wave 19b Shard 9 deterministic coverage tests for PoC, distiller, replay, and telemetry."""

from __future__ import annotations

import json
import os
import socket
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models.agent_task import (
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTreeNode,
    AuditSlice,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import (
    auth_poc_harness,
    poc_replay_service,
    poc_template_synthesizer,
    rule_distiller,
    telemetry_analytics,
)
from app.services.audit_engine.blackboard.models import CandidateFinding, EvidenceStep
from app.services.audit_engine.sandbox.models import ExecResult, SandboxSpec
from app.services.patch_verification_service import DualProofResult


@dataclass
class _DummyStep:
    code_snippet: str | None


class _ModelDumpObj:
    def __init__(self, payload: Any) -> None:
        self._payload = payload

    def model_dump(self) -> Any:
        return self._payload


class _PublicDictObj:
    def __init__(self, payload: Any) -> None:
        self._payload = payload

    def to_public_dict(self) -> Any:
        return self._payload


class _FakeSandbox:
    def __init__(self, spec: SandboxSpec, workspace_root: Path) -> None:
        self.spec = spec
        self.workspace_root = workspace_root
        self.image = "shadowlens/base:test"
        self.image_digest = "sha256:deadbeef"
        self.network_mode = spec.network_mode
        self.written: dict[str, str] = {}

    async def start(self, project_root: Path) -> None:
        self.workspace_root = project_root

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> _FakeSandbox:
        return self

    async def __aexit__(self, *exc: object) -> None:
        _ = exc
        return None

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        self.written[rel_path] = (
            content if isinstance(content, str) else content.decode("utf-8", errors="replace")
        )

    async def read_work_file(self, rel_path: str) -> bytes:
        return self.written.get(rel_path, "").encode("utf-8")

    async def exec(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        timeout: float = 30.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 262144,
    ) -> ExecResult:
        _ = (cmd, workdir, timeout, env, max_output_bytes)
        return ExecResult(
            exit_code=0,
            stdout="ok token=sk-proj-1234567890abcdef1234567890abcdef",
            stderr="",
            duration_ms=17,
            timed_out=False,
            truncated=False,
        )


def _make_candidate(
    *,
    file_path: str = "app/api.py",
    line_start: int = 10,
    symbol_name: str = "handler",
    cwe_id: str | None = "CWE-89",
    vulnerability_type: str = "sql_injection",
    evidence_chain: list[EvidenceStep] | None = None,
    code_context: str | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id="F-W19B-1",
        author_agent_id="hunter-w19b",
        title="Test Finding",
        vulnerability_type=vulnerability_type,
        severity="high",
        file_path=file_path,
        line_start=line_start,
        line_end=line_start + 2,
        symbol_name=symbol_name,
        cwe_id=cwe_id,
        summary="Synthetic finding summary for template synthesis.",
        code_context=code_context,
        evidence_chain=evidence_chain or [],
    )


def _make_finding_orm(
    *,
    finding_id: str = "find-1",
    task_id: str = "task-1",
    file_path: str | None = "app/handler.py",
    line_start: int | None = 2,
    line_end: int | None = 2,
    poc_code: str | None = None,
    fix_code: str | None = None,
    verification_tier: str = VerificationTier.TIER_A_POC,
    finding_metadata: dict[str, Any] | None = None,
    verification_result: dict[str, Any] | None = None,
    vulnerability_type: str = "sql_injection",
    title: str = "SQLi in handler",
    cwe_id: str | None = "CWE-89",
    critic_verdict: str | None = CriticVerdict.ACCEPTED,
    slice_id: str | None = None,
) -> AgentFinding:
    return AgentFinding(
        id=finding_id,
        task_id=task_id,
        vulnerability_type=vulnerability_type,
        severity="high",
        title=title,
        description="User input reaches query.",
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        poc_code=poc_code,
        fix_code=fix_code,
        verification_tier=verification_tier,
        finding_metadata=finding_metadata,
        verification_result=verification_result,
        cwe_id=cwe_id,
        critic_verdict=critic_verdict,
        slice_id=slice_id,
        suggestion="Use parameterized query.",
    )


def _sample_valid_diff(rel_path: str = "app/handler.py") -> str:
    return (
        f"--- a/{rel_path}\n"
        f"+++ b/{rel_path}\n"
        "@@ -1,3 +1,3 @@\n"
        " def handle(q):\n"
        "-    return run_sql(q)\n"
        "+    return run_sql_safe(q)\n"
        "     # done\n"
    )


# ---------------------------------------------------------------------------
# auth_poc_harness.py
# ---------------------------------------------------------------------------


def test_auth_strip_comments_and_path_helpers(tmp_path: Path) -> None:
    assert auth_poc_harness._strip_comments("", suffix=".py") == ""

    c_src = (
        'const s = "http://x // keep \\"ok\\"";\n'
        "const raw = `line1 // keep\nline2 /* keep */`;\n"
        "// drop line\n"
        "/* drop\nblock */\n"
        "const ok = 1;\n"
    )
    c_clean = auth_poc_harness._strip_comments(c_src, suffix=".js")
    assert "// keep" in c_clean
    assert "/* keep */" in c_clean
    assert "drop line" not in c_clean
    assert "drop" not in c_clean
    assert c_clean.count("\n") == c_src.count("\n")

    py_src = (
        'doc = """keep # hash \\"""\nnext"""\nsingle = \'keep # too \\\'end\'\n# strip me\nx = 1\n'
    )
    py_clean = auth_poc_harness._strip_comments(py_src, suffix=".py")
    assert "keep # hash" in py_clean
    assert "keep # too" in py_clean
    assert "strip me" not in py_clean

    assert auth_poc_harness._safe_rel(None, tmp_path) == ""
    assert auth_poc_harness._safe_rel("bad\x00.py", tmp_path) == ""
    assert auth_poc_harness._safe_rel(str(tmp_path / "src/auth.py"), tmp_path) == "src/auth.py"
    assert auth_poc_harness._safe_rel("/workspace/src/main.py", None) == "src/main.py"
    assert auth_poc_harness._safe_rel("/etc/passwd", None) == ""
    assert auth_poc_harness._safe_rel("../escape.py", None) == ""
    assert auth_poc_harness._safe_rel(".", None) == ""

    assert auth_poc_harness._normalize_endpoint("") == "/login"
    assert auth_poc_harness._normalize_endpoint("https://host.test/api/login") == "/api/login"
    assert auth_poc_harness._normalize_endpoint("https://host.test") == "/login"
    assert auth_poc_harness._normalize_endpoint("auth//token") == "/auth/token"


def test_auth_collect_files_and_read_bounded(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    assert auth_poc_harness._collect_repo_files(missing) == []

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "real_dir").mkdir(parents=True)
    real_file = repo / "src" / "auth.py"
    real_file.write_text("from fastapi import Depends\n", encoding="utf-8")
    (repo / "tests" / "test_skip.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / "test_inline.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / "dir_link").symlink_to(repo / "real_dir")
    (repo / "src" / "file_link.py").symlink_to(real_file)

    collected = [rel for rel, _ in auth_poc_harness._collect_repo_files(repo)]
    assert collected == ["src/auth.py"]

    big_file = repo / "src" / "huge.py"
    big_file.write_bytes(b"a" * (auth_poc_harness.MAX_FILE_BYTES + 1))
    assert auth_poc_harness._read_bounded(big_file) == ""

    with patch.object(Path, "read_text", side_effect=OSError("boom")):
        assert auth_poc_harness._read_bounded(real_file) == ""


def test_auth_finding_conversion_and_start_hints() -> None:
    assert auth_poc_harness._finding_to_dict(None) is None
    assert auth_poc_harness._finding_to_dict(123) is None
    assert auth_poc_harness._finding_to_dict(_ModelDumpObj({"k": "v"})) == {"k": "v"}
    assert auth_poc_harness._finding_to_dict(_ModelDumpObj(["not", "dict"])) is None

    blob = auth_poc_harness._finding_snippets_blob(
        {"evidence_chain": [_DummyStep("Depends(get_current_user)"), _DummyStep(None)]}
    )
    assert "get_current_user" in blob

    cmd, port = auth_poc_harness._infer_local_start_hint("spring_security", set(), None, None, None)
    assert cmd.startswith("java -jar target/app.jar") and port == 8080

    cmd, port = auth_poc_harness._infer_local_start_hint(
        "go_gin_auth", set(), None, None, "./cmd/api"
    )
    assert cmd.endswith("go run ./cmd/api") and port == 8080

    cmd, port = auth_poc_harness._infer_local_start_hint("jwt_hs256", {"pom.xml"}, None, None, None)
    assert cmd.startswith("mvn spring-boot:run") and port == 8080

    cmd, port = auth_poc_harness._infer_local_start_hint("jwt_hs256", set(), "srv.app", None, None)
    assert cmd.startswith("uvicorn srv.app:app") and port == 8000

    cmd, port = auth_poc_harness._infer_local_start_hint("jwt_hs256", set(), None, None, None)
    assert cmd.startswith("uvicorn main:app") and port == 8000


def test_auth_detect_repo_and_hints_branches(tmp_path: Path) -> None:
    repo = tmp_path / "app_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (repo / "app" / "empty.py").write_text("", encoding="utf-8")
    (repo / "app" / "comments.py").write_text("# only comment\n", encoding="utf-8")
    (repo / "app" / "guard.py").write_text(
        "def f(u=Depends(get_current_user)):\n    return u\n",
        encoding="utf-8",
    )
    (repo / "app" / "BlankController.java").write_text(
        '@PostMapping("   ")\npublic void noop() {}\n',
        encoding="utf-8",
    )

    detected = auth_poc_harness.detect_auth_bootstrap(repo)
    assert detected is not None
    assert detected["mechanism"] == "fastapi_oauth2"
    assert "uvicorn app:app" in detected["local_start_hint"]

    jwt_repo = tmp_path / "jwt_repo"
    jwt_repo.mkdir()
    (jwt_repo / "token.py").write_text(
        'import jwt\ntoken = jwt.encode({}, "k", algorithm="ES256")\n',
        encoding="utf-8",
    )
    jwt_detected = auth_poc_harness.detect_auth_bootstrap(
        jwt_repo,
        recon_model={
            "defenses": [
                "not-a-dict",
                {"category": "org.apache.shiro"},
                {"name": "SecurityFilterChain"},
                {"name": "passport.authenticate"},
                {"name": "jsonwebtoken"},
            ],
            "entrypoints": [
                "not-a-dict",
                {"symbol": "POST /api/v1/login"},
            ],
        },
        route_entry={
            "framework": "echo",
            "guard_status": "explicit_authz",
            "guards": ["RequireAuth"],
        },
    )
    assert jwt_detected is not None
    assert jwt_detected["jwt_algorithm"] == "ES256"

    for fw, guards, expected in [
        ("spring", ["shiro"], "apache_shiro"),
        ("fastapi", [], "fastapi_oauth2"),
        ("express", ["passport"], "express_passport"),
        ("express", [], "jwt"),
        ("gin", [], "go_gin_auth"),
        ("echo", [], "go_echo_auth"),
    ]:
        res = auth_poc_harness.detect_auth_bootstrap(
            None,
            route_entry={
                "framework": fw,
                "guard_status": "explicit_authz",
                "guards": guards,
            },
        )
        assert res is not None
        assert res["mechanism"] == expected

    # Explicitly exercise _resolve_requires_auth branches.
    assert auth_poc_harness._resolve_requires_auth(
        fdict=None, recon_model=None, route_entry=None, root=None
    )
    assert not auth_poc_harness._resolve_requires_auth(
        fdict={"file_path": "app/pub.py", "evidence_chain": []},
        recon_model=None,
        route_entry={"path": "/custom", "guard_status": "public"},
        root=None,
    )
    assert not auth_poc_harness._resolve_requires_auth(
        fdict={"file_path": "app/pub.py", "code_context": "@PermitAll\ndef ok(): pass"},
        recon_model=None,
        route_entry=None,
        root=None,
    )
    assert not auth_poc_harness._resolve_requires_auth(
        fdict={"file_path": "app/open.py", "symbol_name": "open_fn"},
        recon_model={
            "route_anomalies": [
                "skip-me",
                {"file_path": "app/open.py", "handler": "open_fn", "guard_status": "unprotected"},
            ]
        },
        route_entry=None,
        root=tmp_path,
    )

    cookie_poc = auth_poc_harness.build_authenticated_poc_steps(
        method="POST",
        target_uri="/api/items",
        auth_bootstrap={
            "mechanism": "express_session",
            "login_endpoint": "/login",
            "login_content_type": "application/x-www-form-urlencoded",
            "auth_kind": "",
            "cookie_or_header": "Cookie: sid=<SESSION>",
        },
        content_type="application/x-www-form-urlencoded",
        body_str="name=test",
        params=("name",),
        zh=False,
    )
    assert "--data 'name=test'" in cookie_poc["step2_curl"]
    assert "<SESSION>" in cookie_poc["reproduction_steps"][0]

    bearer_poc = auth_poc_harness.build_authenticated_poc_steps(
        method="GET",
        target_uri="/api/items",
        auth_bootstrap={
            "mechanism": "jwt",
            "login_endpoint": "/token",
            "auth_kind": "",
            "cookie_or_header": "",
        },
        zh=True,
    )
    assert bearer_poc["auth_header_or_cookie"] == "Authorization: Bearer <TOKEN>"
    assert "<TOKEN>" in bearer_poc["reproduction_steps"][0]


# ---------------------------------------------------------------------------
# poc_template_synthesizer.py
# ---------------------------------------------------------------------------


def test_poc_synthesizer_helpers_and_extractors() -> None:
    assert poc_template_synthesizer._norm_path(None) == ""
    assert poc_template_synthesizer._norm_path("") == ""
    assert poc_template_synthesizer._looks_like_fs_path("/etc/passwd")
    assert poc_template_synthesizer._looks_like_fs_path("/src/Order.java")
    assert not poc_template_synthesizer._looks_like_fs_path("/api/orders")
    assert poc_template_synthesizer._extract_spring_path(None) == ""
    assert poc_template_synthesizer._extract_spring_path('value = "/users"') == "/users"
    assert not poc_template_synthesizer._symbol_matches("", "handler")
    assert not poc_template_synthesizer._symbol_matches("handler", "")

    md = (
        "```bash\n"
        "curl -X GET 'http://host/a' \\\n"
        "\n"
        "curl -X POST 'http://host/b' -d 'x=1'\n"
        "```\n"
        "```http\n"
        "GET /a HTTP/1.1\n"
        "Host: host\n"
        "# Step 2 curl\n"
        "POST /b HTTP/1.1\n"
        "Host: host\n"
        "```\n"
    )
    curl_cmd, http_raw = poc_template_synthesizer.extract_curl_and_http(md)
    assert curl_cmd is not None and "http://host/a" in curl_cmd and "http://host/b" in curl_cmd
    assert http_raw is not None and "GET /a HTTP/1.1" in http_raw and "POST /b HTTP/1.1" in http_raw

    finding = _make_candidate(
        file_path="app/fallback.py",
        line_start=42,
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="",
                line_start=1,
                line_end=1,
                code_snippet="",
                explanation="empty path and snippet",
            )
        ],
    )
    assert poc_template_synthesizer._collect_evidence_refs(finding) == ["app/fallback.py:42"]
    assert not poc_template_synthesizer._is_non_http_lifecycle_finding(finding)


def test_poc_synthesizer_route_matrix_and_frameworks() -> None:
    assert (
        poc_template_synthesizer._normalize_route_matrix_item({"method": "GET", "path": "/a"})
        is None
    )
    route_item = poc_template_synthesizer._normalize_route_matrix_item(
        {"file_path": "app/r.py", "kind": "route", "symbol": "POST /items"}
    )
    assert (
        route_item is not None and route_item["method"] == "POST" and route_item["path"] == "/items"
    )
    assert (
        poc_template_synthesizer._normalize_route_matrix_item(
            {"file_path": "app/r.py", "method": "TRACE", "path": "/items"}
        )
        is None
    )

    finding = _make_candidate(file_path="app/r.py", line_start=100, symbol_name="other_fn")
    assert (
        poc_template_synthesizer._match_route_matrix(
            finding, [{"method": "GET", "path": "/invalid"}], (), False
        )
        is None
    )
    single = poc_template_synthesizer._match_route_matrix(
        finding,
        [{"file_path": "app/r.py", "method": "ANY", "path": "/only", "line": 1, "handler": "h"}],
        ("id",),
        False,
    )
    assert single is not None and single.method == "POST" and single.path == "/only"

    multi_miss = poc_template_synthesizer._match_route_matrix(
        finding,
        [
            {"file_path": "app/r.py", "method": "GET", "path": "/a", "line": 1, "handler": "fa"},
            {"file_path": "app/r.py", "method": "GET", "path": "/b", "line": 2, "handler": "fb"},
        ],
        (),
        False,
    )
    assert multi_miss is None

    framework_cases: list[tuple[str, list[EvidenceStep], str, str]] = [
        (
            "spring_inline",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="C.java",
                    line_start=1,
                    line_end=2,
                    code_snippet='@RequestMapping("/api")\n@GetMapping("/items")',
                    explanation="spring inline",
                )
            ],
            "GET",
            "/api/items",
        ),
        (
            "spring_reqmap",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="C.java",
                    line_start=1,
                    line_end=1,
                    code_snippet='@RequestMapping(value="/orders", method=RequestMethod.POST)',
                    explanation="spring reqmap",
                )
            ],
            "POST",
            "/orders",
        ),
        (
            "jaxrs",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="Res.java",
                    line_start=1,
                    line_end=1,
                    code_snippet='@GET @Path("/users")',
                    explanation="jaxrs",
                )
            ],
            "GET",
            "/users",
        ),
        (
            "servlet",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="S.java",
                    line_start=1,
                    line_end=2,
                    code_snippet='@WebServlet("/upload")\nvoid doPost() {}',
                    explanation="servlet",
                )
            ],
            "POST",
            "/upload",
        ),
        (
            "flask",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="app.py",
                    line_start=1,
                    line_end=1,
                    code_snippet='@app.route("/login", methods=["POST", "GET"])',
                    explanation="flask",
                )
            ],
            "POST",
            "/login",
        ),
        (
            "go",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="main.go",
                    line_start=1,
                    line_end=1,
                    code_snippet='mux.HandleFunc("/ping", pingHandler)',
                    explanation="go",
                )
            ],
            "GET",
            "/ping",
        ),
        (
            "express",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="app.js",
                    line_start=1,
                    line_end=1,
                    code_snippet='router.all("/echo", echoHandler)',
                    explanation="express",
                )
            ],
            "GET",
            "/echo",
        ),
        (
            "nest",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="u.ctrl.ts",
                    line_start=1,
                    line_end=1,
                    code_snippet='@Controller("/api/users")',
                    explanation="nest ctrl",
                ),
                EvidenceStep(
                    step=2,
                    role="sink",
                    file_path="u.ctrl.ts",
                    line_start=5,
                    line_end=5,
                    code_snippet='@Post("create")',
                    explanation="nest post",
                ),
            ],
            "POST",
            "/api/users/create",
        ),
        (
            "laravel",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="web.php",
                    line_start=1,
                    line_end=1,
                    code_snippet='Route::any("/hook", [HookController::class, "run"]);',
                    explanation="laravel",
                )
            ],
            "GET",
            "/hook",
        ),
        (
            "symfony",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="OrderController.php",
                    line_start=1,
                    line_end=1,
                    code_snippet='#[Route("/orders", methods: ["DELETE"])]',
                    explanation="symfony",
                )
            ],
            "DELETE",
            "/orders",
        ),
        (
            "ruby",
            [
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="app.rb",
                    line_start=1,
                    line_end=1,
                    code_snippet='get "/search" do\nend',
                    explanation="ruby",
                )
            ],
            "GET",
            "/search",
        ),
    ]

    for name, steps, exp_method, exp_path in framework_cases:
        cand = _make_candidate(
            file_path=steps[0].file_path,
            evidence_chain=[
                EvidenceStep(
                    step=0,
                    role="propagator",
                    file_path="",
                    line_start=1,
                    line_end=1,
                    code_snippet="",
                    explanation="skip empty",
                ),
                *steps,
            ],
        )
        ep = poc_template_synthesizer._extract_endpoint_from_evidence(cand, (), False)
        assert ep is not None, f"failed extractor for {name}"
        assert (ep.method, ep.path) == (exp_method, exp_path), name


def test_poc_synthesizer_template_render_and_expected_observations() -> None:
    form_finding = _make_candidate(
        file_path="app/form.py",
        cwe_id="CWE-502",
        vulnerability_type="deserialization",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="app/form.py",
                line_start=3,
                line_end=4,
                code_snippet='@app.post("/load")\ndef load():\n    return request.form["payload"]',
                explanation="form body",
            )
        ],
    )
    poc, steps, obs, art = poc_template_synthesizer.synthesize_static_verification_template(
        form_finding,
        output_language="zh",
        auth_bootstrap={"requires_auth": False, "mechanism": "jwt"},
    )
    assert poc is not None
    assert "application/x-www-form-urlencoded" in poc
    assert "--data 'payload=<PARAM_VALUE>'" in poc
    assert "auth_bootstrap" not in art
    assert steps and obs is not None and "反序列化" in obs

    for cwe, vtype, needle_en in [
        ("CWE-639", "idor", "401/403"),
        ("CWE-79", "xss", "response/DOM"),
        ("CWE-434", "upload", "disallowed extension"),
        ("CWE-999", "custom_flaw", "execution reaches"),
    ]:
        f = _make_candidate(cwe_id=cwe, vulnerability_type=vtype)
        en_obs = poc_template_synthesizer._expected_observation_for_finding(
            f, has_http=True, zh=False
        )
        assert needle_en in en_obs

    non_http_obs = poc_template_synthesizer._expected_observation_for_finding(
        _make_candidate(cwe_id="CWE-999", vulnerability_type="custom_flaw"),
        has_http=False,
        zh=False,
    )
    assert "exercising the cited call path" in non_http_obs

    expl_ep = poc_template_synthesizer._extract_endpoint_from_evidence(
        _make_candidate(
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="app/exp.py",
                    line_start=5,
                    line_end=5,
                    code_snippet="return handle(req)",
                    explanation="Reached via POST /api/export endpoint.",
                )
            ]
        ),
        (),
        False,
    )
    assert expl_ep is not None and (expl_ep.method, expl_ep.path) == ("POST", "/api/export")

    _, _, _, auth_art = poc_template_synthesizer.synthesize_static_verification_template(
        form_finding,
        auth_bootstrap={
            "requires_auth": True,
            "mechanism": "jwt",
            "login_endpoint": "/api/login",
            "cookie_or_header": "Authorization: Bearer <TOKEN>",
        },
    )
    assert auth_art["auth_bootstrap"]["requires_auth"] is True


# ---------------------------------------------------------------------------
# rule_distiller.py
# ---------------------------------------------------------------------------


def test_rule_distiller_validation_paths(tmp_path: Path) -> None:
    bad_input: Any = "not-a-mapping"
    with pytest.raises(TypeError, match="mapping"):
        rule_distiller.distill_finding_to_private_pack(
            bad_input,
            verdict="confirmed",
            repo_root=tmp_path,
        )

    with pytest.raises(ValueError, match="null byte"):
        rule_distiller.distill_finding_to_private_pack(
            {"symbol_name": "bad\x00sym"},
            verdict="confirmed",
            repo_root=tmp_path,
        )

    with pytest.raises(ValueError, match="null byte"):
        rule_distiller._reject_traversal_tokens("a\x00b", field_name="rule_id")

    assert rule_distiller._slugify("!!!", fallback="fb") == "fb"
    assert (
        rule_distiller._extract_snippet(
            {
                "evidence_chain": [
                    "skip",
                    {"code_snippet": "   "},
                    {"code_snippet": "eval(x)"},
                ]
            }
        )
        == "eval(x)"
    )
    assert rule_distiller._extract_snippet({"code_context": "ctx_line()"}) == "ctx_line()"
    assert rule_distiller._infer_language({"language": "rust"}, "a.txt") == "rust"
    assert rule_distiller._map_severity("low") == "info"
    assert (
        rule_distiller._build_ast_pattern("# only comment\n// skip", "pkg::run") == "pkg.run($$$)"
    )

    assert (
        rule_distiller._build_rule_id(
            "confirmed",
            "CWE-89",
            {"rule_id": "Custom Rule 1"},
            file_path="a.py",
            symbol_name="f",
            pattern_or_sig="p",
        )
        == "custom-rule-1"
    )
    with pytest.raises(ValueError, match="Invalid rule_id slug"):
        rule_distiller._build_rule_id(
            "confirmed",
            "CWE-89",
            {"rule_id": "!!!"},
            file_path="a.py",
            symbol_name="f",
            pattern_or_sig="p",
        )

    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("packs/private/\n", encoding="utf-8")
    with patch.object(Path, "read_text", side_effect=OSError("denied")):
        assert not rule_distiller._is_private_pack_gitignored(tmp_path)

    with pytest.raises(ValueError, match="Unsafe rule_id"):
        rule_distiller._resolve_private_target_path(tmp_path, "../bad")
    with pytest.raises(ValueError, match="null byte"):
        rule_distiller._resolve_private_target_path(Path("bad\x00root"), "ok-rule")

    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (sym_repo / "packs").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        rule_distiller._resolve_private_target_path(sym_repo, "ok-rule")

    target_sym_repo = tmp_path / "target_sym_repo"
    rules_dir = target_sym_repo / "packs" / "private" / "distilled_rules"
    rules_dir.mkdir(parents=True)
    outside_yml = tmp_path / "leak.yml"
    outside_yml.write_text("id: x\n", encoding="utf-8")
    (rules_dir / "ok-rule.yml").symlink_to(outside_yml)
    with pytest.raises(ValueError, match="symlink target"):
        rule_distiller._resolve_private_target_path(target_sym_repo, "ok-rule")

    with pytest.raises(ValueError, match="failed to parse"):
        rule_distiller._validate_yaml("a: [unclosed", rule_kind="ast_grep")
    with pytest.raises(ValueError, match="mapping"):
        rule_distiller._validate_yaml("- item1\n- item2\n", rule_kind="ast_grep")
    with pytest.raises(ValueError, match="requires id, language, and rule"):
        rule_distiller._validate_yaml("id: only\n", rule_kind="ast_grep")
    with pytest.raises(ValueError, match="missing required fields"):
        rule_distiller._validate_yaml("id: only\n", rule_kind="defense_suppression")

    out_file = tmp_path / "nofol.yml"
    with (
        patch.object(os, "fdopen", side_effect=RuntimeError("fdopen fail")),
        pytest.raises(RuntimeError, match="fdopen fail"),
    ):
        rule_distiller._write_no_follow(out_file, "id: x\n")


def test_rule_distiller_repro_lessons_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "mem"))
    assert rule_distiller._default_repro_lessons_path() == (
        tmp_path / "mem" / "repro_failure_lessons.json"
    )
    monkeypatch.delenv("SHADOWLENS_PROJECT_MEMORY_DIR", raising=False)
    monkeypatch.delenv("SHADOWLENS_SEMANTIC_CACHE_DIR", raising=False)
    assert rule_distiller._default_repro_lessons_path().name == "repro_failure_lessons.json"

    assert rule_distiller._coerce_repro_dict(_PublicDictObj({"verdict": "failed"})) == {
        "verdict": "failed"
    }
    assert rule_distiller._coerce_repro_dict(_ModelDumpObj({"verdict": "env_error"})) == {
        "verdict": "env_error"
    }
    assert rule_distiller._coerce_repro_dict(42) is None

    storage = tmp_path / "lessons.json"
    res = rule_distiller.distill_repro_failure_lessons(
        [
            42,
            {},
            _PublicDictObj(
                {
                    "verdict": "failed",
                    "vuln_class": "sql_injection",
                    "error": "502 bad gateway",
                    "http_transcript": [
                        "skip-entry",
                        {
                            "request": {
                                "headers": {"Content-Type": "application/json"},
                                "body": '{"query": "x"}',
                            },
                            "response": {"status": 502},
                        },
                        {
                            "request": {
                                "headers": {"X-CSRF-Token": "tok"},
                                "body": "{invalid-json",
                            },
                            "status_code": 403,
                        },
                    ],
                }
            ),
            _ModelDumpObj(
                {
                    "verdict": "env_error",
                    "vuln_class": "sql_injection",
                    "error": "502 bad gateway",
                }
            ),
        ],
        storage_path=storage,
    )
    assert res["processed_failures"] == 2
    assert res["added"] == 1
    assert res["updated"] == 1
    assert set(res["lessons"][0]["source_verdicts"]) == {"failed", "env_error"}
    assert "JSON wrapper keys: query" in res["lessons"][0]["poc_template_hints"]

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{bad", encoding="utf-8")
    assert rule_distiller.load_repro_lessons(corrupt) == []

    as_list = tmp_path / "list.json"
    as_list.write_text(json.dumps([{"vuln_class": "xss"}]), encoding="utf-8")
    assert rule_distiller.load_repro_lessons(as_list) == [{"vuln_class": "xss"}]

    scalar = tmp_path / "scalar.json"
    scalar.write_text(json.dumps("hello"), encoding="utf-8")
    assert rule_distiller.load_repro_lessons(scalar) == []

    sym = tmp_path / "sym_lessons.json"
    sym.symlink_to(as_list)
    with pytest.raises(ValueError, match="symlink"):
        rule_distiller._atomic_write_json(sym, {"version": 1, "lessons": []})

    atomic_target = tmp_path / "atomic_fail.json"
    with (
        patch.object(os, "replace", side_effect=OSError("rename fail")),
        pytest.raises(OSError, match="rename fail"),
    ):
        rule_distiller._atomic_write_json(atomic_target, {"version": 1, "lessons": []})
    assert list(tmp_path.glob(".atomic_fail.json.*.tmp")) == []


# ---------------------------------------------------------------------------
# telemetry_analytics.py
# ---------------------------------------------------------------------------


def test_telemetry_helpers_and_sanitization() -> None:
    long_text = "prefix " + ("a" * 50) + " /Users/alice/secret.py unix:///var/run/docker.sock"
    cleaned = telemetry_analytics.sanitize_telemetry_text(long_text, max_len=24)
    assert len(cleaned) == 24
    full_cleaned = telemetry_analytics.sanitize_telemetry_text(long_text, max_len=300)
    assert "[HOST_PATH]" in full_cleaned
    assert "[SOCKET]" in full_cleaned

    assert telemetry_analytics._safe_nonneg_int(True) == 0
    assert telemetry_analytics._safe_nonneg_int("12.6") == 13
    assert telemetry_analytics._safe_nonneg_int("bad") == 0
    assert telemetry_analytics._safe_nonneg_int("   ") == 0

    tz_dt = datetime(2027, 1, 2, 12, 0, tzinfo=UTC) + timedelta(hours=2)
    assert telemetry_analytics._to_utc(tz_dt.astimezone()) == tz_dt
    assert telemetry_analytics._nearest_rank_percentile([], 0.95) == 0
    assert telemetry_analytics._extract_dict("{bad") == {}


def test_telemetry_heatmap_comprehensive_branches() -> None:
    base_ts = datetime(2027, 1, 2, 10, 0, 0, tzinfo=UTC)
    task = AgentTask(
        id="task-tel-1",
        project_id="proj-1",
        created_by="user-1",
        status="completed",
        tokens_used=0,
        tokens_prompt=0,
        tokens_completion=0,
        tokens_cached=50,
        started_at=base_ts,
        completed_at=base_ts + timedelta(seconds=12),
        repo_stats={"memory_cache_hits": 4, "memory_reused_files": 2},
    )

    sl_active = AuditSlice(
        id="sl-1",
        task_id=task.id,
        slice_key="slice/api",
        slice_type="route",
        title="API Slice",
        status="completed",
        assigned_agent_id="hunter-1",
        duration_ms=0,
        findings_count=0,
    )
    sl_mem = AuditSlice(
        id="sl-2",
        task_id=task.id,
        slice_key="slice/mem",
        slice_type="route",
        title="Mem Slice",
        status="completed",
        assigned_agent_id="hunter-2",
        duration_ms=0,
        findings_count=0,
    )

    nodes = [
        AgentTreeNode(
            id="n-orch",
            task_id=task.id,
            agent_id="orchestrator",
            agent_name="Orch",
            agent_type="orchestrator",
            role="orchestrator",
            tokens_used=20,
            duration_ms=0,
        ),
        AgentTreeNode(
            id="n-1",
            task_id=task.id,
            agent_id="hunter-ev",
            agent_name="Hunter EV",
            agent_type="",
            role="",
            tokens_used=0,
            duration_ms=400,
            checkpoint_state={"stage": "custom_stage", "slice_id": "sl-1", "usage": "not-dict"},
        ),
        AgentTreeNode(
            id="n-2",
            task_id=task.id,
            agent_id="hunter-meta",
            agent_name="Hunter Meta",
            agent_type="hunter",
            role="hunter",
            tokens_used=0,
            duration_ms=250,
            checkpoint_state={
                "usage": {"prompt_tokens": 80, "completion_tokens": 20, "total_tokens": 100}
            },
        ),
    ]

    shared_task_usage = {"prompt_tokens": 9999, "completion_tokens": 9999, "cached_tokens": 100}
    events = [
        AgentEvent(
            id="e-1",
            task_id=task.id,
            sequence=1,
            event_type="phase_start",
            phase="baseline",
            tokens_used=120,
            created_at=base_ts,
        ),
        AgentEvent(
            id="e-2",
            task_id=task.id,
            sequence=2,
            event_type="info",
            phase="hunting",
            agent_id="hunter-ev",
            payload={
                "usage": {"prompt_tokens": 60, "completion_tokens": 40, "cached_tokens": 10},
            },
            event_metadata={"usage": shared_task_usage, "task_usage": shared_task_usage},
            created_at=base_ts + timedelta(seconds=2),
        ),
        AgentEvent(
            id="e-3",
            task_id=task.id,
            sequence=3,
            event_type="tool_result",
            phase="hunting",
            tool_name="\x00   ",
            tool_duration_ms=5,
            created_at=base_ts + timedelta(seconds=3),
        ),
        AgentEvent(
            id="e-4",
            task_id=task.id,
            sequence=4,
            event_type="tool_result",
            phase="hunting",
            tool_name="ripgrep",
            payload={"duration_ms": 150, "error": "timeout"},
            created_at=base_ts + timedelta(seconds=4),
        ),
        AgentEvent(
            id="e-5",
            task_id=task.id,
            sequence=5,
            event_type="tool_result",
            phase="hunting",
            tool_name="joern",
            event_metadata={"duration_ms": 300},
            created_at=base_ts + timedelta(seconds=5),
        ),
        AgentEvent(
            id="e-6",
            task_id=task.id,
            sequence=6,
            event_type="tool_call",
            phase="hunting",
            tool_name="orphan_tool",
            created_at=base_ts + timedelta(seconds=6),
        ),
    ]

    findings = [
        _make_finding_orm(
            finding_id="f-mem",
            task_id=task.id,
            slice_id=sl_mem.id,
            finding_metadata={"memory_reused": True},
        )
    ]

    heatmap = telemetry_analytics.build_telemetry_heatmap_from_records(
        task,
        tree_nodes=nodes,
        slices=[sl_active, sl_mem],
        events=events,
        findings=findings,
    )
    assert heatmap["duration_ms"] == 12000
    assert heatmap["tokens_used"] == 20
    assert heatmap["efficiency"]["cache_hit_ratio"] == 1.0
    assert heatmap["efficiency"]["slices_skipped_memory"] == 1
    assert heatmap["efficiency"]["estimated_tokens_saved"] > 0
    roles = {row["role"]: row for row in heatmap["role_breakdown"]}
    assert "unknown" in roles
    assert "orchestrator" in roles
    assert roles["unknown"]["tokens_prompt"] == 60
    assert roles["hunter"]["tokens_total"] == 100
    tools = {row["tool_name"]: row for row in heatmap["slow_tools"]}
    assert tools["orphan_tool"]["call_count"] == 1
    assert tools["orphan_tool"]["avg_ms"] == 0.0
    assert tools["ripgrep"]["timeout_count"] == 1
    assert tools["joern"]["max_ms"] == 300
    slices_map = {row["slice_id"]: row for row in heatmap["slice_heatmap"]}
    assert slices_map["sl-1"]["duration_ms"] == 400
    assert slices_map["sl-2"]["reused_memory"] is True

    # Also cover explicit_saved, memory_cache_hits fallback, orch duration_ms, and ev token scaling.
    task2 = AgentTask(
        id="task-tel-2",
        project_id="proj-1",
        created_by="user-1",
        status="completed",
        tokens_prompt=100,
        tokens_completion=100,
        tokens_cached=40,
        repo_stats={"estimated_tokens_saved": 7777},
    )
    hm2 = telemetry_analytics.build_telemetry_heatmap_from_records(
        task2,
        tree_nodes=[
            AgentTreeNode(
                id="n-o2",
                task_id=task2.id,
                agent_id="orchestrator",
                agent_name="Orch",
                agent_type="orchestrator",
                role="orchestrator",
                duration_ms=5432,
                tokens_used=0,
            )
        ],
        slices=[],
        events=[
            AgentEvent(
                id="e-s",
                task_id=task2.id,
                sequence=1,
                event_type="phase_start",
                phase="reporting",
                tokens_used=40,
                created_at=base_ts,
            )
        ],
        findings=[],
    )
    assert hm2["duration_ms"] == 5432
    assert hm2["efficiency"]["estimated_tokens_saved"] == 7777
    assert hm2["stage_breakdown"][0]["tokens_prompt"] == 20

    task3 = AgentTask(
        id="task-tel-3",
        project_id="proj-1",
        created_by="user-1",
        status="completed",
        tokens_prompt=0,
        tokens_completion=0,
        tokens_used=0,
        repo_stats={"memory_cache_hits": 3},
    )
    hm3 = telemetry_analytics.build_telemetry_heatmap_from_records(
        task3,
        tree_nodes=[],
        slices=[],
        events=[],
        findings=[],
    )
    assert (
        hm3["efficiency"]["estimated_tokens_saved"]
        == 3 * telemetry_analytics.DEFAULT_ESTIMATED_TOKENS_PER_MEMORY_HIT
    )


@pytest.mark.asyncio
async def test_build_task_telemetry_heatmap_with_sqlite_async_session() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        user = User(id="u-1", email="u1@example.com", hashed_password="hash")
        project = Project(id="p-1", name="Demo", source_type="zip", owner_id=user.id)
        task = AgentTask(
            id="t-1",
            project_id=project.id,
            created_by=user.id,
            status="completed",
            tokens_used=120,
            tokens_prompt=80,
            tokens_completion=40,
            tokens_cached=20,
        )
        sl = AuditSlice(
            id="s-1",
            task_id=task.id,
            slice_key="api/users",
            slice_type="route",
            title="Users API",
            status="completed",
            assigned_agent_id="hunter-1",
            duration_ms=250,
            findings_count=1,
        )
        node = AgentTreeNode(
            id="tn-1",
            task_id=task.id,
            agent_id="hunter-1",
            agent_name="Hunter 1",
            agent_type="hunter",
            role="hunter",
            slice_id=sl.id,
            tokens_used=120,
            duration_ms=250,
        )
        ev = AgentEvent(
            id="ev-1",
            task_id=task.id,
            sequence=1,
            event_type="tool_result",
            phase="hunting",
            tool_name="read_file",
            tool_duration_ms=42,
        )
        finding = _make_finding_orm(finding_id="f-1", task_id=task.id, slice_id=sl.id)
        db.add_all([user, project, task, sl, node, ev, finding])
        await db.commit()

        heatmap = await telemetry_analytics.build_task_telemetry_heatmap(db, task)

    await engine.dispose()
    assert heatmap["task_id"] == "t-1"
    assert heatmap["tokens_used"] == 120
    assert heatmap["slow_tools"][0]["tool_name"] == "read_file"
    assert heatmap["slice_heatmap"][0]["slice_id"] == "s-1"


# ---------------------------------------------------------------------------
# poc_replay_service.py
# ---------------------------------------------------------------------------


def test_poc_replay_validation_and_ssrf_helpers() -> None:
    with pytest.raises(ValueError, match="Unsupported sandbox script language"):
        poc_replay_service.normalize_sandbox_language("brainfuck")

    with pytest.raises(ValueError, match="Unsupported HTTP method"):
        poc_replay_service.validate_http_replay_request("TRACE", "https://example.com")

    too_many = {f"X-H-{i}": "v" for i in range(poc_replay_service.MAX_HTTP_HEADERS + 1)}
    with pytest.raises(ValueError, match="Too many HTTP headers"):
        poc_replay_service.validate_http_replay_request("GET", "https://example.com", too_many)

    non_str_headers: Any = {"X-Test": 123}
    with pytest.raises(ValueError, match="strings to strings"):
        poc_replay_service.validate_http_replay_request(
            "GET", "https://example.com", non_str_headers
        )

    with pytest.raises(ValueError, match="Invalid HTTP header name"):
        poc_replay_service.validate_http_replay_request(
            "GET", "https://example.com", {"Bad Header": "v"}
        )

    with pytest.raises(ValueError, match="control characters"):
        poc_replay_service.validate_http_replay_request(
            "GET", "https://example.com", {"X-Test": "ok\r\nInjected: 1"}
        )

    assert poc_replay_service._is_non_public_ip("fe80::1%eth0")
    assert poc_replay_service._is_non_public_ip("::ffff:127.0.0.1")
    assert not poc_replay_service._is_non_public_ip("::ffff:93.184.216.34")

    assert not poc_replay_service.is_local_or_private_target("http:///no-host")
    assert poc_replay_service.is_local_or_private_target("http://service.local/api")

    with patch.object(socket, "getaddrinfo", side_effect=OSError("dns down")):
        assert not poc_replay_service.is_local_or_private_target("https://unresolvable.example")

    private_record: list[tuple[Any, ...]] = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))
    ]
    with patch.object(socket, "getaddrinfo", return_value=private_record):
        assert poc_replay_service.is_local_or_private_target("https://internal.example")

    mixed_public: list[tuple[Any, ...]] = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    ]
    with patch.object(socket, "getaddrinfo", return_value=mixed_public):
        assert not poc_replay_service.is_local_or_private_target("https://public.example")


@pytest.mark.asyncio
async def test_poc_replay_sandbox_and_http_streaming(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="required"):
        await poc_replay_service.replay_in_sandbox(
            tmp_path,
            task_id="t1",
            finding_id="f1",
            script_content="   ",
        )
    with pytest.raises(ValueError, match="byte limit"):
        await poc_replay_service.replay_in_sandbox(
            tmp_path,
            task_id="t1",
            finding_id="f1",
            script_content="x" * (poc_replay_service.MAX_SCRIPT_BYTES + 1),
        )

    sb_res = await poc_replay_service.replay_in_sandbox(
        tmp_path,
        task_id="t1",
        finding_id="f1",
        script_content="print('hi')\n",
        script_language="py",
        sandbox_factory=_FakeSandbox,
    )
    assert sb_res["ok"] is True
    assert "sk-proj-" not in sb_res["stdout"]
    assert sb_res["sandbox_provenance"]["network_mode"] == "none"

    class _ChunkStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks

        async def __aiter__(self) -> AsyncIterator[bytes]:
            for ch in self._chunks:
                yield ch

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.content == b"baseline":
            return httpx.Response(200, text="normal-line\n")
        half = poc_replay_service.MAX_HTTP_RESPONSE_BYTES - 5
        return httpx.Response(200, stream=_ChunkStream([b"A" * half, b"B" * 20]))

    res = await poc_replay_service.replay_http_target(
        method="POST",
        url="http://127.0.0.1:8080/api/test",
        headers={"Content-Type": "text/plain"},
        body="attack",
        baseline_body="baseline",
        transport=httpx.MockTransport(_handler),
    )
    assert res["truncated"] is True
    assert len(res["body"]) == poc_replay_service.MAX_HTTP_RESPONSE_BYTES
    assert res["body"].endswith("BBBBB")
    assert res["baseline_status_code"] == 200
    assert res["diff"] is not None and "-normal-line" in res["diff"]
    assert res["warning"] is not None


@pytest.mark.asyncio
async def test_poc_replay_diff_eligibility_and_regression_pack(tmp_path: Path) -> None:
    assert poc_replay_service._slugify("!!!") == "finding"
    assert poc_replay_service._slugify("123abc") == "f_123abc"

    for poc, fp, expected in [
        ("#!/bin/sh\necho 1\n", "a.txt", "sh"),
        ("package main\nfunc main() {}\n", "a.txt", "go"),
        ("console.log('x')\n", "a.txt", "node"),
        ("print(1)", "a.js", "node"),
        ("print(1)", "a.go", "go"),
        ("print(1)", "a.sh", "sh"),
        ("print(1)", "a.py", "python"),
    ]:
        f = _make_finding_orm(poc_code=poc, file_path=fp)
        assert poc_replay_service._detect_dual_proof_poc_language(f) == expected

    nested = _make_finding_orm(
        verification_result={"verification_artifact": {"kind": "static_request_template"}}
    )
    assert poc_replay_service._extract_verification_artifact(nested)["kind"] == (
        "static_request_template"
    )

    repo = tmp_path / "repo"
    target_dir = repo / "app"
    target_dir.mkdir(parents=True)
    handler_file = target_dir / "handler.py"
    handler_file.write_text("def handle(q):\n    return run_sql(q)\n    # done\n", encoding="utf-8")

    # Malformed unified diff falls back to synthesizing from disk.
    bad_diff_finding = _make_finding_orm(fix_code="--- a/x\n+++ b/x\n@@ bad @@\n")
    assert "def handle" in poc_replay_service.build_unified_fix_diff(bad_diff_finding, repo)

    assert poc_replay_service.build_unified_fix_diff(_make_finding_orm(fix_code="x"), None) == ""
    assert (
        poc_replay_service.build_unified_fix_diff(
            _make_finding_orm(file_path="../escape.py", fix_code="x"), repo
        )
        == ""
    )

    outside_file = tmp_path / "outside.py"
    outside_file.write_text("secret = 1\n", encoding="utf-8")
    sym_file = target_dir / "sym.py"
    sym_file.symlink_to(outside_file)
    assert (
        poc_replay_service.build_unified_fix_diff(
            _make_finding_orm(file_path="app/sym.py", fix_code="x"), repo
        )
        == ""
    )

    bin_file = target_dir / "bad.py"
    bin_file.write_bytes(b"\xff\xfe\x00")
    assert (
        poc_replay_service.build_unified_fix_diff(
            _make_finding_orm(file_path="app/bad.py", fix_code="x"), repo
        )
        == ""
    )

    assert (
        poc_replay_service.build_unified_fix_diff(
            _make_finding_orm(line_start=99, line_end=99, fix_code="x"), repo
        )
        == ""
    )
    assert (
        poc_replay_service.build_unified_fix_diff(
            _make_finding_orm(line_start=1, line_end=1, fix_code="def handle(q):"), repo
        )
        == ""
    )
    synth_diff = poc_replay_service.build_unified_fix_diff(
        _make_finding_orm(fix_code="    return run_sql_safe(q)"), repo
    )
    assert "-    return run_sql(q)" in synth_diff
    assert "+    return run_sql_safe(q)" in synth_diff

    # Eligibility skips: empty poc, curl poc, empty diff, invalid diff.
    for finding_case, diff_case, expected_substr in [
        (_make_finding_orm(poc_code=""), _sample_valid_diff(), "does not contain"),
        (
            _make_finding_orm(poc_code="curl -i http://host/a"),
            _sample_valid_diff(),
            "format 'curl'",
        ),
        (_make_finding_orm(poc_code="print('x')"), "", "no valid unified"),
        (_make_finding_orm(poc_code="print('x')"), "not a diff", "not a valid unified"),
    ]:
        ok, reason = poc_replay_service.evaluate_dual_proof_eligibility(finding_case, diff_case)
        assert not ok and reason is not None and expected_substr in reason

    # build_regression_pack with verify_in_sandbox=True and no workspace_root.
    no_ws_pack = await poc_replay_service.build_regression_pack(
        _make_finding_orm(poc_code="print('exploit')", fix_code=_sample_valid_diff()),
        None,
        verify_in_sandbox=True,
    )
    assert (
        no_ws_pack["dual_proof_skipped_reason"]
        == "Dual-Proof skipped: project workspace is unavailable."
    )

    def _fake_runner(ws: Path, fix_diff: str, poc_code: str, poc_lang: str) -> DualProofResult:
        _ = (ws, fix_diff, poc_code, poc_lang)
        return DualProofResult(
            outcome="verified_fixed",
            verification_mode="dual_proof",
            poc_before_outcome="reproduced",
            poc_after_outcome="blocked",
            poc_before_excerpt="before",
            poc_after_excerpt="after",
            exit_code=0,
            duration_ms=21,
            summary="Verified fix blocks PoC.",
            stdout_excerpt="out",
            stderr_excerpt="",
            source_tree_hash="abc",
            patch_sha256="def",
        )

    full_pack = await poc_replay_service.build_regression_pack(
        _make_finding_orm(poc_code="print('exploit')", fix_code=_sample_valid_diff()),
        tmp_path,
        verify_in_sandbox=True,
        dual_proof_runner=_fake_runner,
    )
    assert full_pack["dual_proof_result"] is not None
    assert full_pack["dual_proof_result"]["outcome"] == "verified_fixed"
    assert "Verified fix blocks PoC." in full_pack["pr_markdown"]


def test_poc_replay_mapping_header_type_check() -> None:
    sample: Mapping[str, str] = {"Authorization": "Bearer secret", "X-Custom": "ok"}
    redacted = poc_replay_service.redact_http_headers(sample)
    assert redacted == {"Authorization": "[REDACTED]", "X-Custom": "ok"}
