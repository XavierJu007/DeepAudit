"""Unit tests for ShadowLens v19 Workstream 2:
- Generic SQL session-table auth bootstrap (embedded H2/Spring + disposable MySQL/Postgres)
- HTTP-testable medium-severity blind live reproduction gate & auto-patch verification
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _is_http_reproducible_medium,
)
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding
from app.services.audit_engine.blind_reproducer import (
    BlindReproResult,
    LiveVerificationConfig,
    sanitize_live_verification_for_response,
)
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    _seed_generic_sql_sessions,
    provision_multirole_sessions,
)
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime import TaskEventBus
from app.services.audit_engine.sandbox.live_stack_deployer import (
    ManagedLiveStack,
    StackBlueprint,
    _materialize_sql_session_seed,
    _plan_sql_session_seed,
)


def _write_ops_h2_repo(
    root: Path,
    *,
    session_extra_col: str = "",
    created_not_null_no_default: bool = True,
    yml_text: str | None = None,
    java_interceptor: str | None = None,
) -> Path:
    res = root / "src/main/resources"
    res.mkdir(parents=True, exist_ok=True)
    created_line = (
        "created_at TIMESTAMP NOT NULL"
        if created_not_null_no_default
        else "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP"
    )
    (res / "schema.sql").write_text(
        f"""
        -- core schema
        CREATE TABLE IF NOT EXISTS ops_user (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(64) NOT NULL,
            role VARCHAR(32) NOT NULL,
            password_hash VARCHAR(128) NOT NULL,
            display_name VARCHAR(128)
        );
        CREATE TABLE IF NOT EXISTS ops_session (
            token VARCHAR(128) PRIMARY KEY,
            user_id BIGINT NOT NULL,
            expires_at TIMESTAMP NOT NULL,
            {created_line}{session_extra_col},
            FOREIGN KEY (user_id) REFERENCES ops_user(id)
        );
        """,
        encoding="utf-8",
    )
    # Salted SHA-256 hashes + escaped quotes and commas in display_name.
    (res / "data.sql").write_text(
        """
        INSERT INTO ops_user (id, username, role, password_hash, display_name) VALUES
            (1, 'ops_root', 'ADMIN', 's1$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'Admin, Root'),
            (2, 'alice', 'OPERATOR', 's2$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'Alice O''Brien'),
            (3, 'bob', 'VIEWER', 's3$cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'Bob, Jr.'),
            (4, 'carol', 'VIEWER', 's4$dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'Carol');
        """,
        encoding="utf-8",
    )
    if yml_text is None:
        yml_text = """
ops:
  session:
    header-name: X-Session-Token
    cookie-name: OPS_SESSION
spring:
  sql:
    init:
      mode: always
      data-locations:
        - classpath:data.sql
"""
    (res / "application.yml").write_text(yml_text, encoding="utf-8")
    if java_interceptor is not None:
        jdir = root / "src/main/java/com/example/security"
        jdir.mkdir(parents=True, exist_ok=True)
        (jdir / "SessionInterceptor.java").write_text(java_interceptor, encoding="utf-8")
    return root


class _StubLLM:
    pass


def _make_orch(
    tmp_path: Path,
    *,
    task_id: str = "t-v19",
    live_verification: dict[str, Any] | None = None,
) -> AuditOrchestrator:
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id=task_id,
        live_verification=live_verification,
        reproducer_llm=_StubLLM(),
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.root = tmp_path
    orch.cancel = __import__("asyncio").Event()
    orch.status = "completed"
    orch.phase = "verification"
    orch.repo_stats = {}
    orch.warnings = []
    orch.bus = TaskEventBus(task_id)
    orch.root_node = SimpleNamespace(agent_id="orchestrator")
    orch.board = AuditBlackboard(task_id, tmp_path)
    orch.sandbox = None
    orch._baseline_had_sandbox = True
    orch.framework_truth = SimpleNamespace(frameworks=["fastapi"])
    orch._raw_route_matrix = {"routes": [{"method": "POST", "path": "/api/auth/login"}]}
    orch._live_cfg_last = None
    orch._live_sessions = None
    orch._repro_llm = None
    orch.recon_model = None
    return orch


def _make_finding(
    finding_id: str,
    *,
    severity: str = "medium",
    vulnerability_type: str = "broken_access_control",
    cwe_id: str | None = "CWE-862",
    file_path: str | None = None,
    poc_script: str | None = None,
    summary: str = "",
    fix_diff: str | None = None,
    verification_tier: str = "tier_c_static",
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=f"Finding {finding_id}",
        vulnerability_type=vulnerability_type,
        cwe_id=cwe_id,
        severity=severity,
        file_path=file_path or f"app_{finding_id}.py",
        summary=summary,
        poc_script=poc_script,
        fix_diff=fix_diff,
        critic_verdict="accepted",
        verification_tier=verification_tier,
    )


# ============ 1. Generic SQL Session Seed Planner (H2/Spring) ============


def test_plan_and_materialize_sql_session_seed_for_ops_h2(tmp_path: Path) -> None:
    repo = _write_ops_h2_repo(tmp_path)
    plan = _plan_sql_session_seed(repo)
    assert plan is not None
    assert plan["session_table"] == "ops_session"
    assert plan["token_col"] == "token"
    assert plan["user_fk_col"] == "user_id"
    assert plan["expires_col"] == "expires_at"
    assert plan["created_col"] == "created_at"
    assert plan["created_required"] is True
    assert plan["header_name"] == "X-Session-Token"
    assert plan["cookie_name"] == "OPS_SESSION"
    assert plan["data_locations"] == ["classpath:data.sql"]
    assert [(r, uid, uname) for r, uid, _u_sql, uname in plan["users"]] == [
        ("admin", "1", "ops_root"),
        ("user_a", "2", "alice"),
        ("user_b", "3", "bob"),
    ]

    sql, sql_b64, sessions = _materialize_sql_session_seed(plan)
    assert base64.b64decode(sql_b64).decode("utf-8") == sql
    assert "TIMESTAMP '2099-12-31 23:59:59'" in sql
    assert "CURRENT_TIMESTAMP" in sql
    assert set(sessions.keys()) == {"admin", "user_a", "user_b"}
    tokens = set()
    for role, spec in sessions.items():
        tok = spec["headers"]["X-Session-Token"]
        assert re.fullmatch(rf"sl_sess_{role}_[0-9a-f]{{32}}", tok)
        assert spec["cookies"]["OPS_SESSION"] == tok
        assert spec["secrets"] == [tok]
        assert f"'{tok}'" in sql
        tokens.add(tok)
    assert len(tokens) == 3


def test_plan_sql_session_seed_skips_unsupported_required_column(tmp_path: Path) -> None:
    repo = _write_ops_h2_repo(tmp_path, session_extra_col=",\n            tenant_id VARCHAR(64) NOT NULL")
    assert _plan_sql_session_seed(repo) is None


def test_plan_sql_session_seed_cookie_only_and_java_header_scan(tmp_path: Path) -> None:
    cookie_only_repo = tmp_path / "cookie_only"
    _write_ops_h2_repo(
        cookie_only_repo,
        yml_text="ops:\n  session:\n    cookie-name: OPS_SESSION\n",
    )
    plan_cookie = _plan_sql_session_seed(cookie_only_repo)
    assert plan_cookie is not None
    assert plan_cookie["header_name"] is None
    assert plan_cookie["cookie_name"] == "OPS_SESSION"
    _, _, sessions = _materialize_sql_session_seed(plan_cookie)
    assert sessions["admin"]["headers"] == {}
    assert "OPS_SESSION" in sessions["admin"]["cookies"]

    java_hdr_repo = tmp_path / "java_hdr"
    _write_ops_h2_repo(
        java_hdr_repo,
        yml_text="ops:\n  session:\n    cookie-name: OPS_SESSION\n",
        java_interceptor='class SessionInterceptor { void f(Req r){ String t = r.getHeader("X-Ops-Token"); } }',
    )
    plan_hdr = _plan_sql_session_seed(java_hdr_repo)
    assert plan_hdr is not None
    assert plan_hdr["header_name"] == "X-Ops-Token"
    assert plan_hdr["cookie_name"] == "OPS_SESSION"

    no_transport_repo = tmp_path / "none"
    _write_ops_h2_repo(no_transport_repo, yml_text="server:\n  port: 8080\n")
    assert _plan_sql_session_seed(no_transport_repo) is None


def test_start_java_app_injects_session_seed_only_for_embedded_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _write_ops_h2_repo(tmp_path / "embedded")
    jar = tmp_path / "app.jar"
    jar.write_bytes(b"PK\x03\x04fakejar")

    captured: list[dict[str, Any]] = []

    class _FakeContainer:
        def __init__(self, kw: dict[str, Any]) -> None:
            self.kw = kw
            self.started = False
            self.removed = False

        def put_archive(self, _path: str, _data: bytes) -> bool:
            return True

        def start(self) -> None:
            self.started = True

        def remove(self, force: bool = True, v: bool = True) -> None:
            self.removed = True

    def _make_stack(bp: StackBlueprint, root: Path, task_id: str) -> tuple[ManagedLiveStack, dict[str, Any]]:
        stack = ManagedLiveStack(
            bp,
            root,
            task_id=task_id,
            client=SimpleNamespace(),
            prebuilt_jar_path=jar,
        )
        fake_vol = SimpleNamespace(name="vol-app", remove=lambda force=True: None)
        monkeypatch.setattr(stack, "_create_ephemeral_volume", lambda _c, _role: fake_vol)

        def _fake_create(_c: Any, **kw: Any) -> _FakeContainer:
            captured.append(kw)
            return _FakeContainer(kw)

        monkeypatch.setattr(stack, "_create_hardened_container", _fake_create)
        return stack, {}

    # 1. Embedded H2 Java app -> gets session seed env + data-locations override, no plaintext token in command.
    bp_h2 = StackBlueprint(language="java", framework="spring-boot", app_port=8080)
    stack_h2, _ = _make_stack(bp_h2, repo, "t-h2")
    stack_h2._start_java_app(SimpleNamespace())
    call_h2 = captured[-1]
    assert call_h2["read_only"] is True
    assert "SHADOWLENS_SESSION_SEED_B64" in call_h2["environment"]
    cmd_str = " ".join(call_h2["command"])
    assert "--spring.sql.init.mode=always" in cmd_str
    assert (
        "--spring.sql.init.data-locations=classpath:data.sql,file:/tmp/shadowlens-session-seed.sql"
        in cmd_str
    )
    assert set(stack_h2.preseeded_sessions.keys()) == {"admin", "user_a", "user_b"}
    for spec in stack_h2.preseeded_sessions.values():
        tok = spec["secrets"][0]
        assert tok not in cmd_str
        assert tok not in stack_h2.runtime_notes
    decoded_sql = base64.b64decode(call_h2["environment"]["SHADOWLENS_SESSION_SEED_B64"]).decode()
    assert "TIMESTAMP '2099-12-31 23:59:59'" in decoded_sql
    stack_h2._close_sync()
    assert stack_h2.preseeded_sessions == {}

    # 2. MySQL / Postgres apps -> NEVER override data-locations or inject SHADOWLENS_SESSION_SEED_B64.
    for flag_kw, label in (({"needs_mysql": True}, "mysql"), ({"needs_postgres": True}, "pg")):
        bp_ext = StackBlueprint(language="java", framework="spring-boot", app_port=8080, **flag_kw)
        stack_ext, _ = _make_stack(bp_ext, repo, f"t-{label}")
        stack_ext._start_java_app(SimpleNamespace())
        call_ext = captured[-1]
        cmd_ext = " ".join(call_ext["command"])
        assert "SHADOWLENS_SESSION_SEED_B64" not in call_ext["environment"]
        assert "--spring.sql.init.data-locations" not in cmd_ext
        assert stack_ext.preseeded_sessions == {}


# ============ 2. provision_multirole_sessions & MySQL/Postgres fallback ============


def test_provision_multirole_sessions_consumes_preseeded_and_redacts() -> None:
    tok_admin = "sl_sess_admin_" + "a" * 32
    tok_a = "sl_sess_user_a_" + "b" * 32
    tok_b = "sl_sess_user_b_" + "c" * 32

    class _Stack:
        mode = "managed_stack"
        blueprint = StackBlueprint(language="java", framework="spring-boot")
        preseeded_sessions = {
            "admin": {
                "headers": {"X-Session-Token": tok_admin},
                "cookies": {"OPS_SESSION": tok_admin},
                "user_id": 1,
                "username": "ops_root",
                "secrets": [tok_admin],
            },
            "user_a": {
                "headers": {"X-Session-Token": tok_a},
                "cookies": {"OPS_SESSION": tok_a},
                "user_id": 2,
                "username": "alice",
                "secrets": [tok_a],
            },
            "user_b": {
                "headers": {"X-Session-Token": tok_b},
                "cookies": {"OPS_SESSION": tok_b},
                "user_id": 3,
                "username": "bob",
                "secrets": [tok_b],
            },
        }

        def _probe_http_sync(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"status_code": 404, "headers": {}, "body_preview": ""}

    jar = provision_multirole_sessions(_Stack(), seed_accounts=True)
    assert jar.get_session("admin") is not None
    assert jar.get_session("user_a") is not None
    assert jar.get_session("user_b") is not None
    assert jar.get_session("admin")["headers"] == {"X-Session-Token": tok_admin}
    assert jar.get_session("user_a")["cookies"] == {"OPS_SESSION": tok_a}
    pub = json.dumps(jar.to_public_dict())
    for tok in (tok_admin, tok_a, tok_b):
        assert tok in jar.secret_values()
        assert tok not in pub


def test_provision_multirole_sessions_never_reads_preseeded_on_external_staging() -> None:
    class _ExternalStack:
        mode = "external_staging"
        is_external_staging = True
        blueprint = None

        @property
        def preseeded_sessions(self) -> dict[str, Any]:
            raise AssertionError("preseeded_sessions MUST NOT be read on external_staging")

        def _probe_http_sync(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"status_code": 404, "headers": {}, "body_preview": ""}

    jar = provision_multirole_sessions(_ExternalStack(), seed_accounts=True)
    assert jar.get_session("admin") is None
    assert any("external staging" in n.lower() for n in jar.notes)


def test_seed_generic_sql_sessions_mysql_fallback_on_ambiguous_hash(tmp_path: Path) -> None:
    repo = _write_ops_h2_repo(tmp_path)
    executed_sql: list[str] = []

    class _FakeDbContainer:
        name = "sl-mysql"
        attrs = {
            "Config": {
                "Labels": {
                    "shadowlens.managed": "true",
                    "shadowlens.role": "mysql",
                }
            }
        }

        def exec_run(
            self,
            _cmd: list[str],
            *,
            environment: dict[str, str],
            demux: bool = True,
        ) -> SimpleNamespace:
            sql = base64.b64decode(environment["SL_SQL_B64"]).decode("utf-8")
            executed_sql.append(sql)
            if sql == "SHOW TABLES;":
                return SimpleNamespace(exit_code=0, output=(b"ops_user\nops_session\n", b""))
            if "TABLE_NAME = 'ops_user'" in sql and "INFORMATION_SCHEMA.COLUMNS" in sql:
                out = (
                    b"id\tNO\t\tauto_increment\tbigint\n"
                    b"username\tNO\t\t\tvarchar\n"
                    b"role\tNO\t\t\tvarchar\n"
                    b"password_hash\tNO\t\t\tvarchar\n"
                )
                return SimpleNamespace(exit_code=0, output=(out, b""))
            if "TABLE_NAME = 'ops_session'" in sql and "INFORMATION_SCHEMA.COLUMNS" in sql:
                out = (
                    b"token\tNO\t\t\tvarchar\n"
                    b"user_id\tNO\t\t\tbigint\n"
                    b"expires_at\tNO\t\t\ttimestamp\n"
                    b"created_at\tNO\t\t\ttimestamp\n"
                )
                return SimpleNamespace(exit_code=0, output=(out, b""))
            if "SELECT password_hash, role FROM ops_user" in sql:
                # Ambiguous bare SHA-256 hex -> _seed_generic_sql_accounts skips!
                out = ("a" * 64 + "\tADMIN\n").encode()
                return SimpleNamespace(exit_code=0, output=(out, b""))
            if sql.startswith("SELECT id, username, role FROM ops_user"):
                out = b"1\tops_root\tADMIN\n2\talice\tOPERATOR\n3\tbob\tVIEWER\n"
                return SimpleNamespace(exit_code=0, output=(out, b""))
            if sql.startswith("INSERT INTO ops_session"):
                return SimpleNamespace(exit_code=0, output=(b"", b""))
            return SimpleNamespace(exit_code=1, output=(b"", b"unexpected sql"))

    db_container = _FakeDbContainer()

    # Direct call check.
    sess_map, notes = _seed_generic_sql_sessions(
        "mysql", db_container, "app", "pw", project_root=repo
    )
    assert set(sess_map.keys()) == {"admin", "user_a", "user_b"}
    assert any("Seeded ephemeral sessions" in n for n in notes)
    for spec in sess_map.values():
        assert spec["secrets"][0] not in "\n".join(notes)
    inserts = [s for s in executed_sql if s.startswith("INSERT INTO ops_session")]
    assert len(inserts) == 3
    assert all("TIMESTAMP '2099-12-31 23:59:59'" in s and "CURRENT_TIMESTAMP" in s for s in inserts)

    # End-to-end fallback through provision_multirole_sessions.
    executed_sql.clear()

    class _Stack:
        mode = "managed_stack"
        blueprint = StackBlueprint(language="java", framework="spring-boot", needs_mysql=True)
        _db_password = "pw"
        _containers = [db_container]
        _project_root = repo

        def _probe_http_sync(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"status_code": 404, "headers": {}, "body_preview": ""}

    jar = provision_multirole_sessions(_Stack(), seed_accounts=True, project_root=repo)
    assert jar.get_session("admin") is not None
    assert jar.get_session("user_a") is not None
    assert jar.get_session("user_b") is not None
    assert any("ambiguous" in n.lower() for n in jar.notes)
    assert any("disposable SQL session bootstrap" in n for n in jar.notes)
    pub = json.dumps(jar.to_public_dict())
    for role in ("admin", "user_a", "user_b"):
        tok = jar.get_session(role)["headers"]["X-Session-Token"]
        assert tok in jar.secret_values()
        assert tok not in pub


# ============ 3. Medium-severity Blind Live Repro & Auto-Patch Gate ============


def test_live_verification_config_defaults_include_medium() -> None:
    cfg = LiveVerificationConfig()
    assert cfg.trigger_severities == ["critical", "high", "medium"]
    sanitized = sanitize_live_verification_for_response({"mode": "managed_stack"})
    assert sanitized is not None
    assert sanitized["trigger_severities"] == ["critical", "high", "medium"]


def test_is_http_reproducible_medium_filtering() -> None:
    assert (
        _is_http_reproducible_medium(
            _make_finding("m1", vulnerability_type="weak_hash", cwe_id="CWE-328", summary="Uses MD5")
        )
        is False
    )
    assert (
        _is_http_reproducible_medium(
            _make_finding("m2", vulnerability_type="crypto_issue", cwe_id="CWE-328", summary="No route")
        )
        is False
    )
    assert (
        _is_http_reproducible_medium(
            _make_finding(
                "m3",
                vulnerability_type="weak_hash",
                cwe_id="CWE-328",
                poc_script="curl -X POST http://app:8080/api/users/reset\nPOST /api/users/reset",
            )
        )
        is True
    )
    assert (
        _is_http_reproducible_medium(
            _make_finding(
                "m4",
                vulnerability_type="hardcoded_secret",
                cwe_id="CWE-798",
                summary="Reachable via GET /api/debug/config",
            )
        )
        is True
    )
    assert (
        _is_http_reproducible_medium(
            _make_finding("m5", vulnerability_type="missing_authz", cwe_id="CWE-862")
        )
        is True
    )
    assert (
        _is_http_reproducible_medium(
            _make_finding("m6", vulnerability_type="prototype_pollution", cwe_id="CWE-1321")
        )
        is True
    )


@pytest.mark.asyncio
async def test_run_blind_live_reproduction_caps_medium_keeps_all_high_critical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called_ids: list[str] = []

    class _FakeStack:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.base_url = "http://app:8080"
            self.runtime_credentials = {}
            self.runtime_notes = "ok"

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    async def _fake_repro(cand: CandidateFinding, **_kw: Any) -> BlindReproResult:
        called_ids.append(cand.finding_id)
        return BlindReproResult(
            verdict="live_reproduced",
            mode="managed_stack",
            previous_verification_tier=cand.verification_tier,
            resulting_verification_tier="tier_a_live_verified",
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        orch_mod, "provision_multirole_sessions", lambda *_a, **_kw: MultiRoleSessionJar()
    )
    monkeypatch.setattr(
        orch_mod, "probe_live_authz_matrix", lambda *_a, **_kw: {"findings": [], "routes_probed": 0}
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(tmp_path, live_verification={"mode": "managed_stack"})
    # 10 high/critical findings -> all 10 must run uncapped.
    for i in range(10):
        await orch.board.add_finding(
            _make_finding(f"f-high-{i:02d}", severity="critical" if i < 2 else "high")
        )
    # 2 pure static medium findings -> must be skipped.
    await orch.board.add_finding(
        _make_finding("f-med-static-1", severity="medium", vulnerability_type="weak_hash", cwe_id="CWE-328")
    )
    await orch.board.add_finding(
        _make_finding("f-med-static-2", severity="medium", vulnerability_type="hardcoded_secret", cwe_id="CWE-798")
    )
    # 10 HTTP-reproducible medium findings (with f-med-09 as login-first) -> capped at 8!
    for i in range(10):
        await orch.board.add_finding(
            _make_finding(
                f"f-med-{i:02d}",
                severity="medium",
                vulnerability_type="missing_authz",
                cwe_id="CWE-862",
                summary="POST /api/login password reset" if i == 9 else f"GET /api/item/{i}",
            )
        )

    await orch._run_blind_live_reproduction()

    high_called = [fid for fid in called_ids if fid.startswith("f-high-")]
    med_called = [fid for fid in called_ids if fid.startswith("f-med-")]
    assert len(high_called) == 10
    assert "f-med-static-1" not in med_called
    assert "f-med-static-2" not in med_called
    assert len(med_called) == 8
    assert "f-med-09" in med_called
    # Deterministic sort: login-first f-med-09 + lowest 7 finding IDs f-med-00..06.
    assert set(med_called) == {"f-med-09", *(f"f-med-{i:02d}" for i in range(7))}


@pytest.mark.asyncio
async def test_run_auto_patch_verification_includes_live_verified_medium(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-VALUE = 1\n+VALUE = 2\n"

    verified_ids: list[str] = []

    class _FakeStack:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.base_url = "http://patched:8000"
            self.runtime_credentials = {}
            self.runtime_notes = "patched"

        async def start(self) -> None:
            pass

        async def close(self) -> None:
            pass

    async def _fake_repro(finding: Any, **_kw: Any) -> Any:
        fid = finding["finding_id"] if isinstance(finding, dict) else finding.finding_id
        verified_ids.append(fid)
        return SimpleNamespace(
            verdict="unreproducible_likely_fp", error=None, evidence_summary="fixed"
        )

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(
        orch_mod, "provision_multirole_sessions", lambda *_a, **_kw: MultiRoleSessionJar()
    )
    monkeypatch.setattr(orch_mod, "run_blind_reproduction_for_finding", _fake_repro)

    orch = _make_orch(tmp_path)
    orch.root = repo
    orch._live_cfg_last = LiveVerificationConfig(mode="managed_stack")
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 2}

    await orch.board.add_finding(
        _make_finding(
            "f-med-live",
            severity="medium",
            file_path="app.py",
            fix_diff=diff,
            verification_tier="tier_a_live_verified",
        )
    )
    await orch.board.add_finding(
        _make_finding(
            "f-med-static",
            severity="medium",
            file_path="other_static.py",
            fix_diff=diff,
            verification_tier="tier_c_static",
        )
    )
    await orch.board.add_finding(
        _make_finding(
            "f-low-live",
            severity="low",
            file_path="other_low.py",
            fix_diff=diff,
            verification_tier="tier_a_live_verified",
        )
    )

    await orch._run_auto_patch_verification()
    assert verified_ids == ["f-med-live"]
    assert list(orch.repo_stats["patch_verification"].keys()) == ["f-med-live"]
    assert orch.repo_stats["patch_verification"]["f-med-live"]["patch_status"] == "patch_verified"


def test_sql_session_seed_skips_rows_without_explicit_id(tmp_path: Path) -> None:
    from app.services.audit_engine.sandbox.live_stack_deployer import _plan_sql_session_seed

    repo = tmp_path / "omit_id"
    res = repo / "src/main/resources"
    res.mkdir(parents=True)
    (res / "application.yml").write_text(
        "ops:\n  session:\n    header-name: X-Session-Token\n",
        encoding="utf-8",
    )
    (res / "schema.sql").write_text(
        "CREATE TABLE ops_user (\n"
        "  id BIGINT AUTO_INCREMENT PRIMARY KEY,\n"
        "  username VARCHAR(64) NOT NULL,\n"
        "  role VARCHAR(32) NOT NULL\n"
        ");\n"
        "CREATE TABLE ops_session (\n"
        "  token VARCHAR(128) PRIMARY KEY,\n"
        "  user_id BIGINT NOT NULL\n"
        ");\n",
        encoding="utf-8",
    )
    (res / "data.sql").write_text(
        "INSERT INTO ops_user (id, username, role) VALUES (1, 'admin', 'ADMIN');\n"
        "INSERT INTO ops_user (username, role) VALUES ('bob', 'USER');\n",
        encoding="utf-8",
    )
    plan = _plan_sql_session_seed(repo)
    assert plan is not None
    roles = {entry[0] for entry in plan["users"]}
    assert roles == {"admin"}


def test_probe_live_authz_matrix_preserves_sessions_on_logout_and_credential_routes() -> None:
    from app.services.audit_engine.live_authz_prober import (
        MultiRoleSessionJar,
        probe_live_authz_matrix,
    )

    jar = MultiRoleSessionJar()
    jar.set_session(
        "admin",
        headers={"X-Session-Token": "tok-admin-live"},
        cookies={"OPS_SESSION": "tok-admin-live"},
        user_id=1,
        username="admin",
    )
    jar.set_session(
        "user_a",
        headers={"X-Session-Token": "tok-alice-live"},
        cookies={"OPS_SESSION": "tok-alice-live"},
        user_id=2,
        username="alice",
    )

    active_tokens = {"tok-admin-live", "tok-alice-live"}
    seen_calls: list[tuple[str, str, bool]] = []

    def transport(
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> dict[str, Any]:
        del json_body
        tok = (headers or {}).get("X-Session-Token") or (cookies or {}).get("OPS_SESSION")
        seen_calls.append((method, path, bool(tok)))
        if path == "/api/auth/logout":
            if tok:
                active_tokens.discard(tok)
                return {"status_code": 200, "body_preview": '{"ok":true}'}
            return {"status_code": 401, "body_preview": '{"error":"auth required"}'}
        if path in {"/api/sessions/revoke", "/api/admin/sessions/revoke"}:
            if tok:
                active_tokens.discard(tok)
                return {"status_code": 200, "body_preview": '{"ok":true}'}
            return {"status_code": 401, "body_preview": '{"error":"auth required"}'}
        if path == "/api/auth/reset-password":
            # Intentionally buggy unauthenticated exposure must still be caught!
            return {"status_code": 200, "body_preview": '{"reset":"ok","user":"admin"}'}
        if path == "/api/reports/formulas/evaluate":
            if tok in active_tokens:
                return {"status_code": 200, "body_preview": '{"result":2}'}
            return {"status_code": 401, "body_preview": '{"error":"auth required"}'}
        return {"status_code": 404, "body_preview": ""}

    routes = [
        {"method": "POST", "path": "/api/auth/logout", "guard_status": "public_declared", "risk_score": 80},
        {"method": "POST", "path": "/api/sessions/revoke", "guard_status": "authenticated_only", "risk_score": 70},
        {"method": "POST", "path": "/api/admin/sessions/revoke", "guard_status": "authenticated_only", "risk_score": 85},
        {"method": "POST", "path": "/api/auth/reset-password", "guard_status": "missing_guard", "risk_score": 90},
        {"method": "POST", "path": "/api/reports/formulas/evaluate", "guard_status": "authenticated_only", "risk_score": 60},
    ]

    report = probe_live_authz_matrix(routes, transport, jar, allow_mutations=True)

    # Logout and revoke MUST NEVER receive authenticated credentials.
    assert not any(
        has_auth
        for _m, p, has_auth in seen_calls
        if p
        in {
            "/api/auth/logout",
            "/api/sessions/revoke",
            "/api/admin/sessions/revoke",
            "/api/auth/reset-password",
        }
    )
    # Both live sessions remain intact for downstream probes and blind_repro!
    assert active_tokens == {"tok-admin-live", "tok-alice-live"}
    # Unauthenticated exposure on /api/auth/reset-password is still detected.
    finding_paths = {f["path"] for f in report["findings"]}
    assert "/api/auth/reset-password" in finding_paths
    # Non-privileged /api/sessions/revoke is guarded; privileged /api/admin/sessions/revoke stays inconclusive.
    guarded_paths = {g["path"] for g in report["guarded_routes"]}
    inconclusive_paths = {r["path"] for r in report["inconclusive_routes"]}
    assert "/api/auth/logout" in guarded_paths
    assert "/api/sessions/revoke" in guarded_paths
    assert "/api/admin/sessions/revoke" in inconclusive_paths
    assert "/api/admin/sessions/revoke" not in guarded_paths
