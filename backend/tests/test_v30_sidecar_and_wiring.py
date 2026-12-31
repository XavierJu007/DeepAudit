"""Tests for ShadowLens v30.0 sidecar detection, SQL seeds, and Wave 2 module wiring."""

from __future__ import annotations

import io
import json
import sys
import tarfile
import types
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from docker.errors import ImageNotFound

from app.services import nornelle_whitebox as wb
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding, EvidenceStep
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_POSTGRES_IMAGE,
    ManagedLiveStack,
    StackBlueprint,
    detect_stack_blueprint,
    discover_safe_sql_seeds,
    resolve_local_postgres_image,
)
from app.services.llm.service import LLMService
from app.services.llm.types import LLMConfig, LLMProvider


class _StubLLM(LLMService):
    def __init__(self, tag: str = "stub") -> None:
        self.tag = tag
        self._config = LLMConfig(
            provider=LLMProvider.OPENAI,
            api_key="test-key",
            model=f"stub-{tag}",
            timeout=10,
        )


def _install_stub_module(monkeypatch: pytest.MonkeyPatch, module_name: str, **attrs: object) -> None:
    mod = types.ModuleType(module_name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, module_name, mod)


# ---------------------------------------------------------------------------
# 1. Language manifest sidecar detection (Python, Node/TS, PHP)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reqs", "expected_pg", "expected_mysql", "expected_redis"),
    [
        ("fastapi\npsycopg[binary]==3.2\n", True, False, False),
        ("fastapi\npsycopg2-binary>=2.9\n", True, False, False),
        ("fastapi\nasyncpg>=0.29\n", True, False, False),
        ("flask\npymysql>=1.1\n", False, True, False),
        ("django\nmysqlclient>=2.2\n", False, True, False),
        ("fastapi\nredis>=5.0\n", False, False, True),
        ("fastapi\naioredis>=2.0\n", False, False, True),
        ("fastapi\npsycopg2\nredis\n", True, False, True),
    ],
)
def test_python_sidecar_detection(
    tmp_path: Path,
    reqs: str,
    expected_pg: bool,
    expected_mysql: bool,
    expected_redis: bool,
) -> None:
    (tmp_path / "requirements.txt").write_text(reqs, encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef h(): return {}\n",
        encoding="utf-8",
    )
    bp = detect_stack_blueprint(tmp_path)
    assert bp is not None
    assert bp.language == "python"
    assert bp.needs_postgres is expected_pg
    assert bp.needs_mysql is expected_mysql
    assert bp.needs_redis is expected_redis


@pytest.mark.parametrize(
    ("deps", "extra_files", "expected_pg", "expected_mysql", "expected_redis"),
    [
        ({"express": "^4.19.0", "pg": "^8.12.0"}, {}, True, False, False),
        ({"express": "^4.19.0", "mysql2": "^3.10.0"}, {}, False, True, False),
        ({"express": "^4.19.0", "ioredis": "^5.4.0"}, {}, False, False, True),
        ({"express": "^4.19.0", "redis": "^4.6.0"}, {}, False, False, True),
        (
            {"express": "^4.19.0", "prisma": "^5.15.0"},
            {"prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n}\n'},
            True,
            False,
            False,
        ),
        (
            {"express": "^4.19.0", "prisma": "^5.15.0"},
            {"prisma/schema.prisma": 'datasource db {\n  provider = "mysql"\n}\n'},
            False,
            True,
            False,
        ),
        (
            {"express": "^4.19.0", "typeorm": "^0.3.20"},
            {"ormconfig.json": '{"type": "mysql", "host": "db"}'},
            False,
            True,
            False,
        ),
        (
            {"express": "^4.19.0", "typeorm": "^0.3.20"},
            {},
            True,
            False,
            False,
        ),
        (
            {"express": "^4.19.0", "sequelize": "^6.37.0", "mysql2": "^3.10.0"},
            {},
            False,
            True,
            False,
        ),
        (
            {"express": "^4.19.0", "sequelize": "^6.37.0"},
            {"src/data-source.ts": "export const cfg = { dialect: 'postgres' };\n"},
            True,
            False,
            False,
        ),
    ],
)
def test_node_ts_sidecar_detection(
    tmp_path: Path,
    deps: dict[str, str],
    extra_files: dict[str, str],
    expected_pg: bool,
    expected_mysql: bool,
    expected_redis: bool,
) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "svc", "dependencies": deps}), encoding="utf-8"
    )
    (tmp_path / "server.js").write_text("console.log('ok');\n", encoding="utf-8")
    for rel, content in extra_files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    bp = detect_stack_blueprint(tmp_path)
    assert bp is not None
    assert bp.language == "node"
    assert bp.needs_postgres is expected_pg
    assert bp.needs_mysql is expected_mysql
    assert bp.needs_redis is expected_redis


@pytest.mark.parametrize(
    ("composer_req", "php_code", "expected_pg", "expected_mysql", "expected_redis"),
    [
        ({"ext-pdo_mysql": "*"}, "<?php echo 'ok';", False, True, False),
        ({"ext-pdo_pgsql": "*"}, "<?php echo 'ok';", True, False, False),
        ({"ext-mysqli": "*"}, "<?php echo 'ok';", False, True, False),
        ({"predis/predis": "^2.2"}, "<?php echo 'ok';", False, False, True),
        (
            {"laravel/framework": "^11.0"},
            "<?php $c = new mysqli('mysql', 'u', 'p'); $r = new Predis\\Client();",
            False,
            True,
            True,
        ),
        (
            {"slim/slim": "^4.0"},
            "<?php $pdo = new PDO('pgsql:host=postgres;dbname=app');",
            True,
            False,
            False,
        ),
    ],
)
def test_php_sidecar_detection(
    tmp_path: Path,
    composer_req: dict[str, str],
    php_code: str,
    expected_pg: bool,
    expected_mysql: bool,
    expected_redis: bool,
) -> None:
    (tmp_path / "composer.json").write_text(
        json.dumps({"name": "demo/php", "require": composer_req}), encoding="utf-8"
    )
    (tmp_path / "index.php").write_text(php_code, encoding="utf-8")
    bp = detect_stack_blueprint(tmp_path)
    assert bp is not None
    assert bp.language == "php"
    assert bp.needs_postgres is expected_pg
    assert bp.needs_mysql is expected_mysql
    assert bp.needs_redis is expected_redis


# ---------------------------------------------------------------------------
# 2. Local Postgres image resolution (17 preferred, 16 fallback, zero pulls)
# ---------------------------------------------------------------------------


def test_resolve_local_postgres_image_prefers_17_then_falls_back_to_16() -> None:
    client_17 = MagicMock()
    client_17.images.get.side_effect = lambda name: object() if name == "postgres:17-alpine" else (_ for _ in ()).throw(ImageNotFound(name))
    assert resolve_local_postgres_image(client_17) == "postgres:17-alpine"
    assert not client_17.images.pull.called

    client_16 = MagicMock()
    client_16.images.get.side_effect = lambda name: object() if name == "postgres:16-alpine" else (_ for _ in ()).throw(ImageNotFound(name))
    assert resolve_local_postgres_image(client_16) == "postgres:16-alpine"
    assert not client_16.images.pull.called

    client_none = MagicMock()
    client_none.images.get.side_effect = ImageNotFound("missing")
    assert resolve_local_postgres_image(client_none) == DEFAULT_POSTGRES_IMAGE
    assert DEFAULT_POSTGRES_IMAGE == "postgres:16-alpine"
    assert not client_none.images.pull.called


# ---------------------------------------------------------------------------
# 3. Safe SQL schema/seed discovery & tar-stream upload
# ---------------------------------------------------------------------------


def test_discover_safe_sql_seeds_filters_symlinks_compose_and_oversized(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text("CREATE TABLE users(id INT);\n", encoding="utf-8")
    (tmp_path / "init.sql").write_text("CREATE TABLE items(id INT);\n", encoding="utf-8")
    (tmp_path / "seed.sql").write_text("INSERT INTO users VALUES(1);\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text("version: '3'\n", encoding="utf-8")
    (tmp_path / "docker-compose.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (tmp_path / "migrations").mkdir()
    (tmp_path / "migrations" / "001_create_orders.sql").write_text(
        "CREATE TABLE orders(id INT);\n", encoding="utf-8"
    )
    (tmp_path / "migrations" / "oversized.sql").write_text("X" * 4096, encoding="utf-8")

    outside = tmp_path.parent / f"{tmp_path.name}_outside.sql"
    outside.write_text("DROP TABLE users;\n", encoding="utf-8")
    (tmp_path / "migrations" / "evil_link.sql").symlink_to(outside)

    outside_dir = tmp_path.parent / f"{tmp_path.name}_outside_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.sql").write_text("SELECT 2;\n", encoding="utf-8")
    (tmp_path / "sql").symlink_to(outside_dir)

    seeds = discover_safe_sql_seeds(tmp_path, max_file_bytes=1024)
    assert seeds == [
        "schema.sql",
        "init.sql",
        "migrations/001_create_orders.sql",
        "seed.sql",
    ]
    assert all(".." not in s and "docker-compose" not in s and "evil_link" not in s for s in seeds)

    # Verify tar loader also rejects traversal / symlink / compose entries injected directly.
    bp = StackBlueprint(
        language="python",
        framework="fastapi",
        needs_postgres=True,
        sql_init_files=[
            "schema.sql",
            "../outside.sql",
            "migrations/evil_link.sql",
            "docker-compose.yml",
            "sql/leak.sql",
        ],
    )
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-sql-test", client=MagicMock())
    tar_bytes = stack._load_sql_init_tar()
    assert tar_bytes is not None
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tf:
        names = tf.getnames()
    assert names == ["01_schema.sql"]


def test_managed_live_stack_exposes_network_name_and_app_internal_url(tmp_path: Path) -> None:
    bp = StackBlueprint(language="python", framework="fastapi", app_port=9090, needs_postgres=True)
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-net-1", client=MagicMock())
    assert stack.network_name is None
    assert stack.app_internal_url == "http://app:9090"

    stack._network = SimpleNamespace(name="sl-internal-abc123")
    assert stack.network_name == "sl-internal-abc123"
    assert stack.app_internal_url == "http://app:9090"
    assert stack.app_internal_url == stack.base_url


def test_postgres_sidecar_uses_local_17_image_and_uploads_sql_tar(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text("CREATE TABLE t(id INT);\n", encoding="utf-8")
    bp = StackBlueprint(
        language="python",
        framework="fastapi",
        needs_postgres=True,
        sql_init_files=discover_safe_sql_seeds(tmp_path),
    )
    fake_client = MagicMock()
    fake_client.images.get.side_effect = (
        lambda name: object()
        if name == "postgres:17-alpine"
        else (_ for _ in ()).throw(ImageNotFound(name))
    )
    created_container = MagicMock()
    created_container.put_archive.return_value = True
    created_container.exec_run.return_value = SimpleNamespace(exit_code=0, output=b"accepting")
    fake_client.containers.create.return_value = created_container

    stack = ManagedLiveStack(bp, tmp_path, task_id="task-pg-17", client=fake_client)
    stack._network = SimpleNamespace(name="sl-net-1", connect=MagicMock())
    stack._create_ephemeral_volume = MagicMock(side_effect=lambda _c, suffix: SimpleNamespace(name=f"vol-{suffix}"))
    stack._start_postgres_sidecar(fake_client)

    assert stack._postgres_image == "postgres:17-alpine"
    assert fake_client.containers.create.call_args.kwargs["image"] == "postgres:17-alpine"
    created_container.put_archive.assert_called_once()
    assert created_container.put_archive.call_args.args[0] == "/docker-entrypoint-initdb.d"
    assert not fake_client.images.pull.called


# ---------------------------------------------------------------------------
# 4. phase0_recon interprocedural taint wiring
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_phase0_recon_persists_sanitized_interproc_taint_and_seeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("def handle(x):\n    return helper(x)\n", encoding="utf-8")
    (tmp_path / "svc.py").write_text("def helper(x):\n    return eval(x)\n", encoding="utf-8")
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    secret = "sk-live-SUPERSECRETVALUE1234567890"
    fake_report = {
        "summary": {"total_chains": 45, "workspace": str(tmp_path), "token": secret},
        "chains": [
            {
                "chain_id": f"ic-{i}",
                "hop_count": 3,
                "severity": "high",
                "cwe_id": "CWE-94",
                "source_file": "app.py",
                "source_symbol": "handle",
                "sink_file": "svc.py",
                "sink_line": 2,
                "sink_label": f"{tmp_path}/svc.py:2 eval token={secret}",
                "files": ["app.py", "svc.py"],
                "hops": [{"file_path": "app.py"}, {"file_path": "svc.py"}],
                "sanitized": False,
            }
            for i in range(45)
        ],
        "sanitized_paths": [
            {"path_id": f"sp-{i}", "note": f"guarded in {tmp_path}/app.py"} for i in range(45)
        ],
    }
    _install_stub_module(
        monkeypatch,
        "app.services.audit_engine.interproc_taint",
        build_interprocedural_taint_report=lambda root, sg: fake_report,
    )

    cfg = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    stored = orch.repo_stats["interproc_taint"]
    assert len(stored["chains"]) == 40
    assert len(stored["sanitized_paths"]) == 40
    assert len(orch._interproc_taint_chains) == 40
    assert len(orch._interproc_sanitized_paths) == 40
    assert len(orch._interproc_seeds) == 20
    assert orch._interproc_seeds[0]["priority"] == "P0"
    assert orch._interproc_seeds[0]["slice_type"] == "call_chain"
    serialized = json.dumps(stored)
    assert str(tmp_path) not in serialized
    assert secret not in serialized


# ---------------------------------------------------------------------------
# 5. critic_stage sanitizer bypass proof wiring (bypassable vs sound)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_critic_stage_sanitizer_proof_bypassable_and_sound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    bypass_finding = CandidateFinding(
        finding_id="f-bypass",
        author_agent_id="hunter-1",
        title="SQL injection via weak sanitizer",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="app.py",
        line_start=10,
        line_end=15,
        symbol_name="get_user",
        hard_gate_passed=True,
        code_context="def clean(s): return s.replace(\"'\", \"\")\n",
        critic_verdict="rejected_fp",
        critic_reasoning="Looks safe because clean() sanitizes single quotes.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="app.py",
                line_start=10,
                line_end=15,
                code_snippet="cursor.execute('SELECT * FROM u WHERE id=' + clean(x))",
                explanation="SQL exec",
            )
        ],
    )
    sound_finding = CandidateFinding(
        finding_id="f-sound",
        author_agent_id="hunter-1",
        title="Potential SQL injection",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="medium",
        file_path="db.py",
        line_start=5,
        line_end=8,
        symbol_name="find_user",
        hard_gate_passed=True,
        code_context="def find_user(cur, uid): return cur.execute('SELECT * FROM u WHERE id=%s', (uid,))\n",
        critic_verdict="rejected_fp",
        critic_reasoning="Uses parameterized query validator.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="db.py",
                line_start=5,
                line_end=8,
                code_snippet="cur.execute('SELECT * FROM u WHERE id=%s', (uid,))",
                explanation="Parameterized SQL",
            )
        ],
    )
    await orch.board.add_finding(bypass_finding)
    await orch.board.add_finding(sound_finding)

    def _stub_prover(snippet: str, *, sink_kind: str, **_kw):
        if "replace" in snippet:
            return SimpleNamespace(
                verdict="bypassable",
                to_dict=lambda: {
                    "verdict": "bypassable",
                    "sink_kind": sink_kind,
                    "reason": "Backslash or numeric context bypasses quote stripping",
                    "bypass_payload": "1 OR 1=1",
                },
            )
        return SimpleNamespace(
            verdict="sound",
            to_dict=lambda: {
                "verdict": "sound",
                "sink_kind": sink_kind,
                "reason": "Bound parameter eliminates SQL syntax injection",
            },
        )

    _install_stub_module(
        monkeypatch,
        "app.services.audit_engine.sanitizer_bypass_prover",
        prove_sanitizer_strength=_stub_prover,
    )

    updated_bypass = await orch._apply_sanitizer_proof(bypass_finding.model_dump())
    assert updated_bypass["verification_artifact"]["sanitizer_proof"]["verdict"] == "bypassable"
    assert "[Sanitizer Proof: bypassable]" in updated_bypass["critic_reasoning"]
    should_arb, reason = orch._should_arbitrate(updated_bypass, await orch.board.to_snapshot())
    assert should_arb is True
    assert "bypassable" in reason.lower()

    updated_sound = await orch._apply_sanitizer_proof(sound_finding.model_dump())
    assert updated_sound["verification_artifact"]["sanitizer_proof"]["verdict"] == "sound"
    assert any(
        item.get("kind") == "sanitizer_proof" and item.get("verdict") == "sound"
        for item in updated_sound["counter_evidence"]
    )


# ---------------------------------------------------------------------------
# 6. live_verify_stage browser live verification promotion
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_verify_stage_promotes_browser_verified_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        enable_verifier=True,
        live_verification={
            "mode": "managed_stack",
            "trigger_severities": ["critical", "high"],
        },
    )
    orch = AuditOrchestrator(cfg, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    xss_finding = CandidateFinding(
        finding_id="f-xss-1",
        author_agent_id="hunter-1",
        title="Reflected DOM XSS in search",
        vulnerability_type="xss",
        cwe_id="CWE-79",
        severity="high",
        file_path="app.py",
        line_start=12,
        critic_verdict="accepted",
        verification_tier="tier_c_static",
        verification_status="needs_review",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="app.py",
                line_start=12,
                line_end=12,
                code_snippet="return f'<div>{q}</div>'",
                explanation="Unescaped HTML",
            )
        ],
    )
    await orch.board.add_finding(xss_finding)

    captured_calls: list[dict[str, object]] = []

    def _run_browser(finding, *, network_name, target_base_url, task_id, run_id, timeout_seconds=30):
        captured_calls.append(
            {
                "finding_id": finding.finding_id,
                "network_name": network_name,
                "target_base_url": target_base_url,
                "task_id": task_id,
                "run_id": run_id,
                "timeout_seconds": timeout_seconds,
            }
        )
        return SimpleNamespace(
            confirmed=True,
            mode="browser_sandbox",
            verification_tier="tier_a_live_verified",
            evidence_summary="Alert dialog triggered with token=sk-secret-1234567890",
            probe_output="DIALOG:xss-ok Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.a.b",
            duration_ms=412,
            to_dict=lambda: {
                "confirmed": True,
                "mode": "browser_sandbox",
                "verification_tier": "tier_a_live_verified",
                "evidence_summary": "Alert dialog triggered with token=sk-secret-1234567890",
                "duration_ms": 412,
            },
        )

    _install_stub_module(
        monkeypatch,
        "app.services.audit_engine.browser_live_verifier",
        is_browser_sandbox_available=lambda: True,
        is_browser_verifiable_finding=lambda f: getattr(f, "cwe_id", None) == "CWE-79",
        run_browser_live_verification=_run_browser,
    )

    from app.services.audit_engine.agents import orchestrator as orch_mod
    from app.services.audit_engine.blind_reproducer import BlindReproResult

    class _FakeStack:
        def __init__(self, *_a, **_kw) -> None:
            self.network_name = "sl-internal-xyz"
            self.app_internal_url = "http://app:8080"
            self.base_url = "http://app:8080"
            self.runtime_credentials = {}
            self.runtime_notes = "ok"

        async def start(self) -> None:
            return None

        async def close(self) -> None:
            return None

    monkeypatch.setattr(
        orch_mod,
        "detect_stack_blueprint",
        lambda _root, **_kw: StackBlueprint(language="python", framework="fastapi"),
    )
    monkeypatch.setattr(orch_mod, "ManagedLiveStack", _FakeStack)
    monkeypatch.setattr(orch_mod, "extract_route_matrix", lambda _root: {"routes": []})
    monkeypatch.setattr(orch_mod, "provision_multirole_sessions", lambda *_a, **_kw: None)
    monkeypatch.setattr(orch_mod, "probe_live_authz_matrix", lambda *_a, **_kw: {})
    monkeypatch.setattr(
        orch_mod,
        "run_blind_reproduction_for_finding",
        AsyncMock(
            return_value=BlindReproResult(
                verdict="unreproducible_likely_fp",
                mode="managed_stack",
                previous_verification_tier="tier_c_static",
                resulting_verification_tier="tier_c_static",
            )
        ),
    )

    await orch._run_blind_live_reproduction()

    assert len(captured_calls) == 1
    assert captured_calls[0]["network_name"] == "sl-internal-xyz"
    assert captured_calls[0]["target_base_url"] == "http://app:8080"

    stored = await orch.board.get_finding("f-xss-1")
    assert stored is not None
    assert stored.verification_tier == "tier_a_live_verified"
    assert stored.verification_status == "live_confirmed"
    assert stored.verification_artifact["verification_mode"] == "browser_live_proof"
    assert stored.verification_artifact["is_verified"] is True
    assert stored.verification_artifact["browser_live_proof"]["confirmed"] is True
    assert "sk-secret-1234567890" not in stored.verification_artifact["evidence_summary"]
    assert orch.repo_stats["live_confirmation_gate"]["finding_is_verified"]["f-xss-1"] is True
    assert orch.repo_stats["blind_live_reproduction"]["browser_live_confirmed"] == 1


# ---------------------------------------------------------------------------
# 7. nornelle_whitebox optional interprocedural taint hint enrichment
# ---------------------------------------------------------------------------


def test_nornelle_whitebox_enriches_reverse_slice_without_warm_cache_overhead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "api.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/items')\n"
        "def list_items(q: str):\n"
        "    return q\n",
        encoding="utf-8",
    )

    calls = {"count": 0}

    def _stub_taint(root, supergraph):
        calls["count"] += 1
        return {
            "summary": {"chains": 2},
            "chains": [
                {
                    "source_file": f"{root}/app/api.py",
                    "source_symbol": "list_items",
                    "sink_file": f"{root}/app/db.py",
                    "sink_line": 42,
                    "sink_kind": "sql_exec",
                    "severity": "high",
                    "sanitized": False,
                    "hops": [
                        {"file_path": f"{root}/app/api.py", "symbol": "list_items"},
                        {"file_path": f"{root}/app/db.py", "symbol": "run_sql"},
                    ],
                },
                {
                    "source_file": f"{root}/app/api.py",
                    "source_symbol": "list_items",
                    "sink_file": f"{root}/app/safe.py",
                    "sink_line": 9,
                    "sink_kind": "xss",
                    "severity": "medium",
                    "sanitized": True,
                },
            ],
            "sanitized_paths": [],
        }

    _install_stub_module(
        monkeypatch,
        "app.services.audit_engine.interproc_taint",
        build_interprocedural_taint_report=_stub_taint,
    )

    snapshot = wb.build_snapshot_from_directory("proj-1", tmp_path, fingerprint="fp-1")
    assert calls["count"] == 1

    # Simulate warm cache hits: interproc_taint is never called again.
    expected_keys = {
        "request_id",
        "project_id",
        "source",
        "route",
        "handler",
        "guards",
        "sinks",
        "nodes",
        "summary",
        "snippet",
        "confidence",
    }
    res1 = wb.compute_reverse_slice_from_snapshot(
        snapshot, {"method": "GET", "path": "/items", "param_names": ["q"]}
    )
    res2 = wb.compute_reverse_slice_from_snapshot(
        snapshot, {"method": "GET", "path": "/items", "param_names": ["q"]}
    )
    assert calls["count"] == 1
    assert set(res1.keys()) == expected_keys
    assert set(res2.keys()) == expected_keys
    assert any("interproc:sql_exec:app/db.py:42 (high)" == s for s in res1["sinks"])
    assert not any("app/safe.py" in s for s in res1["sinks"])
    assert "Interproc taint hints" in res1["summary"]
    assert str(tmp_path) not in res1["summary"]


def _live_sidecar_prereqs_ready() -> bool:
    try:
        from app.services.audit_engine.sandbox.client import create_docker_client

        client = create_docker_client(timeout=5)
        try:
            client.ping()
            img = resolve_local_postgres_image(client)
            client.images.get(img)
            client.images.get("redis:7-alpine")
            return True
        finally:
            client.close()
    except Exception:
        return False


@pytest.mark.skipif(
    not _live_sidecar_prereqs_ready(),
    reason="Docker or cached postgres/redis alpine images not available",
)
def test_live_docker_postgres_and_redis_sidecars_with_sql_seed_tar_stream(tmp_path: Path) -> None:
    """Real-Docker proof: safe SQL seed tar-stream + Postgres + Redis on internal=True network."""
    import time
    import uuid

    from app.services.audit_engine.sandbox.client import create_docker_client

    (tmp_path / "schema.sql").write_text(
        "CREATE TABLE v30_items (id INT PRIMARY KEY, name TEXT NOT NULL);\n"
        "INSERT INTO v30_items (id, name) VALUES (1, 'seeded-from-tar-stream');\n",
        encoding="utf-8",
    )
    seeds = discover_safe_sql_seeds(tmp_path)
    assert seeds == ["schema.sql"]

    suffix = uuid.uuid4().hex[:8]
    bp = StackBlueprint(
        language="python",
        framework="fastapi",
        app_port=8000,
        needs_postgres=True,
        needs_redis=True,
        sql_init_files=seeds,
        db_name="app",
    )
    client = create_docker_client(timeout=30)
    stack = ManagedLiveStack(
        bp,
        tmp_path,
        task_id=f"v30-sidecar-{suffix}",
        stack_id=f"v30sc-{suffix}",
        client=client,
        startup_timeout=45.0,
    )
    try:
        stack._create_internal_network(client)
        assert stack.network_name
        stack._start_postgres_sidecar(client)
        stack._start_redis_sidecar(client)

        pg_c, redis_c = stack._containers[0], stack._containers[1]
        deadline = time.monotonic() + 20.0
        row_out = b""
        while time.monotonic() < deadline:
            res = pg_c.exec_run(
                [
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "app",
                    "-tAc",
                    "SELECT name FROM v30_items WHERE id = 1;",
                ]
            )
            if res.exit_code == 0 and b"seeded-from-tar-stream" in (res.output or b""):
                row_out = res.output or b""
                break
            time.sleep(0.5)
        assert b"seeded-from-tar-stream" in row_out

        rc_set, _ = redis_c.exec_run(["redis-cli", "SET", "v30_probe", "ok"])
        assert rc_set == 0
        rc_get, out_get = redis_c.exec_run(["redis-cli", "GET", "v30_probe"])
        assert rc_get == 0 and b"ok" in (out_get or b"")
    finally:
        stack._close_sync()
        client.close()

