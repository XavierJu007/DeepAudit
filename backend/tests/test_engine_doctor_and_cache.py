"""Tests for Engine Doctor runtime diagnostics, sandbox degradation, and analysis cache."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tarfile
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from docker.errors import ImageNotFound
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models import SecurityAuditLog, User
from app.services import runtime_doctor
from app.services.audit_engine.agents import orchestrator as orchestrator_mod
from app.services.audit_engine.extensions import pack_loader
from app.services.audit_engine.intelligence.backends.codeql import CodeQLBackend
from app.services.audit_engine.intelligence.backends.joern import JoernBackend
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.sandbox.analysis_cache import (
    AnalysisCacheManager,
    compute_source_tree_hash,
)
from app.services.audit_engine.sandbox.models import ExecResult, SandboxProfile
from app.services.audit_engine.sandbox.router import SandboxImageRouter, SandboxImageSelection


@pytest.fixture
async def api_client_and_sessions(tmp_path, monkeypatch, mock_settings):
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessions() as db:
        db.add(
            User(
                id="admin-1",
                email="admin@example.org",
                full_name="Admin User",
                hashed_password="unused",
                role="admin",
                is_superuser=True,
                is_active=True,
            )
        )
        db.add(
            User(
                id="member-1",
                email="member@example.org",
                full_name="Member User",
                hashed_password="unused",
                role="member",
                is_superuser=False,
                is_active=True,
            )
        )
        await db.commit()

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_get_db():
        async with sessions() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, sessions, tmp_path / "cache"
    finally:
        await engine.dispose()


def _auth_headers(user_id: str) -> dict[str, str]:
    token = create_access_token(user_id, token_version=0)
    return {"Authorization": f"Bearer {token}"}


def test_sandbox_router_explicit_degradation_fields(monkeypatch):
    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)
    fake_client = MagicMock()
    fake_client.images.get.side_effect = ImageNotFound("missing")

    selection = SandboxImageRouter(client=fake_client).route(["java", "python"], "standard")
    assert selection.profile is SandboxProfile.BASE
    assert selection.requested_profile is SandboxProfile.JVM_GO
    assert selection.actual_profile is SandboxProfile.BASE
    assert selection.degraded is True
    assert selection.degraded_reason and "jvm-go" in selection.degraded_reason
    assert selection.build_command == "bash docker/sandbox/build.sh jvm-go"
    assert selection.published_image == "ghcr.io/lintsinghua/deepaudit-sandbox:jvm-go-latest"
    assert selection.fallback_notice

    deep_selection = SandboxImageRouter(client=fake_client).route(["python"], "deep_codeql")
    assert deep_selection.requested_profile is SandboxProfile.DEEP
    assert deep_selection.actual_profile is SandboxProfile.BASE
    assert deep_selection.degraded is True
    assert deep_selection.build_command == "bash docker/sandbox/build.sh deep --with-codeql"
    assert deep_selection.published_image is None

    base_selection = SandboxImageRouter(client=fake_client).route(["python"], "standard")
    assert base_selection.requested_profile is SandboxProfile.BASE
    assert base_selection.actual_profile is SandboxProfile.BASE
    assert base_selection.degraded is False
    assert base_selection.degraded_reason is None


def test_audit_pipeline_config_require_engine_field(tmp_path):
    cfg_default = AuditPipelineConfig(project_root=tmp_path)
    assert cfg_default.require_engine is False
    cfg_strict = AuditPipelineConfig(project_root=tmp_path, require_engine=True)
    assert cfg_strict.require_engine is True


def test_compute_source_tree_hash_determinism_exclusions_and_symlinks(tmp_path):
    project = tmp_path / "repo"
    project.mkdir()
    (project / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (project / ".git").mkdir()
    (project / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (project / "node_modules").mkdir()
    (project / "node_modules" / "pkg.js").write_text("module.exports = {}\n", encoding="utf-8")
    (project / "ignored.tmp").write_text("temp\n", encoding="utf-8")

    outside = tmp_path / "secret_outside.txt"
    outside.write_text("outside-v1\n", encoding="utf-8")
    (project / "escape_link.txt").symlink_to(outside)

    h1 = compute_source_tree_hash(project, exclude_patterns=["*.tmp"])
    h2 = compute_source_tree_hash(project, exclude_patterns=["*.tmp"])
    assert h1 == h2

    # Ignored directories, custom excludes, and escaping symlinks do not affect the hash.
    (project / ".git" / "HEAD").write_text("ref: refs/heads/dev\n", encoding="utf-8")
    (project / "node_modules" / "pkg.js").write_text("module.exports = {a:1}\n", encoding="utf-8")
    (project / "ignored.tmp").write_text("changed\n", encoding="utf-8")
    outside.write_text("outside-v2\n", encoding="utf-8")
    assert compute_source_tree_hash(project, exclude_patterns=["*.tmp"]) == h1

    # Editing an in-scope file changes the hash.
    (project / "app.py").write_text("print('changed')\n", encoding="utf-8")
    assert compute_source_tree_hash(project, exclude_patterns=["*.tmp"]) != h1


def test_analysis_cache_manager_lifecycle_integrity_and_stats(tmp_path):
    cache_root = tmp_path / "analysis_cache"
    manager = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)

    src_file = tmp_path / "cpg.bin"
    src_file.write_bytes(b"joern-cpg-bytes")
    entry = manager.store(
        "joern",
        "2.0.0",
        "tree-abc",
        src_file,
        query_pack_hash="qp1",
        project_id="proj-1",
    )
    hit = manager.lookup("joern", "2.0.0", "tree-abc", query_pack_hash="qp1", project_id="proj-1")
    assert hit is not None
    assert hit.entry.content_sha256 == entry.content_sha256
    assert hit.read_bytes() == b"joern-cpg-bytes"

    manager.store_bytes(
        "codeql",
        "2.19.0",
        "tree-def",
        b"codeql-bundle",
        filename="bundle.tar.gz",
        project_id="proj-2",
    )
    stats = manager.cache_stats()
    assert stats["root_configured"] is True
    assert stats["total_entries"] == 2
    assert stats["ready_entries"] == 2
    assert stats["corrupt_entries"] == 0
    assert stats["by_engine"]["joern"]["entries"] == 1
    assert stats["by_engine"]["codeql"]["entries"] == 1
    assert str(cache_root) not in json.dumps(stats)
    assert str(tmp_path) not in json.dumps(stats)

    # Corrupt artifact triggers sha256 mismatch and clean removal.
    hit.artifact_path.write_bytes(b"tampered")
    corrupt_stats = manager.cache_stats()
    assert corrupt_stats["corrupt_entries"] == 1
    assert (
        manager.lookup("joern", "2.0.0", "tree-abc", query_pack_hash="qp1", project_id="proj-1")
        is None
    )

    # Corrupt manifest is cleanly ignored and purged.
    bad_entry = manager.store_bytes(
        "joern", "2.0.0", "tree-bad", b"ok", filename="cpg.bin", project_id="proj-bad"
    )
    (cache_root / bad_entry.key / "manifest.json").write_text("{not-json", encoding="utf-8")
    assert manager.lookup("joern", "2.0.0", "tree-bad", project_id="proj-bad") is None

    # Expired TTL entry is rejected on lookup.
    exp_entry = manager.store_bytes(
        "joern", "2.0.0", "tree-old", b"old", filename="cpg.bin", project_id="proj-old"
    )
    manifest_path = cache_root / exp_entry.key / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["created_at"] = time.time() - 10 * 86400
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert manager.lookup("joern", "2.0.0", "tree-old", project_id="proj-old") is None

    # Purge project removes only that project's entry.
    manager.store_bytes(
        "joern", "2.0.0", "tree-p1", b"one", filename="cpg.bin", project_id="proj-1"
    )
    purged_p1 = manager.purge_project_cache("proj-1")
    assert purged_p1["deleted_entries"] == 1
    assert purged_p1["freed_bytes"] > 0
    assert manager.lookup("codeql", "2.19.0", "tree-def", project_id="proj-2") is not None

    # Purge all clears remaining entries.
    purged_all = manager.purge_all_cache()
    assert purged_all["deleted_entries"] == 1
    assert manager.cache_stats()["total_entries"] == 0


def test_runtime_doctor_health_and_redacted_export(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("SANDBOX_IMAGE", raising=False)

    fake_client = MagicMock()
    fake_client.ping.return_value = True
    fake_client.info.return_value = {
        "ServerVersion": "27.1.1",
        "OSType": "linux",
        "Architecture": "aarch64",
        "MemTotal": 8 * 1024**3,
        "NCPU": 4,
    }

    def fake_get_image(name: str):
        if name == SandboxProfile.BASE.image:
            return SimpleNamespace(attrs={"Size": 500_000_000})
        raise ImageNotFound(name)

    fake_client.images.get.side_effect = fake_get_image
    monkeypatch.setattr(runtime_doctor, "create_docker_client", lambda timeout=5: fake_client)

    host_bin = "/Users/alice/.local/bin/semgrep"
    monkeypatch.setattr(
        runtime_doctor.shutil,
        "which",
        lambda tool: host_bin if tool == "semgrep" else None,
    )
    monkeypatch.setattr(
        runtime_doctor.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout=f"{host_bin} 1.90.0\n", stderr=""
        ),
    )

    health = runtime_doctor.collect_runtime_health()
    assert health["overall_status"] == "DEGRADED"
    assert health["docker"]["available"] is True
    assert health["docker"]["status"] == "READY"
    assert health["docker"]["server_version"] == "27.1.1"
    assert health["docker"]["cpus"] == 4
    by_profile = {item["profile"]: item for item in health["sandbox_profiles"]}
    assert set(by_profile.keys()) == {"base", "jvm-go", "native", "deep", "browser"}
    assert by_profile["base"]["status"] == "READY"
    assert by_profile["base"]["size_bytes"] == 500_000_000
    assert by_profile["jvm-go"]["status"] == "NOT_BUILT"

    tools = {item["name"]: item for item in health["cli_tools"]}
    assert set(tools.keys()) == {"semgrep", "codeql", "joern", "bandit", "gitleaks", "ast-grep"}
    assert tools["semgrep"]["status"] == "READY"
    assert tools["semgrep"]["source"] == "host"
    assert host_bin not in (tools["semgrep"]["version"] or "")
    assert "alice" not in json.dumps(health)
    assert tools["codeql"]["status"] == "MISSING"
    assert health["recommendations"]

    # When Docker fails with a socket path and secret token, export redacts both.
    def boom_client(timeout=5):
        raise RuntimeError(
            "Connection failed at unix:///Users/alice/.docker/run/docker.sock "
            "using token=sk-supersecretvalue12345 and https://bob:hunter2@registry.example.com"
        )

    monkeypatch.setattr(runtime_doctor, "create_docker_client", boom_client)
    monkeypatch.setattr(
        pack_loader,
        "load_external_pack",
        lambda: pack_loader.ExternalPack.inert(
            pack_id="corp-pack",
            version="1.0.0",
            warnings=("Pack warning with api_key=sk-packsecret999999",),
        ),
    )
    bundle = runtime_doctor.export_diagnostic_bundle()
    dumped = json.dumps(bundle)
    assert bundle["bundle_version"] == "1"
    assert bundle["app_name"]
    assert bundle["app_version"]
    assert bundle["python_version"]
    assert bundle["platform"]
    assert bundle["docker"]["status"] == "NOT_AVAILABLE"
    assert all(p["status"] == "DOCKER_UNAVAILABLE" for p in bundle["sandbox_profiles"])
    assert "alice" not in dumped
    assert "docker.sock" not in dumped
    assert "sk-supersecretvalue12345" not in dumped
    assert "hunter2" not in dumped
    assert "sk-packsecret999999" not in dumped
    assert str(tmp_path) not in dumped


async def test_system_health_api_auth_export_and_cache_purge(api_client_and_sessions, monkeypatch):
    client, sessions, cache_root = api_client_and_sessions
    monkeypatch.setattr(
        runtime_doctor,
        "create_docker_client",
        lambda timeout=5: (_ for _ in ()).throw(RuntimeError("daemon offline")),
    )
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)

    # Unauthenticated requests are rejected.
    assert (await client.get("/api/v1/system/runtime-health")).status_code == 401
    assert (await client.get("/api/v1/system/runtime-health/export")).status_code == 401
    assert (await client.delete("/api/v1/system/analysis-cache")).status_code == 401

    # Seed two cache entries for different projects.
    manager = AnalysisCacheManager(cache_root=cache_root)
    manager.store_bytes("joern", "2.0.0", "h1", b"aaa", filename="cpg.bin", project_id="proj-a")
    manager.store_bytes("codeql", "2.19", "h2", b"bbbb", filename="db.tgz", project_id="proj-b")

    # Authenticated non-admin can view & export health, but cannot purge cache (403).
    member_headers = _auth_headers("member-1")
    health_resp = await client.get("/api/v1/system/runtime-health", headers=member_headers)
    assert health_resp.status_code == 200
    body = health_resp.json()
    assert body["overall_status"] == "DEGRADED"
    assert body["analysis_cache"]["total_entries"] == 2
    assert str(cache_root) not in json.dumps(body)

    export_resp = await client.get("/api/v1/system/runtime-health/export", headers=member_headers)
    assert export_resp.status_code == 200
    assert (
        export_resp.headers["content-disposition"]
        == 'attachment; filename="shadowlens-diagnostics.json"'
    )
    assert export_resp.json()["bundle_version"] == "1"

    forbidden_resp = await client.delete("/api/v1/system/analysis-cache", headers=member_headers)
    assert forbidden_resp.status_code == 403

    # Admin can purge a single project and then all entries, emitting cache.purge audit logs.
    admin_headers = _auth_headers("admin-1")
    purge_one = await client.delete(
        "/api/v1/system/analysis-cache?project_id=proj-a", headers=admin_headers
    )
    assert purge_one.status_code == 200
    assert purge_one.json()["deleted_entries"] == 1
    assert purge_one.json()["scope"] == "project:proj-a"
    assert purge_one.json()["freed_bytes"] > 0

    purge_all = await client.delete("/api/v1/system/analysis-cache", headers=admin_headers)
    assert purge_all.status_code == 200
    assert purge_all.json()["deleted_entries"] == 1
    assert purge_all.json()["scope"] == "all"
    assert [p for p in os.listdir(cache_root) if p != ".locks"] == []

    async with sessions() as db:
        logs = (
            await db.scalars(
                select(SecurityAuditLog)
                .where(SecurityAuditLog.action == "cache.purge")
                .order_by(SecurityAuditLog.id.asc())
            )
        ).all()
    assert len(logs) == 2
    assert {log.resource_id for log in logs} == {"proj-a", "all"}
    assert all(log.actor_id == "admin-1" for log in logs)


class _FakeSandbox:
    """In-memory sandbox stub supporting work files and backend CLI commands."""

    def __init__(self, *, codeql_version: str = "2.19.1", joern_version: str = "4.0.0"):
        self.files: dict[str, bytes] = {}
        self.commands: list[list[str]] = []
        self.codeql_version = codeql_version
        self.joern_version = joern_version

    def _make_tar_bytes(self, members: list[str]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for member in members:
                if member in self.files:
                    data = self.files[member]
                    info = tarfile.TarInfo(name=member)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                else:
                    # Directory entry (e.g. .codeql/db_python)
                    prefix = member.rstrip("/") + "/"
                    for path, data in sorted(self.files.items()):
                        if path.startswith(prefix):
                            info = tarfile.TarInfo(name=path)
                            info.size = len(data)
                            tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        self.files[rel_path] = content.encode("utf-8") if isinstance(content, str) else content

    async def read_work_file(self, rel_path: str) -> bytes:
        if rel_path not in self.files:
            raise FileNotFoundError(rel_path)
        return self.files[rel_path]

    async def exec(self, cmd: list[str], workdir: str = "/work", timeout: float = 60.0, **kwargs):
        del workdir, timeout, kwargs
        self.commands.append(list(cmd))
        if cmd[:2] == ["codeql", "--version"]:
            return ExecResult(
                exit_code=0,
                stdout=f"{self.codeql_version}\n",
                stderr="",
                duration_ms=1,
                timed_out=False,
                truncated=False,
            )
        if cmd[:3] == ["codeql", "database", "create"]:
            lang = next(part.split("=", 1)[1] for part in cmd if part.startswith("--language="))
            self.files[f".codeql/db_{lang}/codeql-database.yml"] = (
                b"primaryLanguage: " + lang.encode()
            )
            return ExecResult(
                exit_code=0, stdout="ok", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        if cmd[:2] == ["tar", "-czf"]:
            out_path = cmd[2].removeprefix("/work/")
            members = cmd[5:]
            self.files[out_path] = self._make_tar_bytes(members)
            return ExecResult(
                exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        if cmd[:2] == ["tar", "-xzf"]:
            in_path = cmd[2].removeprefix("/work/")
            with tarfile.open(fileobj=io.BytesIO(self.files[in_path]), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.isfile():
                        extracted = tar.extractfile(member)
                        if extracted is not None:
                            self.files[member.name] = extracted.read()
            return ExecResult(
                exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        if cmd[:2] == ["rm", "-f"]:
            target = cmd[2].removeprefix("/work/")
            self.files.pop(target, None)
            return ExecResult(
                exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        if cmd[:2] == ["joern", "--version"]:
            return ExecResult(
                exit_code=0,
                stdout=f"{self.joern_version}\n",
                stderr="",
                duration_ms=1,
                timed_out=False,
                truncated=False,
            )
        if cmd and cmd[0] == "joern-parse":
            self.files[".joern/cpg.bin"] = b"CPG_BINARY_PAYLOAD"
            return ExecResult(
                exit_code=0, stdout="ok", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        if cmd[:2] == ["test", "-s"]:
            target = cmd[2].removeprefix("/work/")
            present = bool(self.files.get(target))
            return ExecResult(
                exit_code=0 if present else 1,
                stdout="",
                stderr="",
                duration_ms=1,
                timed_out=False,
                truncated=False,
            )
        if cmd and cmd[0] == "rm":
            target = cmd[1].removeprefix("/work/")
            self.files.pop(target, None)
            return ExecResult(
                exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        return ExecResult(
            exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
        )


async def test_orchestrator_require_engine_fails_explicitly_on_degradation(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    degraded_selection = SandboxImageSelection(
        profile=SandboxProfile.BASE,
        fallback_notice="Fallback notice",
        requested_profile=SandboxProfile.DEEP,
        actual_profile=SandboxProfile.BASE,
        degraded=True,
        degraded_reason="deep profile missing locally",
        build_command="bash docker/sandbox/build.sh deep",
    )

    class _FakeRouter:
        def route(self, languages, engine_mode="standard"):
            del languages, engine_mode
            return degraded_selection

    monkeypatch.setattr(orchestrator_mod, "SandboxImageRouter", _FakeRouter)

    cfg = AuditPipelineConfig(
        project_root=repo,
        engine_mode="deep_joern",
        use_sandbox=True,
        require_engine=True,
    )
    result = await orchestrator_mod.AuditOrchestrator(cfg, llm_service=MagicMock()).run()
    assert result.status == "failed"
    assert result.coverage.degraded is True
    assert result.coverage.degraded_reason == "deep profile missing locally"
    assert result.coverage.engine_selection is not None
    assert result.coverage.engine_selection["requested_profile"] == "deep"
    assert result.coverage.engine_selection["actual_profile"] == "base"
    assert result.coverage.engine_selection["build_command"] == "bash docker/sandbox/build.sh deep"
    assert result.error and "deep" in result.error


async def test_codeql_and_joern_cache_miss_stores_and_hit_skips_rebuild(tmp_path):
    manager = AnalysisCacheManager(cache_root=tmp_path / "cache")

    # CodeQL miss -> builds & stores bundle; hit -> restores manifest & skips create.
    codeql = CodeQLBackend(cache_manager=manager, project_id="proj-1", source_tree_hash="tree-c1")
    sb1 = _FakeSandbox()
    res1 = await codeql.build(sb1, ["python"])
    assert res1.built is True
    assert any(cmd[:3] == ["codeql", "database", "create"] for cmd in sb1.commands)

    sb2 = _FakeSandbox()
    res2 = await codeql.build(sb2, ["python"])
    assert res2.built is True
    assert not any(cmd[:3] == ["codeql", "database", "create"] for cmd in sb2.commands)
    assert json.loads(sb2.files[".codeql/databases.json"]) == ["python"]

    # Joern miss -> runs joern-parse & stores CPG; hit -> restores CPG & skips joern-parse.
    joern = JoernBackend(cache_manager=manager, project_id="proj-1", source_tree_hash="tree-j1")
    sb3 = _FakeSandbox()
    jres1 = await joern.build(sb3, ["python"])
    assert jres1.built is True
    assert any(cmd and cmd[0] == "joern-parse" for cmd in sb3.commands)

    sb4 = _FakeSandbox()
    jres2 = await joern.build(sb4, ["python"])
    assert jres2.built is True
    assert not any(cmd and cmd[0] == "joern-parse" for cmd in sb4.commands)
    assert sb4.files[".joern/cpg.bin"] == b"CPG_BINARY_PAYLOAD"


def test_pack_loader_core_version_compatibility_and_no_leaks(tmp_path, monkeypatch):
    pack_dir = tmp_path / "pack"
    (pack_dir / "prompts").mkdir(parents=True)
    (pack_dir / "rules").mkdir(parents=True)
    secret_prompt = "SECRET_PROMPT_BODY_SHOULD_NEVER_APPEAR"
    secret_rule = "id: secret-rule\nmessage: SECRET_RULE_BODY\n"
    (pack_dir / "prompts" / "critic.txt").write_text(secret_prompt, encoding="utf-8")
    (pack_dir / "rules" / "sample.yml").write_text(
        f"rules:\n  - {secret_rule.splitlines()[0]}\n    pattern: eval(...)\n"
        f"    message: SECRET_RULE_BODY\n    languages: [python]\n    severity: WARNING\n",
        encoding="utf-8",
    )

    def write_manifest(core_version: str) -> None:
        (pack_dir / "pack.yaml").write_text(
            "\n".join(
                [
                    "pack_id: acme-pack",
                    'version: "1.2.0"',
                    f'core_version: "{core_version}"',
                    "enabled: true",
                    "prompts:",
                    "  critic:",
                    "    file: prompts/critic.txt",
                    "    mode: append",
                    "rules:",
                    "  semgrep_dirs:",
                    "    - rules",
                ]
            ),
            encoding="utf-8",
        )

    for compatible_constraint in (">=1.0.0", "^1.0", "1.0.*", "==1.0.0"):
        write_manifest(compatible_constraint)
        pack = pack_loader.load_external_pack(
            pack_loader.PackSettings(
                SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=False
            )
        )
        assert pack.loaded is True
        assert pack.compatible is True
        assert pack.core_version == compatible_constraint
        summary = pack.status_summary()
        serialized = json.dumps(summary)
        assert str(pack_dir) not in serialized
        assert secret_prompt not in serialized
        assert "SECRET_RULE_BODY" not in serialized

    # Incompatible constraint warns & returns inert pack when fail-closed is False.
    write_manifest(">=9.0.0")
    incompat = pack_loader.load_external_pack(
        pack_loader.PackSettings(
            SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=False
        )
    )
    assert incompat.loaded is False
    assert incompat.compatible is False
    assert incompat.core_version == ">=9.0.0"
    assert incompat.warnings
    assert str(pack_dir) not in " ".join(incompat.warnings)

    # Incompatible constraint raises ExternalPackError when fail-closed is True.
    with pytest.raises(pack_loader.ExternalPackError):
        pack_loader.load_external_pack(
            pack_loader.PackSettings(
                SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True
            )
        )

    # Verify runtime_doctor surfaces extension_pack safely without leaking paths/prompts/YAML.
    monkeypatch.setattr(pack_loader, "load_external_pack", lambda: incompat)
    monkeypatch.setattr(
        runtime_doctor,
        "create_docker_client",
        lambda timeout=5: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    monkeypatch.setattr(runtime_doctor.shutil, "which", lambda _tool: None)
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "cache"))
    health = runtime_doctor.collect_runtime_health()
    ext = health["extension_pack"]
    assert ext["compatible"] is False
    assert ext["core_version"] == ">=9.0.0"
    assert str(pack_dir) not in json.dumps(ext)
    assert secret_prompt not in json.dumps(ext)
    assert "SECRET_RULE_BODY" not in json.dumps(ext)
