"""Tests for bidirectional git-diff ImpactCone and CycloneDX 1.5 SBOM + VEX."""

from __future__ import annotations

import json
import subprocess
import zipfile
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace

import httpx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import projects as projects_ep
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_engine import workspace_loader as workspace_loader_mod
from app.services.audit_engine.agents import orchestrator as orchestrator_mod
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard
from app.services.audit_engine.call_chain_engine import (
    CallSupergraph,
    SupergraphEdge,
    TracedCallChain,
    _SymbolNode,
)
from app.services.audit_engine.impact_cone import compute_impact_cone
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore
from app.services.audit_engine.workspace_loader import DiffScope
from app.services.sbom_service import generate_cyclonedx_sbom
from app.services.zip_storage import save_project_zip


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@shadowlens.local")
    _git(repo, "config", "user.name", "ShadowLens Test")
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


def _commit_changes(repo: Path, updates: dict[str, str], msg: str = "update") -> str:
    for rel, content in updates.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _add_symbol(
    graph: CallSupergraph,
    sid: str,
    file_path: str,
    name: str,
    line_start: int,
    line_end: int,
    *,
    is_entrypoint: bool = False,
) -> None:
    node = _SymbolNode(
        symbol_id=sid,
        file_path=file_path,
        name=name,
        qualified_name=name,
        kind="function",
        parent_name=None,
        signature=f"def {name}()",
        line_start=line_start,
        line_end=line_end,
        decorators=[],
        language="python",
        family="python",
        is_declaration=False,
        is_entrypoint=is_entrypoint,
    )
    graph.symbols[sid] = node
    graph.by_file[file_path].append(sid)
    graph.by_name[name].append(sid)


def _build_sample_supergraph(root: Path) -> CallSupergraph:
    graph = CallSupergraph(root)
    _add_symbol(graph, "sym:entry", "app/entry.py", "handle", 1, 8, is_entrypoint=True)
    _add_symbol(graph, "sym:mid", "app/mid.py", "dispatch", 1, 8)
    _add_symbol(graph, "sym:untouched", "app/changed.py", "untouched_helper", 1, 4)
    _add_symbol(graph, "sym:changed", "app/changed.py", "process", 10, 20)
    _add_symbol(graph, "sym:callee", "app/callee.py", "format_sql", 1, 10)
    _add_symbol(graph, "sym:sink", "app/sink.py", "exec_query", 1, 6)
    _add_symbol(graph, "sym:other", "app/other.py", "unrelated", 1, 5)

    # entry -> mid -> changed -> callee -> sink, plus cycle callee -> changed.
    graph._add_edge(SupergraphEdge("sym:entry", "sym:mid", "direct", 3))
    graph._add_edge(SupergraphEdge("sym:mid", "sym:changed", "direct", 4))
    graph._add_edge(SupergraphEdge("sym:changed", "sym:callee", "direct", 12))
    graph._add_edge(SupergraphEdge("sym:callee", "sym:sink", "direct", 5))
    graph._add_edge(SupergraphEdge("sym:callee", "sym:changed", "direct", 7))
    return graph


def test_compute_impact_cone_multihop_cycle_safe_and_ratios(tmp_path: Path):
    graph = _build_sample_supergraph(tmp_path)
    relevant_chain = TracedCallChain(
        chain_id="chain-hit",
        entrypoint_id="sym:entry",
        entrypoint_label="GET /items",
        entrypoint_file="app/entry.py",
        sink_id="sym:sink",
        sink_label="exec_query",
        sink_file="app/sink.py",
        sink_line=4,
        hops=[
            {"symbol_id": "sym:entry", "file_path": "app/entry.py"},
            {"symbol_id": "sym:mid", "file_path": "app/mid.py"},
            {"symbol_id": "sym:changed", "file_path": "app/changed.py"},
            {"symbol_id": "sym:callee", "file_path": "app/callee.py"},
            {"symbol_id": "sym:sink", "file_path": "app/sink.py"},
        ],
        files=["app/entry.py", "app/mid.py", "app/changed.py", "app/callee.py", "app/sink.py"],
        edge_kinds=["direct", "direct", "direct", "direct"],
        guards_along_chain=[],
        hop_count=5,
        cwe_id="CWE-89",
    )
    unrelated_chain = TracedCallChain(
        chain_id="chain-miss",
        entrypoint_id="sym:other",
        entrypoint_label="GET /health",
        entrypoint_file="app/other.py",
        sink_id="sym:other",
        sink_label="unrelated",
        sink_file="app/other.py",
        sink_line=2,
        hops=[{"symbol_id": "sym:other", "file_path": "app/other.py"}],
        files=["app/other.py"],
        edge_kinds=[],
        guards_along_chain=[],
        hop_count=1,
    )
    scope = DiffScope(
        diff_base="main",
        commit_sha="a" * 40,
        changed_files=["app/changed.py", "/Users/alice/secret.py", "../escape.py"],
        changed_lines={"app/changed.py": [(12, 15)]},
    )

    cone = compute_impact_cone(scope, graph, chains=[relevant_chain, unrelated_chain])
    data = cone.to_dict()

    assert data["diff_base"] == "main"
    assert data["changed_files"] == ["app/changed.py"]
    assert data["changed_symbols"] == ["sym:changed"]
    assert data["unchanged_callee_symbols"] == ["sym:callee", "sym:sink"]
    assert set(data["impacted_files"]) == {
        "app/changed.py",
        "app/mid.py",
        "app/entry.py",
        "app/callee.py",
        "app/sink.py",
    }
    assert "app/other.py" not in data["impacted_files"]
    assert [c["chain_id"] for c in data["impacted_chains"]] == ["chain-hit"]
    assert data["total_indexed_files"] == 6
    assert data["reduction_ratio"] == round(1.0 - 5 / 6, 4)

    # max_hops=1 and max_files=2 cap the cone cleanly.
    narrow = compute_impact_cone(scope, graph, total_indexed_files=10, max_hops=1, max_files=2)
    assert narrow.impacted_files[0] == "app/changed.py"
    assert len(narrow.impacted_files) == 2
    assert narrow.unchanged_callee_symbols == ["sym:callee"]
    assert narrow.reduction_ratio == 0.8


async def test_orchestrator_wires_impact_cone_without_double_git_diff(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    base_sha = _init_git_repo(
        repo,
        {
            "app/helper.py": "def run_query(user_input):\n    return eval(user_input)\n",
            "app/routes.py": (
                "from app.helper import run_query\n"
                "def handler(user_input):\n"
                "    return run_query(user_input)\n"
            ),
            "app/other.py": "def untouched():\n    return 1\n",
        },
    )
    _commit_changes(
        repo,
        {
            "app/helper.py": "def run_query(user_input):\n    # edited\n    return eval(user_input)\n"
        },
        "edit helper",
    )

    real_resolver = orchestrator_mod.resolve_git_diff_scope
    calls = {"count": 0}

    def counting_resolver(root: Path, diff_base: str):
        calls["count"] += 1
        return real_resolver(root, diff_base)

    monkeypatch.setattr(orchestrator_mod, "resolve_git_diff_scope", counting_resolver)

    cfg = AuditPipelineConfig(
        project_root=repo,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        diff_base=base_sha,
    )
    orch = AuditOrchestrator(cfg, SimpleNamespace(config=SimpleNamespace(model="gpt-4o-mini")))
    orch.task_dir = tmp_path / "task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)

    await orch._apply_diff_scope()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    assert calls["count"] == 1
    cone = orch.repo_stats["impact_cone"]
    assert cone["diff_base"] == base_sha
    assert cone["changed_files"] == ["app/helper.py"]
    assert "app/helper.py" in cone["impacted_files"]
    assert "app/routes.py" in cone["impacted_files"]
    assert "app/other.py" not in cone["impacted_files"]

    # Explicit target_files must not be restricted out when computing impact_cone.
    explicit_cfg = AuditPipelineConfig(
        project_root=repo,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        diff_base=base_sha,
        target_files=["app/helper.py", "app/routes.py"],
    )
    explicit_orch = AuditOrchestrator(
        explicit_cfg, SimpleNamespace(config=SimpleNamespace(model="gpt-4o-mini"))
    )
    explicit_orch.task_dir = tmp_path / "task-explicit"
    explicit_orch.task_dir.mkdir()
    explicit_orch.board = AuditBlackboard(explicit_cfg.task_id, explicit_orch.task_dir)
    await explicit_orch._apply_diff_scope()
    scratch_explicit = tmp_path / "scratch-explicit"
    scratch_explicit.mkdir()
    async with AsyncExitStack() as stack:
        await explicit_orch._baseline(stack, scratch_explicit)
    assert explicit_orch.in_scope_files == {"app/helper.py", "app/routes.py"}
    assert explicit_orch.repo_stats["impact_cone"]["changed_files"] == ["app/helper.py"]


def _write_multi_ecosystem_project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["requests==2.31.0", "Jinja2==3.1.2"]\n',
        encoding="utf-8",
    )
    (root / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo-js",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-js"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/@scope/pkg": {"version": "1.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    (root / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '6.0'\npackages:\n  /axios@1.5.0:\n    dev: false\n",
        encoding="utf-8",
    )
    (root / "yarn.lock").write_text(
        '"express@^4.17.0":\n  version "4.17.1"\n',
        encoding="utf-8",
    )
    (root / "go.mod").write_text(
        "module example.com/demo\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n",
        encoding="utf-8",
    )
    (root / "pom.xml").write_text(
        """<project>
          <dependencies>
            <dependency>
              <groupId>org.apache.logging.log4j</groupId>
              <artifactId>log4j-core</artifactId>
              <version>2.14.1</version>
            </dependency>
          </dependencies>
        </project>""",
        encoding="utf-8",
    )
    (root / "Cargo.lock").write_text(
        '[[package]]\nname = "chrono"\nversion = "0.4.19"\n',
        encoding="utf-8",
    )
    (root / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "symfony/http-kernel", "version": "5.4.0"}]}),
        encoding="utf-8",
    )


def test_generate_cyclonedx_sbom_all_ecosystems_deterministic_and_vex(tmp_path: Path):
    proj = tmp_path / "polyglot"
    _write_multi_ecosystem_project(proj)

    vuln_dir = tmp_path / "vulndb"
    vuln_dir.mkdir()
    advisories = {
        "advisories": [
            {
                "id": "CVE-TEST-PYPI",
                "ecosystem": "PyPI",
                "package": "requests",
                "affected_ranges": [{"introduced": "0", "fixed": "2.32.0"}],
                "fixed_version": "2.32.0",
                "severity": "high",
                "cvss": 7.5,
                "cwe_ids": ["CWE-200"],
                "summary": "Test PyPI advisory",
            },
            {
                "id": "CVE-TEST-NPM",
                "ecosystem": "npm",
                "package": "@scope/pkg",
                "affected_ranges": [{"introduced": "0", "fixed": "1.0.1"}],
                "fixed_version": "1.0.1",
                "severity": "medium",
                "cvss": 5.3,
                "cwe_ids": ["CWE-79"],
                "summary": "Test npm scoped advisory",
            },
            {
                "id": "CVE-TEST-GO",
                "ecosystem": "Go",
                "package": "github.com/gin-gonic/gin",
                "affected_ranges": [{"introduced": "0", "fixed": "1.9.1"}],
                "fixed_version": "1.9.1",
                "severity": "high",
                "cvss": 8.0,
                "cwe_ids": ["CWE-20"],
                "summary": "Test Go advisory",
            },
            {
                "id": "CVE-TEST-CARGO",
                "ecosystem": "crates.io",
                "package": "chrono",
                "affected_ranges": [{"introduced": "0", "fixed": "0.4.20"}],
                "fixed_version": "0.4.20",
                "severity": "medium",
                "cwe_ids": ["CWE-400"],
                "summary": "Test Cargo advisory",
            },
            {
                "id": "CVE-TEST-COMPOSER",
                "ecosystem": "Packagist",
                "package": "symfony/http-kernel",
                "affected_ranges": [{"introduced": "0", "fixed": "5.4.1"}],
                "fixed_version": "5.4.1",
                "severity": "high",
                "cvss": 7.2,
                "cwe_ids": ["CWE-287"],
                "summary": "Test Composer advisory",
            },
        ]
    }
    (vuln_dir / "cve_seed.json").write_text(json.dumps(advisories), encoding="utf-8")
    custom_store = OfflineVulnDbStore(builtin_dir=vuln_dir, data_dir=tmp_path / "empty-user")

    bom1 = generate_cyclonedx_sbom(proj, "Polyglot Demo", store=custom_store)
    bom2 = generate_cyclonedx_sbom(proj, "Polyglot Demo", store=custom_store)
    assert bom1 == bom2
    assert bom1["bomFormat"] == "CycloneDX"
    assert bom1["specVersion"] == "1.5"
    assert bom1["serialNumber"].startswith("urn:uuid:")
    assert bom1["metadata"]["component"]["name"] == "Polyglot Demo"

    purls = {c["purl"]: c for c in bom1["components"]}
    assert "pkg:pypi/requests@2.31.0" in purls
    assert "pkg:pypi/jinja2@3.1.2" in purls
    assert "pkg:npm/lodash@4.17.20" in purls
    assert "pkg:npm/%40scope/pkg@1.0.0" in purls
    assert "pkg:npm/axios@1.5.0" in purls
    assert "pkg:npm/express@4.17.1" in purls
    assert "pkg:golang/github.com/gin-gonic/gin@v1.9.0" in purls
    assert "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" in purls
    assert "pkg:cargo/chrono@0.4.19" in purls
    assert "pkg:composer/symfony/http-kernel@5.4.0" in purls

    # requests==2.31.0 appeared in both requirements.txt and pyproject.toml -> deduped.
    req_props = {p["name"]: p["value"] for p in purls["pkg:pypi/requests@2.31.0"]["properties"]}
    assert req_props["shadowlens:manifest_paths"] == "pyproject.toml,requirements.txt"

    vulns = {v["id"]: v for v in bom1["vulnerabilities"]}
    assert set(vulns) == {
        "CVE-TEST-PYPI",
        "CVE-TEST-NPM",
        "CVE-TEST-GO",
        "CVE-TEST-CARGO",
        "CVE-TEST-COMPOSER",
    }
    pypi_vuln = vulns["CVE-TEST-PYPI"]
    assert pypi_vuln["ratings"] == [{"severity": "high", "score": 7.5}]
    assert pypi_vuln["cwes"] == [200]
    assert pypi_vuln["affects"] == [
        {
            "ref": "pkg:pypi/requests@2.31.0",
            "versions": [{"version": "2.31.0", "status": "affected"}],
        }
    ]
    assert pypi_vuln["analysis"]["state"] == "in_triage"

    # Also verify built-in OfflineVulnDbStore matches real Log4Shell CVE on pom.xml.
    builtin_bom = generate_cyclonedx_sbom(proj, "Polyglot Demo")
    builtin_ids = {v["id"] for v in builtin_bom["vulnerabilities"]}
    assert "CVE-2021-44228" in builtin_ids


async def test_get_project_sbom_auth_rbac_headers_and_missing_zip(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    monkeypatch.setattr(workspace_loader_mod, "_WORKSPACE_ROOT", tmp_path / "workspaces")

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    app = FastAPI()
    app.include_router(projects_ep.router, prefix="/api/v1/projects")

    async def override_get_db():
        async with factory() as session:
            yield session

    owner = User(id="u-owner", email="owner@test.local", hashed_password="x", role="user")
    viewer = User(id="u-viewer", email="viewer@test.local", hashed_password="x", role="user")
    stranger = User(id="u-stranger", email="stranger@test.local", hashed_password="x", role="user")

    async with factory() as db:
        db.add_all([owner, viewer, stranger])
        db.add(Project(id="p-zip", name="Demo App!", source_type="zip", owner_id="u-owner"))
        db.add(Project(id="p-empty", name="Empty Zip", source_type="zip", owner_id="u-owner"))
        db.add(ProjectMember(project_id="p-zip", user_id="u-viewer", role="viewer"))
        await db.commit()

    # Build a real ZIP archive containing a vulnerable pom.xml and requirements.txt.
    zip_src = tmp_path / "upload.zip"
    with zipfile.ZipFile(zip_src, "w") as zf:
        zf.writestr(
            "pom.xml",
            "<project><dependencies><dependency>"
            "<groupId>org.apache.logging.log4j</groupId>"
            "<artifactId>log4j-core</artifactId>"
            "<version>2.14.1</version>"
            "</dependency></dependencies></project>",
        )
        zf.writestr("requirements.txt", "requests==2.31.0\n")
    await save_project_zip("p-zip", str(zip_src), "upload.zip", owner_id="u-owner")

    app.dependency_overrides[get_db] = override_get_db

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Unauthenticated -> 401.
            resp_unauth = await client.get("/api/v1/projects/p-zip/sbom")
            assert resp_unauth.status_code == 401

            # 2. Stranger -> 403.
            app.dependency_overrides[deps.get_current_user] = lambda: stranger
            resp_forbidden = await client.get("/api/v1/projects/p-zip/sbom")
            assert resp_forbidden.status_code == 403

            # 3. Viewer -> 200 with CycloneDX 1.5 JSON & headers.
            app.dependency_overrides[deps.get_current_user] = lambda: viewer
            resp_ok = await client.get("/api/v1/projects/p-zip/sbom")
            assert resp_ok.status_code == 200
            assert resp_ok.headers["content-type"].startswith("application/vnd.cyclonedx+json")
            assert (
                resp_ok.headers["content-disposition"]
                == 'attachment; filename="shadowlens-demo-app-sbom.cdx.json"'
            )
            assert resp_ok.headers["x-sbom-components"] == "2"
            assert int(resp_ok.headers["x-sbom-vulnerabilities"]) >= 1
            body = resp_ok.json()
            assert body["bomFormat"] == "CycloneDX"
            assert body["specVersion"] == "1.5"
            assert any(v["id"] == "CVE-2021-44228" for v in body["vulnerabilities"])

            # 4. Owner on ZIP project with no uploaded archive -> empty CycloneDX 1.5 SBOM.
            app.dependency_overrides[deps.get_current_user] = lambda: owner
            resp_empty = await client.get("/api/v1/projects/p-empty/sbom")
            assert resp_empty.status_code == 200
            assert resp_empty.headers["x-sbom-components"] == "0"
            assert resp_empty.headers["x-sbom-vulnerabilities"] == "0"
            empty_body = resp_empty.json()
            assert empty_body["bomFormat"] == "CycloneDX"
            assert empty_body["specVersion"] == "1.5"
            assert empty_body["components"] == []
            assert empty_body["vulnerabilities"] == []
    finally:
        await engine.dispose()
