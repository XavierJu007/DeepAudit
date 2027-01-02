"""Wave 20a Shard 5 adversarial fuzz tests for API endpoints, memory, SCA, and slicer."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import random
import socket
import sqlite3
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models import AgentTask, Project, ProjectMember, User
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import AuditSlice
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.project_memory_pkg import common as pm_common
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.reachable_sca_service_pkg import analyzer as rss_analyzer
from app.services.reachable_sca_service_pkg import constants_and_models as rss_cm
from app.services.reachable_sca_service_pkg import source_scanner as rss_scanner

SEED = 20270120
_MAX_SQLITE_INT = (1 << 63) - 1

SSRF_WEBHOOK_URLS = (
    "http://127.0.0.1:8080/hook",
    "https://127.0.0.1/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://[::1]/hook",
    "https://[::ffff:127.0.0.1]/hook",
    "https://[::ffff:169.254.169.254]/hook",
    "https://10.0.0.1/hook",
    "https://172.16.0.1/hook",
    "https://192.168.1.1/hook",
    "https://100.64.0.1/hook",
    "https://2130706433/hook",
    "https://0x7f000001/hook",
    "https://127.1/hook",
    "https://0177.0.0.1/hook",
    "https://metadata.google.internal/hook",
    "https://foo.local/hook",
    "https://foo.localhost/hook",
    "https://foo.internal/hook",
    "https://user:pass@hooks.slack.com/services/T1/B1/S1",
    r"https://hooks.slack.com\@evil.com/hook",
    "https://hooks.slack.com\r\n/hook",
    "javascript:alert(1)",
    "file:///etc/passwd",
)


def _auth_headers(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user_id)}"}


def _gh_sig(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _upload_json(raw: Any) -> dict[str, tuple[str, bytes, str]]:
    data = raw if isinstance(raw, bytes) else json.dumps(raw).encode("utf-8")
    return {"file": ("backup.json", data, "application/json")}


def _backup(user_id: str, **sections: Any) -> dict[str, Any]:
    return {"data": {"version": "2.0", "user": {"id": user_id}, **sections}}


async def _make_api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mock_settings: Any) -> Any:
    monkeypatch.setattr("app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zip"))
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "memory"))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_DIR", str(tmp_path / "automation"))
    monkeypatch.setenv("SHADOWLENS_NOTIFY_DIR", str(tmp_path / "notify"))

    def _public_dns(host: str, port: int, **_: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _public_dns)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection: Any, _: Any) -> None:
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def test_db() -> Any:
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db
    return engine, sessions, app


# ---------------------------------------------------------------------------
# 1. project_memory_pkg fuzzing & concurrent WAL read/write
# ---------------------------------------------------------------------------


def test_project_memory_entry_id_limits_surrogates_and_nan(tmp_path: Path) -> None:
    db_path = tmp_path / "mem #1 %20?.sqlite"
    store = ProjectSecurityMemory(db_path)

    for bad_id in (0, -1, True, "0", "-5", "1_0", "١٢", " 1 ", str(_MAX_SQLITE_INT + 1), "9" * 40):
        with pytest.raises(ValueError):
            pm_common._validate_safe_entry_id(bad_id)

    assert pm_common._validate_safe_entry_id(_MAX_SQLITE_INT) == _MAX_SQLITE_INT
    assert pm_common._validate_safe_entry_id(str(_MAX_SQLITE_INT)) == _MAX_SQLITE_INT

    t0 = time.perf_counter()
    cleaned = pm_common._clean_triage_text(
        'api_token="' + "s" * 65536 + '" \ud800\x00',
        max_len=1000,
    )
    assert (time.perf_counter() - t0) * 1000 < 200.0
    assert "\x00" not in cleaned
    assert len(cleaned) <= 1000
    cleaned.encode("utf-8")

    saved = store.record_triage_feedback(
        "proj-1",
        {
            "fingerprint": "fp-\ud800-1",
            "cwe_id": "CWE-89",
            "file_path": "app/\ud800.py",
            "symbol_name": "fn_\ud800",
            "code_snippet": "token='secret_\ud800_val'",
        },
        "false_positive",
        triage_reason="note \ud800",
        note="body \ud800",
    )
    assert saved["id"] >= 1
    assert store.delete_triage_memory_entry("proj-1", str(_MAX_SQLITE_INT)) is False
    with pytest.raises(ValueError):
        store.delete_triage_memory_entry("proj-1", "9" * 40)

    assert len(store.list_triage_memory("proj-1", limit=10**30)) == 1
    assert store.count_triage_memory("proj-1") == 1

    for bad_ts in (float("nan"), float("inf"), float("-inf"), "bad-ts"):
        written = store.record_verified_summaries(
            "proj-1",
            [
                {
                    "file_sha256": f"sha-{bad_ts}",
                    "symbol_key": f"sym-{bad_ts}",
                    "file_path": "app.py",
                    "verified_at": bad_ts,
                    "function_summary": {"ok": True},
                }
            ],
        )
        assert written == 1
    stats = store.get_stats("proj-1")
    assert stats["entries"] == 4
    assert isinstance(stats["latest_verified_at"], float)

    store.record_verified_slice(
        "proj-1",
        "slice-1",
        "fp-slice-1",
        target_files=["src/中文 [a].py", "a\x00b.py"],
        findings=[{"title": "x"}],
        summary="ok",
    )
    recalled = store.lookup_reusable_slice("proj-1", "slice-1", "fp-slice-1")
    assert recalled is not None and len(recalled["findings"]) == 1


def test_project_memory_concurrent_wal_read_write_and_purge(tmp_path: Path) -> None:
    db_path = tmp_path / "wal_fuzz.sqlite"
    errors: list[tuple[int, str, str]] = []

    def worker(worker_id: int) -> None:
        try:
            store = ProjectSecurityMemory(db_path)
            pid = f"proj-{worker_id % 3}"
            for idx in range(12):
                store.record_triage_feedback(
                    pid,
                    {
                        "fingerprint": f"fp-{worker_id}-{idx}",
                        "cwe_id": "CWE-79",
                        "file_path": "a.py",
                    },
                    "confirmed" if idx % 2 == 0 else "false_positive",
                    triage_reason=f"reason-{idx}",
                )
                store.record_verified_summaries(
                    pid,
                    [
                        {
                            "file_sha256": f"sha-{worker_id}-{idx}",
                            "symbol_key": f"k-{worker_id}-{idx}",
                            "file_path": f"f{idx}.py",
                            "function_summary": {"worker": worker_id, "idx": idx},
                        }
                    ],
                )
                store.record_verified_slice(
                    pid,
                    f"sk-{worker_id}",
                    f"sf-{idx}",
                    target_files=[f"f{idx}.py"],
                    findings=[{"id": idx}],
                )
                store.list_triage_memory(pid, limit=10)
                store.lookup_reusable_summaries(pid, {f"f{idx}.py": f"sha-{worker_id}-{idx}"})
                store.lookup_reusable_slice(pid, f"sk-{worker_id}", f"sf-{idx}")
                store.get_stats(pid)
                if idx == 8 and worker_id % 4 == 0:
                    store.purge_project_memory(pid)
        except Exception as exc:
            errors.append((worker_id, type(exc).__name__, str(exc)))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(8)))

    assert not errors, errors
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. reachable_sca_service_pkg ReDoS, malformed inputs & huge lockfiles
# ---------------------------------------------------------------------------


def test_reachable_sca_redos_parity_and_malformed_sources(tmp_path: Path) -> None:
    # Functional parity of hardened JS import/require regexes.
    rec_js = rss_scanner._extract_js_facts(
        "app.js",
        "\n".join(
            [
                "import yaml from 'js-yaml'",
                'import { template as tpl } from "lodash"',
                "export * as ns from 'pkg'",
                "const { parse } = require('qs')",
                "const app = require('express')()",
            ]
        ),
    )
    assert rec_js is not None
    imported_mods = {mod for mod, _, _ in rec_js.imports}
    assert imported_mods == {"js-yaml", "lodash", "pkg", "qs", "express"}
    assert "express" in rec_js.invoked_symbols

    # 64KB adversarial ReDoS checks (< 50ms each).
    adversarial_cases = (
        ("import_spaces", rss_cm._JS_IMPORT_FROM_RE, "import " + " " * 65536 + "x"),
        ("import_a_spaces_x", rss_cm._JS_IMPORT_FROM_RE, "import a" + " " * 65536 + "x"),
        ("import_a_spaces_from", rss_cm._JS_IMPORT_FROM_RE, "import a " + " " * 65536 + "from 'x'"),
        ("import_rep_tokens", rss_cm._JS_IMPORT_FROM_RE, "import " + "a " * 20000 + "x"),
        ("req_const_brace", rss_cm._JS_REQUIRE_ASSIGN_RE, "const {" * 8000 + "require('x')"),
        ("req_const_eq", rss_cm._JS_REQUIRE_ASSIGN_RE, "const a = require(" * 3500),
    )
    for name, regex, payload in adversarial_cases:
        t0 = time.perf_counter()
        list(regex.finditer(payload))
        dt_ms = (time.perf_counter() - t0) * 1000
        assert dt_ms < 50.0, f"{name} took {dt_ms:.1f}ms"

    t0 = time.perf_counter()
    rss_scanner._extract_js_facts("evil.js", "import x from 'y'\n" + "require(" * 5000)
    assert (time.perf_counter() - t0) * 1000 < 50.0

    # Malformed Python/Java/Go inputs never crash.
    for text in (
        "import os\n\x00os.system('x')",
        "import os\nx = " + "(" * 2000 + "1" + ")" * 2000,
        "import os\nx = '\ud800'",
    ):
        assert rss_scanner._extract_python_facts("bad.py", text) is None
    assert rss_scanner._extract_java_facts("Bad.java", "import a.b;\n\ud800 foo();") is not None
    assert rss_scanner._extract_go_facts("bad.go", 'import (\n\t"x/y"\n\ud800') is not None
    assert isinstance(rss_cm.parse_affected_spec("||>=||<=||<||" * 500), list)

    # Malformed OSV JSON responses handled cleanly.
    for body in (
        {"results": [{"vulns": 123}]},
        {"results": [{"vulns": {"id": "not-a-list"}}]},
        {"results": [{"vulns": [{"id": "OSV-1", "summary": None, "severity": ["high"]}]}]},
        {"results": "not-a-list"},
    ):
        transport = httpx.MockTransport(lambda _req, b=body: httpx.Response(200, json=b))
        hits = rss_analyzer._query_online_osv(
            [("PyPI", "pyyaml", "5.3", "requirements.txt")], transport=transport
        )
        assert isinstance(hits, list)

    # Huge lockfile + binary/non-UTF8/symlink/broken-symlink layout.
    (tmp_path / "requirements.txt").write_text(
        "\n".join(f"pkg-{i}==1.0.0" for i in range(5000)) + "\npyyaml==5.3\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("import yaml\nyaml.load('a: 1')\n", encoding="utf-8")
    (tmp_path / "raw.js").write_bytes(b"\xff\xfeimport x from 'y'\n")
    (tmp_path / "bin.py").write_bytes(b"\x00\x01\x02")
    (tmp_path / "broken.py").symlink_to(tmp_path / "missing.py")
    t0 = time.perf_counter()
    report = rss_analyzer.analyze_reachable_sca(tmp_path)
    assert (time.perf_counter() - t0) < 5.0
    assert report["summary"]["total_dependencies"] == 5001
    assert report["summary"]["reachable_confirmed"] == 1


# ---------------------------------------------------------------------------
# 3. slicer_pkg degenerate layouts & malformed recon/chain/snapshot fuzzing
# ---------------------------------------------------------------------------


def test_slicer_degenerate_layouts_and_malformed_inputs(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with CodeIndex(empty) as idx_empty:
        idx_empty.build()
        for profile in ("quick", "standard", "deep", "ensemble"):
            assert RiskWeightedSlicer(profile).plan(idx_empty, [], recon_model={}) == []

    degen = tmp_path / "degen"
    degen.mkdir()
    (degen / "root.py").write_text("x = 1\n", encoding="utf-8")
    (degen / "中文 [spaces] (1).py").write_text("def handle():\n    return 1\n", encoding="utf-8")
    deep = degen / "/".join(f"d{i}" for i in range(25))
    deep.mkdir(parents=True)
    (deep / "leaf.py").write_text("def leaf():\n    return 2\n", encoding="utf-8")
    (degen / "broken.py").symlink_to(degen / "missing.py")
    (degen / "loop").symlink_to(degen)

    with CodeIndex(degen) as idx_degen:
        idx_degen.build()
        for profile in ("quick", "standard", "deep", "ensemble"):
            slices = RiskWeightedSlicer(profile).plan(idx_degen, [], recon_model={})
            assert isinstance(slices, list)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("def handle_a():\n    return 1\n", encoding="utf-8")
    (repo / "b.py").write_text("def handle_b():\n    return 2\n", encoding="utf-8")
    with CodeIndex(repo) as idx:
        idx.build()
        # Non-finite hotspots must not promote into P1 in quality/performance domains.
        quality_slices = RiskWeightedSlicer("deep", audit_domain="quality").plan(
            idx,
            [],
            recon_model={
                "quality_hotspots": {"hotspots": {"a.py": float("nan"), "b.py": float("inf")}}
            },
        )
        assert all(s.priority == "P2" for s in quality_slices)

        # Malformed recon_model, call_chains, and seeds never crash.
        slicer = RiskWeightedSlicer("deep")
        slices = slicer.plan(
            idx,
            [],
            recon_model={
                "route_anomalies": ["not-a-dict", None, {"file_path": "../../etc/passwd"}],
                "candidate_paths": [123, {"file_path": "a.py\x00.py"}],
                "offline_hits": [None, "bad"],
                "entrypoints": ["bad", {"file_path": "a.py", "line": "abc", "symbol": "handle_a"}],
            },
            call_chains=[
                None,
                {"hop_count": "abc", "files": ["a.py", "b.py"]},
                {"hop_count": float("nan"), "files": ["a.py", "b.py"]},
                {"hop_count": 4, "files": "a.py"},
            ],
            second_order_seeds=[{"target_files": "a.py", "slice_id": 123, "title": None}],
        )
        assert any("a.py" in s.target_files for s in slices)

        # Missing signal IDs in variants() snapshot are skipped gracefully.
        assert (
            slicer.variants(
                {
                    "custom_rules": [
                        {
                            "author_agent_id": "h1",
                            "payload": {"rule_name": "r1", "signal_ids": ["missing"]},
                        }
                    ],
                    "signals": {},
                },
                [],
            )
            == []
        )

    # Symlinked repo_root still accepts real proposal files inside the repo.
    link = tmp_path / "repo_link"
    link.symlink_to(repo)
    with CodeIndex(link) as idx_link:
        idx_link.build()
        res_link = RiskWeightedSlicer("deep").plan(
            idx_link,
            [],
            proposed=[
                AuditSlice(
                    slice_id="prop-1",
                    slice_type="entrypoint_module",
                    title="P",
                    priority="P0",
                    target_files=["a.py"],
                )
            ],
        )
        assert any(s.slice_id == "prop-1" for s in res_link)


# ---------------------------------------------------------------------------
# 4. projects_pkg, automation_pkg, database_pkg HTTP fuzzing & RBAC/SSRF
# ---------------------------------------------------------------------------


async def test_projects_automation_database_endpoints_fuzz_and_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mock_settings: Any
) -> None:
    rng = random.Random(SEED)
    engine, sessions, app = await _make_api_env(tmp_path, monkeypatch, mock_settings)
    try:
        async with sessions() as db:
            for uid, role in (
                ("owner", "member"),
                ("viewer", "member"),
                ("outsider", "member"),
                ("other", "member"),
            ):
                db.add(
                    User(
                        id=uid,
                        email=f"{uid}@example.org",
                        full_name=uid,
                        hashed_password="x",
                        role=role,
                        is_superuser=False,
                        is_active=True,
                    )
                )
            await db.flush()
            db.add(
                Project(
                    id="p-zip",
                    owner_id="owner",
                    name='bad\r\n"proj"',
                    source_type="zip",
                    is_active=True,
                )
            )
            db.add(
                Project(
                    id="p-repo",
                    owner_id="owner",
                    name="Repo",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/org/repo",
                    is_active=True,
                )
            )
            db.add(
                Project(
                    id="p-other",
                    owner_id="other",
                    name="Other",
                    source_type="zip",
                    is_active=True,
                )
            )
            await db.flush()
            db.add(ProjectMember(project_id="p-zip", user_id="viewer", role="viewer"))
            db.add(ProjectMember(project_id="p-repo", user_id="viewer", role="viewer"))
            db.add(
                AgentTask(
                    id="t-1",
                    project_id="p-repo",
                    created_by="owner",
                    status="completed",
                    engine_version="v2",
                )
            )
            db.add(
                AgentTask(
                    id="t-other",
                    project_id="p-other",
                    created_by="other",
                    status="completed",
                    engine_version="v2",
                )
            )
            await db.commit()

        # Seed a real triage memory entry so DELETE overflow hits SQLite path directly.
        ProjectSecurityMemory().record_triage_feedback(
            "p-zip",
            {"fingerprint": "fp-live", "cwe_id": "CWE-89", "file_path": "a.py"},
            "confirmed",
        )

        owner_h = _auth_headers("owner")
        viewer_h = _auth_headers("viewer")
        outsider_h = _auth_headers("outsider")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://test",
        ) as client:
            # --- projects_pkg ---
            assert (
                await client.put("/api/v1/projects/p-zip", json={"name": None}, headers=owner_h)
            ).status_code == 400
            assert (
                await client.put("/api/v1/projects/p-zip", json={"name": "   "}, headers=owner_h)
            ).status_code == 400
            assert (
                await client.post(
                    "/api/v1/projects/",
                    json={
                        "name": "bad-url",
                        "source_type": "repository",
                        "repository_url": "file:///etc/passwd",
                    },
                    headers=owner_h,
                )
            ).status_code == 400

            for term in ("a\x00b", "%_\\", "a" * 4000):
                r_search = await client.get(
                    "/api/v1/projects/", params={"search": term}, headers=owner_h
                )
                assert r_search.status_code == 200

            # Upload corrupt zip -> files/route-matrix/code-stats return 400 (never 500).
            r_bad_zip = await client.post(
                "/api/v1/projects/p-zip/zip",
                files={"file": ("bad.zip", b"not-a-zip", "application/zip")},
                headers=owner_h,
            )
            assert r_bad_zip.status_code == 200
            for suffix in ("files", "route-matrix", "code-stats"):
                assert (
                    await client.get(f"/api/v1/projects/p-zip/{suffix}", headers=owner_h)
                ).status_code == 400

            # Traversal filename stays strictly inside ZIP_STORAGE_PATH.
            good_zip = _make_zip_bytes({"app.py": "def f(): return 1\n"})
            r_trav = await client.post(
                "/api/v1/projects/p-zip/zip",
                files={"file": ("../../evil.zip", good_zip, "application/zip")},
                headers=owner_h,
            )
            assert r_trav.status_code == 200
            assert (
                await client.post(
                    "/api/v1/projects/..%2Fevil/zip",
                    files={"file": ("ok.zip", good_zip, "application/zip")},
                    headers=owner_h,
                )
            ).status_code in (400, 404)
            zip_root = (tmp_path / "zip").resolve()
            for stored in zip_root.rglob("*"):
                assert stored.resolve().is_relative_to(zip_root)

            # Malformed exclude_patterns -> 400 (never 500).
            for bad_pat in ('{"a":1}', "123", "[123]", "null"):
                assert (
                    await client.get(
                        "/api/v1/projects/p-zip/files",
                        params={"exclude_patterns": bad_pat},
                        headers=owner_h,
                    )
                ).status_code == 400

            # Triage memory overflow & RBAC checks.
            for bad_eid in ("9" * 40, "0", "-1", "١٢", "1_0"):
                assert (
                    await client.delete(
                        f"/api/v1/projects/p-zip/triage-memory/{bad_eid}", headers=owner_h
                    )
                ).status_code == 400
            assert (
                await client.delete("/api/v1/projects/p-zip/triage-memory/1", headers=viewer_h)
            ).status_code == 403
            assert (
                await client.delete("/api/v1/projects/p-zip/triage-memory/1", headers=outsider_h)
            ).status_code == 403

            # SBOM Content-Disposition strips CRLF and quotes from project name.
            r_sbom = await client.get("/api/v1/projects/p-zip/sbom", headers=owner_h)
            assert r_sbom.status_code == 200
            cd = r_sbom.headers.get("content-disposition", "")
            assert "\r" not in cd and "\n" not in cd

            # --- automation_pkg ---
            for url in SSRF_WEBHOOK_URLS:
                r_ssrf = await client.post(
                    "/api/v1/projects/p-repo/alert-channels",
                    json={"name": "ch", "provider": "webhook", "url": url},
                    headers=owner_h,
                )
                assert r_ssrf.status_code in (400, 422), (url, r_ssrf.status_code)

            r_ch = await client.post(
                "/api/v1/projects/p-repo/alert-channels",
                json={
                    "name": "ok",
                    "provider": "slack",
                    "url": "https://hooks.slack.com/services/T1/B1/S1",
                },
                headers=owner_h,
            )
            assert r_ch.status_code == 201
            cid = r_ch.json()["id"]
            assert (
                await client.patch(
                    f"/api/v1/projects/p-repo/alert-channels/{cid}",
                    json={"url": "http://127.0.0.1/hook"},
                    headers=owner_h,
                )
            ).status_code == 400
            for patch_body in ({"name": None}, {"url": None}, {"events": None}):
                assert (
                    await client.patch(
                        f"/api/v1/projects/p-repo/alert-channels/{cid}",
                        json=patch_body,
                        headers=owner_h,
                    )
                ).status_code < 500

            secret = "supersecret1234"
            assert (
                await client.post(
                    "/api/v1/projects/p-repo/webhooks",
                    json={"provider": "github", "name": "wh", "secret": secret},
                    headers=owner_h,
                )
            ).status_code == 201
            assert (
                await client.post("/api/v1/webhooks/unknown/p-repo", content=b"{}")
            ).status_code == 400
            assert (
                await client.post("/api/v1/webhooks/github/p-repo", content=b"{}")
            ).status_code == 401
            for body, expected in (
                (b"[" * 20000 + b"]" * 20000, 400),
                (b"\xff\xfe", 400),
                (b"[1,2,3]", 400),
                (
                    json.dumps(
                        {
                            "action": "opened",
                            "pull_request": {
                                "number": 1,
                                "base": {"ref": "main"},
                                "head": {"ref": "-upload-pack=id", "sha": "a" * 40},
                            },
                        }
                    ).encode("utf-8"),
                    400,
                ),
                (
                    json.dumps(
                        {
                            "action": "opened",
                            "pull_request": {"number": "abc", "base": None, "head": None},
                        }
                    ).encode("utf-8"),
                    202,
                ),
            ):
                rw = await client.post(
                    "/api/v1/webhooks/github/p-repo",
                    content=body,
                    headers={
                        "X-Hub-Signature-256": _gh_sig(secret, body),
                        "X-GitHub-Event": "pull_request",
                    },
                )
                assert rw.status_code == expected, (expected, rw.status_code, rw.text)

            for bad_sched in (
                {"name": "bad\nname", "cron_expr": "0 * * * *"},
                {"name": "bad-cron", "cron_expr": "not a cron"},
                {"name": "bad-branch", "cron_expr": "0 * * * *", "branch": "-upload-pack=id"},
            ):
                assert (
                    await client.post(
                        "/api/v1/projects/p-repo/schedules", json=bad_sched, headers=owner_h
                    )
                ).status_code == 400

            for dry in (True, False):
                assert (
                    await client.post(
                        "/api/v1/agent-tasks/t-1/pr-review",
                        json={
                            "provider": "github",
                            "repo": "org/repo",
                            "pr_number": 1,
                            "api_base": "http://169.254.169.254/api",
                            "dry_run": dry,
                        },
                        headers=owner_h,
                    )
                ).status_code == 400
            assert (
                await client.post(
                    "/api/v1/agent-tasks/t-1/pr-review",
                    json={
                        "provider": "github",
                        "repo": "org/repo",
                        "pr_number": 1,
                        "dry_run": False,
                    },
                    headers=viewer_h,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/agent-tasks/t-1/pr-review",
                    json={
                        "provider": "github",
                        "repo": "org/repo",
                        "pr_number": 1,
                        "baseline_task_id": "t-other",
                        "dry_run": True,
                    },
                    headers=owner_h,
                )
            ).status_code == 404

            # --- database_pkg ---
            bad_db_payloads: list[Any] = [
                b"[" * 20000 + b"]" * 20000,
                b'{"data":{"version":"2.0","user":{"id":"owner"},"instant_analyses":[{"id":"a1","language":"py","analysis_result":{"x":NaN}}]}}',
                b'{"data":{"version":"2.0","user":{"id":"owner"},"instant_analyses":[{"id":"a2","language":"py","analysis_result":{"x":Infinity}}]}}',
                _backup("owner", projects=[{"id": "np-1", "source_type": "zip"}]),
                _backup("owner", projects=[{"id": "np-2", "name": "x", "is_active": "false"}]),
                _backup(
                    "owner",
                    projects=[{"id": "tp-1", "name": "a"}],
                    tasks=[{"id": "tk-1", "project_id": "tp-1"}],
                ),
                _backup(
                    "owner",
                    projects=[{"id": "ip-1", "name": "a"}],
                    tasks=[{"id": "it-1", "project_id": "ip-1", "task_type": "zip"}],
                    issues=[{"id": "is-1", "task_id": "it-1", "line_number": "abc"}],
                ),
            ]
            # Deterministic randomized corrupt JSON slices.
            valid_json = json.dumps(_backup("owner", projects=[{"id": "rand-p", "name": "ok"}]))
            for _ in range(6):
                cut = rng.randint(1, len(valid_json) - 1)
                bad_db_payloads.append(valid_json[:cut].encode("utf-8"))

            for payload in bad_db_payloads:
                ri = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=owner_h
                )
                assert ri.status_code == 400, (ri.status_code, ri.text)

            # Confirm failed imports rolled back atomically.
            async with sessions() as db:
                for pid in ("np-1", "np-2", "tp-1", "ip-1", "rand-p"):
                    assert await db.get(Project, pid) is None
    finally:
        await engine.dispose()
