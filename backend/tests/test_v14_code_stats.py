"""Tests for v14.1 deterministic code volume (LOC) analyzer and project endpoints."""

from __future__ import annotations

import io
import os
import stat
import time
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

# isort: split
from app.api import deps
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services import code_stats, zip_storage
from app.services.code_stats import (
    compute_code_stats,
    compute_code_stats_from_zip,
    get_cached_project_code_stats,
)


def _assert_invariants(stats: dict) -> None:
    assert stats["available"] is True
    assert (
        stats["frontend_lines"] + stats["backend_lines"] + stats["other_lines"]
        == (stats["total_lines"])
    )
    assert (
        stats["frontend_files"] + stats["backend_files"] + stats["other_files"]
        == (stats["total_files"])
    )
    by_lang = stats["by_language"]
    assert sum(item["lines"] for item in by_lang) == stats["total_lines"]
    assert sum(item["files"] for item in by_lang) == stats["total_files"]
    assert sum(item["non_empty_lines"] for item in by_lang) == stats["non_empty_lines"]
    assert sum(item["frontend_lines"] for item in by_lang) == stats["frontend_lines"]
    assert sum(item["backend_lines"] for item in by_lang) == stats["backend_lines"]
    assert sum(item["other_lines"] for item in by_lang) == stats["other_lines"]
    line_counts = [item["lines"] for item in by_lang]
    assert line_counts == sorted(line_counts, reverse=True)


def _write_files(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


def _build_zip_bytes(files: dict[str, str | bytes], *, wrapper: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            name = f"{wrapper}{rel}"
            zf.writestr(name, content)
    return buf.getvalue()


def _sample_fullstack_files() -> dict[str, str | bytes]:
    return {
        "manage.py": "import os\n\nprint('ok')\n",
        "backend/app.py": "def run():\r\n    return 1\r\n",
        "backend/queries.sql": "SELECT 1;\n",
        "backend/empty.py": "",
        "templates/index.html": "<html>\n  <body>Hi</body>\n</html>\n",
        "frontend/index.html": "<div>\n  app\n</div>\n",
        "frontend/src/App.vue": "<template>\n  <div />\n</template>\n",
        "frontend/src/styles.css": "body {\n  color: red;\n}\n",
        "frontend/src/services/client.ts": "export const api = () => 1;\nexport const x = 2;\n",
        "src/components/Button.js": "export function Button() {}\n",
        "services/worker.ts": "export function work() {}\n",
        "static/app.js": "console.log(1);\nconsole.log(2);\n",
        "package.json": '{\n  "name": "demo"\n}\n',
        "docker-compose.yml": "services:\n  app:\n    image: x\n",
        "Dockerfile": "FROM python:3.12\n",
        "README.md": "# Demo\n",
        ".env.example": "FOO=bar\n",
        # Ignored directories / minified / binary files
        ".git/config": "a\nb\nc\n",
        "node_modules/pkg/index.js": "const a = 1;\n",
        "dist/bundle.js": "var x=1;\n",
        "build/out.js": "var y=2;\n",
        "target/classes/Main.java": "class Main {}\n",
        "vendor/lib/mod.php": "<?php\n",
        "__pycache__/app.cpython-312.pyc": b"binary",
        ".venv/lib/site.py": "x = 1\n",
        "venv/lib/site.py": "x = 1\n",
        ".next/server.js": "x=1;\n",
        ".nuxt/app.js": "x=1;\n",
        "coverage/lcov.info": "TN:\n",
        "static/vendor.min.js": "var a=1;var b=2;\n",
        "static/theme.min.css": "body{margin:0}\n",
        "assets/logo.bin": b"hello\x00world\n",
        "assets/pic.png": b"\x89PNG\r\n\x1a\n",
    }


@pytest.fixture(autouse=True)
def _clear_code_stats_cache():
    with code_stats._CACHE_LOCK:
        code_stats._CACHE.clear()
        code_stats._LATEST_KEY_BY_PROJECT.clear()
    yield
    with code_stats._CACHE_LOCK:
        code_stats._CACHE.clear()
        code_stats._LATEST_KEY_BY_PROJECT.clear()


class TestComputeCodeStats:
    def test_fullstack_classification_skip_rules_and_invariants(self, tmp_path: Path):
        files = _sample_fullstack_files()
        _write_files(tmp_path, files)
        # Add a symlink that must be skipped.
        secret = tmp_path.parent / "outside.py"
        secret.write_text("x = 1\n" * 50, encoding="utf-8")
        os.symlink(secret, tmp_path / "linked.py")

        stats = compute_code_stats(tmp_path)
        _assert_invariants(stats)

        assert stats == compute_code_stats(tmp_path)
        assert stats["total_files"] == 17
        # 3(manage) + 2(app.py) + 1(sql) + 0(empty) + 3(templates/index.html) + 1(services/worker.ts)
        assert stats["backend_lines"] == 10
        assert stats["backend_files"] == 6
        # 3(frontend/index.html) + 3(vue) + 3(css) + 2(frontend/src/services/client.ts)
        # + 1(src/components/Button.js) + 2(static/app.js)
        assert stats["frontend_lines"] == 14
        assert stats["frontend_files"] == 6
        # 3(json) + 3(yml) + 1(Dockerfile) + 1(README) + 1(.env.example)
        assert stats["other_lines"] == 9
        assert stats["other_files"] == 5
        assert stats["total_lines"] == 33
        assert stats["non_empty_lines"] == 32  # blank line in manage.py excluded

        by_lang = {item["language"]: item for item in stats["by_language"]}
        assert by_lang["HTML"]["backend_lines"] == 3
        assert by_lang["HTML"]["frontend_lines"] == 3
        assert by_lang["TypeScript"]["frontend_lines"] == 2
        assert by_lang["TypeScript"]["backend_lines"] == 1
        assert by_lang["Python"]["files"] == 3
        assert by_lang["Python"]["lines"] == 5
        assert by_lang["Python"]["non_empty_lines"] == 4

    def test_empty_directory_and_max_limits(self, tmp_path: Path):
        empty = compute_code_stats(tmp_path)
        _assert_invariants(empty)
        assert empty["total_files"] == 0
        assert empty["total_lines"] == 0
        assert empty["by_language"] == []

        _write_files(
            tmp_path,
            {
                "a.py": "1\n2\n",
                "b.py": "1\n2\n",
                "c.py": "1\n2\n",
                "big.py": "x\n" * 200,
            },
        )
        limited = compute_code_stats(tmp_path, max_files=2, max_file_bytes=50)
        _assert_invariants(limited)
        assert limited["total_files"] == 2
        assert limited["total_lines"] == 4
        assert limited["truncated"] is True
        assert limited["skipped_files"] == 2

    def test_template_and_js_fallback_rules(self, tmp_path: Path):
        # Pure HTML/JS without server markers: templates/ -> frontend, JS -> backend.
        static_repo = tmp_path / "static_repo"
        _write_files(
            static_repo,
            {
                "templates/page.html": "<p>hi</p>\n",
                "index.js": "console.log(1);\n",
            },
        )
        stats_node = compute_code_stats(static_repo)
        _assert_invariants(stats_node)
        assert stats_node["frontend_lines"] == 1
        assert stats_node["backend_lines"] == 1

        # With go.mod marker: templates/ -> backend, root JS -> frontend.
        go_repo = tmp_path / "go_repo"
        _write_files(
            go_repo,
            {
                "go.mod": "module example.com/demo\n",
                "views/page.html": "<p>hi</p>\n",
                "app.js": "console.log(1);\n",
            },
        )
        stats_go = compute_code_stats(go_repo)
        _assert_invariants(stats_go)
        assert stats_go["backend_lines"] == 1
        assert stats_go["frontend_lines"] == 1
        assert stats_go["other_lines"] == 1


class TestComputeCodeStatsFromZip:
    def test_zip_matches_directory_and_strips_wrapper_dir(self, tmp_path: Path):
        files = _sample_fullstack_files()
        repo_dir = tmp_path / "repo"
        _write_files(repo_dir, files)
        expected = compute_code_stats(repo_dir)

        zip_path = tmp_path / "repo.zip"
        zip_path.write_bytes(_build_zip_bytes(files, wrapper="my-repo-main/"))
        from_path = compute_code_stats_from_zip(zip_path)
        assert from_path == expected

        with zip_path.open("rb") as fh:
            from_stream = compute_code_stats_from_zip(fh)
        assert from_stream == expected

        # Non-fileno streams (e.g. BytesIO) must not be cached under colliding (size, 0) keys.
        from_bytesio = compute_code_stats_from_zip(
            io.BytesIO(zip_path.read_bytes()), cache_key="mem-proj"
        )
        assert from_bytesio == expected
        assert get_cached_project_code_stats("mem-proj") is None

    def test_skips_symlinks_and_macosx_entries(self, tmp_path: Path):
        zip_path = tmp_path / "links.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("app.py", "print(1)\n")
            zf.writestr("__MACOSX/._app.py", "junk\n")
            sym = zipfile.ZipInfo("evil_link.py")
            sym.create_system = 3
            sym.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(sym, "/etc/passwd")

        stats = compute_code_stats_from_zip(zip_path)
        _assert_invariants(stats)
        assert stats["total_files"] == 1
        assert stats["total_lines"] == 1

    @pytest.mark.parametrize("bad_name", ["../escape.py", "/etc/passwd", "C:/win.py"])
    def test_rejects_unsafe_paths(self, tmp_path: Path, bad_name: str):
        zip_path = tmp_path / "unsafe.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr(bad_name, "x = 1\n")
        with pytest.raises(ValueError, match="unsafe path"):
            compute_code_stats_from_zip(zip_path)

    def test_validate_zip_entry_rejects_null_byte(self):
        # Python's zipfile truncates NUL bytes on read, so test the guard directly.
        info = zipfile.ZipInfo("placeholder.py")
        info.filename = "a\x00b.py"
        with pytest.raises(ValueError, match="unsafe path"):
            code_stats._validate_zip_entry(info)

    def test_rejects_zip_bomb_and_entry_limit(self, tmp_path: Path):
        bomb = tmp_path / "bomb.zip"
        with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("huge.txt", "A" * 200_000)
        with pytest.raises(ValueError, match="compression ratio"):
            compute_code_stats_from_zip(bomb, max_compression_ratio=50)

        many = tmp_path / "many.zip"
        with zipfile.ZipFile(many, "w") as zf:
            for idx in range(5):
                zf.writestr(f"f{idx}.py", "x=1\n")
        with pytest.raises(ValueError, match="too many entries"):
            compute_code_stats_from_zip(many, max_entries=3)

        total_cap = tmp_path / "total.zip"
        with zipfile.ZipFile(total_cap, "w") as zf:
            zf.writestr("a.py", "a" * 100)
            zf.writestr("b.py", "b" * 100)
        with pytest.raises(ValueError, match="total size limit"):
            compute_code_stats_from_zip(total_cap, max_total_bytes=150)

    def test_lru_cache_hit_invalidation_and_eviction(self, tmp_path: Path, monkeypatch):
        zip_path = tmp_path / "cached.zip"
        zip_path.write_bytes(_build_zip_bytes({"app.py": "a = 1\n"}))
        updated_zip = _build_zip_bytes({"app.py": "a = 1\nb = 2\n"})
        evict_zips = [tmp_path / f"evict-{idx}.zip" for idx in range(3)]
        for p in evict_zips:
            p.write_bytes(_build_zip_bytes({"x.py": "x = 1\n"}))
        assert get_cached_project_code_stats("proj-cache") is None

        open_count = 0
        real_zipfile = zipfile.ZipFile

        class CountingZipFile(real_zipfile):
            def __init__(self, *args, **kwargs):
                nonlocal open_count
                open_count += 1
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(code_stats.zipfile, "ZipFile", CountingZipFile)

        first = compute_code_stats_from_zip(zip_path, cache_key="proj-cache")
        second = compute_code_stats_from_zip(zip_path, cache_key="proj-cache")
        assert first == second
        assert open_count == 1
        assert get_cached_project_code_stats("proj-cache") == first

        # Update file size/mtime -> cache miss and latest cache update.
        time.sleep(0.01)
        zip_path.write_bytes(updated_zip)
        third = compute_code_stats_from_zip(zip_path, cache_key="proj-cache")
        assert third["total_lines"] == 2
        assert open_count == 2
        assert get_cached_project_code_stats("proj-cache")["total_lines"] == 2

        # Eviction at _MAX_CACHE_SIZE.
        monkeypatch.setattr(code_stats, "_MAX_CACHE_SIZE", 2)
        for idx, p in enumerate(evict_zips):
            compute_code_stats_from_zip(p, cache_key=f"p-{idx}")
        assert get_cached_project_code_stats("p-0") is None
        assert get_cached_project_code_stats("p-1") is not None
        assert get_cached_project_code_stats("p-2") is not None


@pytest.fixture
async def stats_api_env(tmp_path: Path, monkeypatch):
    from app.main import app

    monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                Base.metadata.create_all,
                tables=[
                    User.__table__,
                    Project.__table__,
                    ProjectMember.__table__,
                    AgentTask.__table__,
                ],
            )
        session_maker = async_sessionmaker(engine, expire_on_commit=False)
        async with session_maker() as db:
            owner = User(id="owner-1", email="owner@example.org", hashed_password="x")
            viewer = User(id="viewer-1", email="viewer@example.org", hashed_password="x")
            outsider = User(id="outsider-1", email="outsider@example.org", hashed_password="x")
            db.add_all(
                [
                    owner,
                    viewer,
                    outsider,
                    Project(id="zip-ok", name="Zip OK", source_type="zip", owner_id=owner.id),
                    Project(
                        id="zip-missing", name="Zip Missing", source_type="zip", owner_id=owner.id
                    ),
                    Project(id="zip-bad", name="Zip Bad", source_type="zip", owner_id=owner.id),
                    Project(
                        id="repo-none",
                        name="Repo None",
                        source_type="repository",
                        owner_id=owner.id,
                    ),
                    Project(
                        id="repo-summary",
                        name="Repo Summary",
                        source_type="repository",
                        owner_id=owner.id,
                    ),
                    Project(
                        id="repo-stats",
                        name="Repo Stats",
                        source_type="repository",
                        owner_id=owner.id,
                    ),
                ]
            )
            await db.flush()
            db.add(ProjectMember(project_id="zip-ok", user_id=viewer.id, role="viewer"))
            fallback_summary = {
                "available": True,
                "total_lines": 120,
                "non_empty_lines": 100,
                "total_files": 5,
                "frontend_lines": 40,
                "frontend_files": 2,
                "backend_lines": 70,
                "backend_files": 2,
                "other_lines": 10,
                "other_files": 1,
                "by_language": [],
            }
            fallback_repo = {
                "total_lines": 55,
                "non_empty_lines": 50,
                "total_files": 2,
                "frontend_lines": 0,
                "frontend_files": 0,
                "backend_lines": 55,
                "backend_files": 2,
                "other_lines": 0,
                "other_files": 0,
                "by_language": [],
            }
            db.add_all(
                [
                    AgentTask(
                        id="t-old",
                        project_id="repo-summary",
                        created_by=owner.id,
                        attack_surface_summary={"code_stats": fallback_summary},
                    ),
                    AgentTask(
                        id="t-new-empty",
                        project_id="repo-summary",
                        created_by=owner.id,
                        attack_surface_summary={},
                    ),
                    AgentTask(
                        id="t-repo",
                        project_id="repo-stats",
                        created_by=owner.id,
                        repo_stats={"code_stats": fallback_repo},
                    ),
                ]
            )
            await db.commit()

            good_zip = tmp_path / "good.zip"
            good_zip.write_bytes(
                _build_zip_bytes(
                    {
                        "backend/app.py": "a = 1\nb = 2\n",
                        "frontend/App.tsx": "export const App = () => null;\n",
                    }
                )
            )
            await zip_storage.save_project_zip("zip-ok", str(good_zip), "good.zip", owner.id)

            bad_zip = tmp_path / "bad.zip"
            bad_zip.write_bytes(b"not a valid zip")
            await zip_storage.save_project_zip("zip-bad", str(bad_zip), "bad.zip", owner.id)

            current = {"user": owner}
            monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
            monkeypatch.setitem(
                app.dependency_overrides, deps.get_current_user, lambda: current["user"]
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                yield client, current, {"owner": owner, "viewer": viewer, "outsider": outsider}
    finally:
        await engine.dispose()


async def test_code_stats_endpoint_rbac_fallbacks_and_list_cache(stats_api_env):
    client, current, users = stats_api_env

    # Before /code-stats is hit, GET /projects/ returns code_stats=None non-blockingly.
    listed = await client.get("/api/v1/projects/")
    assert listed.status_code == 200
    by_id = {item["id"]: item for item in listed.json()}
    assert by_id["zip-ok"]["code_stats"] is None

    # Owner and viewer can fetch /code-stats; outsider gets 403; missing gets 404.
    resp = await client.get("/api/v1/projects/zip-ok/code-stats")
    assert resp.status_code == 200
    data = resp.json()
    _assert_invariants(data)
    assert data["backend_lines"] == 2
    assert data["frontend_lines"] == 1
    assert data["total_lines"] == 3

    current["user"] = users["viewer"]
    viewer_resp = await client.get("/api/v1/projects/zip-ok/code-stats")
    assert viewer_resp.status_code == 200
    assert viewer_resp.json() == data

    current["user"] = users["outsider"]
    assert (await client.get("/api/v1/projects/zip-ok/code-stats")).status_code == 403

    current["user"] = users["owner"]
    assert (await client.get("/api/v1/projects/does-not-exist/code-stats")).status_code == 404

    # Subsequent GET /projects/ includes the cached code_stats.
    listed_after = await client.get("/api/v1/projects/")
    assert listed_after.status_code == 200
    by_id_after = {item["id"]: item for item in listed_after.json()}
    assert by_id_after["zip-ok"]["code_stats"] == data

    # Missing zip and corrupt zip responses.
    missing = await client.get("/api/v1/projects/zip-missing/code-stats")
    assert missing.status_code == 200
    assert missing.json() == {"available": False, "reason": "zip_missing"}

    bad = await client.get("/api/v1/projects/zip-bad/code-stats")
    assert bad.status_code == 400

    # Repository fallbacks.
    repo_none = await client.get("/api/v1/projects/repo-none/code-stats")
    assert repo_none.status_code == 200
    assert repo_none.json() == {"available": False, "reason": "not_analyzed"}

    repo_summary = await client.get("/api/v1/projects/repo-summary/code-stats")
    assert repo_summary.status_code == 200
    assert repo_summary.json()["available"] is True
    assert repo_summary.json()["total_lines"] == 120

    repo_stats = await client.get("/api/v1/projects/repo-stats/code-stats")
    assert repo_stats.status_code == 200
    assert repo_stats.json()["available"] is True
    assert repo_stats.json()["total_lines"] == 55

    # Deleting the zip invalidates cached code_stats immediately.
    deleted = await client.delete("/api/v1/projects/zip-ok/zip")
    assert deleted.status_code == 200
    listed_deleted = await client.get("/api/v1/projects/")
    by_id_deleted = {item["id"]: item for item in listed_deleted.json()}
    assert by_id_deleted["zip-ok"]["code_stats"] is None
    assert (await client.get("/api/v1/projects/zip-ok/code-stats")).json() == {
        "available": False,
        "reason": "zip_missing",
    }
