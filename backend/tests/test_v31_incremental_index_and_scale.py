"""Tests for ShadowLens v31.0 Alembic 018, incremental CodeIndex, scale scheduler, and SCA unification."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from alembic import command, context
from app.models import AuditRegressionSnapshot, Project, RepoIndexSnapshot, User
from app.services import reachable_sca as svc_sca
from app.services.audit_engine import reachable_sca as engine_sca
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.call_chain_bridges import cross_service_bridges as csb
from app.services.audit_engine.fullstack_analyzer import _collect_frontend_files
from app.services.audit_engine.intelligence.indexer import (
    CodeIndex,
    IncrementalIndexStats,
    _evict_index_cache,
)
from app.services.audit_engine.performance_analyzer import _iter_source_files
from app.services.audit_engine.scale_scheduler import (
    compute_dynamic_slice_caps,
    prioritize_repo_files,
)


@pytest.fixture
def sqlite_alembic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "v31.db"
    engine = sa.create_engine(f"sqlite:///{db_file}")

    @sa.event.listens_for(engine, "connect")
    def _enable_fk(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    def _run_sqlite_env(_self):
        with engine.connect() as connection:
            context.configure(connection=connection)
            with context.begin_transaction():
                context.run_migrations()

    monkeypatch.setattr(ScriptDirectory, "run_env", _run_sqlite_env)
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    try:
        yield cfg, engine
    finally:
        engine.dispose()


def test_alembic_018_upgrade_downgrade_and_orm_roundtrip(sqlite_alembic) -> None:
    cfg, engine = sqlite_alembic

    command.upgrade(cfg, "018_v31_incremental_and_regression")
    inspector = sa.inspect(engine)
    assert "repo_index_snapshots" in inspector.get_table_names()
    assert "audit_regression_snapshots" in inspector.get_table_names()

    reg_indexes = {idx["name"] for idx in inspector.get_indexes("audit_regression_snapshots")}
    assert "ix_audit_regression_snapshots_project_created" in reg_indexes

    with Session(engine) as session:
        user = User(
            id="u-v31",
            email="v31@example.com",
            hashed_password="x",
            full_name="V31 Tester",
            role="admin",
        )
        project = Project(id="p-v31", name="v31-repo", owner_id="u-v31")
        session.add_all([user, project])
        session.flush()

        snap = RepoIndexSnapshot(
            id="idx-1",
            project_id="p-v31",
            repo_fingerprint="fp-abc",
            tree_sha256="a" * 64,
            index_db_path="/tmp/cache/abc.sqlite",
            file_count=42,
            symbol_count=300,
            call_edge_count=512,
            language_counts_json=json.dumps({"python": 30, "javascript": 12}),
        )
        reg = AuditRegressionSnapshot(
            id="reg-1",
            project_id="p-v31",
            base_task_id="task-base",
            target_task_id="task-target",
            new_count=2,
            fixed_count=3,
            persisted_count=4,
            reopened_count=1,
            verified_patch_count=2,
            summary_json=json.dumps({"delta": -1}),
            diff_payload_json=json.dumps({"new": ["f1"], "fixed": ["f2"]}),
        )
        session.add_all([snap, reg])
        session.commit()

        loaded_snap = session.get(RepoIndexSnapshot, "idx-1")
        loaded_reg = session.get(AuditRegressionSnapshot, "reg-1")
        assert loaded_snap is not None and loaded_snap.file_count == 42
        assert loaded_reg is not None and loaded_reg.verified_patch_count == 2

        # UniqueConstraint (project_id, repo_fingerprint)
        session.add(
            RepoIndexSnapshot(
                id="idx-dup",
                project_id="p-v31",
                repo_fingerprint="fp-abc",
                tree_sha256="b" * 64,
                index_db_path="/tmp/cache/dup.sqlite",
            )
        )
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()

        # ON DELETE CASCADE from projects -> v31 tables
        session.delete(session.get(Project, "p-v31"))
        session.commit()
        assert session.get(RepoIndexSnapshot, "idx-1") is None
        assert session.get(AuditRegressionSnapshot, "reg-1") is None

    # Downgrade -> 017 -> re-upgrade -> 018 cleanly
    command.downgrade(cfg, "017_system_settings")
    inspector = sa.inspect(engine)
    assert "repo_index_snapshots" not in inspector.get_table_names()
    assert "audit_regression_snapshots" not in inspector.get_table_names()
    assert "system_settings" in inspector.get_table_names()

    command.upgrade(cfg, "018_v31_incremental_and_regression")
    inspector = sa.inspect(engine)
    assert "repo_index_snapshots" in inspector.get_table_names()
    assert "audit_regression_snapshots" in inspector.get_table_names()


def test_incremental_code_index_reuse_modify_delete_symlink_and_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside_secret.py"
    outside.write_text("def leaked_outside_symbol():\n    return 42\n", encoding="utf-8")

    (repo / "alpha.py").write_text(
        "from beta import helper\n\ndef entry():\n    return helper()\n",
        encoding="utf-8",
    )
    (repo / "beta.py").write_text(
        "def helper():\n    return 'v1'\n\ndef quxsentinel():\n    return 0\n",
        encoding="utf-8",
    )
    (repo / "gamma.py").write_text(
        "def gone_soon():\n    return 1\n",
        encoding="utf-8",
    )
    for i in range(25):
        (repo / f"mod_{i:02d}.py").write_text(
            f"def func_{i:02d}(x):\n    return x + {i}\n",
            encoding="utf-8",
        )
    # Symlink file pointing outside repo must be refused.
    (repo / "link_evil.py").symlink_to(outside)

    cache_dir = tmp_path / "index_cache"
    monkeypatch.setenv("SHADOWLENS_INDEX_CACHE_DIR", str(cache_dir))

    # Preserve normal CodeIndex(root) behavior.
    with CodeIndex(repo) as normal_idx:
        assert normal_idx.incremental_stats is None
        normal_summary = normal_idx.build()
        assert normal_summary.indexed_files == 28
        assert "link_evil.py" not in normal_idx.file_paths()

    # Cold incremental open.
    with CodeIndex.open_incremental(repo) as idx1:
        assert isinstance(idx1.incremental_stats, IncrementalIndexStats)
        assert idx1.incremental_stats.total_files == 28
        assert idx1.incremental_stats.reused_files == 0
        assert idx1.incremental_stats.reparsed_files == 28
        assert idx1.incremental_stats.removed_files == 0
        assert "link_evil.py" not in idx1.file_paths()
        assert idx1.fts_search("leaked_outside_symbol") == []
        db_path = Path(idx1.incremental_stats.db_path)
        assert db_path.parent == cache_dir.resolve()

    # Warm incremental open: 100% cache hit.
    with CodeIndex.open_incremental(repo) as idx2:
        stats = idx2.incremental_stats
        assert stats is not None
        assert stats.cache_hit_ratio >= 0.95
        assert stats.reused_files == 28
        assert stats.reparsed_files == 0
        assert stats.removed_files == 0

    # Touch unchanged file (mtime changes, sha256 identical) and modify beta.py.
    alpha = repo / "alpha.py"
    alpha_stat = alpha.stat()
    os.utime(alpha, ns=(alpha_stat.st_atime_ns, alpha_stat.st_mtime_ns + 1_000_000_000))
    beta = repo / "beta.py"
    beta.write_text("def helper_v2():\n    return 'v2'\n", encoding="utf-8")

    with CodeIndex.open_incremental(repo) as idx3:
        stats = idx3.incremental_stats
        assert stats is not None
        assert stats.reparsed_files == 1
        assert stats.reused_files == 27
        assert [s.name for s in idx3.get_file_outline("beta.py")] == ["helper_v2"]
        assert idx3.fts_search("helper_v2")
        assert idx3.fts_search("quxsentinel") == []
        # Stale edge from alpha.entry -> old beta.helper should have been cleared.
        stale_edges = idx3._db.execute(
            "SELECT resolved_callee_file FROM call_edges WHERE caller_file='alpha.py' AND callee_name='helper'"
        ).fetchall()
        assert all(row[0] is None for row in stale_edges)

    # Delete gamma.py and verify full eviction across all tables.
    (repo / "gamma.py").unlink()
    with CodeIndex.open_incremental(repo) as idx4:
        stats = idx4.incremental_stats
        assert stats is not None
        assert stats.removed_files == 1
        assert stats.reparsed_files == 0
        assert "gamma.py" not in idx4.file_paths()
        for table, col in (
            ("files", "file_path"),
            ("symbols", "file_path"),
            ("symbol_fts", "file_path"),
            ("imports", "file_path"),
            ("call_edges", "caller_file"),
            ("file_hashes", "rel_path"),
        ):
            count = idx4._db.execute(
                f"SELECT count(*) FROM {table} WHERE {col}='gamma.py'"
            ).fetchone()[0]
            assert count == 0, f"gamma.py leaked in {table}"

    # Symlink cache DB path is refused.
    evict_cache = tmp_path / "evict_cache"
    evict_cache.mkdir()
    keep = evict_cache / "keep.sqlite"
    keep.write_bytes(b"k" * 16)
    old_db = evict_cache / "old.sqlite"
    old_db.write_bytes(b"o" * 32)
    os.utime(old_db, ns=(1_000_000_000, 1_000_000_000))
    new_db = evict_cache / "new.sqlite"
    new_db.write_bytes(b"n" * 32)
    os.utime(new_db, ns=(2_000_000_000, 2_000_000_000))
    os.utime(keep, ns=(3_000_000_000, 3_000_000_000))
    _evict_index_cache(evict_cache, keep, max_repos=2, max_bytes=1024)
    assert not old_db.exists()
    assert new_db.exists()
    assert keep.exists()

    # Refuse symlink DB placed at computed cache key path.
    symlink_cache = tmp_path / "symlink_cache"
    symlink_cache.mkdir()
    target_db = tmp_path / "outside.sqlite"
    target_db.write_bytes(b"")
    with CodeIndex.open_incremental(repo, cache_dir=symlink_cache) as seed:
        computed_db = Path(seed.incremental_stats.db_path)
    computed_db.unlink()
    computed_db.symlink_to(target_db)
    with pytest.raises(ValueError, match="symlink"):
        CodeIndex.open_incremental(repo, cache_dir=symlink_cache)


def test_scale_scheduler_prioritizes_critical_files_and_dynamic_caps(tmp_path: Path) -> None:
    filler = [f"pkg/aaa/mod_{i:04d}.py" for i in range(600)]
    critical = [
        "pkg/zzz/main.py",
        "pkg/zzz/user_auth_controller.py",
        "pkg/zzz/changed_worker.py",
        "pkg/zzz/custom_sink.py",
    ]
    all_files = filler + critical

    picked = prioritize_repo_files(
        all_files,
        route_files=("pkg/zzz/user_auth_controller.py",),
        sink_files=("pkg/zzz/custom_sink.py",),
        changed_files=("pkg/zzz/changed_worker.py",),
        max_files=50,
    )
    assert len(picked) == 50
    for must_keep in critical:
        assert must_keep in picked

    # Tuple form (rel, Path) and Path form both work.
    tuples = [(p, tmp_path / p) for p in all_files]
    picked_tuples = prioritize_repo_files(tuples, max_files=20)
    assert "pkg/zzz/user_auth_controller.py" in {p for p, _ in picked_tuples}
    picked_paths = prioritize_repo_files([Path(p) for p in all_files], max_files=20)
    assert Path("pkg/zzz/main.py") in picked_paths

    # Dynamic slice caps stay at baseline <= 1000 and scale proportionally > 1000.
    base_caps = compute_dynamic_slice_caps(500, "standard")
    assert base_caps == {
        "call_chain": 20,
        "second_order": 20,
        "business_logic": 20,
        "fullstack": 20,
        "variant": 8,
    }
    assert compute_dynamic_slice_caps(1000, "deep") == base_caps

    scaled_2500 = compute_dynamic_slice_caps(2500, "standard")
    assert scaled_2500["call_chain"] == 50
    assert scaled_2500["second_order"] == 50
    assert scaled_2500["business_logic"] == 50
    assert scaled_2500["fullstack"] == 50
    assert scaled_2500["variant"] == 20

    capped_huge = compute_dynamic_slice_caps(50_000, "ensemble")
    assert capped_huge["call_chain"] == 120
    assert capped_huge["variant"] == 48

    # End-to-end walker prioritization on disk across analyzers.
    repo = tmp_path / "prio_repo"
    (repo / "aaa").mkdir(parents=True)
    (repo / "zzz").mkdir(parents=True)
    for i in range(60):
        (repo / "aaa" / f"util_{i:03d}.py").write_text("x = 1\n", encoding="utf-8")
        (repo / "aaa" / f"comp_{i:03d}.tsx").write_text("export const C = 1;\n", encoding="utf-8")
    (repo / "zzz" / "auth_controller.py").write_text("def login():\n    pass\n", encoding="utf-8")
    (repo / "zzz" / "AdminRoutes.tsx").write_text("export const Admin = 1;\n", encoding="utf-8")

    perf_files = [rel for rel, _ in _iter_source_files(repo, max_files=20)]
    assert "zzz/auth_controller.py" in perf_files
    fe_files = [rel for rel, _ in _collect_frontend_files(repo, max_files=20)]
    assert "zzz/AdminRoutes.tsx" in fe_files
    bridge_files = [rel for rel, _ in csb._walk_repo_files(repo, max_files=20)]
    assert "zzz/auth_controller.py" in bridge_files

    # Slicer remains unaffected when total_files <= 1000.
    slicer = RiskWeightedSlicer("standard")
    assert slicer.audit_profile == "standard"


def test_reachable_sca_helpers_unified_and_public_surface_preserved() -> None:
    assert svc_sca._SKIP_DIRS is engine_sca._SKIP_DIRS
    assert svc_sca._is_test_path is engine_sca._is_test_path
    assert svc_sca._normalize_pkg is engine_sca._normalize_pkg
    assert callable(svc_sca.analyze_reachable_sca)
    assert len(svc_sca.CURATED_CVE_RULES) > 20
    assert svc_sca._is_test_path("e2e/login.spec.ts") is True
    assert svc_sca._is_test_path("src/conftest.py") is True
    assert svc_sca._is_test_path("src/app/auth_service.py") is False
    assert svc_sca._normalize_pkg("PyPI", "Py_YAML") == "py-yaml"
    assert engine_sca._MAX_SOURCE_FILES == 5000
    assert csb.MAX_WALK_FILES == 6000


def _gen_py(idx: int) -> str:
    lines = [
        f'"""Synthetic Python module {idx}."""',
        "import os",
        "from typing import Any",
        "",
        f"MODULE_ID_{idx} = {idx}",
        "",
        f"def compute_{idx}(value: int, scale: int = 2) -> int:",
        "    total = value",
        *[f"    total += (scale + {j}) % 7" for j in range(1, 24)],
        "    return total",
        "",
        f"class Service_{idx}:",
        "    def __init__(self, prefix: str = 'svc') -> None:",
        "        self.prefix = prefix",
        f"        self.code = {idx}",
        "",
        "    def process(self, items: list[int]) -> dict[str, Any]:",
        "        out: list[int] = []",
        "        for item in items:",
        f"            out.append(compute_{idx}(item, self.code))",
        *[f"        marker_{j} = {j} + self.code" for j in range(1, 35)],
        "        return {",
        "            'prefix': self.prefix,",
        "            'count': len(out),",
        "            'last': out[-1] if out else 0,",
        "            'ok': marker_1 >= 0,",
        "        }",
        "",
        f"def handle_request_{idx}(payload: dict[str, Any]) -> dict[str, Any]:",
        f"    svc = Service_{idx}(str(payload.get('name', 'default')))",
        "    raw = payload.get('items') or [1, 2, 3]",
        "    data = svc.process([int(x) for x in raw])",
        *[f"    step_{j} = data['count'] + {j}" for j in range(1, 24)],
        "    data['step'] = step_1",
        "    return data",
    ]
    return "\n".join(lines) + "\n"


def _gen_js(idx: int) -> str:
    lines = [
        f"// Synthetic JavaScript module {idx}",
        "export function helper" + str(idx) + "(input, factor = 2) {",
        "  let acc = input;",
        *[f"  acc += (factor + {j}) % 5;" for j in range(1, 32)],
        "  return acc;",
        "}",
        "",
        f"export class Handler{idx} {{",
        "  constructor(name) {",
        "    this.name = name;",
        f"    this.id = {idx};",
        "  }",
        "  run(items) {",
        "    const out = [];",
        "    for (const item of items) {",
        f"      out.push(helper{idx}(item, this.id));",
        "    }",
        *[f"    const v{j} = out.length + {j};" for j in range(1, 45)],
        "    return { name: this.name, count: out.length, v1 };",
        "  }",
        "}",
        "",
        f"export function dispatch{idx}(req) {{",
        f"  const h = new Handler{idx}(req.name || 'anon');",
        "  const res = h.run(req.items || [1, 2, 3]);",
        *[f"  const t{j} = res.count + {j};" for j in range(1, 16)],
        "  return { ...res, t1 };",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _gen_go(idx: int) -> str:
    lines = [
        f"package mod{idx}",
        "",
        "import \"fmt\"",
        "",
        f"type Service{idx} struct {{",
        "    Name string",
        "    Code int",
        "}",
        "",
        f"func Compute{idx}(value int, factor int) int {{",
        "    total := value",
        *[f"    total += (factor + {j}) % 9" for j in range(1, 36)],
        "    return total",
        "}",
        "",
        f"func (s *Service{idx}) Process(items []int) string {{",
        "    sum := 0",
        "    for _, item := range items {",
        f"        sum += Compute{idx}(item, s.Code)",
        "    }",
        *[f"    m{j} := sum + {j}" for j in range(1, 45)],
        "    return fmt.Sprintf(\"%s:%d:%d\", s.Name, sum, m1)",
        "}",
        "",
        f"func Handle{idx}(name string, items []int) string {{",
        f"    svc := &Service{idx}{{Name: name, Code: {idx}}}",
        "    res := svc.Process(items)",
        *[f"    _ = {j}" for j in range(1, 12)],
        "    return res",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _gen_java(idx: int) -> str:
    lines = [
        f"package com.shadowlens.bench.m{idx};",
        "",
        "import java.util.ArrayList;",
        "import java.util.List;",
        "",
        f"public class Service{idx} {{",
        "    private final String name;",
        f"    private final int code = {idx};",
        "",
        f"    public Service{idx}(String name) {{",
        "        this.name = name;",
        "    }",
        "",
        "    public int compute(int value, int factor) {",
        "        int total = value;",
        *[f"        total += (factor + {j}) % 7;" for j in range(1, 35)],
        "        return total;",
        "    }",
        "",
        "    public List<Integer> process(List<Integer> items) {",
        "        List<Integer> out = new ArrayList<>();",
        "        for (Integer item : items) {",
        "            out.add(compute(item, code));",
        "        }",
        *[f"        int v{j} = out.size() + {j};" for j in range(1, 40)],
        "        if (v1 >= 0) {",
        "            return out;",
        "        }",
        "        return out;",
        "    }",
        "",
        "    public String handle(List<Integer> items) {",
        "        List<Integer> res = process(items);",
        *[f"        int k{j} = res.size() + {j};" for j in range(1, 8)],
        "        return name + ':' + res.size() + ':' + k1;",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def test_100k_loc_incremental_code_index_benchmark(tmp_path: Path) -> None:
    repo = tmp_path / "mono_100k"
    cache_dir = tmp_path / "bench_cache"
    total_loc = 0
    total_files = 0
    specs = (
        ("py", ".py", _gen_py),
        ("js", ".js", _gen_js),
        ("go", ".go", _gen_go),
        ("java", ".java", _gen_java),
    )

    for lang_dir, ext, gen in specs:
        target_dir = repo / lang_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for i in range(250):
            content = gen(i)
            total_loc += content.count("\n")
            total_files += 1
            if lang_dir == "java":
                fpath = target_dir / f"Service{i}{ext}"
            elif lang_dir == "go":
                pkg_dir = target_dir / f"mod{i}"
                pkg_dir.mkdir(parents=True, exist_ok=True)
                fpath = pkg_dir / f"service_{i}{ext}"
            else:
                fpath = target_dir / f"module_{i:03d}{ext}"
            fpath.write_text(content, encoding="utf-8")

    assert total_files == 1000
    assert total_loc >= 100_000, f"Expected >= 100,000 LOC, got {total_loc}"

    t0 = time.perf_counter()
    with CodeIndex.open_incremental(repo, cache_dir=cache_dir) as cold_idx:
        cold_stats = cold_idx.incremental_stats
        assert cold_stats is not None
        cold_ms = cold_stats.elapsed_ms
        assert cold_stats.total_files == 1000
        assert cold_stats.reused_files == 0
        assert cold_stats.reparsed_files == 1000
    cold_wall_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    with CodeIndex.open_incremental(repo, cache_dir=cache_dir) as warm_idx:
        warm_stats = warm_idx.incremental_stats
        assert warm_stats is not None
        warm_ms = warm_stats.elapsed_ms
        assert warm_stats.total_files == 1000
        assert warm_stats.reused_files == 1000
        assert warm_stats.reparsed_files == 0
        assert warm_stats.cache_hit_ratio >= 0.99
    warm_wall_ms = (time.perf_counter() - t1) * 1000.0

    # Single-file delta refresh.
    target_py = repo / "py" / "module_042.py"
    target_py.write_text(target_py.read_text(encoding="utf-8") + "\ndef delta_added_fn():\n    return 99\n", encoding="utf-8")
    with CodeIndex.open_incremental(repo, cache_dir=cache_dir) as delta_idx:
        delta_stats = delta_idx.incremental_stats
        assert delta_stats is not None
        assert delta_stats.reparsed_files == 1
        assert delta_stats.reused_files == 999
        assert delta_stats.cache_hit_ratio >= 0.998
        assert delta_idx.fts_search("delta_added_fn")

    speedup = cold_ms / max(warm_ms, 0.01)
    print(
        f"\n[v31-bench] files={total_files} total_loc={total_loc} "
        f"cold_ms={cold_ms:.2f} (wall={cold_wall_ms:.2f}) "
        f"warm_ms={warm_ms:.2f} (wall={warm_wall_ms:.2f}) "
        f"speedup={speedup:.1f}x hit_ratio={warm_stats.cache_hit_ratio:.4f} "
        f"delta_ms={delta_stats.elapsed_ms:.2f}"
    )
    assert warm_ms < cold_ms
