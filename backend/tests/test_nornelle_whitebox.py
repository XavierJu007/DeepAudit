"""Unit tests for the Nornelle whitebox reverse-slice, diff-cone, and call-graph engine."""

from __future__ import annotations

import io
import json
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

from app.services import nornelle_whitebox as wb
from app.services.nornelle_whitebox import (
    DiffConeRequestModel,
    ReverseSliceRequestModel,
    WhiteboxIndexCache,
    build_snapshot_from_directory,
    clear_whitebox_cache,
    compute_diff_cone_from_snapshot,
    compute_project_diff_cone,
    compute_project_diff_cone_with_meta,
    compute_project_reverse_slice,
    compute_project_reverse_slice_with_meta,
    compute_reverse_slice_from_snapshot,
    export_call_graph_from_snapshot,
    export_project_call_graph,
    get_whitebox_cache_stats,
    parse_unified_diff,
)


def _write_sample_repo(root: Path) -> Path:
    """Create a realistic multi-file FastAPI repo with guards, multi-hop calls, sinks, and secrets."""
    (root / "app").mkdir(parents=True, exist_ok=True)
    (root / "app" / "__init__.py").write_text("", encoding="utf-8")

    (root / "app" / "auth.py").write_text(
        '''def verify_jwt_claim(token: str) -> dict:
    secret = "sk-live-super-secret-value-1234567890"
    return {"sub": "u1", "role": "admin", "configured": bool(secret)}


def require_admin(authorization: str = "") -> dict:
    claims = verify_jwt_claim(authorization)
    if claims.get("role") != "admin":
        raise PermissionError("forbidden")
    return claims
''',
        encoding="utf-8",
    )

    (root / "app" / "db.py").write_text(
        '''def run_order_query(cursor, order_id: str):
    api_key = "AKIA1234567890ABCDEF"
    sql = f"SELECT * FROM orders WHERE id = '{order_id}'"
    return cursor.execute(sql)


def write_export_file(out_path: str, payload: str):
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(payload)
''',
        encoding="utf-8",
    )

    (root / "app" / "service.py").write_text(
        '''from app.db import run_order_query, write_export_file


def fetch_order_rows(cursor, order_id: str, export_fmt: str):
    rows = run_order_query(cursor, order_id)
    if export_fmt == "file":
        write_export_file(f"/tmp/{order_id}.csv", str(rows))
    return rows


def build_export(cursor, order_id: str, export_fmt: str):
    return fetch_order_rows(cursor, order_id, export_fmt)
''',
        encoding="utf-8",
    )

    (root / "app" / "orders.py").write_text(
        '''from fastapi import APIRouter, Depends

from app.auth import require_admin
from app.service import build_export

router = APIRouter(prefix="/api")


@router.get("/orders/{id}/export")
def export_order(id: str, export_fmt: str = "json", user=Depends(require_admin)):
    token = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig123"
    return build_export(None, id, export_fmt)
''',
        encoding="utf-8",
    )

    (root / "app" / "misc_sinks.py").write_text(
        '''import os
import subprocess
import pickle
import xml.etree.ElementTree as ET
import ldap
import jwt
import requests
from jinja2 import Template


def exec_cmd(cmd: str):
    return subprocess.run(cmd, shell=True)


def run_eval(expr: str):
    return eval(expr)


def fetch_remote(url: str):
    return requests.get(url)


def read_user_file(name: str):
    return open(name, "r").read()


def load_blob(raw: bytes):
    return pickle.loads(raw)


def render_tpl(tpl: str):
    return Template(tpl).render(name="x")


def parse_xml(doc: str):
    return ET.fromstring(doc)


def lookup_ldap(conn, user_filter: str):
    return conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, user_filter)


def decode_unverified(tok: str):
    return jwt.decode(tok, options={"verify_signature": False})
''',
        encoding="utf-8",
    )
    return root


def _make_zip_bytes(root: Path, *, wrap_dir: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                rel = path.relative_to(root).as_posix()
                arcname = f"{wrap_dir}/{rel}" if wrap_dir else rel
                zf.write(path, arcname=arcname)
    return buf.getvalue()


def _assert_no_host_path(value: str, root: Path) -> None:
    resolved = str(root.resolve())
    assert str(root) not in value
    assert resolved not in value
    assert "/tmp/deepaudit/" not in value
    assert "/var/folders/" not in value
    assert "/private/var/folders/" not in value


def _make_user(user_id: str = "u-1", role: str = "user") -> SimpleNamespace:
    return SimpleNamespace(id=user_id, role=role, is_superuser=False)


def _make_mock_db(other_config: dict | None = None) -> AsyncMock:
    db = AsyncMock()
    cfg = SimpleNamespace(other_config=json.dumps(other_config)) if other_config is not None else None
    result = MagicMock()
    result.scalar_one_or_none.return_value = cfg
    db.execute.return_value = result
    return db


def test_request_models_validation():
    rs = ReverseSliceRequestModel()
    assert rs.method == "GET"
    assert rs.path == "/"
    assert rs.max_depth == 6
    assert rs.param_names == []
    assert rs.headers == {}
    with pytest.raises(ValidationError):
        ReverseSliceRequestModel(max_depth=0)
    with pytest.raises(ValidationError):
        ReverseSliceRequestModel(max_depth=17)

    dc = DiffConeRequestModel()
    assert dc.max_reverse_hops == 8
    assert dc.max_forward_hops == 8
    assert dc.max_nodes == 2048
    assert DiffConeRequestModel(max_reverse_hops=0, max_forward_hops=0).max_reverse_hops == 0
    with pytest.raises(ValidationError):
        DiffConeRequestModel(max_reverse_hops=33)
    with pytest.raises(ValidationError):
        DiffConeRequestModel(max_nodes=0)


def test_reverse_slice_parameterized_route_guards_sinks_and_redaction(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("proj-1", repo)

    # Inject a bridge guard to ensure _bridge_guards flows into ReverseSliceResult.guards.
    export_sid = next(
        sid for sid, sym in snap.supergraph.symbols.items() if sym.name == "export_order"
    )
    snap.supergraph.add_bridge_guard(
        export_sid,
        kind="rbac",
        file_path="app/orders.py",
        line=10,
        symbol="export_order",
        detail="require_role(admin)",
    )

    result = compute_reverse_slice_from_snapshot(
        snap,
        ReverseSliceRequestModel(
            request_id="req-42",
            project_id="proj-1",
            method="GET",
            path="//api/orders/12345/export/?token=secret123#frag",
            status_code=403,
            waf_matched=True,
            block_reason="blocked by policy key=sk-block-secret-999",
            param_names=["order_id", "export_fmt"],
            headers={"Authorization": "Bearer super-secret-header-token", "X-WAF-Block": "1"},
            max_depth=6,
        ),
    )

    assert set(result.keys()) == {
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
    assert result["request_id"] == "req-42"
    assert result["project_id"] == "proj-1"
    assert result["source"] == "shadowlens_stream"
    assert result["route"] == "GET /api/orders/{id}/export"
    assert "export_order" in result["handler"]
    assert result["confidence"] >= 0.85

    guards_joined = " ".join(result["guards"])
    assert "require_admin" in guards_joined
    assert "require_role(admin)" in guards_joined

    # Multi-hop downstream sinks: export_order -> build_export -> fetch_order_rows -> run_order_query/write_export_file
    sinks_joined = " ".join(result["sinks"])
    assert "sql_exec:app/db.py:" in sinks_joined
    assert "file_write:app/db.py:" in sinks_joined
    # param_names ("order_id", "export_fmt") appear in run_order_query/write_export_file -> prioritized in summary.
    assert "Matched params:" in result["summary"]
    assert "order_id" in result["summary"]

    # Summary captures WAF + 403 context cleanly.
    assert "WAF blocked" in result["summary"]
    assert "HTTP 403 forbidden" in result["summary"]

    # Strict secret & host-path redaction across every output field.
    assert len(result["nodes"]) <= 64
    assert len(result["snippet"]) <= 1600
    assert "super-secret-header-token" not in json.dumps(result)
    assert "sk-live-super-secret-value-1234567890" not in json.dumps(result)
    assert "sk-block-secret-999" not in json.dumps(result)
    assert "AKIA1234567890ABCDEF" not in json.dumps(result)
    assert "eyJhbGciOiJIUzI1NiJ9" not in json.dumps(result)
    for node in result["nodes"]:
        assert set(node.keys()) == {"file_path", "line_start", "line_end", "symbol", "role", "snippet"}
        assert not node["file_path"].startswith("/")
        assert ".." not in node["file_path"]
        assert len(node["snippet"]) <= 1600
        _assert_no_host_path(node["file_path"], repo)
        _assert_no_host_path(node["snippet"], repo)
    _assert_no_host_path(result["summary"], repo)
    _assert_no_host_path(result["snippet"], repo)


def test_reverse_slice_500_prefix_variants_wildcards_and_fallback(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("proj-1", repo)

    # Without /api prefix still matches /api/orders/{id}/export via optional prefix normalization.
    res_no_prefix = compute_reverse_slice_from_snapshot(
        snap,
        {"method": "GET", "path": "/orders/99/export", "status_code": 500},
    )
    assert res_no_prefix["route"] == "GET /api/orders/{id}/export"
    assert "HTTP 500 server error" in res_no_prefix["summary"]
    assert res_no_prefix["confidence"] == 0.85

    # Synthetic routes covering :id, <int:id>, *, ANY wildcard.
    snap.routes.extend(
        [
            {"method": "ANY", "path": "/api/v1/items/:item_id/detail", "file_path": "app/service.py", "line": 4, "handler": "fetch_order_rows", "guards": [], "guard_status": "missing_guard"},
            {"method": "POST", "path": "/api/files/<int:file_id>/*", "file_path": "app/db.py", "line": 7, "handler": "write_export_file", "guards": [], "guard_status": "public_declared"},
        ]
    )
    res_colon = compute_reverse_slice_from_snapshot(
        snap, {"method": "DELETE", "path": "/api/v1/items/abc/detail"}
    )
    assert res_colon["route"] == "ANY /api/v1/items/:item_id/detail"
    assert res_colon["confidence"] == 0.80
    assert "status:missing_guard" in res_colon["guards"]

    res_angle = compute_reverse_slice_from_snapshot(
        snap, {"method": "POST", "path": "/api/files/7/nested/path"}
    )
    assert res_angle["route"] == "POST /api/files/<int:file_id>/*"
    assert res_angle["confidence"] == 0.90

    # Fallback symbol scoring when no route matches.
    res_fb = compute_reverse_slice_from_snapshot(
        snap, {"method": "GET", "path": "/unmapped/lookup_ldap", "param_names": ["user_filter"]}
    )
    assert "lookup_ldap" in res_fb["handler"]
    assert 0.35 < res_fb["confidence"] <= 0.60


def test_all_required_sink_kinds_indexed(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("proj-sinks", repo)
    kinds = {s["sink_kind"] for items in snap.sinks.values() for s in items}
    expected = {
        "sql_exec",
        "cmd_exec",
        "code_eval",
        "ssrf",
        "path_traversal",
        "deserialization",
        "template_eval",
        "file_write",
        "xxe",
        "ldap_exec",
        "auth_bypass",
    }
    assert expected.issubset(kinds), f"missing sink kinds: {expected - kinds}"


def test_cache_lru_ttl_stats_and_clear(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("p1", repo)
    cache = WhiteboxIndexCache(max_entries=2, ttl_seconds=10.0)

    assert cache.get("p1", "fp1") is None
    cache.put("p1", "fp1", snap)
    cache.put("p2", "fp2", snap)
    assert cache.get("p1", "fp1") is snap  # promotes p1 to MRU
    cache.put("p3", "fp3", snap)  # evicts p2 (LRU)

    assert cache.get("p2", "fp2") is None
    assert cache.get("p1", "fp1") is snap
    stats = cache.stats()
    assert set(stats.keys()) == {
        "entries",
        "max_entries",
        "ttl_seconds",
        "hits",
        "misses",
        "hit_rate",
        "evictions",
    }
    assert stats["entries"] == 2
    assert stats["max_entries"] == 2
    assert stats["hits"] == 2
    assert stats["misses"] == 2
    assert stats["hit_rate"] == 0.5
    assert stats["evictions"] == 1

    assert cache.clear("p1") == 1
    assert cache.clear() == 1
    assert cache.stats()["entries"] == 0

    # TTL expiration evicts stale entry.
    short_cache = WhiteboxIndexCache(max_entries=4, ttl_seconds=0.01)
    with patch("app.services.nornelle_whitebox.time.monotonic", side_effect=[100.0, 100.05, 100.06]):
        short_cache.put("p1", "fp1", snap)
        assert short_cache.get("p1", "fp1") is None
        assert short_cache.stats()["evictions"] == 1


def test_parse_unified_diff_variants_and_size_limit():
    diff_text = """diff --git a/app/added.py b/app/added.py
new file mode 100644
--- /dev/null
+++ b/app/added.py
@@ -0,0 +1,2 @@
+def new_fn():
+    return 1
diff --git a/app/deleted.py b/app/deleted.py
deleted file mode 100644
--- a/app/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def old_fn():
-    return 0
diff --git a/app/old_name.py b/app/new_name.py
similarity index 80%
rename from app/old_name.py
rename to app/new_name.py
--- a/app/old_name.py
+++ b/app/new_name.py
@@ -1,3 +1,3 @@
 def moved(x):
--- removed comment
+    return x + 1
\\ No newline at end of file
diff --git a/../../etc/passwd b/../../etc/passwd
--- a/../../etc/passwd
+++ b/../../etc/passwd
@@ -1 +1 @@
-root
+pwn
"""
    files = parse_unified_diff(diff_text)
    assert len(files) == 3

    added, deleted, renamed = files
    assert added["path"] == "app/added.py"
    assert added["added"] is True
    assert added["deleted"] is False
    assert added["hunks"][0]["added_lines"] == [1, 2]

    assert deleted["path"] == "app/deleted.py"
    assert deleted["deleted"] is True
    assert deleted["hunks"][0]["removed_lines"] == [1, 2]
    assert deleted["hunks"][0]["anchor_lines"] == []

    assert renamed["old_path"] == "app/old_name.py"
    assert renamed["new_path"] == "app/new_name.py"
    assert renamed["path"] == "app/new_name.py"
    # "--- removed comment" inside an active hunk must be parsed as a deleted line, not a new file header.
    assert renamed["hunks"][0]["removed_lines"] == [2]
    assert renamed["hunks"][0]["added_lines"] == [2]
    assert renamed["hunks"][0]["anchor_lines"] == [2]

    # >16 MiB must raise ValueError.
    with pytest.raises(ValueError, match="16777216"):
        parse_unified_diff("a" * (16 * 1024 * 1024 + 1))


def test_diff_cone_bidirectional_routes_sinks_both_and_truncation(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("proj-dc", repo)

    # Edit fetch_order_rows in app/service.py:
    # - direct: fetch_order_rows
    # - upstream_caller: build_export (hop 1), export_order (hop 2)
    # - downstream_callee: run_order_query (hop 1), write_export_file (hop 1)
    # - impacted_routes: GET /api/orders/{id}/export
    # - impacted_sinks: sql_exec + file_write in app/db.py
    diff = """diff --git a/app/service.py b/app/service.py
--- a/app/service.py
+++ b/app/service.py
@@ -4,3 +4,4 @@
 def fetch_order_rows(cursor, order_id: str, export_fmt: str):
     rows = run_order_query(cursor, order_id)
+    _ = export_fmt
     if export_fmt == "file":
"""
    cone = compute_diff_cone_from_snapshot(snap, {"unified_diff": diff})
    assert cone["changed_files"] == ["app/service.py"]
    assert "app/orders.py" in cone["impacted_files"]
    assert "app/db.py" in cone["impacted_files"]

    by_name_rel = {s["name"]: (s["relation"], s["hops"]) for s in cone["impacted_symbols"]}
    assert by_name_rel["fetch_order_rows"] == ("direct", 0)
    assert by_name_rel["build_export"] == ("upstream_caller", 1)
    assert by_name_rel["export_order"] == ("upstream_caller", 2)
    assert by_name_rel["run_order_query"] == ("downstream_callee", 1)
    assert by_name_rel["write_export_file"] == ("downstream_callee", 1)

    route_paths = {(r["method"], r["path"], r["hops"]) for r in cone["impacted_routes"]}
    assert ("GET", "/api/orders/{id}/export", 2) in route_paths

    sink_kinds = {(s["sink_kind"], s["hops"]) for s in cone["impacted_sinks"]}
    assert ("sql_exec", 1) in sink_kinds
    assert ("file_write", 1) in sink_kinds
    assert cone["truncated"] is False

    # Honoring max_reverse_hops=0 / max_forward_hops=0 sets truncated=True and stops at hop 0.
    zero_cone = compute_diff_cone_from_snapshot(
        snap,
        DiffConeRequestModel(unified_diff=diff, max_reverse_hops=0, max_forward_hops=0),
    )
    assert zero_cone["max_reverse_hops"] == 0
    assert zero_cone["max_forward_hops"] == 0
    assert zero_cone["truncated"] is True
    assert all(s["hops"] == 0 for s in zero_cone["impacted_symbols"])

    # Truncation via max_nodes=1.
    node_cap_cone = compute_diff_cone_from_snapshot(
        snap, DiffConeRequestModel(unified_diff=diff, max_nodes=1)
    )
    assert node_cap_cone["truncated"] is True

    # Editing a guard function impacts routes referencing that guard.
    guard_diff = """diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -6,2 +6,3 @@
 def require_admin(authorization: str = "") -> dict:
+    pass
     claims = verify_jwt_claim(authorization)
"""
    guard_cone = compute_diff_cone_from_snapshot(snap, {"unified_diff": guard_diff})
    assert any(r["path"] == "/api/orders/{id}/export" for r in guard_cone["impacted_routes"])

    # Verify relation="both" on a cyclic call graph (a <-> b, edit c where c calls a and b calls c).
    cycle_repo = tmp_path / "cycle"
    cycle_repo.mkdir()
    (cycle_repo / "cyc.py").write_text(
        """def alpha():
    beta()

def beta():
    gamma()

def gamma():
    alpha()
""",
        encoding="utf-8",
    )
    cyc_snap = build_snapshot_from_directory("cyc", cycle_repo)
    cyc_diff = """diff --git a/cyc.py b/cyc.py
--- a/cyc.py
+++ b/cyc.py
@@ -1,2 +1,2 @@
 def alpha():
-    beta()
+    beta()  # tweak
"""
    cyc_cone = compute_diff_cone_from_snapshot(cyc_snap, {"unified_diff": cyc_diff})
    cyc_rels = {s["name"]: s["relation"] for s in cyc_cone["impacted_symbols"]}
    assert cyc_rels["alpha"] == "direct"
    assert cyc_rels["beta"] == "both"
    assert cyc_rels["gamma"] == "both"


def test_export_call_graph_contract_and_caps(tmp_path: Path):
    repo = _write_sample_repo(tmp_path / "repo")
    snap = build_snapshot_from_directory("proj-cg", repo)

    cg = export_call_graph_from_snapshot(snap)
    assert set(cg.keys()) == {"symbols", "edges", "routes", "sinks"}
    assert cg["symbols"]
    assert cg["edges"]
    assert cg["routes"]
    assert cg["sinks"]
    assert set(cg["symbols"][0].keys()) == {"id", "name", "file_path", "start_line", "end_line", "kind"}
    assert set(cg["edges"][0].keys()) == {"caller", "callee", "kind"}
    assert set(cg["routes"][0].keys()) == {"method", "path", "symbol_id", "guards"}
    assert set(cg["sinks"][0].keys()) == {"symbol_id", "sink_kind", "file_path", "line", "severity"}

    # No host path leaks anywhere in call graph export.
    _assert_no_host_path(json.dumps(cg), repo)

    capped = export_call_graph_from_snapshot(snap, max_symbols=2, max_edges=1)
    assert len(capped["symbols"]) == 2
    assert len(capped["edges"]) <= 1
    exported_ids = {s["id"] for s in capped["symbols"]}
    assert all(e["caller"] in exported_ids and e["callee"] in exported_ids for e in capped["edges"])
    assert all(sk["symbol_id"] in exported_ids for sk in capped["sinks"])


@pytest.mark.asyncio
async def test_async_zip_and_repository_project_flows(tmp_path: Path):
    clear_whitebox_cache()
    repo = _write_sample_repo(tmp_path / "repo")
    zip_bytes = _make_zip_bytes(repo, wrap_dir="sample-main")

    @asynccontextmanager
    async def fake_open_zip(_pid: str, _owner_id: str):
        yield io.BytesIO(zip_bytes)

    zip_project = SimpleNamespace(
        id="zip-proj-1",
        owner_id="u-1",
        source_type="zip",
        repository_url=None,
        repository_type=None,
        default_branch=None,
    )
    user = _make_user()
    db = _make_mock_db()

    with patch.object(wb, "open_project_zip", fake_open_zip):
        res1, hit1 = await compute_project_reverse_slice_with_meta(
            db, zip_project, user, {"method": "GET", "path": "/api/orders/77/export"}
        )
        res2 = await compute_project_reverse_slice(
            db, zip_project, user, {"method": "GET", "path": "/api/orders/77/export"}
        )
        diff = """diff --git a/app/service.py b/app/service.py
--- a/app/service.py
+++ b/app/service.py
@@ -4,2 +4,3 @@
 def fetch_order_rows(cursor, order_id: str, export_fmt: str):
+    # change
     rows = run_order_query(cursor, order_id)
"""
        cone, cone_hit = await compute_project_diff_cone_with_meta(
            db, zip_project, user, {"unified_diff": diff}
        )
        cone2 = await compute_project_diff_cone(db, zip_project, user, {"unified_diff": diff})
        cg = await export_project_call_graph(db, zip_project, user)

    assert hit1 is False
    assert res1["route"] == "GET /api/orders/{id}/export"
    assert res2["route"] == res1["route"]
    assert cone_hit is True
    assert "app/service.py" in cone["changed_files"]
    assert cone2["direct_symbols"] == cone["direct_symbols"]
    assert cg["routes"]

    stats = get_whitebox_cache_stats()
    assert stats["hits"] >= 3
    assert clear_whitebox_cache("zip-proj-1") == 1

    # Repository project path: reads UserConfig tokens, calls load_project_workspace & cleanup_workspace,
    # and caches subsequent calls without re-cloning.
    repo_project = SimpleNamespace(
        id="repo-proj-1",
        owner_id="u-1",
        source_type="repository",
        repository_url="https://github.com/org/repo.git",
        repository_type="github",
        default_branch="main",
    )
    repo_db = _make_mock_db({"githubToken": "ghp_test_token_value"})
    load_mock = AsyncMock(return_value=(str(repo), "a" * 40))
    cleanup_mock = MagicMock()

    with (
        patch.object(wb, "validate_git_url", return_value=True),
        patch.object(wb, "repository_token", return_value="ghp_test_token_value"),
        patch.object(wb, "load_project_workspace", load_mock),
        patch.object(wb, "cleanup_workspace", cleanup_mock),
    ):
        r1, h1 = await compute_project_reverse_slice_with_meta(
            repo_db, repo_project, user, {"method": "GET", "path": "/api/orders/12/export"}
        )
        r2, h2 = await compute_project_reverse_slice_with_meta(
            repo_db, repo_project, user, {"method": "GET", "path": "/api/orders/12/export"}
        )

    assert h1 is False
    assert h2 is True
    assert r1["route"] == "GET /api/orders/{id}/export"
    assert r2["route"] == r1["route"]
    assert load_mock.await_count == 1
    assert load_mock.await_args.kwargs["github_token"] == "ghp_test_token_value"
    assert load_mock.await_args.kwargs["with_fingerprint"] is True
    assert cleanup_mock.call_count == 1
    clear_whitebox_cache()
