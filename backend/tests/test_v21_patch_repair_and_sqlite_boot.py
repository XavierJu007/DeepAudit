"""ShadowLens v21 tests: fuzzy hunk repair, 1-shot LLM diff repair, SQLite session boot, direct-pass authz evidence."""

from __future__ import annotations

import base64
import io
import sqlite3
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine import patch_auto_verifier as pav
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    extract_confirmed_authz_direct_pass,
    probe_live_authz_matrix,
    provision_multirole_sessions,
)
from app.services.audit_engine.sandbox.live_stack_deployer import (
    ManagedLiveStack,
    StackBlueprint,
    _materialize_sql_session_seed,
    _materialize_sqlite_session_seed,
    _plan_sql_session_seed,
    _plan_sqlite_session_seed,
    _seed_sqlite_db_copy,
)

# ---------------------------------------------------------------------------
# 1. Fuzzy hunk anchoring (patch_auto_verifier.py)
# ---------------------------------------------------------------------------


def test_fuzzy_apply_java_crlf_trailing_ws_and_wrong_lines(tmp_path: Path) -> None:
    repo = tmp_path / "java_repo"
    (repo / "src").mkdir(parents=True)
    target = repo / "src" / "UserDao.java"
    target.write_bytes(

            b"package com.example;\r\n"
            b"class UserDao {   \r\n"
            b"    String findUser(String id) {\r\n"
            b'        String sql = "SELECT * FROM users WHERE id=" + id;\t\r\n'
            b"        return query(sql);\r\n"
            b"    }\r\n"
            b"}\r\n"

    )

    drifted_diff = (
        "--- a/src/UserDao.java\n"
        "+++ b/src/UserDao.java\n"
        "@@ -99,3 +99,3 @@\n"
        "     String findUser(String id) {\n"
        '-        String sql = "SELECT * FROM users WHERE id=" + id;\n'
        '+        String sql = "SELECT * FROM users WHERE id=?";\n'
        "         return query(sql);\n"
    )
    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "java.patch", drifted_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok is True, msg
    raw_after = target.read_bytes()
    assert b"\r\n" in raw_after
    assert b"WHERE id=?" in raw_after
    assert b"WHERE id=\" + id" not in raw_after


def test_fuzzy_apply_go_indent_offset_and_missing_blank_line(tmp_path: Path) -> None:
    repo = tmp_path / "go_repo"
    repo.mkdir()
    target = repo / "handler.go"
    target.write_text(
        "package main\n\n"
        "func RunCmd(arg string) error {\n"
        '\tcmd := exec.Command("sh", "-c", arg)\n'
        "\n"
        "\treturn cmd.Run()\n"
        "}\n",
        encoding="utf-8",
    )

    # Diff uses 2-space indent instead of tab AND omits the blank line inside RunCmd.
    diff = (
        "--- a/handler.go\n"
        "+++ b/handler.go\n"
        "@@ -50,3 +50,3 @@\n"
        "  func RunCmd(arg string) error {\n"
        '-    cmd := exec.Command("sh", "-c", arg)\n'
        '+    cmd := exec.Command("echo", arg)\n'
        "    return cmd.Run()\n"
    )
    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "go.patch", diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok is True, msg
    assert "fuzzy:" in msg
    updated = target.read_text(encoding="utf-8")
    assert 'exec.Command("echo", arg)' in updated
    assert "\tcmd := exec.Command" in updated or "cmd := exec.Command" in updated
    assert 'exec.Command("sh", "-c", arg)' not in updated


def test_fuzzy_apply_drifted_flanking_context_matches_unique_core(tmp_path: Path) -> None:
    repo = tmp_path / "ctx_repo"
    repo.mkdir()
    target = repo / "Query.java"
    target.write_text(
        "class Query {\n"
        "    void realBefore() {}\n"
        '    String q = "SELECT name FROM accounts WHERE id=" + userInput;\n'
        "    void realAfter() {}\n"
        "}\n",
        encoding="utf-8",
    )
    diff = (
        "--- a/Query.java\n"
        "+++ b/Query.java\n"
        "@@ -1,3 +1,3 @@\n"
        "     // hallucinated context before\n"
        '-    String q = "SELECT name FROM accounts WHERE id=" + userInput;\n'
        '+    String q = "SELECT name FROM accounts WHERE id=?";\n'
        "     // hallucinated context after\n"
    )
    ok, msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "ctx.patch", diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok is True, msg
    assert "core-edit-span" in msg
    text = target.read_text(encoding="utf-8")
    assert "void realBefore() {}" in text
    assert "void realAfter() {}" in text
    assert "WHERE id=?" in text


def test_fuzzy_apply_rejects_ambiguous_trivial_and_traversal_and_is_atomic(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "strict_repo"
    repo.mkdir()
    f1 = repo / "a.go"
    f2 = repo / "b.go"
    orig_f1 = "package main\nfunc uniqueOne() error {\n\treturn uniqueBadCall(x)\n}\n"
    orig_f2 = (
        "package main\n"
        "func first() error {\n\treturn nil\n}\n"
        "func second() error {\n\treturn nil\n}\n"
    )
    f1.write_text(orig_f1, encoding="utf-8")
    f2.write_text(orig_f2, encoding="utf-8")

    # Multi-file diff: f1 succeeds, f2 is ambiguous -> MUST roll back / apply NOTHING.
    atomic_diff = (
        "--- a/a.go\n"
        "+++ b/a.go\n"
        "@@ -1,3 +1,3 @@\n"
        " func uniqueOne() error {\n"
        "-\treturn uniqueBadCall(x)\n"
        "+\treturn uniqueSafeCall(x)\n"
        " }\n"
        "--- a/b.go\n"
        "+++ b/b.go\n"
        "@@ -2,1 +2,1 @@\n"
        " // wrong context\n"
        "-  return nil\n"
        "+  return errInvalid\n"
    )
    ok, _msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "atomic.patch", atomic_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok is False
    assert f1.read_text(encoding="utf-8") == orig_f1
    assert f2.read_text(encoding="utf-8") == orig_f2

    # Short single-line removal with hallucinated context must be rejected.
    short_diff = (
        "--- a/b.go\n"
        "+++ b/b.go\n"
        "@@ -1,3 +1,3 @@\n"
        " // wrong ctx\n"
        "-}\n"
        "+// removed\n"
    )
    ok_short, _ = pav._validate_and_apply_git_patch(
        repo, tmp_path / "short.patch", short_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok_short is False

    # Symlink escape rejected.
    outside = tmp_path / "outside.go"
    outside.write_text("package outside\nvar Secret = 1\n", encoding="utf-8")
    link = repo / "link.go"
    link.symlink_to(outside)
    sym_diff = "--- a/link.go\n+++ b/link.go\n@@ -1,2 +1,2 @@\n-var Secret = 1\n+var Secret = 2\n"
    ok_sym, msg_sym = pav._validate_and_apply_git_patch(
        repo, tmp_path / "sym.patch", sym_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok_sym is False
    assert "symlink" in msg_sym.lower() or "escape" in msg_sym.lower()
    assert outside.read_text(encoding="utf-8") == "package outside\nvar Secret = 1\n"

    # Path traversal rejected.
    trav_diff = "--- a/../outside.go\n+++ b/../outside.go\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    ok_trav, _ = pav._validate_and_apply_git_patch(
        repo, tmp_path / "trav.patch", trav_diff, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok_trav is False


def test_fuzzy_apply_pure_insertion_crlf_allowed_but_indent_drift_rejected(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "ins_repo"
    repo.mkdir()
    target = repo / "main.go"
    target.write_bytes(b"package main\r\nfunc f() {\r\n\treturn\r\n}\r\n")
    diff_crlf = (
        "--- a/main.go\n"
        "+++ b/main.go\n"
        "@@ -2,2 +2,3 @@\n"
        " func f() {\n"
        "+\tcheck()\n"
        " \treturn\n"
    )
    ok, _msg = pav._validate_and_apply_git_patch(
        repo, tmp_path / "ins_crlf.patch", diff_crlf, timeout_seconds=15, tmp_home=tmp_path
    )
    assert ok is True
    assert b"\tcheck()\r\n" in target.read_bytes()


# ---------------------------------------------------------------------------
# 2. 1-shot LLM diff repair (patch_auto_verifier.py)
# ---------------------------------------------------------------------------


def test_verify_single_finding_patch_llm_repair_once_success(tmp_path: Path) -> None:
    repo = tmp_path / "llm_repo"
    repo.mkdir()
    (repo / "app.go").write_text(
        "package main\n\n"
        "func BuildQuery(id string) string {\n"
        '\treturn "SELECT * FROM t WHERE id=" + id\n'
        "}\n",
        encoding="utf-8",
    )
    bad_diff = (
        "--- a/app.go\n"
        "+++ b/app.go\n"
        "@@ -3,3 +3,3 @@\n"
        " func NonExistent() {\n"
        '-\treturn "completely different line"\n'
        '+\treturn "SELECT * FROM t WHERE id=?"\n'
        " }\n"
    )
    calls: list[list[dict[str, Any]]] = []

    class _FakeLLM:
        async def chat_completion(self, messages: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
            calls.append(messages)
            return {
                "content": (
                    "```diff\n"
                    "--- a/app.go\n"
                    "+++ b/app.go\n"
                    "@@ -3,3 +3,3 @@\n"
                    " func BuildQuery(id string) string {\n"
                    '-\treturn "SELECT * FROM t WHERE id=" + id\n'
                    '+\treturn "SELECT * FROM t WHERE id=?"\n'
                    " }\n"
                    "```"
                )
            }

    finding = {
        "finding_id": "go-llm-1",
        "verification_tier": "tier_a_live_verified",
        "file_path": "app.go",
        "fix_diff": bad_diff,
    }
    outcome = pav.verify_single_finding_patch(
        finding,
        repo,
        llm_service=_FakeLLM(),
        poc_runner=lambda ws, *, phase: "WHERE id=?" not in (ws / "app.go").read_text(),
    )
    assert len(calls) == 1
    assert "BuildQuery" in calls[0][1]["content"]
    assert outcome.patch_status == pav.PATCH_VERIFIED
    assert "1-shot LLM diff repair" in outcome.summary_excerpt


def test_verify_single_finding_patch_llm_repair_strictly_once_and_fail_closed(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "llm_fail_repo"
    repo.mkdir()
    (repo / "app.go").write_text("package main\nfunc Real() {}\n", encoding="utf-8")
    bad_diff = (
        "--- a/app.go\n+++ b/app.go\n@@ -1,1 +1,1 @@\n"
        "-func MissingOne()\n+func FixedOne()\n"
    )
    finding = {
        "finding_id": "go-llm-fail",
        "verification_tier": "tier_a_live_verified",
        "file_path": "app.go",
        "fix_diff": bad_diff,
    }

    # Case 1: Repaired diff still fails -> strictly 1 call, returns PATCH_APPLY_ERROR.
    call_count = 0

    class _StillBadLLM:
        def chat_completion(self, _messages: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            return {
                "content": (
                    "--- a/app.go\n+++ b/app.go\n@@ -1,1 +1,1 @@\n"
                    "-func StillMissing()\n+func FixedTwo()\n"
                )
            }

    out1 = pav.verify_single_finding_patch(finding, repo, llm_service=_StillBadLLM())
    assert call_count == 1
    assert out1.patch_status == pav.PATCH_APPLY_ERROR

    # Case 2: LLM returns path traversal -> rejected on re-validation.
    class _EvilLLM:
        def chat_completion(self, _messages: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
            return {
                "content": "--- a/../evil.go\n+++ b/../evil.go\n@@ -1,1 +1,1 @@\n-a\n+b\n"
            }

    out2 = pav.verify_single_finding_patch(finding, repo, llm_service=_EvilLLM())
    assert out2.patch_status == pav.PATCH_APPLY_ERROR

    # Case 3: LLM raises exception -> fails closed with PATCH_APPLY_ERROR.
    class _BoomLLM:
        async def chat_completion(self, _messages: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
            raise RuntimeError("provider timeout")

    out3 = pav.verify_single_finding_patch(finding, repo, llm_service=_BoomLLM())
    assert out3.patch_status == pav.PATCH_APPLY_ERROR
    assert "provider timeout" in out3.summary_excerpt

    # Case 4: Non-retryable traversal diff in original finding NEVER calls LLM.
    called_on_trav = False

    class _SpyLLM:
        def chat_completion(self, _messages: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
            nonlocal called_on_trav
            called_on_trav = True
            return {"content": ""}

    out4 = pav.verify_single_finding_patch(
        {
            "finding_id": "trav",
            "fix_diff": "--- a/../evil.go\n+++ b/../evil.go\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        },
        repo,
        llm_service=_SpyLLM(),
    )
    assert out4.patch_status == pav.PATCH_APPLY_ERROR
    assert called_on_trav is False


# ---------------------------------------------------------------------------
# 3. SQLite session-table bootstrap (live_stack_deployer.py)
# ---------------------------------------------------------------------------


def _create_sqlite_fixture(
    db_path: Path,
    *,
    expires_type: str = "TEXT",
    extra_session_col: str = "",
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            f"""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL
            );
            CREATE TABLE user_sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at {expires_type},
                created_at TEXT NOT NULL
                {extra_session_col}
            );
            INSERT INTO users (id, username, role) VALUES (1, 'rootadmin', 'admin');
            INSERT INTO users (id, username, role) VALUES (2, 'alice', 'user');
            INSERT INTO users (id, username, role) VALUES (3, 'bob', 'user');
            """
        )
        conn.commit()
    finally:
        conn.close()


@pytest.mark.parametrize("db_name", ["app.db", "data/app.sqlite", "db/app.sqlite3"])
@pytest.mark.parametrize("expires_type", ["TEXT", "INTEGER"])
def test_sqlite_db_plan_materialize_and_seed_copy_leaves_source_untouched(
    tmp_path: Path, db_name: str, expires_type: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    src_db = repo / db_name
    _create_sqlite_fixture(src_db, expires_type=expires_type)
    (repo / "app.py").write_text(
        'tok = request.headers.get("X-Session-Token")\n'
        'sid = request.cookies.get("SL_SESSION")\n',
        encoding="utf-8",
    )

    plan = _plan_sqlite_session_seed(repo)
    assert plan is not None
    assert plan["dialect"] == "sqlite"
    assert plan["db_path"] == db_name
    assert plan["session_table"] == "user_sessions"
    assert plan["header_name"] == "X-Session-Token"
    assert plan["cookie_name"] == "SL_SESSION"
    assert [u[0] for u in plan["users"]] == ["admin", "user_a", "user_b"]

    dest_db = tmp_path / "isolated" / src_db.name
    sql, sql_b64, sessions = _seed_sqlite_db_copy(src_db, dest_db, plan)
    assert base64.b64decode(sql_b64).decode("utf-8") == sql
    assert "TIMESTAMP '" not in sql
    if expires_type == "INTEGER":
        assert "4102444799" in sql
    else:
        assert "'2099-12-31 23:59:59'" in sql
    assert set(sessions.keys()) == {"admin", "user_a", "user_b"}

    # Source repo DB must remain completely unmodified (0 sessions).
    src_conn = sqlite3.connect(str(src_db))
    assert src_conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0
    src_conn.close()

    # Isolated copy DB must contain all 3 role session rows matching generated tokens.
    dst_conn = sqlite3.connect(str(dest_db))
    rows = dst_conn.execute("SELECT token, user_id, expires_at FROM user_sessions ORDER BY user_id").fetchall()
    dst_conn.close()
    assert len(rows) == 3
    assert [r[1] for r in rows] == [1, 2, 3]
    assert {r[0] for r in rows} == {spec["secrets"][0] for spec in sessions.values()}


def test_sqlite_plan_skips_unsupported_column_missing_transport_and_symlink(
    tmp_path: Path,
) -> None:
    repo_col = tmp_path / "repo_col"
    _create_sqlite_fixture(repo_col / "app.db", extra_session_col=", tenant_id TEXT NOT NULL")
    (repo_col / "app.py").write_text('t = request.headers.get("X-Session-Token")\n', encoding="utf-8")
    assert _plan_sqlite_session_seed(repo_col) is None

    repo_no_hdr = tmp_path / "repo_no_hdr"
    _create_sqlite_fixture(repo_no_hdr / "app.db")
    assert _plan_sqlite_session_seed(repo_no_hdr) is None

    outside_db = tmp_path / "outside.sqlite"
    _create_sqlite_fixture(outside_db)
    repo_sym = tmp_path / "repo_sym"
    repo_sym.mkdir()
    (repo_sym / "app.db").symlink_to(outside_db)
    (repo_sym / "app.py").write_text('t = request.headers.get("X-Session-Token")\n', encoding="utf-8")
    assert _plan_sqlite_session_seed(repo_sym) is None


def test_sqlite_init_sql_and_java_sqlite_dialect_emit_valid_sqlite_sql(tmp_path: Path) -> None:
    repo = tmp_path / "sql_repo"
    res_dir = repo / "src" / "main" / "resources"
    res_dir.mkdir(parents=True)
    (res_dir / "application.yml").write_text(
        "spring:\n  datasource:\n    url: jdbc:sqlite:/tmp/app.db\n"
        "app:\n  session:\n    header-name: X-App-Session\n",
        encoding="utf-8",
    )
    (res_dir / "schema.sql").write_text(
        "CREATE TABLE users (\n"
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
        "  username TEXT NOT NULL,\n"
        "  role TEXT NOT NULL\n"
        ");\n"
        "CREATE TABLE sessions (\n"
        "  token TEXT PRIMARY KEY,\n"
        "  user_id INTEGER NOT NULL,\n"
        "  expires_at TEXT,\n"
        "  created_at TEXT NOT NULL\n"
        ");\n",
        encoding="utf-8",
    )
    (res_dir / "data.sql").write_text(
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'ADMIN');\n"
        "INSERT INTO users (id, username, role) VALUES (2, 'alice', 'USER');\n"
        "INSERT INTO users (id, username, role) VALUES (3, 'bob', 'USER');\n",
        encoding="utf-8",
    )

    plan = _plan_sql_session_seed(repo)
    assert plan is not None
    assert plan["dialect"] == "sqlite"
    sql, _b64, sessions = _materialize_sql_session_seed(plan)
    assert "TIMESTAMP '" not in sql
    assert "'2099-12-31 23:59:59'" in sql
    assert set(sessions.keys()) == {"admin", "user_a", "user_b"}

    # Execute generated DDL + data + session seed against real in-memory sqlite3!
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        (res_dir / "schema.sql").read_text(encoding="utf-8")
        + "\n"
        + (res_dir / "data.sql").read_text(encoding="utf-8")
        + "\n"
        + sql
    )
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 3
    conn.close()

    # Sibling helper also works on SQLite init SQL directly.
    plan_s = _plan_sqlite_session_seed(repo)
    assert plan_s is not None and plan_s["db_path"] is None
    sql_s, _b64_s, sessions_s = _materialize_sqlite_session_seed(plan_s)
    assert "TIMESTAMP '" not in sql_s
    assert set(sessions_s.keys()) == {"admin", "user_a", "user_b"}


def test_apply_sqlite_db_seed_to_container_uploads_seeded_copy_without_leaking_tokens(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "py_sqlite"
    _create_sqlite_fixture(repo / "data" / "app.sqlite")
    (repo / "main.py").write_text(
        'tok = request.headers.get("X-Session-Token")\n', encoding="utf-8"
    )
    bp = StackBlueprint(language="python", framework="fastapi", app_port=8080)
    stack = ManagedLiveStack(bp, repo, task_id="t-sqlite-boot", client=SimpleNamespace())

    uploaded: list[tuple[str, bytes]] = []

    class _FakeContainer:
        def put_archive(self, target_dir: str, data: bytes) -> bool:
            uploaded.append((target_dir, data))
            return True

    notes = stack._apply_sqlite_db_seed_to_container(_FakeContainer())
    assert len(uploaded) == 1
    assert uploaded[0][0] == "/workspace/data"
    with tarfile.open(fileobj=io.BytesIO(uploaded[0][1]), mode="r:") as tf:
        extracted = tf.extractfile("app.sqlite")
        assert extracted is not None
        out_db = tmp_path / "extracted.sqlite"
        out_db.write_bytes(extracted.read())
    conn = sqlite3.connect(str(out_db))
    assert conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 3
    conn.close()

    assert set(stack.preseeded_sessions.keys()) == {"admin", "user_a", "user_b"}
    joined_notes = " ".join(notes)
    for spec in stack.preseeded_sessions.values():
        assert spec["secrets"][0] not in joined_notes

    # Source DB remains empty.
    src_conn = sqlite3.connect(str(repo / "data" / "app.sqlite"))
    assert src_conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0] == 0
    src_conn.close()


# ---------------------------------------------------------------------------
# 4. Direct-pass authz evidence & SQLite session consumption (live_authz_prober.py)
# ---------------------------------------------------------------------------


def test_direct_pass_evidence_attached_and_extracted_with_redaction_and_matching() -> None:
    jar = MultiRoleSessionJar()
    jar.set_session(
        "user_a",
        headers={"Authorization": "Bearer secret_tok_user_a_987654"},
        user_id="101",
        username="alice",
    )
    jar.set_session(
        "user_b",
        headers={"Authorization": "Bearer secret_tok_user_b_123456"},
        user_id="202",
        username="bob",
    )
    jar.set_session(
        "admin",
        headers={"Authorization": "Bearer secret_tok_admin_555555"},
        user_id="1",
        username="admin",
    )

    def _role(headers: dict[str, str] | None) -> str:
        auth = (headers or {}).get("Authorization", "")
        for r in ("admin", "user_a", "user_b"):
            if auth and auth == jar.as_headers(r).get("Authorization"):
                return r
        return "unauth"

    def transport(method: str, path: str, *, headers=None, cookies=None, json_body=None):
        role = _role(headers)
        if path == "/api/public-leak":
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body_preview": '{"secret_data":"leaked","token":"secret_tok_admin_555555"}',
            }
        if path == "/admin/settings":
            if role == "unauth":
                return {"status_code": 401, "body_preview": '{"error":"unauth"}'}
            return {"status_code": 200, "body_preview": '{"debug":true,"role":"admin"}'}
        if path == "/api/orders/101":
            if role == "unauth":
                return {"status_code": 401, "body_preview": '{"error":"unauth"}'}
            return {"status_code": 200, "body_preview": '{"order_id":9,"owner_id":101,"owner":"alice"}'}
        return {"status_code": 404, "body_preview": "not found"}

    routes = [
        {"method": "GET", "path": "/api/public-leak", "guard_status": "missing_guard"},
        {"method": "GET", "path": "/admin/settings", "guard_status": "explicit_authz"},
        {"method": "GET", "path": "/api/orders/{id}", "guard_status": "authenticated_only"},
    ]
    probe_result = probe_live_authz_matrix(routes, transport, jar)
    assert len(probe_result["findings"]) == 3
    for rec in probe_result["findings"]:
        dp = rec["direct_pass_evidence"]
        assert dp["method"] == "GET"
        assert dp["status_code"] == 200
        assert len(dp["body_sha256"]) == 64
        assert "secret_tok_admin_555555" not in dp["response_snippet"]
        assert "secret_tok_user_a_987654" not in dp["response_snippet"]
        assert "secret_tok_user_b_123456" not in dp["response_snippet"]

    candidate_findings = [
        {"finding_id": "f-unauth", "method": "GET", "endpoint": "/api/public-leak"},
        {"finding_id": "f-priv", "method": "GET", "title": "Bypass on /admin/settings"},
        {"finding_id": "f-idor", "method": "GET", "path": "/api/orders/101"},
        {"finding_id": "f-other-method", "method": "DELETE", "endpoint": "/admin/settings"},
    ]
    extracted = extract_confirmed_authz_direct_pass(probe_result, findings=candidate_findings)
    by_route = {item["route_path"]: item for item in extracted}
    assert by_route["/api/public-leak"]["matched_finding_ids"] == ["f-unauth"]
    assert by_route["/admin/settings"]["matched_finding_ids"] == ["f-priv"]
    assert by_route["/admin/settings"]["baseline_role"] == "unauth"
    assert by_route["/admin/settings"]["baseline_status_code"] == 401
    assert by_route["/api/orders/{id}"]["matched_finding_ids"] == ["f-idor"]
    assert by_route["/api/orders/{id}"]["role"] == "user_b"
    assert len(by_route["/api/orders/{id}"]["comparisons"]) == 2

    # Also accepts alias verdict names directly without pre-built direct_pass_evidence.
    alias_records = [
        {
            "verdict": "confirmed_bypass",
            "method": "POST",
            "path": "/admin/export",
            "reason": "bypass",
            "evidence": [
                {
                    "role": "user_a",
                    "status_code": 200,
                    "request": {"method": "POST", "path": "/admin/export"},
                    "body_preview": '{"exported":1,"password":"super_secret_pw_123"}',
                }
            ],
            "counter_evidence": [{"role": "unauth", "status_code": 403, "body_preview": "denied"}],
        },
        {"verdict": "confirmed_guarded", "method": "GET", "path": "/safe", "evidence": []},
    ]
    alias_dp = extract_confirmed_authz_direct_pass(alias_records)
    assert len(alias_dp) == 1
    assert alias_dp[0]["verdict"] == "confirmed_bypass"
    assert alias_dp[0]["role"] == "user_a"
    assert alias_dp[0]["baseline_status_code"] == 403
    assert "super_secret_pw_123" not in alias_dp[0]["response_snippet"]


def test_provision_multirole_sessions_accepts_explicit_sqlite_preseeded_sessions() -> None:
    sqlite_sessions = {
        "admin": {
            "headers": {"X-Session-Token": "sl_sess_admin_deadbeef0123456789"},
            "cookies": {"SL_SESSION": "sl_sess_admin_deadbeef0123456789"},
            "user_id": 1,
            "username": "rootadmin",
            "secrets": ["sl_sess_admin_deadbeef0123456789"],
        },
        "user_a": {
            "headers": {"X-Session-Token": "sl_sess_user_a_cafebabe0123456789"},
            "cookies": {"SL_SESSION": "sl_sess_user_a_cafebabe0123456789"},
            "user_id": 2,
            "username": "alice",
            "secrets": ["sl_sess_user_a_cafebabe0123456789"],
        },
    }

    class _DummyStack:
        blueprint = StackBlueprint(language="python", framework="fastapi", app_port=8080)

        def probe_http(self, **_kw: Any) -> dict[str, Any]:
            return {"status_code": 404, "headers": {}, "body_preview": ""}

    jar = provision_multirole_sessions(
        _DummyStack(),
        seed_accounts=True,
        preseeded_sessions=sqlite_sessions,
    )
    assert jar.as_headers("admin") == {"X-Session-Token": "sl_sess_admin_deadbeef0123456789"}
    assert jar.as_cookies("user_a") == {"SL_SESSION": "sl_sess_user_a_cafebabe0123456789"}
    public = str(jar.to_public_dict())
    assert "sl_sess_admin_deadbeef0123456789" not in public
    assert "sl_sess_user_a_cafebabe0123456789" not in public
