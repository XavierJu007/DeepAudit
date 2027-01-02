"""Wave 19b Shard 1 coverage tests for live_stack sql_and_session_seed and language_blueprints."""

from __future__ import annotations

import ast
import base64
import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine import live_authz_prober
from app.services.audit_engine.sandbox import live_stack_deployer as lsd
from app.services.audit_engine.sandbox.live_stack import language_blueprints as lb
from app.services.audit_engine.sandbox.live_stack import sql_and_session_seed as seed


def _make_sqlite_auth_db(
    db_path: Path,
    *,
    with_users: bool = True,
    with_sessions: bool = True,
    wal_mode: bool = False,
    with_weird_objects: bool = False,
    extra_not_null_session_col: bool = False,
    int_timestamps: bool = False,
    created_required: bool = False,
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        if wal_mode:
            conn.execute("PRAGMA journal_mode=WAL;")
        if with_weird_objects:
            conn.execute('CREATE TABLE "bad-table" (id INTEGER PRIMARY KEY);')
            conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(body);")
        if with_users:
            extra_col = ', "bad-col" TEXT' if with_weird_objects else ""
            conn.execute(
                "CREATE TABLE users ("
                "id INTEGER PRIMARY KEY, "
                "username TEXT NOT NULL, "
                "role TEXT"
                f"{extra_col}"
                ");"
            )
            conn.execute(
                "INSERT INTO users (id, username, role) VALUES "
                "(1, 'rootadmin', 'SUPERADMIN'), "
                "(2, 'alice', 'user'), "
                "(3, 'bob', 'member');"
            )
        if with_sessions:
            exp_type = "INTEGER" if int_timestamps else "TEXT"
            cre_type = "INTEGER" if int_timestamps else "TEXT"
            cre_null = " NOT NULL" if created_required else ""
            extra_req = ", tenant_id TEXT NOT NULL" if extra_not_null_session_col else ""
            conn.execute(
                "CREATE TABLE user_sessions ("
                "id INTEGER PRIMARY KEY, "
                "token TEXT NOT NULL, "
                "user_id INTEGER NOT NULL, "
                f"expires_at {exp_type}, "
                f"created_at {cre_type}{cre_null}"
                f"{extra_req}"
                ");"
            )
        conn.commit()
    finally:
        conn.close()


# =============================================================================
# sql_and_session_seed.py tests
# =============================================================================


def test_detect_sqlite_db_files_bounds_and_filters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seed._detect_sqlite_db_files(tmp_path / "missing") == []

    outside = tmp_path / "outside"
    outside.mkdir()
    outside_db = outside / "escape.db"
    outside_db.write_bytes(b"SQLite format 3\x00" + b"x" * 32)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "data").symlink_to(outside, target_is_directory=True)
    (repo / "fake.db").mkdir()
    (repo / "link.db").symlink_to(outside_db)
    (repo / "notes.txt").write_text("hello", encoding="utf-8")
    (repo / "empty.db").write_bytes(b"")
    (repo / "oversized.db").write_bytes(b"x" * 100)

    monkeypatch.setattr(lsd, "_SQLITE_MAX_DB_BYTES", 64)
    monkeypatch.setattr(lsd, "_SQLITE_MAX_DB_FILES", 3)

    (repo / "a.db").write_bytes(b"small1")
    (repo / "db").mkdir()
    (repo / "db" / "b.sqlite").write_bytes(b"small2")
    (repo / "sql").mkdir()
    (repo / "sql" / "c.sqlite3").write_bytes(b"small3")
    (repo / "instance").mkdir()
    (repo / "instance" / "d.db").write_bytes(b"small4")

    found = seed._detect_sqlite_db_files(repo)
    assert len(found) == 3
    assert [p.name for p in found] == ["a.db", "b.sqlite", "c.sqlite3"]


def test_detect_generic_session_transport_names_branches(tmp_path: Path) -> None:
    assert seed._detect_generic_session_transport_names(tmp_path / "missing") == (None, None)

    # Separate repo without root-level matches so os.walk exercises depth>4, symlink, empty, test skips
    deep_repo = tmp_path / "deep_repo"
    deep_repo.mkdir()
    (deep_repo / "test_auth.py").write_text('headers.get("X-Session-Token")', encoding="utf-8")
    (deep_repo / "auth_test.go").write_text('Header.Get("X-Session-Token")', encoding="utf-8")
    (deep_repo / "empty.py").write_text("", encoding="utf-8")
    deep = deep_repo / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    (deep / "too_deep.py").write_text('headers.get("X-Session-Deep")', encoding="utf-8")
    ext_file = tmp_path / "ext.py"
    ext_file.write_text('headers.get("X-Session-Link")', encoding="utf-8")
    (deep_repo / "linked.py").symlink_to(ext_file)
    assert seed._detect_generic_session_transport_names(deep_repo) == (None, None)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ignored_hdr.py").write_text(
        'req.headers.get("Authorization")\nreq.headers.get("X-Custom-Session")\n',
        encoding="utf-8",
    )
    (repo / "cookie_reader.ts").write_text(
        'const sid = req.cookies.get("app_session_id");\n',
        encoding="utf-8",
    )

    hdr, ck = seed._detect_generic_session_transport_names(repo)
    assert hdr == "X-Custom-Session"
    assert ck == "app_session_id"

    # Scan cap (>= 24 files) without finding both
    many_repo = tmp_path / "many"
    many_repo.mkdir()
    for idx in range(26):
        (many_repo / f"mod_{idx:02d}.py").write_text("x = 1\n", encoding="utf-8")
    assert seed._detect_generic_session_transport_names(many_repo) == (None, None)


def test_select_session_seed_users_and_pick_session_table_spec() -> None:
    rows: list[dict[str, Any]] = [
        {"username": "noid"},
        {"id": "not-an-int", "username": "badfk"},
        {"user_id": 1, "username": "boss", "role": "Administrator"},
        {"id": 1, "username": "BOSS", "role": "Administrator"},  # duplicate
        {"id": 2, "username": "flagadmin", "is_admin": "true"},  # second admin ignored
        {"id": 3, "username": "alice", "role": "member"},
        {"id": 4, "username": "bob", "role": "member"},
        {"id": 5, "username": "charlie", "role": "member"},  # 3rd non-admin ignored
    ]
    selected = seed._select_session_seed_users(rows, fk_dtype="INTEGER")
    assert selected == [
        ("admin", "1", "1", "boss"),
        ("user_a", "3", "3", "alice"),
        ("user_b", "4", "4", "bob"),
    ]

    bad_tables: dict[str, dict[str, dict[str, Any]]] = {
        "bad-table": {"_table_name": {"name": "bad-table"}},
        "users": {
            "_table_name": {"name": "users"},
            "id": {"name": "id", "data_type": "int", "not_null": True, "has_default": True},
            "username": {
                "name": "username",
                "data_type": "text",
                "not_null": True,
                "has_default": False,
            },
        },
        "auth_sessions": {
            "_table_name": {"name": "auth_sessions"},
            "token": {"name": "token", "data_type": "text", "not_null": True, "has_default": False},
            "user_id": {
                "name": "user_id",
                "data_type": "int",
                "not_null": True,
                "has_default": False,
            },
            "required_extra": {
                "name": "required_extra",
                "data_type": "text",
                "not_null": True,
                "has_default": False,
            },
        },
    }
    assert seed._pick_session_table_spec(bad_tables) is None

    # Session table missing token col also rejected
    no_tok_tables = dict(bad_tables)
    no_tok_tables["auth_sessions"] = {
        "_table_name": {"name": "auth_sessions"},
        "user_id": {"name": "user_id", "data_type": "int", "not_null": True, "has_default": False},
    }
    assert seed._pick_session_table_spec(no_tok_tables) is None


def test_inspect_sqlite_db_tables_and_users_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seed._inspect_sqlite_db_tables_and_users(tmp_path / "missing.db") is None

    empty_db = tmp_path / "empty.db"
    empty_db.write_bytes(b"")
    assert seed._inspect_sqlite_db_tables_and_users(empty_db) is None

    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"not a valid sqlite database payload at all!!")
    assert seed._inspect_sqlite_db_tables_and_users(corrupt_db) is None

    valid_db = tmp_path / "app.db"
    _make_sqlite_auth_db(valid_db, with_weird_objects=True)
    inspected = seed._inspect_sqlite_db_tables_and_users(valid_db)
    assert inspected is not None
    tables, user_sources = inspected
    assert "bad-table" not in tables
    assert "docs_fts" not in tables
    assert "bad-col" not in tables["users"]
    assert user_sources[0][0] == "users"
    assert len(user_sources[0][1]) == 3

    # DB with no session table returns None
    no_sess_db = tmp_path / "no_sess.db"
    _make_sqlite_auth_db(no_sess_db, with_sessions=False)
    assert seed._inspect_sqlite_db_tables_and_users(no_sess_db) is None

    # Simulate unsafe user_table_name / empty user_col_names via patched picker
    monkeypatch.setattr(
        lsd,
        "_pick_session_table_spec",
        lambda _t: ("bad-name!", {"id": {"name": "id"}}, "user_sessions", {}),
    )
    assert seed._inspect_sqlite_db_tables_and_users(valid_db) is None

    monkeypatch.setattr(
        lsd,
        "_pick_session_table_spec",
        lambda _t: ("users", {"bad": {"name": "bad-col!"}}, "user_sessions", {}),
    )
    assert seed._inspect_sqlite_db_tables_and_users(valid_db) is None

    # Simulate sqlite3.connect error
    def _fail_connect(*_args: Any, **_kwargs: Any) -> Any:
        raise sqlite3.OperationalError("boom")

    monkeypatch.setattr(lsd, "sqlite3", SimpleNamespace(connect=_fail_connect, Error=sqlite3.Error))
    assert seed._inspect_sqlite_db_tables_and_users(valid_db) is None


def test_plan_sqlite_session_seed_db_and_sql_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seed._plan_sqlite_session_seed(tmp_path / "missing") is None
    plain_file = tmp_path / "file.txt"
    plain_file.write_text("hi", encoding="utf-8")
    assert seed._plan_sqlite_session_seed(plain_file) is None

    # Explicit db_path inside root with generic transport detection
    repo = tmp_path / "repo_db"
    repo.mkdir()
    (repo / "server.py").write_text('tok = request.headers.get("X-Session-Id")\n', encoding="utf-8")
    db_file = repo / "custom.db"
    _make_sqlite_auth_db(db_file, int_timestamps=True, created_required=True)

    plan = seed._plan_sqlite_session_seed(repo, db_path=db_file)
    assert plan is not None
    assert plan["dialect"] == "sqlite"
    assert plan["db_path"] == "custom.db"
    assert plan["header_name"] == "X-Session-Id"
    assert len(plan["users"]) == 3

    # No header/cookie anywhere -> None
    bare_repo = tmp_path / "bare"
    bare_repo.mkdir()
    _make_sqlite_auth_db(bare_repo / "app.db")
    assert seed._plan_sqlite_session_seed(bare_repo) is None

    # Unusable DB (no users) + fallback to root-level SQL files
    repo_sql = tmp_path / "repo_sql"
    repo_sql.mkdir()
    (repo_sql / "auth.py").write_text('c = req.cookies.get("app_session")\n', encoding="utf-8")
    bad_db = repo_sql / "01_empty_users.db"
    _make_sqlite_auth_db(bad_db, with_users=True, with_sessions=True)
    # Delete all rows in users to exercise `if not selected: continue`
    conn = sqlite3.connect(str(bad_db))
    conn.execute("DELETE FROM users;")
    conn.commit()
    conn.close()
    # Second invalid DB to hit `inspected is None`
    (repo_sql / "00_bad.db").write_bytes(b"corrupt sqlite bytes")

    (repo_sql / "schema.sql").write_text(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT);\n"
        "CREATE TABLE sessions (token TEXT NOT NULL, user_id INTEGER NOT NULL, expires_at TEXT);\n",
        encoding="utf-8",
    )
    (repo_sql / "data.sql").write_text(
        "INSERT INTO other_tbl (x) VALUES (1);\n"
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'admin'), (2, 'u1', 'user');\n",
        encoding="utf-8",
    )
    sql_plan = seed._plan_sqlite_session_seed(repo_sql)
    assert sql_plan is not None
    assert sql_plan["db_path"] is None
    assert sql_plan["cookie_name"] == "app_session"
    assert len(sql_plan["users"]) == 2

    # SQL files with no matching session table -> None
    repo_no_sess = tmp_path / "repo_no_sess"
    repo_no_sess.mkdir()
    (repo_no_sess / "schema.sql").write_text("CREATE TABLE items (id INT);\n", encoding="utf-8")
    assert seed._plan_sqlite_session_seed(repo_no_sess, header_name="X-Session-Token") is None

    # SQL files with matching schema but zero valid user rows -> None
    repo_no_users = tmp_path / "repo_no_users"
    repo_no_users.mkdir()
    (repo_no_users / "schema.sql").write_text(
        "CREATE TABLE users (id INT, username TEXT, role TEXT);\n"
        "CREATE TABLE sessions (token TEXT, user_id INT);\n",
        encoding="utf-8",
    )
    assert seed._plan_sqlite_session_seed(repo_no_users, header_name="X-Session-Token") is None

    # Repo with explicit header_name but zero DBs and zero SQL files -> None
    empty_hdr = tmp_path / "empty_hdr"
    empty_hdr.mkdir()
    assert seed._plan_sqlite_session_seed(empty_hdr, header_name="X-Session-Token") is None

    # Cap root SQL file scan when _SESSION_SQL_MAX_FILES already reached
    repo_cap = tmp_path / "repo_cap"
    (repo_cap / "sql").mkdir(parents=True)
    monkeypatch.setattr(lsd, "_SESSION_SQL_MAX_FILES", 1)
    (repo_cap / "sql" / "schema.sql").write_text("CREATE TABLE x (id INT);\n", encoding="utf-8")
    (repo_cap / "data.sql").write_text("INSERT INTO x VALUES (1);\n", encoding="utf-8")
    assert seed._plan_sqlite_session_seed(repo_cap, header_name="X-Session-Token") is None


def test_materialize_and_seed_sqlite_db_copy_wal_and_errors(tmp_path: Path) -> None:
    bad_plan: dict[str, Any] = {
        "session_table": "sessions; DROP TABLE users",
        "token_col": "token",
        "user_fk_col": "user_id",
        "users": [("admin", "1", "1", "admin")],
    }
    with pytest.raises(ValueError, match="Unsafe SQL identifier"):
        seed._materialize_sqlite_session_seed(bad_plan)

    int_plan: dict[str, Any] = {
        "session_table": "user_sessions",
        "token_col": "token",
        "user_fk_col": "user_id",
        "fk_data_type": "integer",
        "expires_col": "expires_at",
        "expires_data_type": "INTEGER",
        "created_col": "created_at",
        "created_data_type": "BIGINT",
        "created_required": True,
        "header_name": "X-Session-Token",
        "cookie_name": "sid",
        "users": [("admin", "1", "1", "rootadmin"), ("user_a", "2", "2", "alice")],
    }

    # Missing target DB raises ValueError
    with pytest.raises(ValueError, match="Unsafe or missing"):
        seed._materialize_sqlite_session_seed(int_plan, target_db_path=tmp_path / "nope.db")

    # WAL DB + sidecar copy via _seed_sqlite_db_copy
    src_db = tmp_path / "src.db"
    _make_sqlite_auth_db(src_db, wal_mode=True, int_timestamps=True, created_required=True)
    # Ensure sidecar files exist on disk alongside src.db
    src_wal = src_db.with_name(src_db.name + "-wal")
    src_shm = src_db.with_name(src_db.name + "-shm")
    if not src_wal.exists():
        src_wal.write_bytes(b"")
    if not src_shm.exists():
        src_shm.write_bytes(b"")

    dest_db = tmp_path / "out" / "seeded.db"
    sql, sql_b64, sessions = seed._seed_sqlite_db_copy(src_db, dest_db, int_plan)
    assert "INSERT INTO" in sql
    assert base64.b64decode(sql_b64).decode("utf-8") == sql
    assert set(sessions) == {"admin", "user_a"}
    assert sessions["admin"]["headers"]["X-Session-Token"].startswith("sl_sess_admin_")
    assert sessions["admin"]["cookies"]["sid"] == sessions["admin"]["headers"]["X-Session-Token"]

    conn = sqlite3.connect(str(dest_db))
    rows = conn.execute(
        "SELECT token, user_id, expires_at, created_at FROM user_sessions"
    ).fetchall()
    conn.close()
    assert len(rows) == 2
    assert rows[0][2] == seed._SQLITE_EPOCH_2099
    assert isinstance(rows[0][3], int)

    # Text timestamps path
    text_plan = dict(int_plan)
    text_plan["expires_data_type"] = "TEXT"
    text_plan["created_data_type"] = "TEXT"
    sql_txt, _, _ = seed._materialize_sqlite_session_seed(text_plan)
    assert "'2099-12-31 23:59:59'" in sql_txt
    assert "CURRENT_TIMESTAMP" in sql_txt

    # _seed_sqlite_db_copy error guards
    with pytest.raises(ValueError, match="symlink or non-file"):
        seed._seed_sqlite_db_copy(tmp_path / "missing.db", dest_db, int_plan)

    empty_src = tmp_path / "empty.db"
    empty_src.write_bytes(b"")
    with pytest.raises(ValueError, match="size out of bounds"):
        seed._seed_sqlite_db_copy(empty_src, dest_db, int_plan)

    sym_dst = tmp_path / "sym_dst.db"
    sym_dst.symlink_to(dest_db)
    with pytest.raises(ValueError, match="symlink destination"):
        seed._seed_sqlite_db_copy(src_db, sym_dst, int_plan)


def test_collect_bounded_sql_seed_files_and_sql_parsers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seed._collect_bounded_sql_seed_files(tmp_path / "missing") == []

    repo = tmp_path / "repo"
    sql_dir = repo / "sql"
    sql_dir.mkdir(parents=True)
    ext = tmp_path / "ext.sql"
    ext.write_text("CREATE TABLE e (id INT);", encoding="utf-8")
    (sql_dir / "data_0_link.sql").symlink_to(ext)
    (sql_dir / "data_1_empty.sql").write_text("", encoding="utf-8")
    (sql_dir / "unrelated.sql").write_text("SELECT 1;", encoding="utf-8")
    monkeypatch.setattr(lsd, "_SESSION_SQL_MAX_FILES", 2)
    for i in range(4):
        (sql_dir / f"init_{i}.sql").write_text(f"CREATE TABLE t{i} (id INT);\n", encoding="utf-8")
    collected = seed._collect_bounded_sql_seed_files(repo)
    assert len(collected) == 2

    # _unquote_sql_ident
    assert seed._unquote_sql_ident('public."users"') == "users"
    assert seed._unquote_sql_ident("[dbo].[sessions]") == "sessions"

    # _extract_paren_block: non-paren start, single/double quotes with escapes, unclosed
    assert seed._extract_paren_block("abc", 0) is None
    assert seed._extract_paren_block("abc", 5) is None
    block = seed._extract_paren_block(
        r"""(a VARCHAR(10) DEFAULT 'it''s \) ok', b TEXT DEFAULT "say \"hi)\"", c INT)""",
        0,
    )
    assert block is not None
    assert "c INT" in block[0]
    assert seed._extract_paren_block("(unclosed 'text'", 0) is None

    # _split_top_level_commas with escapes and nested parens
    parts = seed._split_top_level_commas(
        r"""a DECIMAL(10, 2) DEFAULT 'x''y, \'z', "col, \"name" TEXT, b INT"""
    )
    assert len(parts) == 3

    # _parse_sql_tuples: non-paren start, escapes, nested parens, NULL mid & end, multi-tuples
    assert seed._parse_sql_tuples("NOT_A_TUPLE", 0) == []
    tuples = seed._parse_sql_tuples(
        r"""(1, 'o''brien', 'back\\slash', COALESCE(1, 2), NULL, ) , (2, 'bob', 'x', 9, 10, 42);""",
        0,
    )
    assert len(tuples) == 2
    assert tuples[0][0] == ("1", False)
    assert tuples[0][1] == ("o'brien", True)
    assert tuples[0][2] == ("back\\slash", True)
    assert tuples[0][3] == ("COALESCE(1, 2)", False)
    assert tuples[0][4] == (None, False)
    assert tuples[0][5] == (None, False)
    assert tuples[1][5] == ("42", False)

    # _parse_create_tables edge cases: invalid table name, unclosed, bad col line, bad col name
    ddl = """
    CREATE TABLE 123bad (id INT);
    CREATE TABLE unclosed_tbl (id INT;
    CREATE TABLE sessions (
        PRIMARY KEY (token),
        orphan_token,
        9badcol INT,
        token VARCHAR(64) NOT NULL,
        user_id BIGINT NOT NULL,
        expires_at TIMESTAMP,
        created_at TIMESTAMP NOT NULL
    );
    """
    parsed = seed._parse_create_tables([ddl])
    assert "123bad" not in parsed
    assert "unclosed_tbl" not in parsed
    assert "sessions" in parsed
    assert "9badcol" not in parsed["sessions"]
    assert parsed["sessions"]["created_at"]["not_null"] is True


def test_plan_and_materialize_sql_session_seed_branches(tmp_path: Path) -> None:
    empty_repo = tmp_path / "empty"
    empty_repo.mkdir()
    assert seed._plan_sql_session_seed(empty_repo) is None

    # SQL file without CREATE TABLE -> None
    no_ddl = tmp_path / "no_ddl"
    (no_ddl / "sql").mkdir(parents=True)
    (no_ddl / "sql" / "init.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert seed._plan_sql_session_seed(no_ddl) is None

    # Session table missing token/fk col + unsupported NOT NULL column -> None
    bad_sess = tmp_path / "bad_sess"
    (bad_sess / "sql").mkdir(parents=True)
    (bad_sess / "sql" / "schema.sql").write_text(
        "CREATE TABLE users (id INT, username VARCHAR(64), role VARCHAR(32));\n"
        "CREATE TABLE auth_sessions (id INT, note VARCHAR(32));\n"
        "CREATE TABLE sessions (token VARCHAR(64) NOT NULL, user_id INT NOT NULL, extra VARCHAR(32) NOT NULL);\n",
        encoding="utf-8",
    )
    assert seed._plan_sql_session_seed(bad_sess) is None

    # Valid tables but no transport header/cookie -> None
    no_transport = tmp_path / "no_transport"
    (no_transport / "sql").mkdir(parents=True)
    (no_transport / "sql" / "schema.sql").write_text(
        "CREATE TABLE users (id INT, username VARCHAR(64), role VARCHAR(32));\n"
        "CREATE TABLE sessions (token VARCHAR(64) NOT NULL, user_id INT NOT NULL);\n"
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'admin');\n",
        encoding="utf-8",
    )
    assert seed._plan_sql_session_seed(no_transport) is None

    # Valid Spring Boot ANSI repo with data in schema.sql (fallback data_files = sql_files)
    # plus extra INSERT noise (wrong table, wrong col count, bad fk, duplicate user)
    ansi_repo = tmp_path / "ansi_repo"
    res_dir = ansi_repo / "src" / "main" / "resources"
    res_dir.mkdir(parents=True)
    (res_dir / "application.yml").write_text(
        "app:\n  session:\n    cookie-name: APP_SESS\n    header-name: X-App-Token\n",
        encoding="utf-8",
    )
    (res_dir / "schema.sql").write_text(
        "CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(64), role VARCHAR(32));\n"
        "CREATE TABLE user_sessions ("
        "token VARCHAR(128) NOT NULL, "
        "user_id INT NOT NULL, "
        "expires_at TIMESTAMP, "
        "created_at TIMESTAMP NOT NULL"
        ");\n"
        "INSERT INTO ignored_tbl (id) VALUES (99);\n"
        "INSERT INTO users (id, username, role) VALUES (1, 'only_two_cols');\n"
        "INSERT INTO users (id, username, role) VALUES (NULL, 'null_id', 'user');\n"
        "INSERT INTO users (id, username, role) VALUES ('not_int', 'bad_fk', 'user');\n"
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'admin'), (1, 'admin', 'admin'), (2, 'alice', 'user');\n",
        encoding="utf-8",
    )
    plan = seed._plan_sql_session_seed(ansi_repo)
    assert plan is not None
    assert plan["dialect"] == "ansi"
    assert plan["cookie_name"] == "APP_SESS"
    assert len(plan["users"]) == 2

    sql, sql_b64, sessions = seed._materialize_sql_session_seed(plan)
    assert "TIMESTAMP '2099-12-31 23:59:59'" in sql
    assert "CURRENT_TIMESTAMP" in sql
    assert base64.b64decode(sql_b64).decode("utf-8") == sql
    assert "admin" in sessions and "user_a" in sessions

    # ANSI repo with 0 valid users -> None
    zero_users = tmp_path / "zero_users"
    z_res = zero_users / "src" / "main" / "resources"
    z_res.mkdir(parents=True)
    (z_res / "application.yml").write_text(
        "app:\n  session:\n    cookie-name: APP_SESS\n",
        encoding="utf-8",
    )
    (z_res / "schema.sql").write_text(
        "CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(64), role VARCHAR(32));\n"
        "CREATE TABLE user_sessions (token VARCHAR(128) NOT NULL, user_id INT NOT NULL);\n",
        encoding="utf-8",
    )
    assert seed._plan_sql_session_seed(zero_users) is None

    # Default classpath:data.sql detection + sqlite dialect hint + delegation
    sqlite_spring = tmp_path / "sqlite_spring"
    s_res = sqlite_spring / "src" / "main" / "resources"
    s_res.mkdir(parents=True)
    (s_res / "application.yml").write_text(
        "spring:\n  datasource:\n    url: jdbc:sqlite:/tmp/app.db\n"
        "app:\n  session:\n    cookie-name: S_COOKIE\n",
        encoding="utf-8",
    )
    (s_res / "schema.sql").write_text(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, role TEXT);\n"
        "CREATE TABLE sessions (token TEXT NOT NULL, user_id INTEGER NOT NULL);\n",
        encoding="utf-8",
    )
    (s_res / "data.sql").write_text(
        "INSERT INTO users (id, username, role) VALUES (1, 'admin', 'admin');\n",
        encoding="utf-8",
    )
    sp_plan = seed._plan_sql_session_seed(sqlite_spring)
    assert sp_plan is not None
    assert sp_plan["dialect"] == "sqlite"
    assert sp_plan["data_locations"] == ["classpath:data.sql"]
    sp_sql, _, _ = seed._materialize_sql_session_seed(sp_plan)
    assert 'INSERT INTO "sessions"' in sp_sql

    # Unsafe identifier in ANSI materializer
    with pytest.raises(ValueError, match="Unsafe SQL identifier"):
        seed._materialize_sql_session_seed(
            {
                "dialect": "ansi",
                "session_table": "bad;table",
                "token_col": "token",
                "user_fk_col": "user_id",
                "users": [],
            }
        )


def test_extract_auth_paths_and_find_managed_db_container() -> None:
    # Mapping, list, object, None inputs
    routes = [
        "not-a-mapping",
        {"method": "GET", "path": "/api/login"},
        {"method": "POST", "path": "relative/login"},
        {"method": "POST", "path": "/users/{id}/login"},
        {"method": "POST", "path": "/users/:id/login"},
        {"method": "POST", "path": "/custom/v1/login"},
        {"method": "POST", "path": "/custom/v1/login"},  # duplicate
        {"method": "ANY", "path": "/oauth/token/"},
    ]
    from_map = seed._extract_auth_paths(
        {"routes": routes},
        defaults=("/login", "/custom/v1/login"),
        tokens=("login", "token"),
    )
    assert from_map == ["/custom/v1/login", "/oauth/token/", "/login"]

    from_list = seed._extract_auth_paths(routes, defaults=("/login",), tokens=("login",))
    assert from_list[0] == "/custom/v1/login"

    from_obj = seed._extract_auth_paths(
        SimpleNamespace(routes=[{"method": "POST", "path": "/signup"}]),
        defaults=("/register",),
        tokens=("signup",),
    )
    assert from_obj == ["/signup", "/register"]

    assert seed._extract_auth_paths(None, defaults=("/login",), tokens=("login",)) == ["/login"]

    # _find_managed_db_container
    ext_stack = SimpleNamespace(mode="external_staging", _containers=[])
    assert seed._find_managed_db_container(ext_stack) == (None, None)

    unmanaged = SimpleNamespace(
        attrs={"Labels": {"shadowlens.managed": "false", "shadowlens.role": "mysql"}}
    )
    redis_c = SimpleNamespace(
        attrs={"Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "redis"}}}
    )
    mysql_c = SimpleNamespace(
        attrs={"Config": {"Labels": {"shadowlens.managed": "true", "shadowlens.role": "mysql"}}}
    )
    pg_c = SimpleNamespace(
        attrs={"Labels": {"shadowlens.managed": "true", "shadowlens.role": "postgres"}}
    )

    assert seed._find_managed_db_container(SimpleNamespace(_containers=[unmanaged, redis_c])) == (
        None,
        None,
    )
    assert seed._find_managed_db_container(
        SimpleNamespace(_containers=[unmanaged, redis_c, mysql_c])
    ) == ("mysql", mysql_c)
    assert seed._find_managed_db_container(SimpleNamespace(_containers=[pg_c])) == (
        "postgres",
        pg_c,
    )


def test_exec_mysql_sql_b64_and_seed_ruoyi_mysql_accounts() -> None:
    calls: list[dict[str, Any]] = []

    class _FakeContainer:
        def __init__(self, responses: list[tuple[int, Any]]) -> None:
            self._responses = list(responses)

        def exec_run(
            self, cmd: list[str], *, environment: dict[str, str], demux: bool = True
        ) -> SimpleNamespace:
            decoded_sql = base64.b64decode(environment["SL_SQL_B64"]).decode("utf-8")
            calls.append({"cmd": cmd, "env": environment, "sql": decoded_sql, "demux": demux})
            code, out = self._responses.pop(0)
            return SimpleNamespace(exit_code=code, output=out)

    # _exec_mysql_sql_b64: safe db name + tuple output, and unsafe db name + bytes output
    c1 = _FakeContainer([(0, (b"ok\n", b"")), (1, b"raw-out\n")])
    rc1, out1, err1 = seed._exec_mysql_sql_b64(c1, "ry_db", "secret", "SELECT 1;")
    assert (rc1, out1, err1) == (0, "ok", "")
    assert calls[-1]["env"]["SL_DB_NAME"] == "ry_db"
    assert calls[-1]["env"]["MYSQL_PWD"] == "secret"

    rc2, out2, err2 = seed._exec_mysql_sql_b64(c1, "bad;db!", "secret", "SELECT 2;")
    assert (rc2, out2, err2) == (1, "raw-out", "")
    assert calls[-1]["env"]["SL_DB_NAME"] == "app"

    # _seed_ruoyi_mysql_accounts: SHOW TABLES error
    c_err = _FakeContainer([(1, (b"", b"err"))])
    ids_err, notes_err = seed._seed_ruoyi_mysql_accounts(
        c_err, "ry", "pw", {"admin": ("adm1", "p")}
    )
    assert ids_err == {}
    assert any("inspection failed" in n for n in notes_err)

    # Missing required RuoYi tables
    c_missing = _FakeContainer([(0, (b"other_table\n", b""))])
    ids_m, notes_m = seed._seed_ruoyi_mysql_accounts(
        c_missing, "ry", "pw", {"admin": ("adm1", "p")}
    )
    assert ids_m == {}
    assert any("No supported RuoYi" in n for n in notes_m)

    # Full RuoYi seeding exercising admin menu backfill, lowpriv role creation,
    # invalid username skip, insert failure, non-digit uid, role assignment failure, and success
    c_full = _FakeContainer(
        [
            (0, (b"sys_user\nsys_user_role\nsys_role\nsys_role_menu\nsys_menu\n", b"")),
            (0, (b"10\tadmin\n20\tcommon\nbad_line\n", b"")),  # SELECT sys_role
            (0, (b"0\n", b"")),  # SELECT COUNT(*) sys_role_menu
            (0, (b"", b"")),  # INSERT IGNORE sys_role_menu
            (0, (b"99\n", b"")),  # INSERT lowpriv sys_role -> role_id=99
            (0, (b"101\n", b"")),  # admin insert user -> uid 101
            (0, (b"", b"")),  # admin insert sys_user_role
            (1, (b"", b"dup")),  # user_fail insert fails
            (0, (b"nan_uid\n", b"")),  # user_nan unexpected uid
            (0, (b"102\n", b"")),  # user_rolefail insert user -> uid 102
            (1, (b"", b"fk err")),  # user_rolefail role assign fails
            (0, (b"103\n", b"")),  # user_ok insert user -> uid 103
            (0, (b"", b"")),  # user_ok role assign succeeds
        ]
    )
    creds = {
        "bad_name": ("Bad-Name!", "pw"),
        "admin": ("sl_adm_1", "pw1"),
        "user_fail": ("sl_u_fail", "pw2"),
        "user_nan": ("sl_u_nan", "pw3"),
        "user_rolefail": ("sl_u_rf", "pw4"),
        "user_ok": ("sl_u_ok", "pw5"),
    }
    seeded_ids, notes = seed._seed_ruoyi_mysql_accounts(c_full, "ry", "pw", creds)
    assert seeded_ids == {"admin": "101", "user_ok": "103"}
    joined_notes = "\n".join(notes)
    assert "Populated empty sys_role_menu" in joined_notes
    assert "Created minimal low-privilege disposable role" in joined_notes
    assert "Failed to seed ephemeral user_fail" in joined_notes
    assert "Unexpected user_id after seeding user_nan" in joined_notes
    assert "Failed to assign role_id=99" in joined_notes
    assert "Seeded ephemeral accounts" in joined_notes


def test_parse_set_cookies_and_extract_login_credentials() -> None:
    cookies = seed._parse_set_cookies(
        [
            "malformed_no_equals",
            "Path=/; HttpOnly",
            "emptyval=; Path=/",
            "JSESSIONID=sess_abc123; Path=/; HttpOnly",
            "XSRF-TOKEN=tok_xyz; SameSite=Lax",
        ]
    )
    assert cookies == {"JSESSIONID": "sess_abc123", "XSRF-TOKEN": "tok_xyz"}

    # Error / 0 / >=400 / guarded responses
    assert seed._extract_login_credentials({"error": "timeout", "status_code": 200}) == (
        {},
        {},
        None,
    )
    assert seed._extract_login_credentials({"status_code": 0}) == ({}, {}, None)
    assert seed._extract_login_credentials({"status_code": 401}) == ({}, {}, None)
    assert seed._extract_login_credentials(
        {"status_code": 200, "body_preview": '{"code": 401, "msg": "Unauthorized"}'}
    ) == ({}, {}, None)

    # Non-success JSON code
    assert seed._extract_login_credentials(
        {"status_code": 200, "body_preview": '{"code": 500, "msg": "bad credentials"}'}
    ) == ({}, {}, None)

    # Invalid JSON falls back to set-cookie extraction
    h_bad, c_bad, u_bad = seed._extract_login_credentials(
        {
            "status_code": 200,
            "body_preview": "{not-json",
            "set_cookies": ["SESSION=abc12345; Path=/"],
        }
    )
    assert h_bad == {}
    assert c_bad == {"SESSION": "abc12345"}
    assert u_bad is None

    # Nested data.accessToken + data.user.userId
    h_nested, c_nested, u_nested = seed._extract_login_credentials(
        {
            "status_code": 200,
            "body_preview": json.dumps(
                {
                    "code": 200,
                    "data": {
                        "accessToken": "eyJhbGciOiJIUzI1NiJ9.payload",
                        "user": {"userId": 77},
                    },
                }
            ),
        }
    )
    assert h_nested == {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload"}
    assert c_nested == {}
    assert u_nested == 77

    # Top-level token + user_id (ignoring bool)
    h_top, _, u_top = seed._extract_login_credentials(
        {
            "status_code": 200,
            "body_preview": json.dumps(
                {"token": "top_secret_token_999", "user_id": True, "id": "u-9"}
            ),
        }
    )
    assert h_top == {"Authorization": "Bearer top_secret_token_999"}
    assert u_top == "u-9"


def test_attempt_http_login_register_and_provision_delegation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stack = SimpleNamespace(mode="managed")
    probed: list[tuple[str, dict[str, str] | None, Any]] = []

    def _fake_login_probe(
        _stack: Any,
        _method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 8.0,
    ) -> dict[str, Any]:
        assert timeout == 8.0
        probed.append((path, headers, body))
        if (
            path == "/auth/token"
            and headers
            and "form-urlencoded" in headers.get("Content-Type", "")
        ):
            return {"status_code": 200, "body_preview": '{"access_token": "tok_12345678", "id": 5}'}
        return {"status_code": 401, "body_preview": '{"detail": "nope"}'}

    monkeypatch.setattr(lsd, "_stack_probe_sync", _fake_login_probe)
    hdrs, cks, uid = seed._attempt_http_login(
        stack, ["/login", "/auth/token"], "alice", "pw", is_ruoyi=True
    )
    assert hdrs == {"Authorization": "Bearer tok_12345678"}
    assert cks == {}
    assert uid == 5
    # Verify /login tried form-urlencoded (with rememberMe) and JSON before /auth/token
    assert probed[0][0] == "/login"
    assert "rememberMe=false" in str(probed[0][2])
    assert probed[1][0] == "/login"
    assert isinstance(probed[1][2], dict)
    assert probed[2][0] == "/auth/token"

    # All login attempts fail
    monkeypatch.setattr(
        lsd,
        "_stack_probe_sync",
        lambda *_a, **_kw: {"status_code": 401, "body_preview": "{}"},
    )
    assert seed._attempt_http_login(stack, ["/api/login"], "alice", "pw", is_ruoyi=False) == (
        {},
        {},
        None,
    )

    # _attempt_http_register: error/500, guarded 200, bad code 200, success with nested data.userId
    reg_responses = [
        {"status_code": 500, "error": "boom"},
        {"status_code": 200, "body_preview": '{"code": 401, "msg": "Unauthorized"}'},
        {"status_code": 200, "body_preview": '{"code": 500, "msg": "already exists"}'},
        {"status_code": 201, "body_preview": json.dumps({"code": 0, "data": {"userId": 88}})},
    ]

    def _fake_reg_probe(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return reg_responses.pop(0)

    monkeypatch.setattr(lsd, "_stack_probe_sync", _fake_reg_probe)
    ok, reg_uid = seed._attempt_http_register(
        stack, ["/p1", "/p2", "/p3", "/p4"], "newuser", "pw123"
    )
    assert (ok, reg_uid) == (True, 88)

    # Register returning malformed JSON still succeeds with uid=None
    monkeypatch.setattr(
        lsd,
        "_stack_probe_sync",
        lambda *_a, **_kw: {"status_code": 200, "body_preview": "{not-json"},
    )
    assert seed._attempt_http_register(stack, ["/signup"], "u2", "pw123") == (True, None)

    # All register paths fail
    monkeypatch.setattr(
        lsd,
        "_stack_probe_sync",
        lambda *_a, **_kw: {"status_code": 404, "body_preview": "not found"},
    )
    assert seed._attempt_http_register(stack, ["/register"], "u3", "pw123") == (False, None)

    # provision_multirole_sessions delegation
    captured: dict[str, Any] = {}
    sentinel_jar = live_authz_prober.MultiRoleSessionJar()

    def _fake_impl(
        s: Any,
        *,
        truth_table: Any = None,
        route_matrix: Any = None,
        seed_accounts: bool = True,
        project_root: Path | str | None = None,
        role_credentials: Mapping[str, Any] | None = None,
    ) -> live_authz_prober.MultiRoleSessionJar:
        captured["args"] = (
            s,
            truth_table,
            route_matrix,
            seed_accounts,
            project_root,
            role_credentials,
        )
        return sentinel_jar

    monkeypatch.setattr(live_authz_prober, "provision_multirole_sessions", _fake_impl)
    out = seed.provision_multirole_sessions(
        stack,
        truth_table={"t": 1},
        route_matrix=[],
        seed_accounts=False,
        project_root="/tmp/demo",
        role_credentials={"admin": ("a", "b")},
    )
    assert out is sentinel_jar
    assert captured["args"][3] is False


# =============================================================================
# language_blueprints.py tests
# =============================================================================


def test_detect_java_blueprint_maven_ruoyi_and_gradle_postgres(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert lb._detect_java_blueprint(empty) is None

    # Maven multi-module RuoYi with MySQL, Redis, captchaEnabled, and Druid console
    ry = tmp_path / "ruoyi"
    (ry / "ruoyi-admin" / "src" / "main" / "resources").mkdir(parents=True)
    (ry / "target").mkdir()
    (ry / "target" / "pom.xml").write_text("<project>ignored</project>", encoding="utf-8")
    (ry / "pom.xml").write_text("<project><groupId>com.ruoyi</groupId></project>", encoding="utf-8")
    (ry / "ruoyi-admin" / "pom.xml").write_text(
        "<project><artifactId>ruoyi-admin</artifactId>"
        "<dependency><artifactId>spring-boot-starter-data-redis</artifactId></dependency>"
        "</project>",
        encoding="utf-8",
    )
    (ry / "ruoyi-admin" / "src" / "main" / "resources" / "application.yml").write_text(
        "ruoyi:\n  name: RuoYi\n"
        "shiro:\n  user:\n    captchaEnabled: true\n"
        "spring:\n  redis:\n    host: redis\n"
        "  datasource:\n    url: jdbc:mysql://mysql:3306/ry-vue?useSSL=false\n"
        "    druid:\n      statViewServlet:\n        login-username: druid_u\n"
        "        login-password: druid_p\n",
        encoding="utf-8",
    )
    bp_ry = lb._detect_java_blueprint(ry)
    assert bp_ry is not None
    assert bp_ry.framework == "ruoyi_spring_boot"
    assert bp_ry.is_ruoyi is True
    assert bp_ry.needs_mysql is True
    assert bp_ry.needs_redis is True
    assert bp_ry.db_name == "ry_vue"
    assert bp_ry.seed_credentials_hint is not None
    assert "captchaEnabled=true" in bp_ry.seed_credentials_hint
    assert "druid_u/druid_p" in bp_ry.seed_credentials_hint
    assert "--ruoyi.profile=/tmp/ruoyi-upload" in bp_ry.run_cmd

    # Gradle Kotlin DSL Spring Boot + PostgreSQL DB name extraction
    gr = tmp_path / "gradle_pg"
    (gr / "src" / "main" / "resources").mkdir(parents=True)
    (gr / "build.gradle.kts").write_text(
        'plugins { id("org.springframework.boot") version "3.2.0" }\n', encoding="utf-8"
    )
    (gr / "src" / "main" / "resources" / "application.properties").write_text(
        "spring.datasource.url=jdbc:postgresql://pg:5432/orders-svc\n", encoding="utf-8"
    )
    bp_gr = lb._detect_java_blueprint(gr)
    assert bp_gr is not None
    assert bp_gr.framework == "spring_boot"
    assert bp_gr.needs_postgres is True
    assert bp_gr.db_name == "orders_svc"
    assert bp_gr.build_cmd == ["./gradlew", "--no-daemon", "bootJar", "-x", "test"]
    assert "build.gradle.kts" in bp_gr.detected_manifests

    # Plain Gradle (non-Spring Boot)
    plain_gr = tmp_path / "plain_gr"
    plain_gr.mkdir()
    (plain_gr / "build.gradle").write_text("apply plugin: 'java'\n", encoding="utf-8")
    bp_plain = lb._detect_java_blueprint(plain_gr)
    assert bp_plain is not None
    assert bp_plain.framework == "java_gradle"


def test_go_helpers_viper_cgo_and_blueprint(tmp_path: Path) -> None:
    # _find_go_main_package: cmd/<other>/main.go, cmd/server/main.go, root main.go, None
    g_empty = tmp_path / "g_empty"
    g_empty.mkdir()
    assert lb._find_go_main_package(g_empty) is None

    g_cmd = tmp_path / "g_cmd"
    (g_cmd / "cmd" / "api").mkdir(parents=True)
    (g_cmd / "cmd" / "00_readme.txt").write_text("skip", encoding="utf-8")
    (g_cmd / "cmd" / "api" / "main.go").write_text(
        "package main\nfunc main(){}\n", encoding="utf-8"
    )
    assert lb._find_go_main_package(g_cmd) == "./cmd/api"

    (g_cmd / "cmd" / "server").mkdir(parents=True)
    (g_cmd / "cmd" / "server" / "main.go").write_text("package main\n", encoding="utf-8")
    assert lb._find_go_main_package(g_cmd) == "./cmd/server"

    # _parse_go_mod_requires_and_replaces + _go_mod_has_external_requires
    gomod = """
    module example.com/app
    // comment line
    require github.com/pkg/single v1.0.0
    require (
        github.com/local/mod v0.0.0 // indirect
        github.com/external/dep v1.2.3
    )
    replace github.com/local/mod => ./local
    replace (
        github.com/pkg/single => ../single
    )
    """
    reqs, repls = lb._parse_go_mod_requires_and_replaces(gomod)
    assert reqs == {"github.com/pkg/single", "github.com/local/mod", "github.com/external/dep"}
    assert repls == {"github.com/local/mod", "github.com/pkg/single"}
    assert lb._go_mod_has_external_requires(g_empty, gomod) is True

    # vendor/modules.txt suppresses external requires
    (g_empty / "vendor").mkdir()
    (g_empty / "vendor" / "modules.txt").write_text("# vendor\n", encoding="utf-8")
    assert lb._go_mod_has_external_requires(g_empty, gomod) is False

    # _go_mod_requires_cgo: sqlite3 in go.mod, import "C" in .go (skipping _SKIP_SCAN_DIRS), False
    cgo_dir = tmp_path / "cgo"
    (cgo_dir / "node_modules").mkdir(parents=True)
    (cgo_dir / "node_modules" / "ignored.go").write_text(
        'package x\nimport "C"\n', encoding="utf-8"
    )
    assert lb._go_mod_requires_cgo(cgo_dir, "module x\n") is False
    assert lb._go_mod_requires_cgo(cgo_dir, "require github.com/mattn/go-sqlite3 v1.0.0\n") is True
    (cgo_dir / "bridge.go").write_text('package main\nimport "C"\n', encoding="utf-8")
    assert lb._go_mod_requires_cgo(cgo_dir, "module x\n") is True

    # _extract_go_viper_env edge cases
    assert lb._extract_go_viper_env(tmp_path / "missing", app_port=8080) == {}
    empty_go = tmp_path / "empty_go"
    empty_go.mkdir()
    assert lb._extract_go_viper_env(empty_go, app_port=8080) == {}
    (empty_go / "main.go").write_text("", encoding="utf-8")
    assert lb._extract_go_viper_env(empty_go, app_port=8080) == {}

    viper_repo = tmp_path / "viper_repo"
    (viper_repo / "cmd" / "serve").mkdir(parents=True)
    (viper_repo / "cmd" / "target").mkdir(parents=True)
    (viper_repo / "cmd" / "serve" / "skip_test.go").write_text(
        'viper.SetEnvPrefix("NOPE")', encoding="utf-8"
    )
    (viper_repo / "cmd" / "notes.txt").write_text("skip", encoding="utf-8")
    outside_go = tmp_path / "out.go"
    outside_go.write_text('viper.SetEnvPrefix("OUT")', encoding="utf-8")
    (viper_repo / "cmd" / "link.go").symlink_to(outside_go)
    (viper_repo / "cmd" / "root.go").write_text(
        '// viper.SetEnvPrefix("COMMENTED")\n'
        "viper.SetEnvPrefix(`svc`)\n"
        'viper.SetDefault("port", 8080)\n'
        'viper.BindEnv("data")\n'
        'viper.GetString("mode")\n',
        encoding="utf-8",
    )
    env = lb._extract_go_viper_env(viper_repo, app_port=8080)
    assert env == {"SVC_PORT": "8080", "SVC_DATA": "/tmp/data", "SVC_MODE": "demo"}

    # _detect_go_blueprint edge cases + fiber + ARTIFACT_DIR / DB_PATH / ENTERPRISE_API_TOKEN
    no_mod = tmp_path / "go_nomod"
    no_mod.mkdir()
    assert lb._detect_go_blueprint(no_mod) is None
    (no_mod / "go.mod").write_text("", encoding="utf-8")
    assert lb._detect_go_blueprint(no_mod) is None
    (no_mod / "go.mod").write_text("module example.com/nomain\n", encoding="utf-8")
    assert lb._detect_go_blueprint(no_mod) is None

    go_app = tmp_path / "go_full"
    (go_app / "build").mkdir(parents=True)
    (go_app / "build" / "ignored.go").write_text("package ignored\n", encoding="utf-8")
    (go_app / "go.mod").write_text(
        "module example.com/full\n"
        "require (\n"
        "  github.com/labstack/echo/v4 v4.0.0\n"
        "  github.com/go-chi/chi/v5 v5.0.0\n"
        "  github.com/gin-gonic/gin v1.9.0\n"
        "  github.com/gofiber/fiber/v2 v2.0.0\n"
        "  github.com/go-sql-driver/mysql v1.7.0\n"
        "  github.com/jackc/pgx/v5 v5.0.0\n"
        "  github.com/redis/go-redis/v9 v9.0.0\n"
        ")\n",
        encoding="utf-8",
    )
    (go_app / "main.go").write_text(
        'package main\nconst a = "EXPORT_DIR"\nconst b = "ARTIFACT_DIR"\n'
        'const c = "DB_PATH"\nconst d = "ENTERPRISE_API_TOKEN"\n',
        encoding="utf-8",
    )
    bp = lb._detect_go_blueprint(go_app)
    assert bp is not None
    assert bp.framework == "echo+chi+gin+fiber"
    assert bp.needs_mysql and bp.needs_postgres and bp.needs_redis
    assert bp.app_env["EXPORT_DIR"] == "/tmp/exports"
    assert bp.app_env["ARTIFACT_DIR"] == "/tmp/artifacts"
    assert bp.app_env["DB_PATH"] == "/tmp/app.db"
    assert bp.seed_credentials_hint is not None


def test_python_ast_route_and_entrypoint_detection(tmp_path: Path) -> None:
    assert lb._infer_python_framework("from starlette.applications import Starlette") == "starlette"
    assert lb._infer_python_framework("from fastapi import FastAPI") == "fastapi"
    assert lb._infer_python_framework("from flask import Flask") == "flask"
    assert lb._infer_python_framework("import requests") is None

    # _decorator_registers_python_route: Call, Attribute, Name
    tree_dec = ast.parse("@app.route\n@plain_dec\n@app.get('/ok')\ndef h(): pass\n")
    fn_node = tree_dec.body[0]
    assert isinstance(fn_node, ast.FunctionDef)
    assert lb._decorator_registers_python_route(fn_node.decorator_list[0], "app") is True
    assert lb._decorator_registers_python_route(fn_node.decorator_list[1], "app") is False
    assert lb._decorator_registers_python_route(fn_node.decorator_list[2], "app") is True

    # _stmts_register_python_route across If/body/else, Try/body/except/else/finally, With, nested def
    for snippet in (
        "if True:\n    app.add_url_rule('/t', view_func=f)\n",
        "if False:\n    pass\nelse:\n    app.add_url_rule('/x', view_func=f)\n",
        "try:\n    app.include_router(r)\nexcept Exception:\n    pass\n",
        "try:\n    pass\nexcept Exception:\n    app.include_router(r)\n",
        "try:\n    pass\nexcept Exception:\n    pass\nelse:\n    api.add_resource(Res, '/r')\n",
        "try:\n    pass\nfinally:\n    app.register_blueprint(bp)\n",
        "with ctx():\n    @app.post('/w')\n    def w(): pass\n",
    ):
        mod = ast.parse(snippet)
        assert lb._stmts_register_python_route(mod.body, "app", include_defs=False) is True

    nested_fn = ast.parse(
        "def outer():\n    def inner():\n        app.add_url_rule('/n', view_func=v)\n"
    )
    assert lb._stmts_register_python_route(nested_fn.body, "app", include_defs=False) is False
    assert lb._stmts_register_python_route(nested_fn.body, "app", include_defs=True) is True

    # _python_app_has_deferred_routes
    assert lb._python_app_has_deferred_routes("def bad(:", "app") is False
    assert (
        lb._python_app_has_deferred_routes(
            "app = Flask(__name__)\n@app.route('/')\ndef i(): pass", "app"
        )
        is False
    )
    assert (
        lb._python_app_has_deferred_routes(
            "app = Flask(__name__)\ndef init_routes():\n    @app.route('/')\n    def i(): pass\n",
            "app",
        )
        is True
    )

    # _match_python_file_entrypoint all priorities
    assert lb._match_python_file_entrypoint("app = FastAPI()\n", "main") == (
        1,
        "main:app",
        "fastapi",
    )
    assert lb._match_python_file_entrypoint(
        "from flask import Flask\napp = create_app()\n", "wsgi"
    ) == (1, "wsgi:app", "flask")
    assert lb._match_python_file_entrypoint(
        "from fastapi import FastAPI\ndef create_app(): return FastAPI()\n", "factory"
    ) == (2, "factory:create_app", "fastapi")
    assert lb._match_python_file_entrypoint(
        "uvicorn.run('pkg.srv:app', host='0.0.0.0')\n", "runner"
    ) == (3, "pkg.srv:app", "fastapi")
    assert lb._match_python_file_entrypoint(
        "application = make_asgi()\nuvicorn.run(application)\n", "runner"
    ) == (3, "runner:application", "fastapi")
    assert lb._match_python_file_entrypoint("create_app().run(host='0.0.0.0')\n", "run_flask") == (
        3,
        "run_flask:create_app",
        "flask",
    )
    assert lb._match_python_file_entrypoint("app = custom_wsgi()\napp.run()\n", "run_app") == (
        3,
        "run_app:app",
        "flask",
    )
    assert lb._match_python_file_entrypoint(
        "application = build_starlette()\n# starlette\n", "bare"
    ) == (4, "bare:application", "starlette")
    assert lb._match_python_file_entrypoint("x = 1\n", "noop") is None

    # _iter_python_entrypoint_candidates: missing root, filters, invalid names, >64 cap
    assert lb._iter_python_entrypoint_candidates(tmp_path / "missing") == []

    filter_repo = tmp_path / "filter_cands"
    (filter_repo / ".hidden").mkdir(parents=True)
    (filter_repo / "tests").mkdir()
    (filter_repo / "pkg").mkdir()
    (filter_repo / "notes.txt").write_text("hi", encoding="utf-8")
    (filter_repo / "setup.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "test_a.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "bad-name.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "a0_empty.py").write_text("", encoding="utf-8")
    (filter_repo / "a1_noop.py").write_text("x = 1\n", encoding="utf-8")
    (filter_repo / "pkg" / "nested_dir").mkdir()
    (filter_repo / "pkg" / "readme.md").write_text("x", encoding="utf-8")
    (filter_repo / "pkg" / "__init__.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "pkg" / "test_sub.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "pkg" / "bad-sub.py").write_text("app = FastAPI()\n", encoding="utf-8")
    (filter_repo / "pkg" / "web.py").write_text(
        "from fastapi import FastAPI\ndef create_app(): return FastAPI()\n", encoding="utf-8"
    )
    assert lb._find_python_entrypoint(filter_repo) == ("pkg.web:create_app", "fastapi")

    cand_repo = tmp_path / "cands"
    cand_repo.mkdir()
    for idx in range(70):
        (cand_repo / f"m_{idx:02d}.py").write_text("x = 1\n", encoding="utf-8")
    cands = lb._iter_python_entrypoint_candidates(cand_repo)
    assert len(cands) == 64

    # _find_python_entrypoint priority-1 hit
    (cand_repo / "app.py").write_text("app = FastAPI()\n", encoding="utf-8")
    assert lb._find_python_entrypoint(cand_repo) == ("app:app", "fastapi")

    # _build_python_import_aliases with wildcard import + _resolve_dotted_call
    alias_tree = ast.parse("from foo import *\nimport pkg.sub as ps\nfrom mod import fn as f\n")
    aliases = lb._build_python_import_aliases(alias_tree)
    assert aliases == {"ps": "pkg.sub", "f": "mod.fn"}
    call_expr = ast.parse("get_obj().run()", mode="eval").body
    assert isinstance(call_expr, ast.Call)
    assert lb._resolve_dotted_call(call_expr.func, aliases) is None


def test_python_cli_server_inspection_and_discovery(tmp_path: Path) -> None:
    # _parse_getopt_shortopts: leading :, +, - and double ::
    assert lb._parse_getopt_shortopts(":d:Ch::p:") == {"d": True, "C": False, "h": True, "p": True}
    assert lb._parse_getopt_shortopts("+a:b") == {"a": True, "b": False}

    # _iter_module_level_calls across If/Try/With and skipping def/class
    mod_tree = ast.parse(
        "def skip_me(): f0()\n"
        "class SkipCls: pass\n"
        "if True:\n    f1()\nelse:\n    f2()\n"
        "try:\n    f3()\nexcept Exception:\n    f4()\nelse:\n    f5()\nfinally:\n    f6()\n"
        "with ctx():\n    f7()\n"
    )
    calls = lb._iter_module_level_calls(mod_tree.body)
    names = [c.func.id for c in calls if isinstance(c.func, ast.Name)]
    assert names == ["f1", "f2", "f3", "f4", "f5", "f6", "f7"]

    # _inspect_python_cli_server across werkzeug, make_server, uvicorn, gevent, eventlet,
    # waitress, chained .run(), getopt keyword shortopts, argparse flags
    for code, expected_mod in (
        ("from werkzeug.serving import run_simple\nrun_simple('0.0.0.0', 8080, app)\n", "werkzeug"),
        ("from wsgiref.simple_server import make_server\nmake_server('', 8080, app)\n", None),
        ("import uvicorn\nuvicorn.run(app)\n", "uvicorn"),
        ("import gevent.pywsgi\ngevent.pywsgi.WSGIServer(('', 8080), app)\n", "gevent"),
        ("import eventlet.wsgi\neventlet.wsgi.server(sock, app)\n", "eventlet"),
        ("import waitress\nwaitress.serve(app)\n", "waitress"),
        ("import myserver\nmyserver.run()\n", None),
        ("build_server().run()\n", None),
    ):
        has_srv, _args, extras = lb._inspect_python_cli_server(ast.parse(code), code)
        assert has_srv is True
        if expected_mod is not None:
            assert expected_mod in extras

    # Non-HTTP run receiver ignored
    non_http = "import subprocess\nsubprocess.run(['ls'])\n"
    assert lb._inspect_python_cli_server(ast.parse(non_http), non_http) == (False, [], [])

    # getopt with keyword shortopts= + datastore + makedirs
    getopt_code = (
        "import getopt, os, waitress\n"
        "def main():\n"
        "    opts, _ = getopt.getopt(argv, shortopts='d:Ch:p:')\n"
        "    os.makedirs('/tmp/datastore')\n"
        "    waitress.serve(app)\n"
    )
    ok_g, cli_g, mods_g = lb._inspect_python_cli_server(ast.parse(getopt_code), getopt_code)
    assert ok_g is True
    assert cli_g == ["-d", "/tmp/datastore", "-C", "-h", "0.0.0.0", "-p", "8080"]
    assert mods_g == ["waitress"]

    # argparse with store_true, nargs='?', --host, --port
    argp_code = (
        "import argparse, uvicorn\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--debug', action='store_true')\n"
        "p.add_argument('--cfg', nargs='?')\n"
        "p.add_argument('--host')\n"
        "p.add_argument('--port')\n"
        "uvicorn.run(app)\n"
    )
    ok_a, cli_a, _ = lb._inspect_python_cli_server(ast.parse(argp_code), argp_code)
    assert ok_a is True
    assert cli_a == ["--host", "0.0.0.0", "--port", "8080"]

    # _find_python_cli_server_entrypoint edge cases
    assert lb._find_python_cli_server_entrypoint(tmp_path / "missing") is None

    cli_repo = tmp_path / "cli_repo"
    cli_repo.mkdir()
    (cli_repo / "notes.txt").write_text("skip", encoding="utf-8")
    (cli_repo / "test_run.py").write_text("main()", encoding="utf-8")
    (cli_repo / "bad-name.py").write_text("main()", encoding="utf-8")
    (cli_repo / "a1_empty.py").write_text("", encoding="utf-8")
    (cli_repo / "a2_syntax.py").write_text("def broken(:\n", encoding="utf-8")
    (cli_repo / "a3_dotted_pkg.py").write_text("import a.b\na.b.main()\n", encoding="utf-8")
    (cli_repo / "a4_missing_pkg.py").write_text("import ghost\nghost.main()\n", encoding="utf-8")
    (cli_repo / "emptypkg").mkdir()
    (cli_repo / "emptypkg" / "__init__.py").write_text("", encoding="utf-8")
    (cli_repo / "a5_empty_pkg.py").write_text(
        "import emptypkg\nemptypkg.main()\n", encoding="utf-8"
    )
    (cli_repo / "badpkg").mkdir()
    (cli_repo / "badpkg" / "__init__.py").write_text("def broken(:\n", encoding="utf-8")
    (cli_repo / "a6_bad_pkg.py").write_text("import badpkg\nbadpkg.main()\n", encoding="utf-8")
    (cli_repo / "goodpkg").mkdir()
    (cli_repo / "goodpkg" / "__init__.py").write_text(
        "import waitress\nfrom flask import Flask\n"
        "def main():\n    waitress.serve(Flask(__name__))\n",
        encoding="utf-8",
    )
    (cli_repo / "z_launch.py").write_text("import goodpkg\ngoodpkg.main()\n", encoding="utf-8")

    hit = lb._find_python_cli_server_entrypoint(cli_repo)
    assert hit == (["python3", "z_launch.py"], "flask", ["waitress"])

    # Repo with non-server main() returns None after loop
    no_srv_cli = tmp_path / "no_srv_cli"
    no_srv_cli.mkdir()
    (no_srv_cli / "tool.py").write_text(
        "import subprocess\ndef main():\n    subprocess.run(['echo', 'hi'])\nmain()\n",
        encoding="utf-8",
    )
    assert lb._find_python_cli_server_entrypoint(no_srv_cli) is None

    # Standalone script with top-level def main() + main() call
    standalone = tmp_path / "standalone_cli"
    standalone.mkdir()
    (standalone / "run_srv.py").write_text(
        "import uvicorn\n"
        "def main():\n    uvicorn.run('x:app')\n"
        "if __name__ == '__main__':\n    main()\n",
        encoding="utf-8",
    )
    assert lb._find_python_cli_server_entrypoint(standalone) == (
        ["python3", "run_srv.py"],
        "fastapi",
        ["uvicorn"],
    )


def test_python_imports_requirements_and_blueprint_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # _is_import_error_try
    t_bare = ast.parse("try:\n    import x\nexcept:\n    pass\n").body[0]
    t_tuple = ast.parse(
        "try:\n    import x\nexcept (KeyError, ModuleNotFoundError):\n    pass\n"
    ).body[0]
    t_val = ast.parse("try:\n    import x\nexcept ValueError:\n    pass\n").body[0]
    assert isinstance(t_bare, ast.Try) and lb._is_import_error_try(t_bare) is True
    assert isinstance(t_tuple, ast.Try) and lb._is_import_error_try(t_tuple) is True
    assert isinstance(t_val, ast.Try) and lb._is_import_error_try(t_val) is False

    # _is_type_checking_if
    if_tc1 = ast.parse("if TYPE_CHECKING:\n    import a\n").body[0]
    if_tc2 = ast.parse("if typing.TYPE_CHECKING:\n    import b\n").body[0]
    if_norm = ast.parse("if flag:\n    import c\n").body[0]
    assert isinstance(if_tc1, ast.If) and lb._is_type_checking_if(if_tc1) is True
    assert isinstance(if_tc2, ast.If) and lb._is_type_checking_if(if_tc2) is True
    assert isinstance(if_norm, ast.If) and lb._is_type_checking_if(if_norm) is False

    # _extract_unconditional_imports_from_stmts
    src = (
        "import os\n"
        "from pkg_top.sub import thing\n"
        "try:\n    import optional_mod\nexcept ImportError:\n    pass\n"
        "try:\n    import try_body_mod\nexcept ValueError:\n    pass\nelse:\n    import try_else_mod\nfinally:\n    import try_fin_mod\n"
        "if TYPE_CHECKING:\n    import tc_only_mod\n"
        "if cond:\n    import if_body_mod\nelse:\n    import if_else_mod\n"
        "with ctx():\n    import with_mod\n"
        "def create_app():\n    import factory_mod\n"
    )
    extracted: set[str] = set()
    lb._extract_unconditional_imports_from_stmts(
        ast.parse(src).body, extracted, include_create_app=True
    )
    assert {
        "os",
        "pkg_top",
        "try_body_mod",
        "try_else_mod",
        "try_fin_mod",
        "if_body_mod",
        "if_else_mod",
        "with_mod",
        "factory_mod",
    }.issubset(extracted)
    assert "optional_mod" not in extracted
    assert "tc_only_mod" not in extracted

    # _collect_unconditional_python_imports: missing root, syntax error, CLI run_cmd, >50 packages cap
    assert lb._collect_unconditional_python_imports(tmp_path / "missing", []) == ([], False)

    # Small repo exercising os.walk depth>3, non-.py, test_*.py, empty.py, hidden dir, distutils
    small_py = tmp_path / "small_py_imp"
    (small_py / ".hidden").mkdir(parents=True)
    (small_py / "a" / "b" / "c" / "d").mkdir(parents=True)
    (small_py / "a" / "b" / "c" / "d" / "deep.py").write_text("import deep_mod\n", encoding="utf-8")
    (small_py / "a" / "notes.txt").write_text("ignored", encoding="utf-8")
    (small_py / "a" / "test_ignore.py").write_text("import pytest_only\n", encoding="utf-8")
    (small_py / "a" / "empty.py").write_text("", encoding="utf-8")
    (small_py / "local_helper.py").write_text("x = 1\n", encoding="utf-8")
    (small_py / "a" / "svc.py").write_text(
        "import local_helper\nimport requests\nimport distutils\n", encoding="utf-8"
    )
    small_mods, small_parsed = lb._collect_unconditional_python_imports(small_py, [])
    assert small_parsed is True
    assert "requests" in small_mods
    assert "distutils" in small_mods
    assert "local_helper" not in small_mods
    assert "deep_mod" not in small_mods
    assert "pytest_only" not in small_mods

    # Repo with >50 package dirs + >64 files to exercise scanned caps and CLI run_cmd
    py_repo = tmp_path / "py_imp"
    py_repo.mkdir()
    (py_repo / "broken.py").write_text("def bad(:\n", encoding="utf-8")
    (py_repo / "run_cli.py").write_text(
        "import httpx\nimport waitress\ndef main():\n    waitress.serve(None)\nmain()\n",
        encoding="utf-8",
    )
    for idx in range(52):
        pkg = py_repo / f"p_{idx:02d}"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("import yaml\n", encoding="utf-8")
    for idx in range(20):
        (py_repo / f"extra_{idx:02d}.py").write_text("import toml\n", encoding="utf-8")
    mods, parsed_any = lb._collect_unconditional_python_imports(py_repo, ["python3", "run_cli.py"])
    assert parsed_any is True
    assert "yaml" in mods
    assert "waitress" in mods

    # -m runner branch
    mods_m, _ = lb._collect_unconditional_python_imports(
        py_repo, ["python3", "-m", "uvicorn", "a:b"]
    )
    assert "uvicorn" in mods_m

    # _parse_python_requirement_modules
    req_file = tmp_path / "requirements.txt"
    req_lines = [
        "# comment",
        "",
        "-r base.txt",
        "https://example.com/pkg.whl",
        "git+https://github.com/org/repo.git",
        "file:./local",
        "pywin32==306 ; sys_platform == 'win32'",
        "pyobjc ; sys_platform == 'darwin'",
        "uvloop>=0.19 ; sys_platform == 'linux'",
        "colorama ; sys_platform == 'win32' or sys_platform == 'linux'",
        "@invalid-spec",
        "PyYAML>=6.0 # inline comment",
        "PyYAML>=6.0",  # duplicate
        "python-dotenv==1.0.0",
        "my-pkg.extra>=1.0",
    ] + [f"extra-pkg-{i}==1.0" for i in range(70)]
    req_file.write_text("\n".join(req_lines), encoding="utf-8")
    parsed_mods = lb._parse_python_requirement_modules(req_file)
    assert len(parsed_mods) == 64
    assert "pywin32" not in parsed_mods
    assert "pyobjc" not in parsed_mods
    assert "uvloop" in parsed_mods
    assert "colorama" in parsed_mods
    assert "yaml" in parsed_mods
    assert "dotenv" in parsed_mods
    assert "my_pkg_extra" in parsed_mods

    # _detect_python_blueprint branches
    assert lb._detect_python_blueprint(tmp_path / "no_py_manifest") is None

    # pyproject.toml only with flask dep
    flask_proj = tmp_path / "flask_pyproj"
    flask_proj.mkdir()
    (flask_proj / "pyproject.toml").write_text(
        '[project]\ndependencies = ["flask>=3.0", "pymysql", "redis"]\n', encoding="utf-8"
    )
    bp_fl = lb._detect_python_blueprint(flask_proj)
    assert bp_fl is not None
    assert bp_fl.framework == "flask"
    assert bp_fl.needs_mysql and bp_fl.needs_redis
    assert "pyproject.toml" in bp_fl.detected_manifests
    assert bp_fl.run_cmd[:4] == ["python3", "-m", "flask", "--app"]

    # Django via requirements.txt
    dj_proj = tmp_path / "django_proj"
    dj_proj.mkdir()
    (dj_proj / "requirements.txt").write_text("Django>=5.0\npsycopg2-binary\n", encoding="utf-8")
    bp_dj = lb._detect_python_blueprint(dj_proj)
    assert bp_dj is not None
    assert bp_dj.framework == "django"
    assert bp_dj.needs_postgres is True
    assert bp_dj.run_cmd[:3] == ["python3", "manage.py", "runserver"]

    # python_web fallback (entrypoint without recognized fw name)
    pw_proj = tmp_path / "pw_proj"
    pw_proj.mkdir()
    (pw_proj / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")
    (pw_proj / "wsgi.py").write_text("application = make_custom_wsgi()\n", encoding="utf-8")
    bp_pw = lb._detect_python_blueprint(pw_proj)
    assert bp_pw is not None
    assert bp_pw.framework == "python_web"

    # No framework and no entrypoint -> None
    lib_proj = tmp_path / "lib_proj"
    lib_proj.mkdir()
    (lib_proj / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")
    assert lb._detect_python_blueprint(lib_proj) is None

    # FastAPI via requirements.txt only (no .py files -> default app.main:app)
    fa_deps_only = tmp_path / "fa_deps_only"
    fa_deps_only.mkdir()
    (fa_deps_only / "requirements.txt").write_text("fastapi>=0.110\n", encoding="utf-8")
    bp_fdo = lb._detect_python_blueprint(fa_deps_only)
    assert bp_fdo is not None
    assert bp_fdo.framework == "fastapi"
    assert "app.main:app" in bp_fdo.run_cmd

    # CLI server fallback when no priority 1-3 entrypoint exists
    cli_py = tmp_path / "cli_py"
    cli_py.mkdir()
    (cli_py / "requirements.txt").write_text("waitress\nflask\n", encoding="utf-8")
    (cli_py / "launch.py").write_text(
        "import waitress\ndef main():\n    waitress.serve(None)\nmain()\n", encoding="utf-8"
    )
    bp_cli = lb._detect_python_blueprint(cli_py)
    assert bp_cli is not None
    assert bp_cli.run_cmd == ["python3", "launch.py"]

    # FastAPI factory adds --factory
    fa_proj = tmp_path / "fa_factory"
    fa_proj.mkdir()
    (fa_proj / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (fa_proj / "main.py").write_text(
        "from fastapi import FastAPI\ndef create_app(): return FastAPI()\n", encoding="utf-8"
    )
    bp_fa = lb._detect_python_blueprint(fa_proj)
    assert bp_fa is not None
    assert "--factory" in bp_fa.run_cmd

    # Unsafe entrypoint rejected -> None
    monkeypatch.setattr(
        lsd, "_find_python_entrypoint_scored", lambda _r: ("bad entrypoint!", "fastapi", 1)
    )
    assert lb._detect_python_blueprint(fa_proj) is None


def test_node_php_and_detect_stack_blueprint(tmp_path: Path) -> None:
    # _read_bounded_node_orm_hint skips symlink components
    n_sym = tmp_path / "node_sym"
    n_sym.mkdir()
    ext_prisma = tmp_path / "ext_prisma"
    ext_prisma.mkdir()
    (ext_prisma / "schema.prisma").write_text('provider = "mysql"\n', encoding="utf-8")
    (n_sym / "prisma").symlink_to(ext_prisma, target_is_directory=True)
    assert lb._read_bounded_node_orm_hint(n_sym) == ""

    # _detect_node_blueprint error branches
    n_err = tmp_path / "node_err"
    n_err.mkdir()
    assert lb._detect_node_blueprint(n_err) is None
    (n_err / "package.json").write_text("", encoding="utf-8")
    assert lb._detect_node_blueprint(n_err) is None
    (n_err / "package.json").write_text("{bad json", encoding="utf-8")
    assert lb._detect_node_blueprint(n_err) is None
    (n_err / "package.json").write_text("[]", encoding="utf-8")
    assert lb._detect_node_blueprint(n_err) is None
    (n_err / "package.json").write_text('{"name": "lib-only"}', encoding="utf-8")
    assert lb._detect_node_blueprint(n_err) is None

    # NestJS with no JS file falls back to entry="index.js", plus Prisma default postgres
    n_nest = tmp_path / "node_nest"
    n_nest.mkdir()
    (n_nest / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "@nestjs/core": "^10.0.0",
                    "@prisma/client": "^5.0.0",
                    "ioredis": "^5.0.0",
                }
            }
        ),
        encoding="utf-8",
    )
    bp_nest = lb._detect_node_blueprint(n_nest)
    assert bp_nest is not None
    assert bp_nest.framework == "nestjs"
    assert bp_nest.run_cmd == ["node", "index.js"]
    assert bp_nest.needs_postgres is True
    assert bp_nest.needs_redis is True

    # Prisma with MySQL hint + custom main entry
    n_my = tmp_path / "node_mysql"
    (n_my / "prisma").mkdir(parents=True)
    (n_my / "prisma" / "schema.prisma").write_text(
        'datasource db { provider = "mysql" }\n', encoding="utf-8"
    )
    (n_my / "boot.mjs").write_text("console.log('ok')\n", encoding="utf-8")
    (n_my / "package.json").write_text(
        json.dumps(
            {"main": "./boot.mjs", "dependencies": {"express": "^4.0.0", "prisma": "^5.0.0"}}
        ),
        encoding="utf-8",
    )
    bp_nmy = lb._detect_node_blueprint(n_my)
    assert bp_nmy is not None
    assert bp_nmy.needs_mysql is True
    assert bp_nmy.needs_postgres is False
    assert bp_nmy.run_cmd == ["node", "boot.mjs"]

    # Default entry fallback (server.js) + TypeORM Postgres hint via ormconfig.json
    n_pg = tmp_path / "node_pg"
    n_pg.mkdir()
    (n_pg / "server.js").write_text("console.log('srv')\n", encoding="utf-8")
    (n_pg / "ormconfig.json").write_text('{"type": "postgres"}', encoding="utf-8")
    (n_pg / "package.json").write_text(
        json.dumps({"dependencies": {"typeorm": "^0.3.0"}}),
        encoding="utf-8",
    )
    bp_npg = lb._detect_node_blueprint(n_pg)
    assert bp_npg is not None
    assert bp_npg.framework == "node_http"
    assert bp_npg.run_cmd == ["node", "server.js"]
    assert bp_npg.needs_postgres is True
    assert bp_npg.needs_mysql is False

    # _detect_php_blueprint: none, deep dir + laravel, slim, symfony + >24 files, public/index.php, index.php
    php_empty = tmp_path / "php_empty"
    php_empty.mkdir()
    assert lb._detect_php_blueprint(php_empty) is None

    php_lar = tmp_path / "php_lar"
    (php_lar / "a" / "b" / "c" / "d").mkdir(parents=True)
    (php_lar / "a" / "b" / "c" / "d" / "deep.php").write_text("<?php echo 1;", encoding="utf-8")
    (php_lar / "composer.json").write_text(
        json.dumps({"require": {"laravel/framework": "^11.0"}}), encoding="utf-8"
    )
    bp_lar = lb._detect_php_blueprint(php_lar)
    assert bp_lar is not None
    assert bp_lar.framework == "laravel"

    php_slim = tmp_path / "php_slim"
    php_slim.mkdir()
    (php_slim / "composer.json").write_text(
        json.dumps({"require": {"slim/slim": "^4.0"}}), encoding="utf-8"
    )
    bp_slim = lb._detect_php_blueprint(php_slim)
    assert bp_slim is not None
    assert bp_slim.framework == "slim"

    php_symf = tmp_path / "php_symf"
    php_symf.mkdir()
    ext_php = tmp_path / "ext.php"
    ext_php.write_text("<?php // symlink", encoding="utf-8")
    (php_symf / "00_linked.php").symlink_to(ext_php)
    for i in range(26):
        (php_symf / f"p_{i:02d}.php").write_text(
            "<?php $x = 'pdo_mysql pgsql:host=db predis';", encoding="utf-8"
        )
    (php_symf / "composer.json").write_text(
        json.dumps({"require": {"symfony/framework-bundle": "^7.0"}}), encoding="utf-8"
    )
    bp_symf = lb._detect_php_blueprint(php_symf)
    assert bp_symf is not None
    assert bp_symf.framework == "symfony"
    assert bp_symf.needs_mysql and bp_symf.needs_postgres and bp_symf.needs_redis

    php_pub = tmp_path / "php_pub"
    (php_pub / "public").mkdir(parents=True)
    (php_pub / "public" / "index.php").write_text("<?php echo 'ok';", encoding="utf-8")
    bp_pub = lb._detect_php_blueprint(php_pub)
    assert bp_pub is not None
    assert bp_pub.detected_manifests == ["public/index.php"]
    assert bp_pub.run_cmd[-1] == "public"

    php_root = tmp_path / "php_root"
    php_root.mkdir()
    (php_root / "index.php").write_text("<?php echo 'ok';", encoding="utf-8")
    bp_root = lb._detect_php_blueprint(php_root)
    assert bp_root is not None
    assert bp_root.detected_manifests == ["index.php"]

    # detect_stack_blueprint: missing, file, empty, Java JVM args, Python env overrides
    assert lb.detect_stack_blueprint(tmp_path / "nonexistent") is None
    f_not_dir = tmp_path / "afile.txt"
    f_not_dir.write_text("x", encoding="utf-8")
    assert lb.detect_stack_blueprint(f_not_dir) is None
    assert lb.detect_stack_blueprint(php_empty) is None

    # Python FastAPI with framework_truth captcha enabled -> runtime_env_overrides populated
    fa_truth = tmp_path / "fa_truth"
    fa_truth.mkdir()
    (fa_truth / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (fa_truth / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8"
    )
    bp_truth = lb.detect_stack_blueprint(
        fa_truth,
        framework_truth={
            "frameworks": ["fastapi"],
            "config_facts": [{"key": "captcha.enabled", "raw_bool": True}],
        },
    )
    assert bp_truth is not None
    assert bp_truth.runtime_env_overrides == {"CAPTCHA_ENABLED": "false"}

    # Java RuoYi with framework_truth Shiro captcha enabled -> runtime_jvm_args populated
    ry_truth = tmp_path / "ry_truth"
    ry_truth.mkdir()
    (ry_truth / "pom.xml").write_text(
        "<project><groupId>com.ruoyi</groupId></project>", encoding="utf-8"
    )
    bp_ry_t = lb.detect_stack_blueprint(
        ry_truth,
        framework_truth={
            "frameworks": ["shiro"],
            "config_facts": [{"key": "shiro.user.captchaEnabled", "raw_bool": True}],
        },
    )
    assert bp_ry_t is not None
    assert "-Dshiro.user.captchaEnabled=false" in bp_ry_t.runtime_jvm_args
