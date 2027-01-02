"""Tests for cross-language SQL & ORM performance analyzer (Wave 16 shard w16-qp-4)."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.performance_pkg.sql_orm_analyzer import _analyze_sql_orm

_EXPECTED_KEYS = frozenset(
    "rule_id issue_domain vulnerability_type category severity title title_zh file_path "
    "line_start line_end symbol_name summary domain_metrics remediation".split()
)
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _assert_schema(findings: list[dict[str, Any]], expected_path: str) -> None:
    for f in findings:
        assert _EXPECTED_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "performance"
        assert f["category"] == "database"
        assert f["severity"] in _VALID_SEVERITIES
        assert f["file_path"] == expected_path
        assert isinstance(f["line_start"], int) and f["line_start"] >= 1
        assert isinstance(f["line_end"], int) and f["line_end"] >= f["line_start"]
        dm = f["domain_metrics"]
        for k in ("bottleneck_kind", "complexity_before", "complexity_after", "expected_gain"):
            assert isinstance(dm[k], str) and dm[k]


def _rule_ids(findings: list[dict[str, Any]]) -> set[str]:
    return {str(f["rule_id"]) for f in findings}


def test_sql_file_all_four_rules_detected() -> None:
    sql = """
-- Unbounded SELECT *
SELECT * FROM accounts WHERE active = 1;
SELECT * FROM orders WHERE customer_id = $1;
SELECT * FROM users WHERE id = 1 OR role = 'admin';
SELECT id, name FROM users WHERE name LIKE '%smith%';
SELECT id FROM users WHERE email ILIKE '%@example.com';
SELECT id FROM users WHERE bio LIKE CONCAT('%', ?, '%');
SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 1000;
SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET $1;
SELECT id FROM orders ORDER BY id OFFSET ? ROWS FETCH NEXT 20 ROWS ONLY;
SELECT id FROM orders ORDER BY id LIMIT 500, 20;
SELECT id FROM products ORDER BY RAND() LIMIT 5;
SELECT id FROM products ORDER BY RANDOM() LIMIT 5;
SELECT TOP 5 id FROM products ORDER BY NEWID();
"""
    findings = _analyze_sql_orm("db/queries.sql", sql, "sql")
    _assert_schema(findings, "db/queries.sql")
    assert _rule_ids(findings) == {
        "perf-sql-select-star-unbounded",
        "perf-sql-leading-wildcard-like",
        "perf-sql-deep-offset",
        "perf-sql-order-by-random",
    }
    by_rule = {rid: [f for f in findings if f["rule_id"] == rid] for rid in _rule_ids(findings)}
    assert len(by_rule["perf-sql-select-star-unbounded"]) == 3
    assert len(by_rule["perf-sql-leading-wildcard-like"]) == 3
    assert len(by_rule["perf-sql-deep-offset"]) == 4
    assert len(by_rule["perf-sql-order-by-random"]) == 3


def test_sql_file_negative_controls_and_comments() -> None:
    sql = """
-- SELECT * FROM users;
/*
SELECT * FROM orders WHERE name LIKE '%foo%' ORDER BY RAND() OFFSET 900;
*/
SELECT * FROM users LIMIT 50;
SELECT TOP 10 * FROM users;
SELECT * FROM users FETCH FIRST 20 ROWS ONLY;
SELECT * FROM users WHERE id = 42;
SELECT * FROM users u WHERE u.id = $1;
SELECT * FROM users WHERE user_id = ?;
SELECT * FROM users WHERE uuid = :uid;
SELECT COUNT(*) FROM users;
SELECT id FROM users WHERE EXISTS (SELECT * FROM bans WHERE bans.user_id = users.id);
SELECT id FROM users WHERE name LIKE 'alice%';
SELECT id FROM users WHERE email ILIKE 'admin%';
SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 0;
SELECT id FROM orders ORDER BY id LIMIT 0, 20;
SELECT id FROM orders WHERE id > $1 ORDER BY id LIMIT 20;
SELECT id FROM orders WHERE id > $1 ORDER BY id LIMIT 20 OFFSET 1;
SELECT offset FROM partitions WHERE id = 1;
SELECT NEWID() AS req_id, id FROM items ORDER BY created_at DESC LIMIT 10;
"""
    findings = _analyze_sql_orm("db/clean.sql", sql, "sql")
    assert findings == [], f"Unexpected findings: {findings}"


@pytest.mark.parametrize(
    ("rel_path", "lang", "code", "expected_rule"),
    [
        (
            "app/repo.py",
            "python",
            'cursor.execute("SELECT * FROM events WHERE status = %s", (s,))',
            "perf-sql-select-star-unbounded",
        ),
        (
            "src/repo.js",
            "javascript",
            "db.query(`SELECT id FROM users WHERE name ILIKE '%${q}%'`);",
            "perf-sql-leading-wildcard-like",
        ),
        (
            "src/repo.ts",
            "typescript",
            'pool.query("SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET $1", [off]);',
            "perf-sql-deep-offset",
        ),
        (
            "src/Repo.java",
            "java",
            'jdbc.query("SELECT id FROM items ORDER BY " + "RAND() LIMIT 5");',
            "perf-sql-order-by-random",
        ),
        (
            "pkg/repo.go",
            "go",
            "db.Query(`SELECT * FROM invoices WHERE status = $1`, status)",
            "perf-sql-select-star-unbounded",
        ),
        (
            "app/Repo.php",
            "php",
            '$pdo->query("SELECT id FROM logs ORDER BY id LIMIT 20 OFFSET " . $off);',
            "perf-sql-deep-offset",
        ),
        (
            "App/Repo.cs",
            "csharp",
            'var q = @"SELECT TOP 5 id FROM items ORDER BY NEWID()";',
            "perf-sql-order-by-random",
        ),
        (
            "app/repo.rb",
            "ruby",
            "User.where(\"email LIKE '%#{dom}'\")",
            "perf-sql-leading-wildcard-like",
        ),
        (
            "src/repo.rs",
            "rust",
            "fn load<'a>(x: &'a str) { sqlx::query(\"SELECT * FROM audit_logs\"); }",
            "perf-sql-select-star-unbounded",
        ),
    ],
)
def test_embedded_sql_across_all_nine_languages(
    rel_path: str, lang: str, code: str, expected_rule: str
) -> None:
    findings = _analyze_sql_orm(rel_path, code, lang)
    _assert_schema(findings, rel_path)
    assert expected_rule in _rule_ids(findings)


def test_comment_stripping_and_concat_negative_controls() -> None:
    cases = [
        (
            "app/a.py",
            "python",
            '# SELECT * FROM users\n# User.objects.all()\nq = "SELECT * FROM users " "LIMIT 20"\n',
        ),
        (
            "src/a.ts",
            "typescript",
            '// SELECT * FROM users\n/* prisma.user.findMany() */\nconst u = "https://x.io";\nconst s = "SELECT * FROM users " + "WHERE id = $1";\n',
        ),
        (
            "app/a.rb",
            "ruby",
            "=begin\nSELECT * FROM users\nUser.all\n=end\n# ORDER BY RANDOM()\nx = 1\n",
        ),
        ("app/a.php", "php", "# SELECT * FROM users\n// User::all()\n/* LIKE '%x%' */\n$x = 1;\n"),
        (
            "src/a.rs",
            "rust",
            "/* outer /* SELECT * FROM users */ still comment */\nfn f<'a>(s: &'a str) -> &'a str { s }\n",
        ),
    ]
    for path, lang, src in cases:
        assert _analyze_sql_orm(path, src, lang) == [], f"Unexpected finding in {path}"


def test_orm_unbounded_queries_positive_and_negative_controls() -> None:
    positives = [
        ("a.py", "python", "rows = User.objects.all()\n"),
        (
            "b.py",
            "python",
            "rows = (\n    session.query(User)\n    .filter(User.active == True)\n    .all()\n)\n",
        ),
        (
            "c.ts",
            "typescript",
            "const rows = await prisma.user.findMany({ where: { active: true } });\n",
        ),
        ("d.js", "javascript", "const rows = await UserModel.find({});\n"),
        ("e.java", "java", "List<User> u = userRepository.findAll();\n"),
        ("f.go", "go", 'db.Where("active = ?", true).Find(&users)\n'),
        ("g.php", "php", "$u = User::all();\n$o = Order::where('open', 1)->get();\n"),
        (
            "h.cs",
            "csharp",
            "var rows = await _context.Orders.Where(o => o.Active).ToListAsync();\n",
        ),
        ("i.rb", "ruby", "users = User.where(active: true).all\n"),
        (
            "j.rs",
            "rust",
            "let rows = users::table.load::<User>(&mut conn)?;\nlet s = Entity::find().all(&db).await?;\n",
        ),
    ]
    for path, lang, src in positives:
        findings = _analyze_sql_orm(path, src, lang)
        _assert_schema(findings, path)
        assert "perf-orm-unbounded-query" in _rule_ids(findings), f"Missed {path}"

    negatives = [
        (
            "a.py",
            "python",
            "ok = all(x > 0 for x in xs)\nnp_ok = arr.all()\nsliced = User.objects.all()[:20]\np = Paginator(User.objects.all(), 25)\nlim = session.query(User).limit(50).all()\n",
        ),
        (
            "b.ts",
            "typescript",
            "const p = Promise.all([a, b]);\nconst hit = items.find((x) => x.id === 1);\nconst rows = await prisma.user.findMany({ take: 20 });\nconst m = await UserModel.find({}).limit(20);\nconst one = await UserModel.find({ _id: id });\nconst seq = await User.findAll({ limit: 25 });\n",
        ),
        ("c.java", "java", "Page<User> p = userRepository.findAll(PageRequest.of(0, 20));\n"),
        ("d.go", "go", "db.Limit(50).Find(&users)\nmatch := re.Find(buf)\n"),
        (
            "e.php",
            "php",
            "$p = User::paginate(25);\n$o = Order::take(20)->get();\n$in = $request->all();\n",
        ),
        (
            "f.cs",
            "csharp",
            "var rows = await _context.Orders.Take(50).ToListAsync();\nvar mem = items.Where(x => x > 0).ToList();\n",
        ),
        (
            "g.rb",
            "ruby",
            "users = User.limit(50)\npaged = User.all.page(1)\nok = items.all? { |x| x > 0 }\n",
        ),
        (
            "h.rs",
            "rust",
            "let r = users::table.limit(50).load::<User>(&mut conn)?;\nlet p = Entity::find().paginate(&db, 50);\nlet ok = xs.iter().all(|x| *x > 0);\n",
        ),
    ]
    for path, lang, src in negatives:
        res = _analyze_sql_orm(path, src, lang)
        assert res == [], f"False positive in {path}: {res}"


def test_orm_offset_wildcard_and_random_order_variants() -> None:
    py_bad = """
rows = session.query(Order).filter(Order.name.ilike("%foo%")).offset(page * 20).limit(20).all()
rand_rows = Order.objects.order_by("?")[:5]
"""
    res = _analyze_sql_orm("app/orm_bad.py", py_bad, "python")
    _assert_schema(res, "app/orm_bad.py")
    assert {
        "perf-sql-leading-wildcard-like",
        "perf-sql-deep-offset",
        "perf-sql-order-by-random",
    }.issubset(_rule_ids(res))

    ts_cursor_ok = """
const page = await prisma.order.findMany({ cursor: { id: lastId }, skip: 1, take: 20 });
const first = await prisma.order.findMany({ skip: 0, take: 20 });
"""
    assert _analyze_sql_orm("src/cursor.ts", ts_cursor_ok, "typescript") == []
    assert (
        _analyze_sql_orm(
            "src/iter.rs", "let xs: Vec<_> = items.iter().skip(10).collect();\n", "rust"
        )
        == []
    )


def test_lazy_load_n_plus_one_comments_and_loop_relation_access() -> None:
    positive_snippets = [
        (
            "py_django.py",
            "python",
            "orders = Order.objects.filter(status='open')[:50]\nfor order in orders:\n    print(order.customer.name)\n",
        ),
        (
            "py_sa.py",
            "python",
            "users = session.query(User).limit(50).all()\nfor user in users:\n    n += len(user.orders)\n",
        ),
        (
            "py_param.py",
            "python",
            "def dump(orders):\n    for order in orders:\n        items = order.items.all()\n",
        ),
        ("py_comment.py", "python", "# TODO: missing select_related on orders causes N+1\nx = 1\n"),
        (
            "ts_prisma.ts",
            "typescript",
            "const orders = await prisma.order.findMany({ take: 50 });\nfor (const order of orders) {\n  console.log(order.customer.name);\n}\n",
        ),
        (
            "cs_ef.cs",
            "csharp",
            "var orders = await db.Orders.Take(50).ToListAsync();\nforeach (var order in orders)\n{\n    var n = order.Customer.Name;\n}\n",
        ),
        (
            "go_gorm.go",
            "go",
            "db.Limit(50).Find(&users)\nfor _, u := range users {\n    for _, o := range u.Orders { _ = o }\n}\n",
        ),
        (
            "php_eloq.php",
            "php",
            "$books = Book::limit(50)->get();\nforeach ($books as $book) {\n    echo $book->author->name;\n}\n",
        ),
        (
            "rb_ar.rb",
            "ruby",
            "posts = Post.limit(50)\nposts.each { |post| puts post.author.name }\n",
        ),
        (
            "java_jpa.java",
            "java",
            "List<Order> orders = orderRepository.findAll(pageable);\nfor (Order order : orders) {\n    order.getCustomer().getName();\n}\n",
        ),
        (
            "rs_sea.rs",
            "rust",
            "for order in &orders {\n    let items = order.find_related(Item).all(&db).await?;\n}\n",
        ),
    ]
    for path, lang, src in positive_snippets:
        findings = _analyze_sql_orm(path, src, lang)
        _assert_schema(findings, path)
        assert "perf-orm-lazy-load-n-plus-one" in _rule_ids(findings), f"Missed N+1 in {path}"
        assert any(f["vulnerability_type"] == "n_plus_one_query" for f in findings)

    negative_snippets = [
        (
            "py_eager.py",
            "python",
            "# Safe: select_related prevents N+1\norders = Order.objects.select_related('customer').filter(status='open')[:50]\nfor order in orders:\n    print(order.customer.name)\n",
        ),
        (
            "py_joined.py",
            "python",
            "users = session.query(User).options(joinedload(User.orders)).limit(50).all()\nfor user in users:\n    n += len(user.orders)\n",
        ),
        (
            "py_scalar.py",
            "python",
            "orders = Order.objects.filter(status='open')[:50]\nfor order in orders:\n    print(order.created_at.isoformat(), order.status.lower())\n",
        ),
        (
            "py_plain.py",
            "python",
            "def show(local_users):\n    for user in local_users:\n        print(user.profile.name)\n",
        ),
        (
            "cs_inc.cs",
            "csharp",
            "// Fixed N+1 with Include\nvar orders = await db.Orders.Include(o => o.Customer).Take(50).ToListAsync();\nforeach (var order in orders) {\n    var n = order.Customer.Name;\n}\n",
        ),
        (
            "go_pre.go",
            "go",
            'db.Preload("Orders").Limit(50).Find(&users)\nfor _, u := range users {\n    for _, o := range u.Orders { _ = o }\n}\n',
        ),
        (
            "php_with.php",
            "php",
            "$books = Book::with('author')->limit(50)->get();\nforeach ($books as $book) {\n    echo $book->author->name;\n}\n",
        ),
        (
            "rb_inc.rb",
            "ruby",
            "posts = Post.includes(:author).limit(50)\nposts.each { |post| puts post.author.name }\n",
        ),
        (
            "ts_inc.ts",
            "typescript",
            "const orders = await prisma.order.findMany({ take: 50, include: { customer: true } });\nfor (const order of orders) {\n  console.log(order.customer.name);\n}\n",
        ),
    ]
    for path, lang, src in negative_snippets:
        res = _analyze_sql_orm(path, src, lang)
        assert res == [], f"False positive in {path}: {res}"


def test_language_fallback_and_unsupported() -> None:
    assert _analyze_sql_orm("db/q.sql", "SELECT * FROM users;", "") != []
    assert _analyze_sql_orm("README.md", "SELECT * FROM users;", "markdown") == []
    assert _analyze_sql_orm("db/empty.sql", "", "sql") == []


@pytest.mark.parametrize(
    ("rel_path", "lang", "payload"),
    [
        ("adv1.sql", "sql", "/* " * 21845),
        ("adv2.py", "python", '"' + "\\" * 65534),
        (
            "adv3.sql",
            "sql",
            "SELECT " + "a, " * 15000 + "b FROM t WHERE " + "x = 1 AND " * 2000 + "id = 1",
        ),
        ("adv4.sql", "sql", "SELECT id FROM t ORDER BY " + "col, " * 13000 + "id LIMIT 10;"),
        ("adv5.py", "python", "(" * 32000 + "x.all()" + ")" * 32000),
        ("adv6.ts", "typescript", "for (const x of arr) {\n" * 2700 + "}\n" * 2700),
        ("adv7.rs", "rust", "/* " * 10000 + "SELECT * FROM t" + " */" * 10000),
        ("adv8.sql", "sql", "SELECT * FROM users WHERE x = 1 " * 2048),
        ("adv9.py", "python", "a" * 65536),
        ("adv10.ts", "typescript", "a" * 65536),
        ("adv11.ts", "typescript", "a." * 32768 + "x"),
        ("adv12.java", "java", "a" * 65536),
        ("adv13.rs", "rust", "a" * 65536),
        ("adv14.ts", "typescript", "skip: " * 11000),
        ("adv15.php", "php", "A" * 65536),
        ("adv16.rb", "ruby", "A.where(1)." * 6000 + "x"),
    ],
)
def test_adversarial_64kb_redos_linear_time(rel_path: str, lang: str, payload: str) -> None:
    assert len(payload) >= 60_000
    t0 = time.perf_counter()
    res = _analyze_sql_orm(rel_path, payload, lang)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert isinstance(res, list)
    assert elapsed_ms < 50.0, f"Too slow on {rel_path}: {elapsed_ms:.2f}ms"
