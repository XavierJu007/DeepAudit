"""Wave 14 multi-language taint walker tests (async/await, Promise, destructuring, Go chan, guards)."""

from __future__ import annotations

import time

import pytest

from app.services.audit_engine.taint_flow_multilang import analyze_function_taint

# ---------------------------------------------------------------------------
# 1. async / await expression unwrapping
# ---------------------------------------------------------------------------


def test_python_async_await_and_async_blocks() -> None:
    res = analyze_function_taint(
        "python",
        """
async def handle(user_id):
    profile = await fetch_profile(user_id)
    cursor.execute(profile)
""",
        ["user_id"],
    )
    assert "user_id" in res.tainted_params_to_sink

    res_ctx = analyze_function_taint(
        "python",
        """
async def stream_handler(query, cmd):
    async with open_session(cmd) as sess:
        async for row in fetch_rows(query):
            eval(row)
        os.system(sess)
""",
        ["query", "cmd"],
    )
    assert "query" in res_ctx.tainted_params_to_sink
    assert "cmd" in res_ctx.tainted_params_to_sink


def test_python_async_await_negative_controls() -> None:
    res = analyze_function_taint(
        "python",
        """
async def safe_handle(user_id):
    clean_id = int(await fetch_profile(user_id))
    static_val = await fetch_constant()
    cursor.execute(clean_id)
    eval(static_val)
""",
        ["user_id"],
    )
    assert res.tainted_params_to_sink == {}


@pytest.mark.parametrize("lang", ["javascript", "typescript"])
def test_jsts_async_await_unwrapping(lang: str) -> None:
    code = """
async function handle(req) {
    const body = await req.json();
    const nested = (await loadMeta(req)).script;
    eval(body);
    exec(nested);
}
"""
    res = analyze_function_taint(lang, code, ["req"])
    assert "req" in res.tainted_params_to_sink

    for_await = """
async function stream(input) {
    for await (const chunk of readChunks(input)) {
        eval(chunk);
    }
}
"""
    res_loop = analyze_function_taint(lang, for_await, ["input"])
    assert "input" in res_loop.tainted_params_to_sink


def test_jsts_async_await_negative_control() -> None:
    res = analyze_function_taint(
        "typescript",
        """
async function safeHandle(rawId: string): Promise<void> {
    const parsed = parseInt(await lookupId(rawId), 10);
    db.query("SELECT * FROM users WHERE id = " + parsed);
}
""",
        ["rawId"],
    )
    assert res.tainted_params_to_sink == {}


def test_rust_await_and_try_await() -> None:
    res = analyze_function_taint(
        "rust",
        """
async fn handle(cmd: String) {
    let loaded = fetch_cmd(cmd).await?;
    let forwarded = forward_cmd(loaded).await;
    Command::new(forwarded);
}
""",
        ["cmd"],
    )
    assert "cmd" in res.tainted_params_to_sink

    res_clean = analyze_function_taint(
        "rust",
        """
async fn safe(cmd: String) {
    let loaded = fetch_cmd("static").await?;
    Command::new(loaded);
}
""",
        ["cmd"],
    )
    assert res_clean.tainted_params_to_sink == {}


# ---------------------------------------------------------------------------
# 2. JS/TS Promise .then / .catch / .finally / Promise.all / new Promise
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["javascript", "typescript"])
def test_jsts_promise_then_catch_chain(lang: str) -> None:
    res = analyze_function_taint(
        lang,
        """
function run(req) {
    Promise.resolve(req)
        .then((val) => val.code)
        .then((code) => {
            eval(code);
        });
}
""",
        ["req"],
    )
    assert "req" in res.tainted_params_to_sink

    res_catch = analyze_function_taint(
        lang,
        """
function runErr(req) {
    Promise.reject(req).catch((err) => {
        eval(err);
    });
}
""",
        ["req"],
    )
    assert "req" in res_catch.tainted_params_to_sink


def test_jsts_new_promise_promise_all_and_direct_callback() -> None:
    res_new = analyze_function_taint(
        "javascript",
        """
function wrap(userInput) {
    new Promise((resolve, reject) => {
        resolve(userInput);
    }).then((resolved) => {
        eval(resolved);
    });
}
""",
        ["userInput"],
    )
    assert "userInput" in res_new.tainted_params_to_sink

    res_all = analyze_function_taint(
        "javascript",
        """
function both(tainted) {
    Promise.all([loadSafe(), loadTainted(tainted)]).then(([cleanSlot, dirtySlot]) => {
        eval(dirtySlot);
    });
}
""",
        ["tainted"],
    )
    assert "tainted" in res_all.tainted_params_to_sink

    res_direct = analyze_function_taint(
        "javascript",
        """
function direct(payload) {
    const runSink = (cmd) => { exec(cmd); };
    Promise.resolve(payload).then(runSink);
}
""",
        ["payload"],
    )
    assert "payload" in res_direct.tainted_params_to_sink


def test_jsts_promise_negative_controls() -> None:
    res_shadow = analyze_function_taint(
        "javascript",
        """
function safeShadow(req) {
    Promise.resolve("constant").then((req) => {
        eval(req);
    }).finally(() => {
        eval("literal");
    });
}
""",
        ["req"],
    )
    assert res_shadow.tainted_params_to_sink == {}

    res_sanitized = analyze_function_taint(
        "javascript",
        """
function safeThenParse(req) {
    Promise.resolve(req)
        .then((v) => parseInt(v, 10))
        .then((n) => {
            db.query("SELECT * FROM items WHERE id = " + n);
        });
}
""",
        ["req"],
    )
    assert res_sanitized.tainted_params_to_sink == {}

    res_all_clean_slot = analyze_function_taint(
        "javascript",
        """
function cleanSlotOnly(tainted) {
    Promise.all(["constant", loadTainted(tainted)]).then(([cleanSlot, _ignored]) => {
        eval(cleanSlot);
    });
}
""",
        ["tainted"],
    )
    assert res_all_clean_slot.tainted_params_to_sink == {}


# ---------------------------------------------------------------------------
# 3. JS/TS destructuring & Python tuple/list unpacking
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["javascript", "typescript"])
def test_jsts_object_and_array_destructuring(lang: str) -> None:
    res = analyze_function_taint(
        lang,
        """
function handler(req, args) {
    const { id, name: aliasName } = req.body;
    const { nested: { cmd } } = req;
    const { role = "guest", ...restObj } = req.meta;
    const [first, ...tail] = args;
    eval(aliasName);
    exec(cmd);
    db.query(id);
    eval(restObj);
    eval(first);
    eval(tail);
}
""",
        ["req", "args"],
    )
    assert "req" in res.tainted_params_to_sink
    assert "args" in res.tainted_params_to_sink


def test_jsts_destructuring_negative_controls() -> None:
    res = analyze_function_taint(
        "javascript",
        """
function isolatedSlots(tainted) {
    const { dirty, clean } = { dirty: tainted, clean: "safe-literal" };
    const [a, b] = [tainted, "also-safe"];
    const { safeNum } = { safeNum: Number(tainted) };
    eval(clean);
    exec(b);
    db.query(safeNum);
}
""",
        ["tainted"],
    )
    assert res.tainted_params_to_sink == {}


def test_python_tuple_unpacking_swap_and_star() -> None:
    res = analyze_function_taint(
        "python",
        """
def unpack(req, items):
    a, b = req.args.get("x"), "ok"
    k, (v1, v2) = ("literal", (a, "safe"))
    head, *rest = items
    s1, s2 = "safe", v1
    s1, s2 = s2, s1
    eval(s1)
    cursor.execute(rest)
""",
        ["req", "items"],
    )
    assert "req" in res.tainted_params_to_sink
    assert "items" in res.tainted_params_to_sink


def test_python_tuple_unpacking_negative_controls() -> None:
    res = analyze_function_taint(
        "python",
        """
def safe_unpack(user_in):
    dirty, clean = user_in, "constant"
    safe_n, raw = int(user_in), user_in
    x, y = "safe", user_in
    x, y = y, x
    eval(clean)
    cursor.execute(safe_n)
    eval(y)
""",
        ["user_in"],
    )
    assert res.tainted_params_to_sink == {}


# ---------------------------------------------------------------------------
# 4. Go goroutine & channel send/receive taint tracking
# ---------------------------------------------------------------------------


def test_go_goroutine_and_channel_propagation() -> None:
    res_inline = analyze_function_taint(
        "go",
        """
func runInline(input string) {
    go func(cmd string) {
        exec.Command("sh", "-c", cmd)
    }(input)
}
""",
        ["input"],
    )
    assert "input" in res_inline.tainted_params_to_sink

    res_summary = analyze_function_taint(
        "go",
        """
func dispatch(input string) {
    go runWorker(input)
}
""",
        ["input"],
        callee_summaries={
            "runWorker": {
                "tainted_params_to_sink": {"arg0": ["command_exec"]},
                "param_names": ["arg0"],
                "tainted_params_to_return": [],
            }
        },
    )
    assert "input" in res_summary.tainted_params_to_sink

    res_chan = analyze_function_taint(
        "go",
        """
func pipe(raw string) {
    ch := make(chan string, 1)
    go func(c chan string) {
        c <- raw
    }(ch)
    v, ok := <-ch
    _ = ok
    exec.Command(v)
}
""",
        ["raw"],
    )
    assert "raw" in res_chan.tainted_params_to_sink


def test_go_channel_select_and_for_range() -> None:
    res_select = analyze_function_taint(
        "go",
        """
func sel(raw string) {
    ch := make(chan string, 1)
    ch <- raw
    select {
    case msg := <-ch:
        exec.Command(msg)
    default:
    }
}
""",
        ["raw"],
    )
    assert "raw" in res_select.tainted_params_to_sink

    res_range = analyze_function_taint(
        "go",
        """
func loop(raw string) {
    ch := make(chan string, 1)
    ch <- raw
    for item := range ch {
        exec.Command(item)
    }
}
""",
        ["raw"],
    )
    assert "raw" in res_range.tainted_params_to_sink


def test_go_goroutine_channel_negative_controls() -> None:
    res = analyze_function_taint(
        "go",
        """
func safeChan(raw string) {
    ch := make(chan string, 1)
    ch <- "static-safe"
    v := <-ch
    exec.Command(v)
}
""",
        ["raw"],
    )
    assert res.tainted_params_to_sink == {}

    res_atoi_chan = analyze_function_taint(
        "go",
        """
func safeNumChan(raw string) {
    n, err := strconv.Atoi(raw)
    if err != nil {
        return
    }
    ch := make(chan int, 1)
    ch <- n
    v, ok := <-ch
    if ok {
        db.Query(v)
    }
}
""",
        ["raw"],
    )
    assert res_atoi_chan.tainted_params_to_sink == {}


# ---------------------------------------------------------------------------
# 5. Guard narrowing & positive/negative controls
# ---------------------------------------------------------------------------


def test_python_guard_narrowing_safe_vs_unsafe() -> None:
    safe_code = """
ALLOWED = ("viewer", "editor")

def safe_all(uid, role, age):
    if isinstance(uid, int) and role in ALLOWED:
        cursor.execute(uid)
        cursor.execute(role)
    if not isinstance(age, int):
        raise ValueError("bad")
    cursor.execute(age)
"""
    res_safe = analyze_function_taint("python", safe_code, ["uid", "role", "age"])
    assert res_safe.tainted_params_to_sink == {}
    assert "isinstance" in res_safe.sanitizers
    assert "allowlist" in res_safe.sanitizers

    # Negative controls MUST NOT suppress genuinely unsafe types / denylists / sibling vars
    unsafe_str = analyze_function_taint(
        "python",
        """
def unsafe_isinstance_str(x):
    if isinstance(x, str):
        eval(x)
""",
        ["x"],
    )
    assert "x" in unsafe_str.tainted_params_to_sink

    unsafe_union = analyze_function_taint(
        "python",
        """
def unsafe_isinstance_union(x):
    if isinstance(x, (int, str)):
        eval(x)
""",
        ["x"],
    )
    assert "x" in unsafe_union.tainted_params_to_sink

    unsafe_denylist = analyze_function_taint(
        "python",
        """
def unsafe_denylist(path, other):
    if ".." in path:
        return
    if not isinstance(path, int):
        eval(other)
    eval(path)
""",
        ["path", "other"],
    )
    assert "path" in unsafe_denylist.tainted_params_to_sink
    assert "other" in unsafe_denylist.tainted_params_to_sink

    unused_cast = analyze_function_taint(
        "python",
        """
def unused_int_cast(x):
    n = int(x)
    _ = n
    os.system(x)
""",
        ["x"],
    )
    assert "x" in unused_cast.tainted_params_to_sink


def test_jsts_guard_narrowing_safe_vs_unsafe() -> None:
    safe_res = analyze_function_taint(
        "javascript",
        """
const ALLOWED_ROLES = new Set(["reader", "writer"]);

function handleSafe(id, sort, role, count) {
    if (typeof id === "number" && ["asc", "desc"].includes(sort)) {
        db.query(id);
        db.query(sort);
    }
    if (!ALLOWED_ROLES.has(role)) {
        return;
    }
    db.query(role);
    if (Number.isInteger(count)) {
        db.query(count);
    }
}
""",
        ["id", "sort", "role", "count"],
    )
    assert safe_res.tainted_params_to_sink == {}

    unsafe_typeof_str = analyze_function_taint(
        "javascript",
        """
function handleUnsafe(cmd, path, tag) {
    if (typeof cmd === "string") {
        eval(cmd);
    }
    if (path.includes("..")) {
        return;
    }
    eval(path);
    const BLOCKLIST = ["admin"];
    if (BLOCKLIST.includes(tag)) {
        return;
    }
    eval(tag);
}
""",
        ["cmd", "path", "tag"],
    )
    assert "cmd" in unsafe_typeof_str.tainted_params_to_sink
    assert "path" in unsafe_typeof_str.tainted_params_to_sink
    assert "tag" in unsafe_typeof_str.tainted_params_to_sink


def test_go_java_php_guard_narrowing() -> None:
    go_safe = analyze_function_taint(
        "go",
        """
func queryUser(idStr string) {
    id, err := strconv.Atoi(idStr)
    if err != nil {
        return
    }
    db.Query(id)
}
""",
        ["idStr"],
    )
    assert go_safe.tainted_params_to_sink == {}

    go_unsafe = analyze_function_taint(
        "go",
        """
func queryUnsafe(idStr string) {
    _, _ = strconv.Atoi(idStr)
    db.Query(idStr)
}
""",
        ["idStr"],
    )
    assert "idStr" in go_unsafe.tainted_params_to_sink

    java_safe = analyze_function_taint(
        "java",
        """
void run(Object uid, String role) {
    if (uid instanceof Integer) {
        stmt.executeQuery(uid);
    }
    if (ALLOWED_ROLES.contains(role)) {
        stmt.executeQuery(role);
    }
}
""",
        ["uid", "role"],
    )
    assert java_safe.tainted_params_to_sink == {}

    php_safe = analyze_function_taint(
        "php",
        """
function handle($id, $role) {
    if (!in_array($role, ["reader", "editor"], true)) {
        throw new Exception("Forbidden");
    }
    $pdo->query($role);
    if (is_int($id)) {
        $pdo->query($id);
    }
}
""",
        ["id", "role"],
    )
    assert php_safe.tainted_params_to_sink == {}
    assert "allowlist" in php_safe.sanitizers


# ---------------------------------------------------------------------------
# 6. Adversarial 64KB AST / deep recursion / cycle guards (< 50ms)
# ---------------------------------------------------------------------------


def test_adversarial_64kb_and_deep_nesting_under_50ms() -> None:
    # Warm up tree-sitter parsers once before timing individual adversarial inputs.
    analyze_function_taint("python", "def w(x):\n    return x\n", ["x"])
    analyze_function_taint("javascript", "function w(x) { return x; }", ["x"])
    analyze_function_taint("go", "func w(x string) { _ = x }", ["x"])

    deep_parens = "(" * 4000 + "x" + ")" * 4000
    py_deep = f"def f(x):\n    v = {deep_parens}\n    eval(v)\n"
    t0 = time.perf_counter()
    res_deep = analyze_function_taint("python", py_deep, ["x"])
    dt_deep = (time.perf_counter() - t0) * 1000.0
    assert isinstance(res_deep.tainted_params_to_sink, dict)
    assert dt_deep < 50.0, f"python deep parens took {dt_deep:.1f}ms"

    # ~64KB long JS Promise chain (must not O(N^2) or stack overflow)
    then_chain = "Promise.resolve(x)" + ".then((v) => v)" * 4000 + ";"
    js_64k = f"function chain(x) {{\n{then_chain}\n}}"
    assert len(js_64k) >= 60000
    t1 = time.perf_counter()
    res_chain = analyze_function_taint("javascript", js_64k, ["x"])
    dt_chain = (time.perf_counter() - t1) * 1000.0
    assert res_chain.tainted_params_to_sink == {}
    assert dt_chain < 50.0, f"js 64KB promise chain took {dt_chain:.1f}ms"

    # ~64KB flat script + nested conditionals
    lines = ["v0 = x"] + [f"v{i} = v{i - 1}" for i in range(1, 3500)] + ["eval(v3499)"]
    py_64k = "def flat(x):\n    " + "\n    ".join(lines)
    t2 = time.perf_counter()
    res_flat = analyze_function_taint("python", py_64k, ["x"])
    dt_flat = (time.perf_counter() - t2) * 1000.0
    assert dt_flat < 50.0, f"python 64KB flat script took {dt_flat:.1f}ms"
    assert isinstance(res_flat.tainted_params_to_sink, dict)

    # Recursive local closure cycle guard in JS
    js_cycle = """
function rec(x) {
    const f = (a) => g(a);
    const g = (b) => f(b);
    f(x);
    eval(x);
}
"""
    t3 = time.perf_counter()
    res_cycle = analyze_function_taint("javascript", js_cycle, ["x"])
    dt_cycle = (time.perf_counter() - t3) * 1000.0
    assert "x" in res_cycle.tainted_params_to_sink
    assert dt_cycle < 50.0, f"js closure cycle took {dt_cycle:.1f}ms"


def test_deep_destructuring_isinstance_and_64kb_member_chains() -> None:
    analyze_function_taint("typescript", "function w(x: any) { return x; }", ["x"])
    analyze_function_taint("javascript", "function w(x) { return x; }", ["x"])
    analyze_function_taint("python", "def w(x):\n    return x\n", ["x"])

    repros = [
        (
            "js_deep_obj",
            "javascript",
            "function f(x) { const " + "{a:" * 1500 + "v" + "}" * 1500 + " = x; eval(v); }",
            ["x"],
            True,
        ),
        (
            "js_deep_arr",
            "javascript",
            "function f(x) { const " + "[" * 1500 + "v" + "]" * 1500 + " = x; eval(v); }",
            ["x"],
            True,
        ),
        (
            "py_deep_tup",
            "python",
            "def f(x):\n    " + "(" * 1500 + "v," + ")" * 1500 + " = x\n    eval(v)\n",
            ["x"],
            True,
        ),
        (
            "py_deep_isinstance",
            "python",
            "def f(x):\n    if isinstance(x, "
            + "(" * 1200
            + "int,"
            + ")" * 1200
            + "):\n        eval(x)\n",
            ["x"],
            True,
        ),
        (
            "ts_64k_member_tainted",
            "typescript",
            "function f(req: any) { const a = req" + ".a" * 32000 + "; eval(a); }",
            ["req"],
            True,
        ),
        (
            "py_64k_member_tainted",
            "python",
            "def f(req):\n    a = req" + ".a" * 32000 + "\n    eval(a)\n",
            ["req"],
            True,
        ),
        (
            "ts_64k_member_clean",
            "typescript",
            "function f(req: any) { const a = other" + ".a" * 32000 + "; eval(a); }",
            ["req"],
            False,
        ),
        (
            "py_64k_member_clean",
            "python",
            "def f(req):\n    a = other" + ".a" * 32000 + "\n    eval(a)\n",
            ["req"],
            False,
        ),
    ]
    for label, lang, src, params, expect_tainted in repros:
        t0 = time.perf_counter()
        res = analyze_function_taint(lang, src, params)
        dt = (time.perf_counter() - t0) * 1000.0
        assert dt < 50.0, f"{label} took {dt:.1f}ms"
        if expect_tainted:
            assert params[0] in res.tainted_params_to_sink, f"{label} missed taint"
        else:
            assert res.tainted_params_to_sink == {}, f"{label} false positive"


def test_allowlist_null_polarity_guards() -> None:
    # Missing-from-allowlist branch MUST NOT suppress taint inside the if body.
    py_missing_sink = analyze_function_taint(
        "python",
        """
def f(x):
    if ALLOWED_MAP.get(x) is None:
        eval(x)
""",
        ["x"],
    )
    assert "x" in py_missing_sink.tainted_params_to_sink

    py_eq_none_sink = analyze_function_taint(
        "python",
        """
def f(x):
    if ALLOWED_MAP.get(x) == None:
        eval(x)
""",
        ["x"],
    )
    assert "x" in py_eq_none_sink.tainted_params_to_sink

    js_neg_sink = analyze_function_taint(
        "javascript",
        """
function f(x) {
    if (ALLOWED_LIST.indexOf(x) === -1) {
        eval(x);
    }
}
""",
        ["x"],
    )
    assert "x" in js_neg_sink.tainted_params_to_sink

    # Early-return on is None / === -1 and positive is not None / != None MUST clear taint.
    for src in (
        "def f(x):\n    if ALLOWED_MAP.get(x) is None:\n        return\n    eval(x)\n",
        "def f(x):\n    if ALLOWED_MAP.get(x) is not None:\n        eval(x)\n",
        "def f(x):\n    if ALLOWED_MAP.get(x) != None:\n        eval(x)\n",
    ):
        res_py = analyze_function_taint("python", src, ["x"])
        assert res_py.tainted_params_to_sink == {}

    for js_src in (
        "function f(x) { if (ALLOWED_MAP[x] !== undefined) { eval(x); } }",
        "function f(x) { if (ALLOWED_LIST.indexOf(x) === -1) { return; } eval(x); }",
    ):
        res_js = analyze_function_taint("javascript", js_src, ["x"])
        assert res_js.tainted_params_to_sink == {}
