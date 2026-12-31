"""Tests for PHP and Rust AST taint flow and multi-hop call-chain analysis (v28)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _build_graph(tmp_path: Path, files: dict[str, str]) -> CallSupergraph:
    for rel, content in files.items():
        _write(tmp_path, rel, content)
    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        return CallSupergraph.from_code_index(index)
    finally:
        index.close()


# ---------------------------------------------------------------------------
# PHP intra-procedural taint analysis tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source_expr,expected_origin",
    [
        ("$_GET['q']", "$_GET"),
        ("$_POST['q']", "$_POST"),
        ("$_REQUEST['q']", "$_REQUEST"),
        ("$_COOKIE['session']", "$_COOKIE"),
        ("$_SERVER['HTTP_USER_AGENT']", "$_SERVER"),
        ("$request->input('q')", "$request->input"),
        ("$request->query('q')", "$request->query"),
        ("$request->get('q')", "$request->get"),
        ("input('q')", "input()"),
    ],
)
def test_php_sources_flow_to_sql_sink(source_expr: str, expected_origin: str):
    src = f"""<?php
    function handle(Request $request) {{
        $val = {source_expr};
        DB::select("SELECT * FROM users WHERE name = '" . $val . "'");
    }}
    """
    res = analyze_function_taint("php", src, [])
    assert expected_origin in res.tainted_params_to_sink
    assert any("DB::select" in s for s in res.sinks_reached)


@pytest.mark.parametrize(
    "sink_stmt,expected_sink",
    [
        ("mysqli_query($conn, 'SELECT * FROM u WHERE id = ' . $x);", "mysqli_query"),
        ("$pdo->query('SELECT * FROM u WHERE id = ' . $x);", "query"),
        ("PDO::query('SELECT * FROM u WHERE id = ' . $x);", "query"),
        ("DB::select('SELECT * FROM u WHERE id = ' . $x);", "DB::select"),
        ("DB::raw('name = ' . $x);", "DB::raw"),
        ("DB::table('u')->whereRaw('id = ' . $x)->get();", "whereRaw"),
        ("exec('ls ' . $x);", "exec"),
        ("shell_exec('ls ' . $x);", "shell_exec"),
        ("system('ls ' . $x);", "system"),
        ("passthru('ls ' . $x);", "passthru"),
        ("proc_open('ls ' . $x, $desc, $pipes);", "proc_open"),
        ("eval($x);", "eval"),
        ("unserialize($x);", "unserialize"),
        ("file_get_contents($x);", "file_get_contents"),
        ("include $x;", "include"),
        ("require $x;", "require"),
        ("include_once($x);", "include_once"),
        ("require_once $x;", "require_once"),
    ],
)
def test_php_all_sink_categories_positive(sink_stmt: str, expected_sink: str):
    src = f"""<?php
    function run($conn, $pdo, string $x) {{
        {sink_stmt}
    }}
    """
    res = analyze_function_taint("php", src, ["$conn", "$pdo", "$x"])
    assert "$x" in res.tainted_params_to_sink
    assert any(expected_sink in s for s in res.sinks_reached)


def test_php_curl_ssrf_init_and_setopt():
    via_init = """<?php
    function fetchInit(string $url) {
        $ch = curl_init($url);
        return curl_exec($ch);
    }
    """
    r_init = analyze_function_taint("php", via_init, ["$url"])
    assert "$url" in r_init.tainted_params_to_sink
    assert any("curl_exec" in s for s in r_init.sinks_reached)

    via_setopt = """<?php
    function fetchSetopt(string $url) {
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        return curl_exec($ch);
    }
    """
    r_setopt = analyze_function_taint("php", via_setopt, ["$url"])
    assert "$url" in r_setopt.tainted_params_to_sink
    assert any("curl_exec" in s for s in r_setopt.sinks_reached)


def test_php_sanitizers_negative_controls_zero_fps():
    # intval()
    r_intval = analyze_function_taint(
        "php",
        """<?php
        function q(string $id) {
            $n = intval($id);
            DB::select("SELECT * FROM users WHERE id = " . $n);
        }
        """,
        ["$id"],
    )
    assert r_intval.tainted_params_to_sink == {}
    assert "intval()" in r_intval.sanitizers

    # (int) cast
    r_cast = analyze_function_taint(
        "php",
        """<?php
        function q($pdo, string $id) {
            $n = (int)$id;
            $pdo->query("SELECT * FROM users WHERE id = " . $n);
        }
        """,
        ["$pdo", "$id"],
    )
    assert r_cast.tainted_params_to_sink == {}
    assert "(int)" in r_cast.sanitizers

    # htmlspecialchars()
    r_html = analyze_function_taint(
        "php",
        """<?php
        function render(string $name) {
            $safe = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
            echo $safe;
        }
        """,
        ["$name"],
    )
    assert r_html.tainted_params_to_sink == {}
    assert "html_escape" in r_html.sanitizers

    # escapeshellarg() and escapeshellcmd()
    for fn in ("escapeshellarg", "escapeshellcmd"):
        r_sh = analyze_function_taint(
            "php",
            f"""<?php
            function run(string $arg) {{
                $safe = {fn}($arg);
                system("ls " . $safe);
            }}
            """,
            ["$arg"],
        )
        assert r_sh.tainted_params_to_sink == {}, fn
        assert "shell_escape" in r_sh.sanitizers, fn

    # Parameterized prepare + execute, bindParam, chained execute, DB::select('...?', [$id])
    for body in (
        "$stmt = $pdo->prepare('SELECT * FROM u WHERE id = ?'); $stmt->execute([$id]);",
        "$stmt = $pdo->prepare('SELECT * FROM u WHERE id = :id'); $stmt->bindParam(':id', $id); $stmt->execute();",
        "$pdo->prepare('SELECT * FROM u WHERE id = ?')->execute([$id]);",
        "DB::select('SELECT * FROM u WHERE id = ?', [$id]);",
        "DB::select('SELECT * FROM u WHERE id = :id', ['id' => $id]);",
        "DB::table('u')->whereRaw('id = ?', [$id])->get();",
    ):
        r_sql = analyze_function_taint(
            "php",
            f"<?php function q($pdo, string $id) {{ {body} }}",
            ["$pdo", "$id"],
        )
        assert r_sql.tainted_params_to_sink == {}, body
        assert "parameterized_sql" in r_sql.sanitizers, body

    # Safe unserialize with allowed_classes => false
    r_unser = analyze_function_taint(
        "php",
        """<?php
        function load(string $raw) {
            return unserialize($raw, ['allowed_classes' => false]);
        }
        """,
        ["$raw"],
    )
    assert r_unser.tainted_params_to_sink == {}
    assert "allowed_classes=false" in r_unser.sanitizers


def test_php_unrelated_sanitizer_does_not_suppress_tainted_sink():
    src = """<?php
    function q(string $id, string $name) {
        $safe = intval($id);
        DB::select("SELECT * FROM users WHERE name = '" . $name . "'");
    }
    """
    res = analyze_function_taint("php", src, ["$id", "$name"])
    assert "$name" in res.tainted_params_to_sink
    assert "$id" not in res.tainted_params_to_sink


def test_php_unrelated_bind_param_does_not_suppress_raw_sqli():
    pdo_src = """<?php
    function q($pdo, $stmt, string $id, string $name) {
        $stmt->bindParam(':id', $id);
        $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'");
    }
    """
    r_pdo = analyze_function_taint("php", pdo_src, ["$pdo", "$stmt", "$id", "$name"])
    assert "$name" in r_pdo.tainted_params_to_sink
    assert "parameterized_sql" not in r_pdo.sanitizers

    mysqli_src = """<?php
    function q($conn, $stmt, string $id, string $name) {
        mysqli_stmt_bind_param($stmt, 's', $id);
        mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $name . "'");
    }
    """
    r_mysqli = analyze_function_taint("php", mysqli_src, ["$conn", "$stmt", "$id", "$name"])
    assert "$name" in r_mysqli.tainted_params_to_sink
    assert "parameterized_sql" not in r_mysqli.sanitizers

    # Binding does not erase taint on the bound variable if reused in raw SQL,
    # nor does it parameterize a different statement variable's execute().
    reused_src = """<?php
    function q($conn, $stmt, $other, string $id) {
        $stmt->bindParam(':id', $id);
        mysqli_query($conn, "SELECT * FROM users WHERE id = '" . $id . "'");
        $other->execute("SELECT * FROM users WHERE id = '" . $id . "'");
    }
    """
    r_reused = analyze_function_taint("php", reused_src, ["$conn", "$stmt", "$other", "$id"])
    assert "$id" in r_reused.tainted_params_to_sink
    assert "parameterized_sql" not in r_reused.sanitizers
    assert any("mysqli_query" in s for s in r_reused.sinks_reached)
    assert any("execute" in s for s in r_reused.sinks_reached)

    # Tainted prepare() + bindParam() + execute() must not mark parameterized_sql.
    tainted_prepare_src = """<?php
    function q($pdo, string $id, string $raw) {
        $stmt = $pdo->prepare("SELECT * FROM users WHERE name = '" . $raw . "'");
        $stmt->bindParam(':id', $id);
        $stmt->execute();
    }
    """
    r_tainted_prep = analyze_function_taint("php", tainted_prepare_src, ["$pdo", "$id", "$raw"])
    assert "$raw" in r_tainted_prep.tainted_params_to_sink
    assert "parameterized_sql" not in r_tainted_prep.sanitizers

    # Properly bound + executed procedural mysqli_stmt is still recognized as parameterized.
    safe_mysqli_src = """<?php
    function q($conn, string $id) {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE id = ?');
        mysqli_stmt_bind_param($stmt, 's', $id);
        mysqli_stmt_execute($stmt);
    }
    """
    r_safe_mysqli = analyze_function_taint("php", safe_mysqli_src, ["$conn", "$id"])
    assert r_safe_mysqli.tainted_params_to_sink == {}
    assert "parameterized_sql" in r_safe_mysqli.sanitizers


# ---------------------------------------------------------------------------
# Rust intra-procedural taint analysis tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sig,expr,expected_origin",
    [
        ("Query(q): Query<HashMap<String, String>>", "q.cmd", "q"),
        ("Path(id): Path<String>", "id", "id"),
        ("Path((a, b)): Path<(String, i64)>", "a", "a"),
        ("Json(body): Json<Req>", "body.cmd", "body"),
        ("Form(f): Form<FormData>", "f.cmd", "f"),
        ("wq: web::Query<Params>", "wq.cmd", "wq"),
    ],
)
def test_rust_extractor_sources_auto_seeded(sig: str, expr: str, expected_origin: str):
    src = f"""
    #[get("/run")]
    pub async fn handler({sig}) {{
        let _ = std::process::Command::new("sh").arg("-c").arg(&{expr}).output();
    }}
    """
    # Empty param_names confirms automatic extractor seeding.
    res = analyze_function_taint("rust", src, [])
    assert expected_origin in res.tainted_params_to_sink
    assert any("Command::new" in s for s in res.sinks_reached)


def test_rust_command_sql_ssrf_fs_unsafe_sinks():
    # Multi-statement Command::new
    r_cmd_var = analyze_function_taint(
        "rust",
        """
        pub fn run(cmd: &str) {
            let mut c = std::process::Command::new("sh");
            c.arg("-c");
            c.arg(cmd);
        }
        """,
        ["cmd"],
    )
    assert "cmd" in r_cmd_var.tainted_params_to_sink
    assert any("Command::new" in s for s in r_cmd_var.sinks_reached)

    # Command::new("sh").args(["-c", cmd])
    r_cmd_arr = analyze_function_taint(
        "rust",
        """
        pub fn run(cmd: &str) {
            let _ = std::process::Command::new("sh").args(["-c", cmd]).output();
        }
        """,
        ["cmd"],
    )
    assert "cmd" in r_cmd_arr.tainted_params_to_sink
    assert any("Command::new" in s for s in r_cmd_arr.sinks_reached)

    # sqlx::query(...).execute(&pool) with Rust inline format! syntax
    r_sqlx = analyze_function_taint(
        "rust",
        """
        pub async fn find(id: &str) {
            let sql = format!("SELECT * FROM users WHERE id = {id}");
            let _ = sqlx::query(&sql).execute(&pool).await;
        }
        """,
        ["id"],
    )
    assert "id" in r_sqlx.tainted_params_to_sink
    assert any("sqlx::query" in s for s in r_sqlx.sinks_reached)

    # diesel::sql_query(...).execute(&mut conn)
    r_diesel = analyze_function_taint(
        "rust",
        """
        pub fn find(id: &str) {
            let sql = format!("SELECT * FROM users WHERE id = {}", id);
            let _ = diesel::sql_query(&sql).execute(&mut conn);
        }
        """,
        ["id"],
    )
    assert "id" in r_diesel.tainted_params_to_sink
    assert any("diesel::sql_query" in s for s in r_diesel.sinks_reached)

    # reqwest::get and reqwest::Client::new().get()
    r_req_fn = analyze_function_taint(
        "rust",
        """
        pub async fn fetch(url: &str) {
            let _ = reqwest::get(url).await;
        }
        """,
        ["url"],
    )
    assert "url" in r_req_fn.tainted_params_to_sink
    assert any("reqwest::get" in s for s in r_req_fn.sinks_reached)

    r_req_client = analyze_function_taint(
        "rust",
        """
        pub async fn fetch(url: &str) {
            let cli = reqwest::Client::new();
            let _ = cli.get(url).send().await;
        }
        """,
        ["url"],
    )
    assert "url" in r_req_client.tainted_params_to_sink
    assert any(".get" in s for s in r_req_client.sinks_reached)

    # std::fs::read / read_to_string / File::open
    for call in (
        "std::fs::read(&p);",
        "std::fs::read_to_string(&p);",
        "std::fs::File::open(&p);",
    ):
        r_fs = analyze_function_taint("rust", f"pub fn load(p: &str) {{ let _ = {call} }}", ["p"])
        assert "p" in r_fs.tainted_params_to_sink, call
        assert r_fs.sinks_reached, call

    # unsafe raw ptr deref read + write + std::mem::transmute
    r_ptr_read = analyze_function_taint(
        "rust",
        """
        pub fn read_raw(ptr: *const u8) -> u8 {
            unsafe { *ptr }
        }
        """,
        ["ptr"],
    )
    assert "raw_ptr_deref" in r_ptr_read.unsafe_constructs
    assert "ptr" in r_ptr_read.tainted_params_to_sink

    r_ptr_write = analyze_function_taint(
        "rust",
        """
        pub fn write_raw(ptr: *mut u8) {
            unsafe { *ptr = 1; }
        }
        """,
        ["ptr"],
    )
    assert "raw_ptr_deref" in r_ptr_write.unsafe_constructs
    assert "ptr" in r_ptr_write.tainted_params_to_sink

    r_transmute = analyze_function_taint(
        "rust",
        """
        pub fn cast(v: u64) -> usize {
            unsafe { std::mem::transmute(v) }
        }
        """,
        ["v"],
    )
    assert "transmute" in r_transmute.unsafe_constructs
    assert "v" in r_transmute.tainted_params_to_sink


def test_rust_sanitizers_negative_controls_zero_fps():
    # sqlx::query(...).bind(...) and diesel::sql_query(...).bind::<Text, _>(...)
    for body in (
        'sqlx::query("SELECT * FROM users WHERE id = $1").bind(&id).execute(&pool).await;',
        'diesel::sql_query("SELECT * FROM users WHERE id = $1").bind::<Text, _>(&id).execute(&mut conn);',
    ):
        r_bind = analyze_function_taint("rust", f"pub async fn q(id: &str) {{ let _ = {body} }}", ["id"])
        assert r_bind.tainted_params_to_sink == {}, body
        assert "parameterized_sql" in r_bind.sanitizers, body

    # Unrelated .bind() must NOT suppress format!-built dynamic SQL.
    r_bind_bypass = analyze_function_taint(
        "rust",
        """
        pub async fn q(id: &str, other: &str) {
            let sql = format!("SELECT * FROM users WHERE id = {}", id);
            let _ = sqlx::query(&sql).bind(&other).execute(&pool).await;
        }
        """,
        ["id", "other"],
    )
    assert "id" in r_bind_bypass.tainted_params_to_sink

    # Integer .parse::<i64/u64/usize>() and typed let n: i64 = id.parse().unwrap()
    for stmt in (
        "let n = id.parse::<i64>().unwrap();",
        "let n = id.parse::<u64>().unwrap();",
        "let n = id.parse::<usize>().unwrap();",
        "let n: i64 = id.parse().unwrap();",
    ):
        r_parse = analyze_function_taint(
            "rust",
            f"""
            pub async fn q(id: &str) {{
                {stmt}
                let sql = format!("SELECT * FROM users WHERE id = {{}}", n);
                let _ = sqlx::query(&sql).execute(&pool).await;
            }}
            """,
            ["id"],
        )
        assert r_parse.tainted_params_to_sink == {}, stmt
        assert any(s.startswith("parse::<") for s in r_parse.sanitizers), stmt

    # HashMap.get(&key) must NOT be flagged as SSRF.
    r_map = analyze_function_taint(
        "rust",
        """
        pub fn lookup(map: &HashMap<String, String>, key: &str) {
            let _ = map.get(key);
        }
        """,
        ["map", "key"],
    )
    assert r_map.tainted_params_to_sink == {}
    assert r_map.sinks_reached == []

    # Constant non-shell Command::new("echo").arg(val)
    r_echo = analyze_function_taint(
        "rust",
        """
        pub fn echo_val(val: &str) {
            let _ = std::process::Command::new("echo").arg(val).output();
        }
        """,
        ["val"],
    )
    assert r_echo.tainted_params_to_sink == {}
    assert "constant_argv" in r_echo.sanitizers

    # canonicalize() paired with starts_with() early-exit guard kills taint.
    r_canon_safe = analyze_function_taint(
        "rust",
        """
        pub fn load(name: &str) -> Result<String, &'static str> {
            let p = std::path::Path::new("/var/data").join(name).canonicalize().unwrap();
            if !p.starts_with("/var/data/") {
                return Err("forbidden");
            }
            Ok(std::fs::read_to_string(&p).unwrap())
        }
        """,
        ["name"],
    )
    assert r_canon_safe.tainted_params_to_sink == {}
    assert "canonicalize" in r_canon_safe.sanitizers

    # canonicalize() WITHOUT starts_with() check MUST still flag read_to_string.
    r_canon_missing = analyze_function_taint(
        "rust",
        """
        pub fn load(name: &str) -> String {
            let p = std::path::Path::new("/var/data").join(name).canonicalize().unwrap();
            std::fs::read_to_string(&p).unwrap()
        }
        """,
        ["name"],
    )
    assert "name" in r_canon_missing.tainted_params_to_sink

    # Explicit array allowlist and match allowlist with .as_str()
    r_arr = analyze_function_taint(
        "rust",
        """
        pub fn run(cmd: &str) {
            if !["status", "version"].contains(&cmd) {
                return;
            }
            let _ = std::process::Command::new("sh").arg("-c").arg(cmd).output();
        }
        """,
        ["cmd"],
    )
    assert r_arr.tainted_params_to_sink == {}
    assert "allowlist" in r_arr.sanitizers

    r_match = analyze_function_taint(
        "rust",
        """
        pub fn run(cmd: String) {
            match cmd.as_str() {
                "a" | "b" => {},
                _ => return,
            }
            let _ = std::process::Command::new("sh").arg("-c").arg(&cmd).output();
        }
        """,
        ["cmd"],
    )
    assert r_match.tainted_params_to_sink == {}
    assert "allowlist" in r_match.sanitizers


# ---------------------------------------------------------------------------
# Multi-hop PHP CallSupergraph tests (Laravel & ThinkPHP, >=3 hops)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "route_verb,repo_body,expected_pattern,expected_cwe",
    [
        (
            "get",
            """return DB::select("SELECT * FROM users WHERE name = '" . $val . "'");""",
            "ast-sql_exec",
            "CWE-89",
        ),
        (
            "post",
            """return DB::raw("id = " . $val);""",
            "ast-sql_exec",
            "CWE-89",
        ),
        (
            "put",
            """return system("ping -c 1 " . $val);""",
            "ast-cmd_exec",
            "CWE-78",
        ),
        (
            "delete",
            """return exec("rm -rf " . $val);""",
            "ast-cmd_exec",
            "CWE-78",
        ),
        (
            "any",
            """return eval($val);""",
            "ast-code_eval",
            "CWE-94",
        ),
        (
            "post",
            """return unserialize($val);""",
            "ast-deser",
            "CWE-502",
        ),
        (
            "get",
            """$ch = curl_init(); curl_setopt($ch, CURLOPT_URL, $val); return curl_exec($ch);""",
            "ast-ssrf",
            "CWE-918",
        ),
        (
            "get",
            """include $val;""",
            "ast-path_io",
            "CWE-22",
        ),
    ],
)
def test_php_laravel_3hop_multihop_di_chains(
    tmp_path: Path,
    route_verb: str,
    repo_body: str,
    expected_pattern: str,
    expected_cwe: str,
):
    files = {
        "routes/web.php": f"""<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\ItemController;
Route::{route_verb}('/items', [ItemController::class, 'handle']);
""",
        "app/Http/Controllers/ItemController.php": """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use App\\Services\\ItemService;
class ItemController {
    private ItemService $svc;
    public function __construct(ItemService $svc) {
        $this->svc = $svc;
    }
    public function handle(Request $request) {
        $val = $request->input('val');
        return $this->svc->process($val);
    }
}
""",
        "app/Services/ItemService.php": """<?php
namespace App\\Services;
use App\\Repositories\\ItemRepository;
class ItemService {
    public function __construct(private ItemRepository $repo) {}
    public function process($val) {
        return $this->repo->runAction($val);
    }
}
""",
        "app/Repositories/ItemRepository.php": f"""<?php
namespace App\\Repositories;
use Illuminate\\Support\\Facades\\DB;
class ItemRepository {{
    public function runAction($val) {{
        {repo_body}
    }}
}}
""",
    }
    graph = _build_graph(tmp_path, files)
    sinks = [s for s in graph.discover_builtin_sinks() if s["pattern_id"] == expected_pattern]
    assert sinks, f"Expected {expected_pattern} in {graph.discover_builtin_sinks()}"
    assert sinks[0]["cwe_id"] == expected_cwe

    chains = graph.trace_multi_hop_chains(sinks=sinks)
    ctrl_chains = [c for c in chains if c.entrypoint_file == "app/Http/Controllers/ItemController.php"]
    assert ctrl_chains, chains
    chain = ctrl_chains[0]
    assert chain.hop_count >= 3
    assert "di_binding" in chain.edge_kinds

    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(chain, summaries)
    assert packet["taint_connected"] is True, packet
    assert packet["sanitized_hops"] == []


def test_php_thinkphp_3hop_route_and_multihop_sanitized_negative_controls(tmp_path: Path):
    files = {
        "route/app.php": """<?php
use think\\facade\\Route;
Route::post('article/view', 'index/Article/view');
Route::get('article/safe', 'index/Article/safe');
""",
        "app/index/controller/Article.php": """<?php
namespace app\\index\\controller;
use app\\index\\service\\ArticleService;
class Article {
    protected $svc;
    public function __construct(ArticleService $svc) {
        $this->svc = $svc;
    }
    public function view() {
        $tpl = input('tpl');
        return $this->svc->render($tpl);
    }
    public function safe() {
        $id = input('id');
        return $this->svc->safeLookup($id);
    }
}
""",
        "app/index/service/ArticleService.php": """<?php
namespace app\\index\\service;
use app\\index\\repo\\ArticleRepo;
class ArticleService {
    public function __construct(private ArticleRepo $repo) {}
    public function render($tpl) {
        return $this->repo->loadTpl($tpl);
    }
    public function safeLookup($id) {
        return $this->repo->findSafe($id);
    }
}
""",
        "app/index/repo/ArticleRepo.php": """<?php
namespace app\\index\\repo;
use Illuminate\\Support\\Facades\\DB;
require_once __DIR__ . '/../service/ArticleService.php';
class ArticleRepo {
    public function loadTpl($tpl) {
        require_once $tpl;
    }
    public function findSafe($id) {
        $n = intval($id);
        return DB::select('SELECT * FROM articles WHERE id = ?', [$n]);
    }
}
""",
    }
    graph = _build_graph(tmp_path, files)
    sinks = graph.discover_builtin_sinks()
    # Dynamic require_once $tpl must be flagged; static require_once __DIR__ . '/...' and parameterized DB::select must NOT.
    assert [s for s in sinks if s["pattern_id"] == "ast-sql_exec"] == []
    path_sinks = [s for s in sinks if s["pattern_id"] == "ast-path_io"]
    assert len(path_sinks) == 1

    chains = graph.trace_multi_hop_chains(sinks=path_sinks)
    article_chains = [c for c in chains if c.entrypoint_file == "app/index/controller/Article.php"]
    assert article_chains
    assert article_chains[0].hop_count >= 3
    assert "di_binding" in article_chains[0].edge_kinds
    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(article_chains[0], summaries)
    assert packet["taint_connected"] is True, packet


def test_php_server_and_request_entry_without_route_file(tmp_path: Path):
    files = {
        "app/controller/Audit.php": """<?php
namespace app\\controller;
class Audit {
    public function ua() {
        $ua = $_SERVER['HTTP_USER_AGENT'];
        return shell_exec('echo ' . $ua);
    }
}
""",
    }
    graph = _build_graph(tmp_path, files)
    ep_names = {graph.symbols[sid].qualified_name for sid in graph.entrypoints}
    assert "app.controller.Audit.ua" in ep_names


# ---------------------------------------------------------------------------
# Multi-hop Rust CallSupergraph tests (Actix & Axum, >=3 hops)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "attr,repo_body,expected_pattern,expected_cwe",
    [
        (
            '#[get("/users/{val}")]',
            """let sql = format!("SELECT * FROM users WHERE id = {}", val);
let _ = sqlx::query(&sql).execute(&pool).await;""",
            "ast-sql_exec",
            "CWE-89",
        ),
        (
            '#[post("/query")]',
            """let sql = format!("SELECT * FROM users WHERE id = {}", val);
let _ = diesel::sql_query(&sql).execute(&mut conn);""",
            "ast-sql_exec",
            "CWE-89",
        ),
        (
            '#[actix_web::put("/exec")]',
            """let _ = std::process::Command::new("sh").arg("-c").arg(val).output();""",
            "ast-cmd_exec",
            "CWE-78",
        ),
        (
            '#[delete("/fetch")]',
            """let _ = reqwest::get(val).await;""",
            "ast-ssrf",
            "CWE-918",
        ),
        (
            '#[get("/file")]',
            """let _ = std::fs::read_to_string(val);""",
            "ast-path_io",
            "CWE-22",
        ),
        (
            '#[post("/cast")]',
            """let raw: u64 = 0; let _x: usize = unsafe { std::mem::transmute(val) }; let _ = raw;""",
            "ast-unsafe_mem",
            "CWE-119",
        ),
    ],
)
def test_rust_actix_3hop_cross_module_chains(
    tmp_path: Path,
    attr: str,
    repo_body: str,
    expected_pattern: str,
    expected_cwe: str,
):
    files = {
        "src/handlers.rs": f"""
use actix_web::{{get, post, put, delete, web::Path, HttpResponse}};
{attr}
pub async fn entry(Path(val): Path<String>) -> HttpResponse {{
    crate::services::item_svc::dispatch(&val).await;
    HttpResponse::Ok().finish()
}}
""",
        "src/services/item_svc.rs": """
pub async fn dispatch(val: &str) {
    repo::item_repo::sink(val).await;
}
""",
        "src/repo/item_repo.rs": f"""
pub async fn sink(val: &str) {{
    {repo_body}
}}
""",
    }
    graph = _build_graph(tmp_path, files)
    ep_names = {graph.symbols[sid].qualified_name for sid in graph.entrypoints}
    assert "entry" in ep_names

    sinks = [s for s in graph.discover_builtin_sinks() if s["pattern_id"] == expected_pattern]
    assert sinks, f"Expected {expected_pattern} in {graph.discover_builtin_sinks()}"
    assert sinks[0]["cwe_id"] == expected_cwe

    chains = graph.trace_multi_hop_chains(sinks=sinks)
    ep_chains = [c for c in chains if c.entrypoint_file == "src/handlers.rs"]
    assert ep_chains, chains
    chain = ep_chains[0]
    assert chain.hop_count >= 3
    assert set(chain.files) == {
        "src/handlers.rs",
        "src/services/item_svc.rs",
        "src/repo/item_repo.rs",
    }

    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(chain, summaries)
    assert packet["taint_connected"] is True, packet
    assert packet["sanitized_hops"] == []


def test_rust_axum_chained_routes_disambiguate_same_function_name(tmp_path: Path):
    files = {
        "src/main.rs": """
use axum::{Router, routing::{get, post}};
mod handlers;
mod services;
mod repo;
pub fn build_router() -> Router {
    Router::new()
        .route("/items", get(handlers::list_items).post(handlers::create_item))
        .route("/admin", axum::routing::delete(handlers::remove_item))
}
""",
        "src/handlers.rs": """
use axum::extract::{Query, Json, Path};
pub async fn list_items(Query(q): Query<HashMap<String, String>>) {
    crate::services::query_svc::run(&q.term).await;
}
pub async fn create_item(Json(j): Json<Req>) {
    services::cmd_svc::run(&j.cmd).await;
}
pub async fn remove_item(Path(p): Path<String>) {
    crate::services::fs_svc::run(&p).await;
}
""",
        "src/services/query_svc.rs": """
pub async fn run(term: &str) {
    crate::repo::db_repo::run(term).await;
}
""",
        "src/services/cmd_svc.rs": """
pub async fn run(cmd: &str) {
    crate::repo::cmd_repo::run(cmd).await;
}
""",
        "src/services/fs_svc.rs": """
pub async fn run(p: &str) {
    crate::repo::fs_repo::run(p).await;
}
""",
        "src/repo/db_repo.rs": """
pub async fn run(term: &str) {
    let q = format!("SELECT * FROM t WHERE x = {}", term);
    let _ = sqlx::query(&q).execute(&pool).await;
}
""",
        "src/repo/cmd_repo.rs": """
pub async fn run(cmd: &str) {
    let _ = std::process::Command::new("sh").arg("-c").arg(cmd).output();
}
""",
        "src/repo/fs_repo.rs": """
pub async fn run(p: &str) {
    let _ = std::fs::read_to_string(p);
}
""",
    }
    graph = _build_graph(tmp_path, files)
    ep_names = {graph.symbols[sid].qualified_name for sid in graph.entrypoints}
    assert {"list_items", "create_item", "remove_item"}.issubset(ep_names)

    # Confirm zero bogus ambiguous_candidate edges between same-named `run` functions.
    ambig = [
        e
        for edges in graph.out_edges.values()
        for e in edges
        if e.edge_kind == "ambiguous_candidate"
    ]
    assert ambig == [], ambig

    sinks = graph.discover_builtin_sinks()
    chains = graph.trace_multi_hop_chains(sinks=sinks)
    by_ep = {(c.entrypoint_label, c.pattern_id): c for c in chains}
    assert ("list_items", "ast-sql_exec") in by_ep
    assert ("create_item", "ast-cmd_exec") in by_ep
    assert ("remove_item", "ast-path_io") in by_ep
    assert by_ep[("list_items", "ast-sql_exec")].hop_count >= 3
    assert by_ep[("create_item", "ast-cmd_exec")].hop_count >= 3
    assert by_ep[("remove_item", "ast-path_io")].hop_count >= 3

    summaries = graph.compute_compositional_summaries(chains)
    for key in (
        ("list_items", "ast-sql_exec"),
        ("create_item", "ast-cmd_exec"),
        ("remove_item", "ast-path_io"),
    ):
        pkt = graph.build_call_chain_packet(by_ep[key], summaries)
        assert pkt["taint_connected"] is True, (key, pkt)


def test_rust_multihop_sanitized_negative_controls_and_unsafe_ptr_sink(tmp_path: Path):
    files = {
        "src/handlers.rs": """
use axum::extract::Path;
pub async fn safe_sql(Path(id): Path<String>) {
    crate::services::safe_svc::query_safe(&id).await;
}
pub async fn safe_parsed_sql(Path(id): Path<String>) {
    crate::services::safe_svc::query_parsed(&id).await;
}
pub async fn safe_cmd(Path(val): Path<String>) {
    crate::services::safe_svc::echo_safe(&val);
}
pub async fn unsafe_ptr(Path(val): Path<String>) {
    crate::services::safe_svc::deref_raw(val.as_ptr());
}
""",
        "src/services/safe_svc.rs": """
pub async fn query_safe(id: &str) {
    crate::repo::safe_repo::query_safe(id).await;
}
pub async fn query_parsed(id: &str) {
    crate::repo::safe_repo::query_parsed(id).await;
}
pub fn echo_safe(val: &str) {
    crate::repo::safe_repo::echo_safe(val);
}
pub fn deref_raw(ptr: *const u8) -> u8 {
    crate::repo::safe_repo::deref_raw(ptr)
}
""",
        "src/repo/safe_repo.rs": """
use std::collections::HashMap;
pub async fn query_safe(id: &str) {
    let _ = sqlx::query("SELECT * FROM users WHERE id = $1").bind(id).execute(&pool).await;
}
pub async fn query_parsed(id: &str) {
    let n = id.parse::<i64>().unwrap();
    let sql = format!("SELECT * FROM users WHERE id = {}", n);
    let _ = sqlx::query(&sql).execute(&pool).await;
}
pub fn echo_safe(val: &str) {
    let _ = std::process::Command::new("echo").arg(val).output();
    let m: HashMap<String, String> = HashMap::new();
    let _ = m.get(val);
}
pub fn deref_raw(ptr: *const u8) -> u8 {
    let safe_mul = 2 * 3;
    let _ = safe_mul;
    unsafe {
        *ptr
    }
}
""",
    }
    graph = _build_graph(tmp_path, files)
    sinks = graph.discover_builtin_sinks()
    # Constant non-shell Command::new("echo"), HashMap.get, and bound static sqlx::query must NOT be flagged.
    assert [s for s in sinks if s["pattern_id"] in {"ast-cmd_exec", "ast-ssrf"}] == []
    sql_sinks = [s for s in sinks if s["pattern_id"] == "ast-sql_exec"]
    # Only query_parsed's dynamic format! line appears as a candidate sink, and taint analysis kills it via parse::<i64>().
    assert len(sql_sinks) == 1
    assert sql_sinks[0]["line"] == 9

    sql_chains = graph.trace_multi_hop_chains(entrypoints=[{"file_path": "src/handlers.rs", "line": 6, "symbol": "safe_parsed_sql"}], sinks=sql_sinks)
    assert sql_chains
    summaries = graph.compute_compositional_summaries(sql_chains)
    pkt = graph.build_call_chain_packet(sql_chains[0], summaries)
    assert pkt["taint_connected"] is False, pkt
    assert pkt["sanitized_hops"], pkt

    ptr_sinks = [s for s in sinks if s["pattern_id"] == "ast-unsafe_mem"]
    assert len(ptr_sinks) == 1
    ptr_chains = graph.trace_multi_hop_chains(entrypoints=[{"file_path": "src/handlers.rs", "line": 12, "symbol": "unsafe_ptr"}], sinks=ptr_sinks)
    assert ptr_chains
    assert ptr_chains[0].hop_count >= 3


# ---------------------------------------------------------------------------
# Zero-regression checks for Python, JS/TS, Java, and Go
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "lang,src,params,expected_param",
    [
        ("python", "def f(cmd):\n    os.system(cmd)\n", ["cmd"], "cmd"),
        ("javascript", "function f(url) { fetch(url); }", ["url"], "url"),
        ("java", "void f(String x) { Runtime.getRuntime().exec(x); }", ["x"], "x"),
        ("go", 'func f(u string) { http.Get(u) }', ["u"], "u"),
    ],
)
def test_existing_languages_zero_regression(lang: str, src: str, params: list[str], expected_param: str):
    res = analyze_function_taint(lang, src, params)
    assert expected_param in res.tainted_params_to_sink
    assert res.sinks_reached
