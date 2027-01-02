"""Comprehensive tests for ShadowLens v34 Wave 14 taint tables and language call evaluators."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from tree_sitter import Node
from tree_sitter_language_pack import get_parser

from app.services.audit_engine import taint_flow_multilang
from app.services.audit_engine.interproc.models import _canonical_sink_kind
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint
from app.services.audit_engine.taint_multilang import lang_calls, sink_tables
from app.services.audit_engine.taint_multilang.ast_helpers import (
    _call_target_and_args,
    _find_body_node,
    _is_string_literal_node,
    _node_text,
    _parse_fragment,
)
from app.services.audit_engine.taint_multilang.lang_calls import _LangCallEvalBase
from app.services.audit_engine.taint_multilang.models import MultiLangTaintResult
from app.services.audit_engine.taint_multilang.walker import _TaintAnalyzer


class _RubyTestAnalyzer(_LangCallEvalBase):
    """Minimal Tree-sitter Ruby AST driver over real `_LangCallEvalBase._eval_ruby_call`."""

    def __init__(self, param_names: list[str] | None = None) -> None:
        super().__init__(
            lang="ruby",
            param_names=param_names or [],
            line_offset=0,
            callee_summaries=None,
        )

    def _eval_expr(self, node: Node | None) -> set[str]:
        if node is None:
            return set()
        ntype = node.type
        if ntype == "call":
            res = self._eval_ruby_call(node)
            if res is not None:
                return res
            recv = node.child_by_field_name("receiver")
            args_node = node.child_by_field_name("arguments")
            origins = self._eval_expr(recv)
            if args_node is not None:
                for child in args_node.named_children:
                    origins.update(self._eval_expr(child))
            return origins
        if ntype == "element_reference":
            obj = node.child_by_field_name("object") or (
                node.named_children[0] if node.named_children else None
            )
            return self._eval_expr(obj)
        if ntype in {"identifier", "constant"}:
            name = _node_text(node).strip()
            if name in sink_tables._RUBY_SOURCE_ROOTS and name not in self.env:
                return {name}
            return self._lookup_var(name)
        if ntype == "string":
            if _is_string_literal_node(node, "ruby"):
                return set()
            origins: set[str] = set()
            for child in node.named_children:
                origins.update(self._eval_expr(child))
            return origins
        if ntype in {"integer", "float", "simple_symbol", "symbol", "true", "false", "nil"}:
            return set()
        child_origins: set[str] = set()
        for child in node.named_children:
            child_origins.update(self._eval_expr(child))
        return child_origins

    def run(self, code: str) -> MultiLangTaintResult:
        root = get_parser("ruby").parse(code.encode("utf-8")).root_node

        def walk(node: Node) -> None:
            if node.type == "assignment":
                lhs = node.child_by_field_name("left")
                rhs = node.child_by_field_name("right")
                if lhs is not None and rhs is not None:
                    self._assign(_node_text(lhs).strip(), self._eval_expr(rhs))
                return
            if node.type == "call":
                self._eval_expr(node)
                return
            if node.type == "return":
                for child in node.named_children:
                    self.to_return.update(self._eval_expr(child))
                return
            for child in node.named_children:
                walk(child)

        walk(root)
        return MultiLangTaintResult(
            tainted_params_to_sink={k: sorted(v) for k, v in sorted(self.to_sink.items()) if v},
            tainted_params_to_return=sorted(self.to_return),
            sanitizers=list(self.sanitizers),
            bypassable_guards=list(self.bypassable_guards),
            unsafe_constructs=list(self.unsafe_constructs),
            sinks_reached=list(self.sinks_reached),
            auth_checks=list(self.auth_checks),
        )


class _DirectLangEval(_TaintAnalyzer):
    """Subclass of `_TaintAnalyzer` routing Kotlin/Next.js calls through `_LangCallEvalBase` helpers."""

    def __init__(self, lang: str, param_names: list[str] | None = None) -> None:
        super().__init__(
            lang=lang,
            param_names=param_names or [],
            line_offset=0,
            callee_summaries=None,
        )

    def _eval_call(self, node: Node) -> set[str]:
        callee, receiver, args, _ = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        line = self._line(node)
        if self.lang in {"java", "kotlin"}:
            res = self._eval_jvm_call(callee, bare, receiver, args, line)
            if res is not None:
                return res
        elif self.lang in {"javascript", "typescript"}:
            res = self._eval_js_next_graphql_call(callee, bare, receiver, args, line)
            if res is not None:
                return res
        return super()._eval_call(node)

    def run(self, code: str) -> MultiLangTaintResult:
        root, line_offset, wrapped_fn = _parse_fragment(self.lang, code)
        self.line_offset = line_offset
        body = _find_body_node(root, wrapped_fn)
        return self.analyze_body(body)


# ---------------------------------------------------------------------------
# 1. C# / .NET positive + negative controls
# ---------------------------------------------------------------------------


def test_csharp_sources_sinks_positive_and_negative() -> None:
    # Request.Body -> BinaryFormatter.Deserialize & XmlDocument.Load (with non-null resolver)
    bf_body = """
    public object LoadBody()
    {
        var bf = new BinaryFormatter();
        return bf.Deserialize(Request.Body);
    }
    """
    r_bf = analyze_function_taint("csharp", bf_body, [])
    assert "Request.Body" in r_bf.tainted_params_to_sink
    assert any("BinaryFormatter.Deserialize" in s for s in r_bf.sinks_reached)

    xml_body = """
    public void ParseBody()
    {
        new XmlDocument { XmlResolver = new XmlUrlResolver() }.Load(Request.Body);
    }
    """
    r_xml = analyze_function_taint("csharp", xml_body, [])
    assert "Request.Body" in r_xml.tainted_params_to_sink
    assert any("XmlDocument" in s for s in r_xml.sinks_reached)

    # XmlReader.Create with DtdProcessing.Parse flags XXE; DtdProcessing.Prohibit does not
    xml_reader_bad = """
    public void ParseReader(Stream body)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        XmlReader.Create(body, settings);
    }
    """
    r_xr_bad = analyze_function_taint("csharp", xml_reader_bad, ["body"])
    assert "body" in r_xr_bad.tainted_params_to_sink
    assert "XmlReaderSettings.DtdProcessing.Parse" in r_xr_bad.unsafe_constructs

    # [FromForm] + FromSqlRaw + Process.Start + Path.Combine -> File.WriteAllText + HttpClient.PostAsync
    full_pos = """
    [HttpPost]
    public async Task<IActionResult> Submit(
        [FromForm] string queryName,
        [FromQuery] string cmdArg,
        [FromHeader] string fileName,
        [FromBody] string targetUrl)
    {
        _db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{queryName}'");
        Process.Start("sh", $"-c {cmdArg}");
        var dest = Path.Combine("/var/uploads", fileName);
        File.WriteAllText(dest, "payload");
        var client = new HttpClient();
        await client.PostAsync(targetUrl, null);
        await client.GetStringAsync(targetUrl);
        return Ok();
    }
    """
    r_pos = analyze_function_taint("csharp", full_pos, [])
    assert {"queryName", "cmdArg", "fileName", "targetUrl"}.issubset(r_pos.tainted_params_to_sink)
    assert any("FromSqlRaw" in s for s in r_pos.sinks_reached)
    assert any("Process.Start" in s for s in r_pos.sinks_reached)
    assert any("File.WriteAllText" in s for s in r_pos.sinks_reached)
    assert any("PostAsync" in s for s in r_pos.sinks_reached)
    assert any("GetStringAsync" in s for s in r_pos.sinks_reached)

    # Negative controls: safe sanitizers, StreamReader(Request.Body), non-HTTP DeleteAsync, default XmlDocument, safe XmlReader
    neg_src = """
    public async Task<string> SafeHandler(string rawHtml, string fileName, string id, string cacheKey, Stream xmlStream)
    {
        var safeHtml = Html.Raw(HtmlEncoder.Default.Encode(rawHtml));
        var webSafe = Html.Raw(WebUtility.HtmlEncode(rawHtml));
        var safePath = Path.Combine("/var/uploads", Path.GetFileName(fileName));
        var text = File.ReadAllText(safePath);
        _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");
        _db.Users.FromSqlRaw("SELECT * FROM Users WHERE Id = {0}", id);
        var doc = new XmlDocument();
        doc.Load(safePath);
        var safeSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        var reader = XmlReader.Create(xmlStream, safeSettings);
        using var sr = new StreamReader(Request.Body);
        await _cache.DeleteAsync(cacheKey);
        return safeHtml + webSafe + text + sr.ReadToEnd();
    }
    """
    r_neg = analyze_function_taint(
        "csharp", neg_src, ["rawHtml", "fileName", "id", "cacheKey", "xmlStream"]
    )
    assert r_neg.tainted_params_to_sink == {}
    assert r_neg.sinks_reached == []
    assert {
        "HtmlEncoder",
        "html_escape",
        "Path.GetFileName",
        "FromSqlInterpolated",
        "DtdProcessing.Prohibit",
    }.issubset(set(r_neg.sanitizers))

    # Inline XmlReader.Create with DtdProcessing.Parse flags XXE
    r_xr_inline = analyze_function_taint(
        "csharp",
        """
        public void ParseInline(Stream body)
        {
            XmlReader.Create(body, new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse });
        }
        """,
        ["body"],
    )
    assert "body" in r_xr_inline.tainted_params_to_sink
    assert any("XmlReader.Create" in s for s in r_xr_inline.sinks_reached)


# ---------------------------------------------------------------------------
# 2. Ruby / Rails positive + negative controls
# ---------------------------------------------------------------------------


def test_ruby_rails_sources_sinks_and_sanitizers() -> None:
    vuln_rb = """
def index
  q = params[:q]
  c = cookies[:session]
  h = request.headers["X-Forwarded-Host"]
  Marshal.load(c)
  YAML.load(q)
  eval(q)
  target.send(q)
  target.public_send(h)
  system("sh", "-c", q)
  User.where("name = #{q}")
  User.find_by_sql("SELECT * FROM users WHERE name = '" + q + "'")
  open(q)
  q.html_safe
end
"""
    r_vuln = _RubyTestAnalyzer().run(vuln_rb)
    assert "params" in r_vuln.tainted_params_to_sink
    assert "cookies" in r_vuln.tainted_params_to_sink
    assert "request.headers" in r_vuln.tainted_params_to_sink
    joined = "\n".join(r_vuln.sinks_reached)
    for expected in (
        "Marshal.load",
        "YAML.load",
        "eval",
        "send",
        "public_send",
        "system",
        "User.where",
        "User.find_by_sql",
        "open",
        "html_safe",
    ):
        assert expected in joined, f"Missing Ruby sink {expected} in {r_vuln.sinks_reached}"

    safe_rb = """
def show
  safe_file = File.basename(params[:file])
  open(safe_file)
  clean_html = sanitize(params[:bio])
  clean_html.html_safe
  js_safe = escape_javascript(params[:msg])
  eval("1 + 1")
  YAML.safe_load(params[:cfg])
  User.where("id = ?", params[:id])
  User.where(id: params[:id])
  User.where({ id: params[:id] })
  User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])
  my_service.execute(params[:id])
  send_data(params[:csv])
  target.send(:to_s)
  target.public_send("name")
  system("git", "status", params[:branch])
  "<b>static</b>".html_safe
end
"""
    r_safe = _RubyTestAnalyzer().run(safe_rb)
    assert r_safe.tainted_params_to_sink == {}
    assert r_safe.sinks_reached == []
    assert {
        "File.basename",
        "sanitize",
        "escape_javascript",
        "YAML.safe_load",
        "parameterized_sql",
        "constant_argv",
    }.issubset(set(r_safe.sanitizers))

    # Interpolated SQL followed by kwarg, DB connection.execute, and direct sink calls on request sources
    edge_rb = """
def edge
  User.where("id = #{params[:id]}", limit: 1)
  ActiveRecord::Base.connection.execute("SELECT * FROM users WHERE name = '" + params[:name] + "'")
  params.html_safe
  request.raw_post.html_safe
  cookies.constantize
end
"""
    r_edge = _RubyTestAnalyzer().run(edge_rb)
    assert "params" in r_edge.tainted_params_to_sink
    assert "request.raw_post" in r_edge.tainted_params_to_sink
    assert "cookies" in r_edge.tainted_params_to_sink
    assert "parameterized_sql" not in r_edge.sanitizers
    edge_joined = "\n".join(r_edge.sinks_reached)
    assert "User.where" in edge_joined
    assert "ActiveRecord::Base.connection.execute" in edge_joined
    assert "html_safe" in edge_joined
    assert "constantize" in edge_joined


# ---------------------------------------------------------------------------
# 3. Rust positive + negative controls
# ---------------------------------------------------------------------------


def test_rust_extractors_sinks_and_sanitizers() -> None:
    vuln_rs = """
pub async fn handle(
    Query(q): Query<Params>,
    Path(id): Path<String>,
    Json(body): Json<Payload>,
    Form(form): Form<FormData>,
) {
    let sql = format!("SELECT * FROM items WHERE q = {} AND id = {}", q.term, id);
    let _ = sqlx::query(&sql).execute(&pool).await;
    let _ = std::process::Command::new("sh").arg("-c").arg(&body.cmd).output();
    let _ = reqwest::get(&form.url).await;
    let cli = reqwest::Client::new();
    let _ = cli.post(&form.url).send().await;
    let _ = std::fs::read(&body.file);
}
"""
    r_vuln = analyze_function_taint("rust", vuln_rs, [])
    assert {"q", "id", "body", "form"}.issubset(r_vuln.tainted_params_to_sink)
    joined = "\n".join(r_vuln.sinks_reached)
    for expected in (
        "sqlx::query",
        "Command::new",
        "reqwest::get",
        "reqwest::Client::post",
        "std::fs::read",
    ):
        assert expected in joined, f"Missing Rust sink {expected} in {r_vuln.sinks_reached}"

    # Unrelated .bind() on format!-built SQL must STILL flag AND must NOT record parameterized_sql
    bind_bypass = """
pub async fn bad_bind(id: &str, other: &str) {
    let sql = format!("SELECT * FROM users WHERE id = {}", id);
    let _ = sqlx::query(&sql).bind(&other).execute(&pool).await;
}
"""
    r_bypass = analyze_function_taint("rust", bind_bypass, ["id", "other"])
    assert "id" in r_bypass.tainted_params_to_sink
    assert "parameterized_sql" not in r_bypass.sanitizers

    # Negative controls: .bind(), constant argv Command::new, Path::new(x).file_name(), HashMap.get
    safe_rs = """
pub async fn safe(id: &str, name: &str, map: &HashMap<String, String>) {
    let _ = sqlx::query("SELECT * FROM users WHERE id = $1").bind(&id).fetch_one(&pool).await;
    let _ = std::process::Command::new("echo").arg(name).output();
    let fname = std::path::Path::new(name).file_name();
    let _ = std::fs::read(fname);
    let _ = map.get(id);
}
"""
    r_safe = analyze_function_taint("rust", safe_rs, ["id", "name", "map"])
    assert r_safe.tainted_params_to_sink == {}
    assert r_safe.sinks_reached == []
    assert {"parameterized_sql", "constant_argv", "basename"}.issubset(set(r_safe.sanitizers))


# ---------------------------------------------------------------------------
# 4. Kotlin positive + negative controls
# ---------------------------------------------------------------------------


def test_kotlin_sources_sinks_and_negative_controls() -> None:
    vuln_kt = """
fun handle(call: ApplicationCall, req: HttpServletRequest, em: EntityManager, s: InputStream) {
    val body = call.receive<String>()
    val id = req.getParameter("id")
    Runtime.getRuntime().exec(body)
    em.createNativeQuery("SELECT * FROM users WHERE id = '$id'")
    ObjectInputStream(s).readObject()
}
"""
    r_kt = analyze_function_taint("kotlin", vuln_kt, ["call", "req", "em", "s"])
    assert {"call", "req", "s"}.issubset(r_kt.tainted_params_to_sink)
    joined = "\n".join(r_kt.sinks_reached)
    assert "Runtime.getRuntime().exec" in joined
    assert "createNativeQuery" in joined
    assert "ObjectInputStream" in joined

    # Direct JVM call evaluation without pre-seeded params (call.receive / getParameter / ois.readObject)
    r_direct = _DirectLangEval("kotlin", ["ois"]).run(
        """
fun handle(ois: ObjectInputStream) {
    val body = call.receive<String>()
    val p = getParameter("name")
    Runtime.getRuntime().exec(body)
    em.createNativeQuery("SELECT * FROM users WHERE name = '" + p + "'")
    ois.readObject()
}
"""
    )
    assert "call.receive" in r_direct.tainted_params_to_sink
    assert "getParameter" in r_direct.tainted_params_to_sink
    assert "ois" in r_direct.tainted_params_to_sink

    # Negative controls: parameterized createNativeQuery + constant Runtime.exec
    safe_kt = """
fun safe(id: String, em: EntityManager) {
    em.createNativeQuery("SELECT * FROM users WHERE id = ?", User::class.java)
    em.createNativeQuery("SELECT * FROM users WHERE id = :id").setParameter("id", id)
    Runtime.getRuntime().exec("echo ok")
}
"""
    r_safe = analyze_function_taint("kotlin", safe_kt, ["id", "em"])
    assert r_safe.tainted_params_to_sink == {}
    assert r_safe.sinks_reached == []


# ---------------------------------------------------------------------------
# 5. GraphQL / Next.js App Router positive + negative controls
# ---------------------------------------------------------------------------


def test_graphql_and_nextjs_app_router_pos_and_neg() -> None:
    next_vuln = """
export async function GET(req: NextRequest) {
    const q = req.nextUrl.searchParams.get("q");
    const dest = req.nextUrl.searchParams.get("next");
    await db.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${q}'`);
    return redirect(dest);
}
"""
    r_next = analyze_function_taint("typescript", next_vuln, ["req"])
    assert "req" in r_next.tainted_params_to_sink
    assert any("$queryRawUnsafe" in s for s in r_next.sinks_reached)
    assert any("redirect" in s for s in r_next.sinks_reached)

    # Next.js cookies() and headers() implicit sources via _eval_js_next_graphql_call
    r_next_implicit = _DirectLangEval("typescript").run(
        """
export async function POST() {
    const tok = cookies().get("session");
    const fwd = headers().get("x-redirect");
    await db.$queryRawUnsafe("SELECT * FROM sessions WHERE tok = '" + tok + "'");
    return NextResponse.redirect(fwd);
}
"""
    )
    assert "cookies()" in r_next_implicit.tainted_params_to_sink
    assert "headers()" in r_next_implicit.tainted_params_to_sink

    # GraphQL resolver ctx.req + args
    gql_vuln = """
export const resolvers = {
    Query: {
        user: async (_parent: unknown, args: { id: string }, ctx: { req: any }) => {
            const auth = ctx.req.headers["authorization"];
            await db.$queryRawUnsafe("SELECT * FROM users WHERE id = " + args.id);
            return redirect(auth);
        }
    }
};
"""
    r_gql = analyze_function_taint("typescript", gql_vuln, ["_parent", "args", "ctx"])
    assert {"args", "ctx"}.issubset(r_gql.tainted_params_to_sink)
    assert any("$queryRawUnsafe" in s for s in r_gql.sinks_reached)
    assert any("redirect" in s for s in r_gql.sinks_reached)

    # Negative controls: parameterized $queryRawUnsafe($1, id), constant redirect, RegExp.exec, DOMPurify
    safe_ts = """
export async function safeHandler(req: NextRequest, re: RegExp) {
    const q = req.nextUrl.searchParams.get("q");
    await db.$queryRawUnsafe("SELECT * FROM users WHERE name = $1", q);
    const m = re.exec(q);
    const clean = DOMPurify.sanitize(q);
    return redirect("/dashboard");
}
"""
    r_safe = analyze_function_taint("typescript", safe_ts, ["req", "re"])
    assert r_safe.tainted_params_to_sink == {}
    assert r_safe.sinks_reached == []
    assert {"parameterized_sql", "html_escape"}.issubset(set(r_safe.sanitizers))


# ---------------------------------------------------------------------------
# 6. Backward compatibility, interproc sink-map parity, & 64KB ReDoS latency
# ---------------------------------------------------------------------------


def test_sink_table_reexports_and_interproc_mapping_parity() -> None:
    for sym in taint_flow_multilang.__all__:
        assert hasattr(taint_flow_multilang, sym), f"Missing facade export: {sym}"

    assert _canonical_sink_kind("FromSqlRaw", "csharp") == "sql_exec"
    assert _canonical_sink_kind("BinaryFormatter.Deserialize", "csharp") == "deser"
    assert _canonical_sink_kind("File.WriteAllText", "csharp") == "path_io"
    assert _canonical_sink_kind("File.Create", "csharp") == "path_io"
    assert _canonical_sink_kind("XmlReader.Create", "csharp") == "xxe"
    assert _canonical_sink_kind("HttpClient.PostAsync", "csharp") == "ssrf"
    assert _canonical_sink_kind("HttpClient.SendAsync", "csharp") == "ssrf"
    assert _canonical_sink_kind("createNativeQuery", "kotlin") == "sql_exec"
    assert _canonical_sink_kind("ObjectInputStream", "kotlin") == "deser"
    assert _canonical_sink_kind("readObject", "kotlin") == "deser"
    assert _canonical_sink_kind("db.$queryRawUnsafe", "typescript") == "sql_exec"
    assert _canonical_sink_kind("redirect", "typescript") == "redirect"
    assert _canonical_sink_kind("dangerouslySetInnerHTML", "typescript") == "xss"
    assert _canonical_sink_kind("reqwest::Client::post", "rust") == "ssrf"
    assert _canonical_sink_kind("tokio::fs::read", "rust") == "path_io"

    assert sink_tables._RUBY_SINKS["Marshal.load"][0] == "deser"
    assert sink_tables._RUBY_SINKS["find_by_sql"][0] == "sql_exec"
    assert sink_tables._RUBY_SINKS["html_safe"][0] == "xss"
    assert "send_data" not in sink_tables._RUBY_SINKS


@pytest.mark.parametrize(
    "pattern,adversarial",
    [
        (sink_tables._CS_REQUEST_SOURCE_RE, "Request." * 8192 + "X"),
        (sink_tables._CS_HTTP_ATTR_RE, "[Http" * 13000 + "X"),
        (sink_tables._CS_PARAM_BIND_ATTR_RE, "[From" * 13000 + "X"),
        (sink_tables._CS_TRYPARSE_RE, "Int32.TryParse " * 4000),
        (sink_tables._CS_ATTR_STRIP_RE, "[a(x)," * 10000),
        (sink_tables._CS_ATTR_STRIP_RE, "[a(" * 21845),
        (sink_tables._PHP_NAMED_PLACEHOLDER_RE, ":abc_" * 13000),
        (sink_tables._RUST_INLINE_FMT_VAR_RE, "{abc" * 16000),
        (sink_tables._RUST_INLINE_FMT_VAR_RE, "{abc:" * 13107),
        (sink_tables._RUST_ARRAY_ALLOWLIST_RE, "[" + '"a",' * 16000),
        (sink_tables._RUST_ARRAY_ALLOWLIST_RE, "[ 'a' " * 10000),
        (sink_tables._RUST_ROUTE_ATTR_RE, "#[get" * 13000),
        (sink_tables._JS_NEXT_REQUEST_ATTR_RE, "nextUrl." * 8192),
        (sink_tables._JS_GRAPHQL_SOURCE_RE, "ctx.req." * 8192),
        (sink_tables._KOTLIN_REQUEST_SOURCE_RE, "call.receive" * 5400),
        (sink_tables._RUBY_REQUEST_SOURCE_RE, "request.headers." * 4096),
        (lang_calls._RUBY_NAMED_PARAM_RE, ":param" * 10000),
    ],
)
def test_regexes_linear_time_under_64kb_adversarial_inputs(
    pattern: re.Pattern[str], adversarial: str
) -> None:
    t0 = time.perf_counter()
    pattern.search(adversarial)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"Regex {pattern.pattern!r} took {elapsed_ms:.2f}ms on 64KB input"


def test_rust_e2e_64kb_format_adversarial_latency() -> None:
    payload = "{abc:" * 13107
    src = f'pub fn f(abc: &str) {{ let s = format!("{payload}"); let _ = sqlx::query(&s); }}'
    t0 = time.perf_counter()
    analyze_function_taint("rust", src, ["abc"])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"E2E Rust 64KB format! took {elapsed_ms:.2f}ms"


def test_zero_type_ignore_comments_in_owned_modules() -> None:
    root = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "audit_engine"
        / "taint_multilang"
    )
    for name in ("sink_tables.py", "lang_calls.py"):
        text = (root / name).read_text(encoding="utf-8")
        assert "type: ignore" not in text, f"Found forbidden type: ignore in {name}"
