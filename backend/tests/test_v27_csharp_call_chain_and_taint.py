"""Tests for C# / ASP.NET Core AST taint flow and multi-hop call-chain analysis (v27)."""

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


def _build_csharp_graph(tmp_path: Path, files: dict[str, str]) -> CallSupergraph:
    for rel, content in files.items():
        _write(tmp_path, rel, content)
    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        return CallSupergraph.from_code_index(index)
    finally:
        index.close()


# ---------------------------------------------------------------------------
# Intra-procedural C# taint analysis tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang_key", ["csharp", "cs"])
@pytest.mark.parametrize(
    "http_attr,param_attr",
    [
        ('[HttpGet("{id}")]', "[FromRoute]"),
        ("[HttpPost]", "[FromBody]"),
        ("[HttpPut]", "[FromQuery]"),
        ("[HttpDelete]", "[FromHeader]"),
        ("[HttpPatch]", "[FromQuery]"),
    ],
)
def test_csharp_aspnet_sources_and_alias(lang_key: str, http_attr: str, param_attr: str):
    src = f"""
    [Authorize]
    {http_attr}
    public IActionResult Run({param_attr} string input)
    {{
        var sql = $"SELECT * FROM Users WHERE name = '{{input}}'";
        var cmd = new SqlCommand(sql, conn);
        return Ok(cmd);
    }}
    """
    # Empty param_names confirms automatic ASP.NET Core source seeding.
    res = analyze_function_taint(lang_key, src, [])
    assert "input" in res.tainted_params_to_sink
    assert any("SqlCommand" in s for s in res.sinks_reached)
    assert any("Authorize" in a for a in res.auth_checks)


@pytest.mark.parametrize(
    "source_expr,expected_origin",
    [
        ('Request.Query["name"]', "Request.Query"),
        ('Request.Form["name"]', "Request.Form"),
        ('Request.Headers["X-Name"]', "Request.Headers"),
        ('Request.Cookies["session"]', "Request.Cookies"),
    ],
)
def test_csharp_request_collection_sources(source_expr: str, expected_origin: str):
    src = f"""
    public void Handle()
    {{
        var val = {source_expr};
        var sql = "SELECT * FROM Users WHERE name = '" + val + "'";
        var cmd = new SqlCommand(sql, conn);
    }}
    """
    res = analyze_function_taint("csharp", src, [])
    assert expected_origin in res.tainted_params_to_sink
    assert any("SqlCommand" in s for s in res.sinks_reached)


def test_csharp_propagators_and_sinks():
    # Binary + verbatim string + ExecuteSqlRaw
    sql_bin = r"""
    public void BinSql(string name)
    {
        var sql = @"SELECT * FROM Users WHERE name = '" + name + "'";
        _db.Database.ExecuteSqlRaw(sql);
    }
    """
    r_bin = analyze_function_taint("csharp", sql_bin, ["name"])
    assert "name" in r_bin.tainted_params_to_sink
    assert any("ExecuteSqlRaw" in s for s in r_bin.sinks_reached)

    # string.Format + FromSqlRaw
    sql_fmt = """
    public void FmtSql(string id)
    {
        var sql = string.Format("SELECT * FROM Users WHERE id = {0}", id);
        _db.Users.FromSqlRaw(sql);
    }
    """
    r_fmt = analyze_function_taint("csharp", sql_fmt, ["id"])
    assert "id" in r_fmt.tainted_params_to_sink
    assert any("FromSqlRaw" in s for s in r_fmt.sinks_reached)

    # StringBuilder.Append + SqlCommand
    sql_sb = """
    public void SbSql(string filter)
    {
        var sb = new StringBuilder();
        sb.Append("SELECT * FROM Logs WHERE msg = '");
        sb.Append(filter);
        var cmd = new SqlCommand(sb.ToString(), conn);
    }
    """
    r_sb = analyze_function_taint("csharp", sql_sb, ["filter"])
    assert "filter" in r_sb.tainted_params_to_sink
    assert any("SqlCommand" in s for s in r_sb.sinks_reached)

    # Path.Combine + File.ReadAllText / File.OpenRead / File.Open
    for call in (
        "File.ReadAllText(fullPath);",
        "File.OpenRead(fullPath);",
        "File.Open(fullPath, FileMode.Open);",
    ):
        path_src = f"""
        public void ReadFile(string rel)
        {{
            var fullPath = Path.Combine("/srv/uploads", rel);
            {call}
        }}
        """
        r_path = analyze_function_taint("csharp", path_src, ["rel"])
        assert "rel" in r_path.tainted_params_to_sink, call
        assert r_path.sinks_reached, call

    # Process.Start
    cmd_src = """
    public void Exec(string arg)
    {
        Process.Start("sh", $"-c {arg}");
    }
    """
    r_cmd = analyze_function_taint("csharp", cmd_src, ["arg"])
    assert "arg" in r_cmd.tainted_params_to_sink
    assert any("Process.Start" in s for s in r_cmd.sinks_reached)

    # BinaryFormatter.Deserialize via local instance
    deser_src = """
    public object LoadObj(Stream payload)
    {
        var bf = new BinaryFormatter();
        return bf.Deserialize(payload);
    }
    """
    r_deser = analyze_function_taint("csharp", deser_src, ["payload"])
    assert "payload" in r_deser.tainted_params_to_sink
    assert any("BinaryFormatter.Deserialize" in s for s in r_deser.sinks_reached)

    # HttpClient.GetAsync
    ssrf_src = """
    public async Task<string> Fetch(string target)
    {
        var client = new HttpClient();
        var resp = await client.GetAsync($"https://{target}/api");
        return await resp.Content.ReadAsStringAsync();
    }
    """
    r_ssrf = analyze_function_taint("csharp", ssrf_src, ["target"])
    assert "target" in r_ssrf.tainted_params_to_sink
    assert any("GetAsync" in s for s in r_ssrf.sinks_reached)

    # Html.Raw expression-bodied member
    xss_src = "public string Render(string value) => Html.Raw(value);"
    r_xss = analyze_function_taint("csharp", xss_src, ["value"])
    assert "value" in r_xss.tainted_params_to_sink
    assert any("Html.Raw" in s for s in r_xss.sinks_reached)


def test_csharp_xmldocument_only_flags_explicit_non_null_resolver():
    # Modern .NET defaults XmlResolver to null.
    bare = """
    public void Load(string xml)
    {
        var doc = new XmlDocument();
        doc.LoadXml(xml);
    }
    """
    r_bare = analyze_function_taint("csharp", bare, ["xml"])
    assert r_bare.tainted_params_to_sink == {}
    assert r_bare.sinks_reached == []
    assert r_bare.unsafe_constructs == []

    # Explicit null initializer is safe.
    null_init = """
    public void Load(string xml)
    {
        var doc = new XmlDocument { XmlResolver = null };
        doc.LoadXml(xml);
    }
    """
    r_null_init = analyze_function_taint("csharp", null_init, ["xml"])
    assert r_null_init.tainted_params_to_sink == {}
    assert r_null_init.sinks_reached == []
    assert "XmlResolver = null" in r_null_init.sanitizers

    # Explicit null property assignment is safe.
    null_prop = """
    public void Load(string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = null;
        doc.LoadXml(xml);
    }
    """
    r_null_prop = analyze_function_taint("csharp", null_prop, ["xml"])
    assert r_null_prop.tainted_params_to_sink == {}
    assert r_null_prop.sinks_reached == []
    assert "XmlResolver = null" in r_null_prop.sanitizers

    # DtdProcessing.Prohibit is recorded as sanitizer.
    prohibit = """
    public void Load(Stream s)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        var reader = XmlReader.Create(s, settings);
    }
    """
    r_prohibit = analyze_function_taint("csharp", prohibit, ["s"])
    assert r_prohibit.tainted_params_to_sink == {}
    assert "DtdProcessing.Prohibit" in r_prohibit.sanitizers

    # Explicit non-null XmlResolver via initializer triggers XXE sink.
    unsafe_init = """
    public void Load(string xml)
    {
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.LoadXml(xml);
    }
    """
    r_unsafe_init = analyze_function_taint("csharp", unsafe_init, ["xml"])
    assert "xml" in r_unsafe_init.tainted_params_to_sink
    assert any("XmlDocument" in s for s in r_unsafe_init.sinks_reached)

    # Explicit non-null XmlResolver via property assignment triggers XXE sink.
    unsafe_prop = """
    public void Load(string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml);
    }
    """
    r_unsafe_prop = analyze_function_taint("csharp", unsafe_prop, ["xml"])
    assert "xml" in r_unsafe_prop.tainted_params_to_sink
    assert any("XmlDocument" in s for s in r_unsafe_prop.sinks_reached)


def test_csharp_negative_control_sanitizers():
    # FromSqlInterpolated
    ef_safe = """
    public void SafeQuery(string id)
    {
        _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE id = {id}");
    }
    """
    r_ef = analyze_function_taint("csharp", ef_safe, ["id"])
    assert r_ef.tainted_params_to_sink == {}
    assert "FromSqlInterpolated" in r_ef.sanitizers

    # SqlCommand with parameterized literal + SqlParameter
    param_safe = """
    public void SafeSql(string id)
    {
        var cmd = new SqlCommand("SELECT * FROM Users WHERE id = @id", conn);
        cmd.Parameters.Add(new SqlParameter("@id", id));
    }
    """
    r_param = analyze_function_taint("csharp", param_safe, ["id"])
    assert r_param.tainted_params_to_sink == {}
    assert "SqlParameter" in r_param.sanitizers

    # Unrelated SqlParameter must NOT suppress an interpolated SqlCommand.
    param_bypass = """
    public void StillBad(string id)
    {
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE id = '{id}'", conn);
        cmd.Parameters.Add(new SqlParameter("@x", "1"));
    }
    """
    r_bypass = analyze_function_taint("csharp", param_bypass, ["id"])
    assert "id" in r_bypass.tainted_params_to_sink
    assert any("SqlCommand" in s for s in r_bypass.sinks_reached)

    # Path.GetFileName
    path_safe = """
    public string SafeRead(string fileName)
    {
        var safe = Path.Combine("/srv/uploads", Path.GetFileName(fileName));
        return File.ReadAllText(safe);
    }
    """
    r_path = analyze_function_taint("csharp", path_safe, ["fileName"])
    assert r_path.tainted_params_to_sink == {}
    assert "Path.GetFileName" in r_path.sanitizers

    # HtmlEncoder.Default.Encode
    enc_safe = """
    public string SafeHtml(string comment)
    {
        return Html.Raw(HtmlEncoder.Default.Encode(comment));
    }
    """
    r_enc = analyze_function_taint("csharp", enc_safe, ["comment"])
    assert r_enc.tainted_params_to_sink == {}
    assert "HtmlEncoder" in r_enc.sanitizers

    # HttpUtility.HtmlEncode
    http_enc_safe = """
    public string SafeHtml(string comment)
    {
        return Html.Raw(HttpUtility.HtmlEncode(comment));
    }
    """
    r_http_enc = analyze_function_taint("csharp", http_enc_safe, ["comment"])
    assert r_http_enc.tainted_params_to_sink == {}
    assert "HttpUtility.HtmlEncode" in r_http_enc.sanitizers

    # int.TryParse early-exit guard
    int_guard = """
    public void SafeInt(string id)
    {
        if (!int.TryParse(id, out var parsedId))
        {
            return;
        }
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE id = {parsedId}", conn);
    }
    """
    r_int = analyze_function_taint("csharp", int_guard, ["id"])
    assert r_int.tainted_params_to_sink == {}
    assert "int.TryParse" in r_int.sanitizers

    # Guid.TryParse standalone conversion
    guid_safe = """
    public void SafeGuid(string rawId)
    {
        Guid.TryParse(rawId, out var parsedGuid);
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE id = '{parsedGuid}'", conn);
    }
    """
    r_guid = analyze_function_taint("csharp", guid_safe, ["rawId"])
    assert r_guid.tainted_params_to_sink == {}
    assert "Guid.TryParse" in r_guid.sanitizers


# ---------------------------------------------------------------------------
# Multi-hop cross-file CallSupergraph tests (3+ hops with DI & interfaces)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "repo_method_body,expected_pattern,expected_cwe",
    [
        (
            """
            public string Execute(string input)
            {
                var sql = $"SELECT * FROM Users WHERE name = '{input}'";
                var cmd = new SqlCommand(sql, _conn);
                return cmd.ExecuteScalar().ToString();
            }
            """,
            "ast-sql_exec",
            "CWE-89",
        ),
        (
            """
            public string Execute(string input)
            {
                var path = Path.Combine("/var/data", input);
                return File.ReadAllText(path);
            }
            """,
            "ast-path_io",
            "CWE-22",
        ),
        (
            """
            public async Task<string> Execute(string input)
            {
                var client = new HttpClient();
                var resp = await client.GetAsync($"https://internal/{input}");
                return await resp.Content.ReadAsStringAsync();
            }
            """,
            "ast-ssrf",
            "CWE-918",
        ),
        (
            """
            public string Execute(string input)
            {
                Process.Start("sh", $"-c {input}");
                return "ok";
            }
            """,
            "ast-cmd_exec",
            "CWE-78",
        ),
    ],
)
def test_csharp_3file_multihop_di_chains(
    tmp_path: Path,
    repo_method_body: str,
    expected_pattern: str,
    expected_cwe: str,
):
    files = {
        "Controllers/UserController.cs": """
using Microsoft.AspNetCore.Mvc;
using Demo.Services;

namespace Demo.Controllers
{
    [ApiController]
    [Route("api/users")]
    public class UserController : ControllerBase
    {
        private readonly IUserService _svc;

        public UserController(IUserService svc)
        {
            _svc = svc;
        }

        [HttpGet("{input}")]
        public string Handle([FromRoute] string input)
        {
            return _svc.Run(input);
        }
    }
}
""",
        "Services/UserService.cs": """
using Demo.Repositories;

namespace Demo.Services;

public interface IUserService
{
    string Run(string input);
}

public class UserService : IUserService
{
    private readonly IUserRepo _repo;

    public UserService(IUserRepo repo)
    {
        _repo = repo ?? throw new ArgumentNullException(nameof(repo));
    }

    public string Run(string input)
    {
        return _repo.Execute(input);
    }
}
""",
        "Repositories/UserRepo.cs": f"""
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;

namespace Demo.Repositories;

public interface IUserRepo
{{
    string Execute(string input);
}}

public class UserRepo : IUserRepo
{{
    {repo_method_body}
}}
""",
    }
    graph = _build_csharp_graph(tmp_path, files)
    assert graph._cs_namespaces == {
        "Controllers/UserController.cs": "Demo.Controllers",
        "Services/UserService.cs": "Demo.Services",
        "Repositories/UserRepo.cs": "Demo.Repositories",
    }

    # Verify interface-to-implementation polymorphic edges exist.
    poly_edges = [
        e
        for edges in graph.out_edges.values()
        for e in edges
        if e.edge_kind == "polymorphic_impl"
    ]
    assert any("IUserService.Run -> UserService.Run" in e.detail for e in poly_edges)
    assert any("IUserRepo.Execute -> UserRepo.Execute" in e.detail for e in poly_edges)

    sinks = graph.discover_builtin_sinks()
    target_sinks = [s for s in sinks if s["pattern_id"] == expected_pattern]
    assert target_sinks, f"Expected {expected_pattern} in {sinks}"
    assert target_sinks[0]["cwe_id"] == expected_cwe

    chains = graph.trace_multi_hop_chains(sinks=target_sinks)
    ctrl_chains = [c for c in chains if c.entrypoint_file == "Controllers/UserController.cs"]
    assert ctrl_chains, chains
    chain = ctrl_chains[0]
    assert chain.hop_count >= 3
    assert set(chain.files) == {
        "Controllers/UserController.cs",
        "Services/UserService.cs",
        "Repositories/UserRepo.cs",
    }
    assert "di_binding" in chain.edge_kinds

    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(chain, summaries)
    assert packet["taint_connected"] is True, packet
    assert packet["sanitized_hops"] == []
    # Confirm [HttpGet("{input}")] did not break parameter extraction.
    ctrl_sum = summaries["Controllers/UserController.cs::Demo.Controllers.UserController.Handle"]
    assert "input" in ctrl_sum.tainted_params_to_sink


def test_csharp_multihop_void_and_primary_ctor_and_multiple_impls(tmp_path: Path):
    files = {
        "Endpoints/OrderEndpoints.cs": """
using Microsoft.AspNetCore.Mvc;
using Demo.Services;

namespace Demo.Endpoints;

[ApiController]
[Route("api/orders")]
public class OrderEndpoints(IOrderService svc)
{
    [HttpDelete("{id}")]
    public void Delete([FromRoute] string id)
    {
        svc.Remove(id);
    }
}
""",
        "Services/OrderService.cs": """
using Demo.Repositories;

namespace Demo.Services;

public interface IOrderService
{
    void Remove(string id);
}

public class OrderService : IOrderService
{
    private readonly IOrderRepo _repo;
    public OrderService(IOrderRepo repo) { _repo = repo; }
    public void Remove(string id) { _repo.DeleteById(id); }
}

public class AuditOrderService : IOrderService
{
    public void Remove(string id) { }
}
""",
        "Repositories/OrderRepo.cs": """
using System.Data.SqlClient;

namespace Demo.Repositories;

public interface IOrderRepo
{
    void DeleteById(string id);
}

public class OrderRepo : IOrderRepo
{
    public void DeleteById(string id)
    {
        var cmd = new SqlCommand($"DELETE FROM Orders WHERE id = '{id}'");
        cmd.ExecuteNonQuery();
    }
}
""",
    }
    graph = _build_csharp_graph(tmp_path, files)
    # Class without "Controller" suffix is still an ASP.NET Core entrypoint via [ApiController]/[Route].
    ep_names = {graph.symbols[sid].qualified_name for sid in graph.entrypoints}
    assert "Demo.Endpoints.OrderEndpoints" in ep_names
    assert "Demo.Endpoints.OrderEndpoints.Delete" in ep_names

    sinks = [s for s in graph.discover_builtin_sinks() if s["pattern_id"] == "ast-sql_exec"]
    assert sinks
    chains = graph.trace_multi_hop_chains(sinks=sinks)
    ep_chains = [c for c in chains if c.entrypoint_file == "Endpoints/OrderEndpoints.cs"]
    assert ep_chains
    chain = ep_chains[0]
    assert chain.hop_count >= 3
    assert "di_binding" in chain.edge_kinds

    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(chain, summaries)
    assert packet["taint_connected"] is True, packet


def test_csharp_multihop_sanitized_and_xmldocument_negative_controls(tmp_path: Path):
    files = {
        "Controllers/SafeController.cs": """
using Microsoft.AspNetCore.Mvc;
using Demo.Services;

namespace Demo.Controllers;

[ApiController]
[Route("api/safe")]
public class SafeController : ControllerBase
{
    private readonly ISafeService _svc;
    public SafeController(ISafeService svc) { _svc = svc; }

    [HttpGet("sql/{id}")]
    public string GetSql(string id) => _svc.SafeSql(id);

    [HttpGet("file/{name}")]
    public string GetFile(string name) => _svc.SafeFile(name);

    [HttpGet("html/{text}")]
    public string GetHtml(string text) => _svc.SafeHtml(text);

    [HttpPost("xml")]
    public void ParseXml([FromBody] string xml) => _svc.SafeXml(xml);
}
""",
        "Services/SafeService.cs": """
using Demo.Repositories;

namespace Demo.Services;

public interface ISafeService
{
    string SafeSql(string id);
    string SafeFile(string name);
    string SafeHtml(string text);
    void SafeXml(string xml);
}

public class SafeService : ISafeService
{
    private readonly ISafeRepo _repo;
    public SafeService(ISafeRepo repo) { _repo = repo; }

    public string SafeSql(string id) => _repo.SafeSql(id);
    public string SafeFile(string name) => _repo.SafeFile(name);
    public string SafeHtml(string text) => _repo.SafeHtml(text);
    public void SafeXml(string xml) => _repo.SafeXml(xml);
}
""",
        "Repositories/SafeRepo.cs": """
using System.IO;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Xml;

namespace Demo.Repositories;

public interface ISafeRepo
{
    string SafeSql(string id);
    string SafeFile(string name);
    string SafeHtml(string text);
    void SafeXml(string xml);
}

public class SafeRepo : ISafeRepo
{
    public string SafeSql(string id)
    {
        return _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE id = {id}").ToString();
    }

    public string SafeFile(string name)
    {
        var safe = Path.Combine("/var/data", Path.GetFileName(name));
        return File.ReadAllText(safe);
    }

    public string SafeHtml(string text)
    {
        return Html.Raw(HtmlEncoder.Default.Encode(text));
    }

    public void SafeXml(string xml)
    {
        var doc = new XmlDocument();
        doc.LoadXml(xml);
        var doc2 = new XmlDocument { XmlResolver = null };
        doc2.LoadXml(xml);
        var _ = JsonSerializer.Deserialize<object>(xml);
    }
}
""",
    }
    graph = _build_csharp_graph(tmp_path, files)
    sinks = graph.discover_builtin_sinks()
    pattern_ids = {s["pattern_id"] for s in sinks}
    # Bare XmlDocument, XmlResolver = null, FromSqlInterpolated, JsonSerializer.Deserialize,
    # and HtmlEncoder-wrapped Html.Raw must NOT appear as sinks.
    assert "ast-xxe" not in pattern_ids
    assert "ast-sql_exec" not in pattern_ids
    assert "ast-deser" not in pattern_ids
    assert "ast-xss" not in pattern_ids

    # File.ReadAllText(Path.Combine(..., Path.GetFileName(name))) is caught as sanitized in summaries.
    file_sinks = [s for s in sinks if s["pattern_id"] == "ast-path_io"]
    assert file_sinks
    chains = graph.trace_multi_hop_chains(sinks=file_sinks)
    assert chains
    summaries = graph.compute_compositional_summaries(chains)
    packet = graph.build_call_chain_packet(chains[0], summaries)
    assert packet["taint_connected"] is False, packet
    assert packet["sanitized_hops"], packet


def test_csharp_discover_builtin_sinks_flags_explicit_xmlresolver(tmp_path: Path):
    files = {
        "XmlLoader.cs": """
using System.Xml;

namespace Demo;

public class XmlLoader
{
    public void UnsafeLoad(string xml)
    {
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.LoadXml(xml);
    }

    public void SafeLoad(string xml)
    {
        var doc = new XmlDocument();
        doc.LoadXml(xml);
    }
}
""",
    }
    graph = _build_csharp_graph(tmp_path, files)
    xxe_sinks = [s for s in graph.discover_builtin_sinks() if s["pattern_id"] == "ast-xxe"]
    assert len(xxe_sinks) == 1
    assert xxe_sinks[0]["cwe_id"] == "CWE-611"
