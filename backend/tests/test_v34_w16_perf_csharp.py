"""Tests for linear-time C# performance bottleneck analyzer (v34 Wave 16)."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.performance_pkg.csharp_analyzer import _analyze_csharp

_EXPECTED_KEYS = {
    "rule_id",
    "issue_domain",
    "vulnerability_type",
    "category",
    "severity",
    "title",
    "title_zh",
    "file_path",
    "line_start",
    "line_end",
    "symbol_name",
    "summary",
    "domain_metrics",
    "remediation",
}
_VALID_CATEGORIES = {"database", "io", "concurrency", "regex", "algorithmic", "memory"}
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _assert_schema(findings: list[dict[str, Any]], expected_path: str) -> None:
    for f in findings:
        assert _EXPECTED_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "performance"
        assert f["file_path"] == expected_path
        assert f["category"] in _VALID_CATEGORIES
        assert f["severity"] in _VALID_SEVERITIES
        assert isinstance(f["line_start"], int) and f["line_start"] >= 1
        assert isinstance(f["line_end"], int) and f["line_end"] >= f["line_start"]
        dm = f["domain_metrics"]
        assert isinstance(dm, dict)
        for key in ("bottleneck_kind", "complexity_before", "complexity_after", "expected_gain"):
            assert isinstance(dm[key], str) and dm[key]


def test_sync_over_async_positives() -> None:
    code = """
using System.Threading.Tasks;

public class OrderService
{
    public async Task<string> FetchAllAsync(Task<string> pending, Task t1, Task t2)
    {
        var a = pending.Result;
        t1.Wait();
        Task.WaitAll(t1, t2);
        var b = pending.GetAwaiter().GetResult();
        var c = pending
            .ConfigureAwait(false)
            .GetAwaiter()
            .GetResult();
        var msg = $"value={pending.Result}";
        return a + b + c + msg;
    }

    public async Task<string> ExprBodiedAsync(Task<string> t) => t.Result;

    public void RegistersAsyncLambda(Task<string> t)
    {
        var fn = async () =>
        {
            t.Wait();
            return t.Result;
        };
        var inlineFn = async () => t.GetAwaiter().GetResult();
        var multiArg = Call(async () => 1, async () => t.Result);
    }
}
"""
    findings = _analyze_csharp("Services/OrderService.cs", code)
    _assert_schema(findings, "Services/OrderService.cs")
    sync_findings = [f for f in findings if f["vulnerability_type"] == "blocking_in_async"]
    assert len(sync_findings) == 11
    assert all(f["rule_id"] == "perf-blocking-in-async" for f in sync_findings)
    assert all(f["category"] == "concurrency" for f in sync_findings)
    assert all(f["severity"] == "high" for f in sync_findings)
    assert sync_findings[0]["symbol_name"] == "FetchAllAsync"
    assert sync_findings[6]["symbol_name"] == "ExprBodiedAsync"


def test_sync_over_async_negative_controls() -> None:
    code = """
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

public class SafeAsyncService
{
    public async Task<string> ProperAwaitAsync(
        Task<string> pending,
        Task t1,
        Task t2,
        SemaphoreSlim sem,
        ApiResponse dto,
        Match regexMatch)
    {
        var a = await pending;
        await Task.WhenAll(t1, t2);
        await sem.WaitAsync();
        var count = dto.Results.Count;
        var code = dto.ResultCode;
        var replaced = regexMatch.Result("$1");
        dto.Result = a;
        var wrapped = await Task.FromResult(count + code);
        return replaced + wrapped;
    }

    // Sync methods are intentionally outside async scope.
    public string SyncCaller(Task<string> t)
    {
        t.Wait();
        var x = t.GetAwaiter().GetResult();
        return t.Result + x;
    }

    public string SyncExpr(Task<string> t) => t.Result;
}
"""
    findings = _analyze_csharp("Services/SafeAsyncService.cs", code)
    assert findings == [], f"Unexpected findings: {findings}"


def test_n_plus_one_ef_core_positives() -> None:
    code = """
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

public class BillingService : DbContext
{
    public DbSet<Order> Orders { get; set; }

    public async Task ProcessAsync(
        AppDbContext _context,
        List<int> userIds,
        IAsyncEnumerable<int> idStream,
        Queue<int> queue)
    {
        foreach (var id in userIds)
        {
            var u = await _context.Users.FirstOrDefaultAsync(x => x.Id == id);
            var o = await _context.Orders.FindAsync(id);
            var s = await _context.Profiles.SingleAsync(p => p.UserId == id);
            var listAsync = await _context.Items.Where(i => i.UserId == id).ToListAsync();
            var listSync = _context.Invoices.Where(i => i.UserId == id).ToList();
            var multiLine = _context.Payments
                .Where(p => p.UserId == id)
                .ToList();
            var viaDbSet = Orders.Where(x => x.UserId == id).ToList();
        }

        for (int i = 0; i < userIds.Count; i++)
        {
            await _context.Users.FindAsync(userIds[i]);
            foreach (var inner in userIds)
            {
                await _context.Users.FirstOrDefaultAsync(u => u.Id == inner);
            }
        }

        while (queue.Count > 0)
        {
            var next = queue.Dequeue();
            await _context.Users.SingleAsync(u => u.Id == next);
        }

        await foreach (var sid in idStream)
        {
            await _context.Users.FindAsync(sid);
        }

        foreach (var id in userIds)
            await _context.Users.FindAsync(id);
    }
}
"""
    findings = _analyze_csharp("Services/BillingService.cs", code)
    _assert_schema(findings, "Services/BillingService.cs")
    n1 = [f for f in findings if f["vulnerability_type"] == "n_plus_one_query"]
    assert len(n1) == 12
    assert all(f["rule_id"] == "perf-n-plus-one" for f in n1)
    assert all(f["category"] == "database" for f in n1)
    # Nested loop N+1 must escalate to critical with loop_depth == 2.
    nested = [f for f in n1 if f["domain_metrics"].get("loop_depth") == 2]
    assert len(nested) == 1
    assert nested[0]["severity"] == "critical"
    # ToListAsync inside loop should not double-fire as unbounded_query.
    unbounded = [f for f in findings if f["vulnerability_type"] == "unbounded_query"]
    assert unbounded == []


def test_n_plus_one_negative_controls() -> None:
    code = """
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

public class CleanBillingService
{
    public async Task ProcessCleanAsync(
        AppDbContext _context,
        List<int> userIds,
        List<Order> cachedOrders,
        Order[] archivedOrders)
    {
        var users = await _context.Users
            .Where(u => userIds.Contains(u.Id))
            .Take(100)
            .ToListAsync();
        var single = await _context.Users.FirstOrDefaultAsync(u => u.Id == 1);
        var found = await _context.Users.FindAsync(1);
        var one = await _context.Users.SingleAsync(u => u.Id == 1);

        var localList = new List<Order>(cachedOrders);
        foreach (var id in userIds)
        {
            var mem1 = cachedOrders.Where(o => o.UserId == id).ToList();
            var mem2 = archivedOrders.Where(o => o.UserId == id).ToList();
            var mem3 = localList.Where(o => o.UserId == id).ToList();
        }
    }
}
"""
    findings = _analyze_csharp("Services/CleanBillingService.cs", code)
    assert findings == [], f"Unexpected findings: {findings}"


def test_httpclient_instantiation_positives_and_negatives() -> None:
    bad_code = """
using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

public class BadGateway
{
    public BadGateway()
    {
        var ctorClient = new HttpClient();
    }

    public HttpClient FreshClient => new HttpClient();

    public async Task<string> FetchAsync(List<string> urls)
    {
        using var client = new HttpClient();
        using (var scoped = new System.Net.Http.HttpClient())
        {
            var init = new HttpClient { BaseAddress = new Uri("https://example.com") };
            HttpClient typed = new();
        }
        foreach (var url in urls)
        {
            using var loopClient = new HttpClient();
            await loopClient.GetStringAsync(url);
        }
        return "";
    }
}
"""
    findings = _analyze_csharp("Clients/BadGateway.cs", bad_code)
    _assert_schema(findings, "Clients/BadGateway.cs")
    http_findings = [
        f for f in findings if f["vulnerability_type"] == "httpclient_socket_exhaustion"
    ]
    assert len(http_findings) == 7
    assert all(f["rule_id"] == "perf-httpclient-instantiation" for f in http_findings)
    assert all(f["category"] == "io" for f in http_findings)
    assert sum(1 for f in http_findings if f["domain_metrics"].get("in_loop") is True) == 1

    good_code = """
using System.Net.Http;
using System.Threading.Tasks;

public class GoodGateway
{
    private static readonly HttpClient SharedClient = new HttpClient();
    private static readonly HttpClient SharedTyped = new();
    private readonly IHttpClientFactory _factory;
    private readonly HttpClient _injected;

    static GoodGateway()
    {
        var _ = new HttpClient();
    }

    public GoodGateway(IHttpClientFactory factory, HttpClient injected)
    {
        _factory = factory;
        _injected = injected;
    }

    public async Task<string> FetchAsync(string url)
    {
        var client = _factory.CreateClient("external");
        var a = await client.GetStringAsync(url);
        var b = await _injected.GetStringAsync(url);
        var c = await SharedClient.GetStringAsync(url);
        return a + b + c;
    }
}
"""
    clean_findings = _analyze_csharp("Clients/GoodGateway.cs", good_code)
    assert clean_findings == [], f"Unexpected findings: {clean_findings}"


def test_loop_string_concat_positives_and_negatives() -> None:
    bad_code = """
using System.Collections.Generic;

public class ReportBuilder
{
    private string _auditLog = "";

    public string Build(string prefix, List<string> items)
    {
        string csv = "";
        var html = "";
        var buf = string.Empty;
        for (int i = 0; i < items.Count; i++)
        {
            csv += items[i];
            html += items[i] + ",";
            prefix += items[i];
            _auditLog += items[i];
        }
        while (items.Count > 0)
        {
            buf += $"row={items[0]}\\n";
            break;
        }
        return csv + html + buf + prefix;
    }
}
"""
    findings = _analyze_csharp("Reporting/ReportBuilder.cs", bad_code)
    _assert_schema(findings, "Reporting/ReportBuilder.cs")
    concat_findings = [f for f in findings if f["vulnerability_type"] == "loop_string_concat"]
    assert len(concat_findings) == 5
    assert all(f["rule_id"] == "perf-loop-string-concat" for f in concat_findings)
    assert all(f["category"] == "algorithmic" for f in concat_findings)

    good_code = """
using System.Collections.Generic;
using System.Text;

public class CleanReportBuilder
{
    public string BuildClean(List<int> nums, List<Button> buttons)
    {
        var sb = new StringBuilder();
        int total = 0;
        int result = 0;
        var sum = 0.0;
        foreach (var n in nums)
        {
            total += n;
            result += n;
            sum += n;
            sb.Append(n);
        }
        foreach (var btn in buttons)
        {
            btn.Click += OnButtonClick;
        }
        string header = "Title: ";
        header += "Summary";
        return header + sb.ToString() + total + result + sum;
    }
}
"""
    clean_findings = _analyze_csharp("Reporting/CleanReportBuilder.cs", good_code)
    assert clean_findings == [], f"Unexpected findings: {clean_findings}"


def test_premature_materialization_and_unbounded_tolist_async() -> None:
    bad_code = """
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

public class UserRepository
{
    public async Task QueryBadAsync(AppDbContext _context, CancellationToken ct)
    {
        var a = _context.Users.ToList().Where(u => u.IsActive);
        var b = _context.Users
            .ToList()
            .Where(u => u.IsActive);
        var c = _context.Users.ToArray().Where(u => u.IsActive);
        var d = (await _context.Users.ToListAsync(ct)).Where(u => u.IsActive);
        var e = await _context.Users.ToListAsync();
        var f = await _context.Users.Where(u => u.IsActive).ToListAsync(ct);
        var g = (await _context.Users.ToListAsync()).Take(10);
        foreach (var u in await _context.Users.ToListAsync())
        {
            _ = u.Id;
        }
    }
}
"""
    findings = _analyze_csharp("Repos/UserRepository.cs", bad_code)
    _assert_schema(findings, "Repos/UserRepository.cs")
    prem = [f for f in findings if f["vulnerability_type"] == "premature_materialization"]
    unb = [f for f in findings if f["vulnerability_type"] == "unbounded_query"]
    n1 = [f for f in findings if f["vulnerability_type"] == "n_plus_one_query"]
    assert len(prem) == 4
    assert len(unb) == 4
    assert n1 == []

    good_code = """
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

public class CleanUserRepository
{
    public async Task QueryCleanAsync(AppDbContext _context, CancellationToken ct)
    {
        var a = _context.Users.Where(u => u.IsActive).Take(50).ToList();
        var b = await _context.Users
            .Where(u => u.IsActive)
            .OrderBy(u => u.Id)
            .Skip(20)
            .Take(20)
            .ToListAsync(ct);
        var q = _context.Users.Where(u => u.IsActive);
        q = q.Take(50);
        var c = await q.ToListAsync(ct);
        var d = await _context.Users.TakeLast(10).ToListAsync();
        var e = await _context.Users
            .FromSqlRaw("SELECT TOP 10 * FROM Users")
            .ToListAsync();
    }
}
"""
    clean_findings = _analyze_csharp("Repos/CleanUserRepository.cs", good_code)
    assert clean_findings == [], f"Unexpected findings: {clean_findings}"


def test_comments_strings_and_exact_line_numbers() -> None:
    commented_and_quoted = '''
/// <summary>
/// Do not call task.Result, task.Wait(), or new HttpClient() inside async methods!
/// </summary>
public class DocsOnly
{
    public async Task DemoAsync(AppDbContext _context, List<int> ids)
    {
        // var x = task.Result;
        // using var c = new HttpClient();
        // var all = await _context.Users.ToListAsync();
        /*
         * foreach (var id in ids)
         * {
         *     await _context.Users.FindAsync(id);
         *     s += id;
         * }
         * var bad = _context.Users.ToList().Where(u => u.Active);
         */
        var s1 = "task.Result; task.Wait(); new HttpClient(); _context.Users.ToListAsync();";
        var s2 = @"// not a comment
""quoted"" new HttpClient()
_context.Users.ToList().Where(u => u.IsActive)";
        var s3 = """
            foreach (var id in ids) {
                await _context.Users.FirstOrDefaultAsync(u => u.Id == id);
            }
            """;
        var braceChar = '{';
        var closeChar = '}';
        await Task.CompletedTask;
    }
}
'''
    assert _analyze_csharp("DocsOnly.cs", commented_and_quoted) == []
    assert _analyze_csharp("Empty.cs", "") == []
    assert _analyze_csharp("Blank.cs", "   \n\t\n  ") == []

    # Verify exact 1-based line number preserved after multiline block comment & verbatim string.
    with_real_finding = (
        "public class LineCheck\n"  # line 1
        "{\n"  # line 2
        "    /* line 3\n"  # line 3
        "       line 4\n"  # line 4
        "       line 5 */\n"  # line 5
        '    private const string Help = @"line 6\n'  # line 6
        'line 7";\n'  # line 7
        "    public async Task RunAsync(Task<int> t)\n"  # line 8
        "    {\n"  # line 9
        "        var v = t.Result;\n"  # line 10
        "    }\n"  # line 11
        "}\n"  # line 12
    )
    findings = _analyze_csharp("LineCheck.cs", with_real_finding)
    assert len(findings) == 1
    assert findings[0]["line_start"] == 10
    assert findings[0]["line_end"] == 10
    assert findings[0]["symbol_name"] == "RunAsync"


@pytest.mark.parametrize(
    "name,payload",
    [
        ("nested_parens_braces", "public async Task F() {\n" + "(" * 32768 + "{" * 32768),
        ("unclosed_comments", "/* " * 22000),
        ("unclosed_quotes", '@"a' * 22000),
        ("unclosed_raw_strings", '"""a' * 16500),
        (
            "chained_where_no_tolist",
            "public void F() { foreach (var x in xs) { db" + ".Where(a => a)" * 4700 + "; } }",
        ),
        (
            "chained_tolist_spam",
            "public void F() { foreach (var x in xs) { db" + ".ToList()" * 7300 + "; } }",
        ),
        (
            "ident_spam_no_plus_eq",
            "public void F() { foreach (var x in xs) { " + "a." * 32768 + "b; } }",
        ),
        (
            "plus_eq_without_semicolons",
            'public void F() { string s = ""; foreach (var x in xs) { '
            + "s += " * 13100
            + '"x"; } }',
        ),
        (
            "async_result_whitespace_spam",
            "public async Task F() { " + "t.Result   " * 6000 + "}",
        ),
        (
            "generic_and_attr_spam",
            "[Attr]" * 5500 + "public void F() { " + "List<" * 6600 + "int x; }",
        ),
        (
            "multi_async_arrow_args",
            "class C { void F() { var x = Call(" + "async () => 1, " * 4400 + "0); } }",
        ),
    ],
)
def test_64kb_adversarial_redos_linear_time(name: str, payload: str) -> None:
    assert len(payload) >= 64 * 1024, f"{name} payload must be >= 64KB, got {len(payload)}"
    t0 = time.perf_counter()
    findings = _analyze_csharp(f"Adversarial/{name}.cs", payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert isinstance(findings, list)
    assert elapsed_ms < 50.0, f"{name} took {elapsed_ms:.2f}ms (>= 50ms budget)"
