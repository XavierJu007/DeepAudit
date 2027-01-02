"""Expanded Wave 14 tests for second-order storage, MQ, S3, Redis, C#, and Ruby bridges."""

from __future__ import annotations

import re
import time
from pathlib import Path

from app.services.audit_engine.second_order import bridge_matcher, storage_and_mq
from app.services.audit_engine.second_order_bridge import build_second_order_bridges


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# C# EF Core, Dapper, and Razor Html.Raw
# ---------------------------------------------------------------------------


def test_csharp_ef_core_dapper_and_razor_positive(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Data/AppDbContext.cs",
        """using Microsoft.EntityFrameworkCore;
[Table("custom_orders")]
public class Order {
    public int Id { get; set; }
    public string Note { get; set; }
}
public class AppDbContext : DbContext {
    public DbSet<Order> Orders { get; set; }
    public DbSet<Comment> Comments { get; set; }
}
""",
    )
    _write(
        tmp_path,
        "OrdersController.cs",
        """public class OrdersController {
    private readonly AppDbContext _db;
    [HttpPost("/orders")]
    public async Task CreateOrder(string note) {
        _db.Orders.Add(new Order { Note = note });
        await _db.SaveChangesAsync();
    }
    public List<Order> SearchOrders(string term) {
        return _db.Orders.FromSqlRaw($"SELECT * FROM custom_orders WHERE note = '{term}'").ToList();
    }
    public async Task UpdateOrderNote(int id, string note) {
        var order = await _db.Orders.FirstOrDefaultAsync(o => o.Id == id);
        order.Note = note;
        await _db.SaveChangesAsync();
    }
    public List<Order> SearchByVar(string term) {
        var sql = $"SELECT * FROM custom_orders WHERE note = '{term}'";
        return _db.Orders.FromSqlRaw(sql).ToList();
    }
}
""",
    )
    _write(
        tmp_path,
        "Controllers/CommentsController.cs",
        """public class CommentsController {
    public async Task SaveComment(IDbConnection conn, string body) {
        await conn.ExecuteAsync("INSERT INTO comments (body) VALUES (@Body)", new { Body = body });
    }
    public async Task RenderComments(IDbConnection conn) {
        var rows = await conn.QueryAsync<Comment>("SELECT body FROM comments");
        return Html.Raw(rows.First().Body);
    }
    public async Task SaveReport(IDbConnection conn, string filter) {
        await conn.ExecuteAsync("INSERT INTO reports (filter_sql) VALUES (@F)", new { F = filter });
    }
    public async Task RunReport(IDbConnection conn, string filter) {
        var rows = await conn.QueryAsync<Report>($"SELECT * FROM reports WHERE {filter}");
        return rows;
    }
}
""",
    )
    _write(
        tmp_path,
        "Views/Orders/Index.cshtml",
        """@model IEnumerable<Order>
@foreach (var item in Model) {
    <div>@Html.Raw(item.Note)</div>
}
""",
    )

    report = build_second_order_bridges(tmp_path)
    chain_keys = {
        (c.storage_kind, c.target_name, c.read_sink.sink_kind, c.read_sink.cwe_id)
        for c in report.second_order_chains
    }
    assert ("sql", "custom_orders", "sql_injection", "CWE-89") in chain_keys
    assert ("sql", "custom_orders", "stored_xss", "CWE-79") in chain_keys
    assert ("sql", "comments", "stored_xss", "CWE-79") in chain_keys
    assert ("sql", "reports", "sql_injection", "CWE-89") in chain_keys
    assert any(
        w.target_name == "custom_orders" and w.external_writable and "note" in w.columns
        for w in report.writes
    )
    assert any(
        r.file_path == "Views/Orders/Index.cshtml"
        and r.target_name == "custom_orders"
        and r.cwe_id == "CWE-79"
        for r in report.read_sinks
    )
    assert any(
        r.file_path == "OrdersController.cs" and r.line_start == 18 and r.cwe_id == "CWE-89"
        for r in report.read_sinks
    )


def test_csharp_negative_controls_and_symlink_containment(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.cs"
    outside.write_text(
        """public class SecretController {
    [HttpPost("/secret")]
    public void Leak(AppDbContext _db, string x) {
        _db.Secrets.Add(new Secret { Body = x });
    }
}
""",
        encoding="utf-8",
    )
    _write(
        repo,
        "Controllers/SafeController.cs",
        """public class SafeController {
    private readonly AppDbContext _db;
    [HttpPost("/users")]
    public async Task CreateUser(string name) {
        var list = new List<string>();
        list.Add(name);
        Response.Headers.Add("X-User", name);
        _db.Users.Add(new User { Name = name });
        await _db.SaveChangesAsync();
    }
    public async Task DisableUser(int id) {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id);
        user.IsActive = false;
        await _db.SaveChangesAsync();
    }
    public List<Invoice> GetInvoices(int id, IDbConnection conn) {
        var a = _db.Invoices.FromSqlRaw("SELECT * FROM invoices WHERE id = {0}", id).ToList();
        var sql = "SELECT * FROM invoices WHERE id = @Id";
        var b = conn.QueryAsync<Invoice>(sql, new { Id = id });
        return a;
    }
    public List<AuditLog> UnsafeAudit(string term) {
        return _db.AuditLogs.FromSqlRaw($"SELECT * FROM audit_logs WHERE msg = '{term}'").ToList();
    }
}
""",
    )
    (repo / "LinkController.cs").symlink_to(outside)

    report = build_second_order_bridges(repo)
    assert not any(w.target_name == "secrets" for w in report.writes)
    assert any("symlink" in n.lower() for n in report.notes)
    assert not any(w.target_name in {"headers", "list"} for w in report.writes)
    # Constant-only tracked field assignment should not emit a SaveChangesAsync write.
    assert not any(w.target_name == "users" and w.line_start == 14 for w in report.writes)
    # Parameterized FromSqlRaw & QueryAsync must not produce SQLi sinks.
    assert not any(r.target_name == "invoices" for r in report.read_sinks)
    # Unrelated tables users vs audit_logs must not cross-match.
    assert not any(c.target_name in {"users", "audit_logs"} for c in report.second_order_chains)


# ---------------------------------------------------------------------------
# Ruby ActiveRecord, Redis ($redis), and Sidekiq (perform_async -> perform)
# ---------------------------------------------------------------------------


def test_ruby_activerecord_redis_and_sidekiq_positive(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/models/legacy_report.rb",
        """class LegacyReport < ApplicationRecord
  self.table_name = "legacy_reports"
end
class Comment < ApplicationRecord
end
class Job < ApplicationRecord
end
""",
    )
    _write(
        tmp_path,
        "app/controllers/comments_controller.rb",
        """require "redis"

class CommentsController < ApplicationController
  def create
    Comment.create(body: params[:body])
    comment = Comment.new(body: params[:body])
    comment.save!
    LegacyReport.create(query: params[:q])
    Job.update(payload: params[:payload])
    $redis.set("sess:#{params[:id]}", params[:data])
    r = Redis.new
    r.set("expr:#{params[:id]}", params[:code])
    ReportWorker.perform_async(params[:url])
    Billing::ExportWorker.perform_async(params[:blob])
  end

  def show
    rows = Comment.where("body = '#{params[:q]}'")
    html = Comment.where(id: params[:id]).first.body.html_safe
    rep = LegacyReport.find_by_sql("SELECT * FROM legacy_reports WHERE query = '#{params[:q]}'")
    job = Job.find(params[:id])
    obj = Marshal.load(job.payload)
    sess = $redis.get("sess:#{params[:id]}")
    Marshal.load(sess)
    code = r.get("expr:#{params[:id]}")
    eval(code)
    [rows, html, rep, obj]
  end
end
""",
    )
    _write(
        tmp_path,
        "app/workers/report_worker.rb",
        """class ReportWorker
  include Sidekiq::Worker
  def perform(url)
    Net::HTTP.get(URI(url))
  end
end
module Billing
  class ExportWorker
    include Sidekiq::Job
    def perform(blob)
      Marshal.load(blob)
    end
  end
end
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/comments",
                "file_path": "app/controllers/comments_controller.rb",
                "line": 4,
                "handler": "CommentsController#create",
            }
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    chain_keys = {
        (c.storage_kind, c.target_name, c.read_sink.sink_kind, c.read_sink.cwe_id)
        for c in report.second_order_chains
    }
    assert ("sql", "comments", "sql_injection", "CWE-89") in chain_keys
    assert ("sql", "comments", "stored_xss", "CWE-79") in chain_keys
    assert ("sql", "legacy_reports", "sql_injection", "CWE-89") in chain_keys
    assert ("sql", "jobs", "deserialization", "CWE-502") in chain_keys
    assert ("redis", "sess", "deserialization", "CWE-502") in chain_keys
    assert ("redis", "expr", "code_eval", "CWE-94") in chain_keys
    assert ("mq", "report_worker", "ssrf", "CWE-918") in chain_keys
    assert ("mq", "billing:export_worker", "deserialization", "CWE-502") in chain_keys
    assert any(
        w.target_name == "report_worker" and w.writer_routes == ["POST /comments"]
        for w in report.writes
    )


def test_ruby_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/controllers/safe_controller.rb",
        """class SafeController < ApplicationController
  def create
    User.create(name: params[:name])
    OtherWorker.perform_async(params[:data])
    PlainTask.perform_async(params[:data])
  end

  def show
    Comment.where(body: params[:q])
    Comment.find_by_sql(["SELECT * FROM comments WHERE id = ?", params[:id]])
    YAML.safe_load(Comment.find(params[:id]).body)
  end

  def show_report
    AuditReport.find_by_sql("SELECT * FROM audit_reports WHERE q = '#{params[:q]}'")
  end
end
class PlainTask
  def perform(x)
    eval(x)
  end
end
""",
    )
    report = build_second_order_bridges(tmp_path)
    assert not any(r.target_name == "comments" for r in report.read_sinks)
    assert not any(r.target_name == "plain_task" for r in report.read_sinks)
    assert not any(
        c.target_name in {"users", "audit_reports", "other_worker"}
        for c in report.second_order_chains
    )


# ---------------------------------------------------------------------------
# S3 / Object Storage (Python, Java, Node/TS, Go)
# ---------------------------------------------------------------------------


def test_s3_two_hop_bridges_multilang_and_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "py/s3_views.py",
        """import boto3
import requests

s3 = boto3.client("s3")
BUCKET = "app-uploads"

def put_tpl(name, body):
    s3.put_object(
        Bucket=BUCKET,
        Key=f"templates/{name}.html",
        Body=body,
    )

def render_tpl(name):
    obj = s3.get_object(Bucket="app-uploads", Key=f"templates/{name}.html")
    return mark_safe(obj["Body"].read())

def put_hook(name, url):
    s3.put_object(Bucket="hooks-bkt", Key="hooks/" + name, Body=url)

def run_hook(name):
    obj = s3.get_object(Bucket="hooks-bkt", Key="hooks/" + name)
    return requests.get(obj["Body"].read().decode())

def put_public(name, body):
    s3.put_object(Bucket="neg-a", Key="public/" + name, Body=body)

def read_private(name):
    obj = s3.get_object(Bucket="neg-b", Key="public/" + name)
    return requests.get(obj["Body"].read().decode())

def read_other_prefix(name):
    obj = s3.get_object(Bucket="neg-a", Key="private/" + name)
    return requests.get(obj["Body"].read().decode())
""",
    )
    _write(
        tmp_path,
        "java/S3Controller.java",
        """package app;
import software.amazon.awssdk.services.s3.S3Client;
import java.io.ObjectInputStream;
public class S3Controller {
    private S3Client s3Client;
    @PostMapping("/blobs")
    public void uploadBlob(String name, String body) {
        s3Client.putObject(
            PutObjectRequest.builder()
                .bucket("java-bkt")
                .key("blobs/" + name)
                .build(),
            RequestBody.fromString(body)
        );
    }
    public Object loadBlob(String name) throws Exception {
        GetObjectRequest req = GetObjectRequest.builder()
            .bucket("java-bkt")
            .key("blobs/" + name)
            .build();
        ObjectInputStream ois = new ObjectInputStream(s3Client.getObject(req));
        return ois.readObject();
    }
    @PostMapping("/legacy")
    public void uploadLegacy(String name, Object meta, Object is, Object cache) {
        cache.putObject("not-s3", "ignored");
        s3Client.putObject("legacy-bkt", "items/" + name, is, meta);
    }
    public Object loadLegacy(String name) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(s3Client.getObject("legacy-bkt", "items/" + name));
        return ois.readObject();
    }
}
""",
    )
    _write(
        tmp_path,
        "js/s3Routes.ts",
        """import { S3Client, PutObjectCommand, GetObjectCommand } from "@aws-sdk/client-s3";
export async function uploadWidget(s3: S3Client, id: string, html: string) {
  await s3.send(new PutObjectCommand({
    Bucket: "ui-bkt",
    Key: `widgets/${id}.html`,
    Body: html,
  }));
}
export async function renderWidget(s3: S3Client, id: string) {
  const out = await s3.send(new GetObjectCommand({
    Bucket: "ui-bkt",
    Key: `widgets/${id}.html`,
  }));
  return { dangerouslySetInnerHTML: { __html: out.Body } };
}
export async function uploadWebhook(s3: any, id: string, url: string) {
  await s3.putObject({ Bucket: "node-hooks", Key: `urls/${id}`, Body: url });
}
export async function callWebhook(s3: any, id: string) {
  const out = await s3.getObject({ Bucket: "node-hooks", Key: `urls/${id}` });
  return fetch(out.Body);
}
""",
    )
    _write(
        tmp_path,
        "go/s3_store.go",
        """package store
import (
    "html/template"
    "net/http"
    "github.com/aws/aws-sdk-go-v2/aws"
    "github.com/aws/aws-sdk-go-v2/service/s3"
)
func PutPage(s3Client *s3.Client, id string, body string) {
    s3Client.PutObject(ctx, &s3.PutObjectInput{
        Bucket: aws.String("go-bkt"),
        Key:    aws.String("pages/" + id),
    })
}
func GetPage(s3Client *s3.Client, id string) template.HTML {
    out, _ := s3Client.GetObject(ctx, &s3.GetObjectInput{
        Bucket: aws.String("go-bkt"),
        Key:    aws.String("pages/" + id),
    })
    return template.HTML(out.Body)
}
func PutEndpoint(s3Client *s3.Client, id string, u string) {
    in := &s3.PutObjectInput{Bucket: aws.String("go-ssrf"), Key: aws.String("ep/" + id)}
    s3Client.PutObject(ctx, in)
}
func CallEndpoint(s3Client *s3.Client, id string) {
    out, _ := s3Client.GetObject(ctx, &s3.GetObjectInput{
        Bucket: aws.String("go-ssrf"),
        Key:    aws.String("ep/" + id),
    })
    http.Get(out.Body)
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/tpl",
                "file_path": "py/s3_views.py",
                "line": 7,
                "handler": "put_tpl",
            },
            {
                "method": "POST",
                "path": "/hook",
                "file_path": "py/s3_views.py",
                "line": 18,
                "handler": "put_hook",
            },
            {
                "method": "POST",
                "path": "/pub",
                "file_path": "py/s3_views.py",
                "line": 25,
                "handler": "put_public",
            },
            {
                "method": "POST",
                "path": "/blobs",
                "file_path": "java/S3Controller.java",
                "line": 7,
                "handler": "uploadBlob",
            },
            {
                "method": "POST",
                "path": "/legacy",
                "file_path": "java/S3Controller.java",
                "line": 25,
                "handler": "uploadLegacy",
            },
            {
                "method": "POST",
                "path": "/widgets",
                "file_path": "js/s3Routes.ts",
                "line": 2,
                "handler": "uploadWidget",
            },
            {
                "method": "POST",
                "path": "/wh",
                "file_path": "js/s3Routes.ts",
                "line": 16,
                "handler": "uploadWebhook",
            },
            {
                "method": "POST",
                "path": "/pages",
                "file_path": "go/s3_store.go",
                "line": 8,
                "handler": "PutPage",
            },
            {
                "method": "POST",
                "path": "/ep",
                "file_path": "go/s3_store.go",
                "line": 21,
                "handler": "PutEndpoint",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    chain_keys = {
        (c.storage_kind, c.target_name, c.read_sink.sink_kind, c.read_sink.cwe_id)
        for c in report.second_order_chains
    }
    assert ("s3", "app-uploads/templates", "stored_xss", "CWE-79") in chain_keys
    assert ("s3", "hooks-bkt/hooks", "ssrf", "CWE-918") in chain_keys
    assert ("s3", "java-bkt/blobs", "deserialization", "CWE-502") in chain_keys
    assert ("s3", "legacy-bkt/items", "deserialization", "CWE-502") in chain_keys
    assert ("s3", "ui-bkt/widgets", "stored_xss", "CWE-79") in chain_keys
    assert ("s3", "node-hooks/urls", "ssrf", "CWE-918") in chain_keys
    assert ("s3", "go-bkt/pages", "stored_xss", "CWE-79") in chain_keys
    assert ("s3", "go-ssrf/ep", "ssrf", "CWE-918") in chain_keys
    # Negative controls: mismatched bucket, mismatched key prefix, and non-S3 receiver.
    assert not any(c.target_name.startswith(("neg-a", "neg-b")) for c in report.second_order_chains)
    assert not any(w.target_name == "not-s3" for w in report.writes)


# ---------------------------------------------------------------------------
# Redis Hash / List expanded bridges & disjoint field/key negative controls
# ---------------------------------------------------------------------------


def test_redis_hash_and_list_expanded_and_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "py/redis_hash.py",
        """import redis
r = redis.Redis()

def save_rule(label, expr):
    r.hset("cfg:rules", mapping={"safe_label": label, "expr": expr})

def run_rule():
    expr = r.hget("cfg:rules", "expr")
    return eval(expr)

def save_meta(title):
    r.hset("cfg:meta", "title", title)

def run_meta_cmd():
    cmd = r.hget("cfg:meta", "cmd")
    return eval(cmd)
""",
    )
    _write(
        tmp_path,
        "js/redisHash.ts",
        """import { createClient } from "redis";
const client = createClient();
export async function saveSnippet(html: string) {
  await client.hSet("cfg:xss", { safe: "ok", body: html });
}
export async function readSnippet() {
  const html = await client.hGet("cfg:xss", "body");
  return { dangerouslySetInnerHTML: { __html: html } };
}
""",
    )
    _write(
        tmp_path,
        "java/RedisQueueController.java",
        """package app;
public class RedisQueueController {
    private StringRedisTemplate redisTemplate;
    private RestTemplate restTemplate;
    @PostMapping("/hooks")
    public void enqueueHook(String url) {
        redisTemplate.opsForList().leftPush("hook_q", url);
    }
    public String consumeHook() {
        String url = redisTemplate.opsForList().rightPop("hook_q");
        return restTemplate.getForObject(url, String.class);
    }
}
""",
    )
    _write(
        tmp_path,
        "go/redis_list.go",
        """package queue
import (
    "fmt"
    "github.com/redis/go-redis/v9"
)
func PushQuery(rdb *redis.Client, q string) {
    rdb.LPush(ctx, "sql_q", q)
}
func PopQuery(rdb *redis.Client, db *sql.DB) {
    q, _ := rdb.RPop(ctx, "sql_q").Result()
    db.Query(fmt.Sprintf("SELECT * FROM items WHERE %s", q))
}
func PushA(rdb *redis.Client, val string) {
    rdb.LPush(ctx, "queue_a", val)
}
func PopB(rdb *redis.Client, db *sql.DB) {
    q, _ := rdb.RPop(ctx, "queue_b").Result()
    db.Query(fmt.Sprintf("SELECT * FROM items WHERE %s", q))
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/rule",
                "file_path": "py/redis_hash.py",
                "line": 4,
                "handler": "save_rule",
            },
            {
                "method": "POST",
                "path": "/meta",
                "file_path": "py/redis_hash.py",
                "line": 11,
                "handler": "save_meta",
            },
            {
                "method": "POST",
                "path": "/snippet",
                "file_path": "js/redisHash.ts",
                "line": 3,
                "handler": "saveSnippet",
            },
            {
                "method": "POST",
                "path": "/hooks",
                "file_path": "java/RedisQueueController.java",
                "line": 6,
                "handler": "enqueueHook",
            },
            {
                "method": "POST",
                "path": "/sqlq",
                "file_path": "go/redis_list.go",
                "line": 6,
                "handler": "PushQuery",
            },
            {
                "method": "POST",
                "path": "/qa",
                "file_path": "go/redis_list.go",
                "line": 13,
                "handler": "PushA",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    chain_keys = {
        (c.storage_kind, c.target_name, c.read_sink.sink_kind, c.read_sink.cwe_id)
        for c in report.second_order_chains
    }
    assert ("redis", "cfg:rules", "code_eval", "CWE-94") in chain_keys
    assert ("redis", "cfg:xss", "stored_xss", "CWE-79") in chain_keys
    assert ("redis", "hook_q", "ssrf", "CWE-918") in chain_keys
    assert ("redis", "sql_q", "sql_injection", "CWE-89") in chain_keys
    # Negative controls: disjoint hash fields on same key and disjoint list keys.
    assert not any(c.target_name == "cfg:meta" for c in report.second_order_chains)
    assert not any(c.target_name in {"queue_a", "queue_b"} for c in report.second_order_chains)


# ---------------------------------------------------------------------------
# Linear-time regex safety & zero type-ignore gates
# ---------------------------------------------------------------------------


def test_regexes_linear_time_on_64kb_adversarial_inputs() -> None:
    from app.services.audit_engine.second_order import ast_detectors, models

    imported_ids = {
        id(val)
        for mod in (models, ast_detectors)
        for val in vars(mod).values()
        if isinstance(val, re.Pattern)
    }
    regex_objects: list[tuple[str, re.Pattern[str]]] = []
    for mod in (storage_and_mq, bridge_matcher):
        for name, val in vars(mod).items():
            if isinstance(val, re.Pattern) and id(val) not in imported_ids:
                regex_objects.append((f"{mod.__name__.rsplit('.', 1)[-1]}.{name}", val))
    for i, (_kind, _cwe, pat) in enumerate(storage_and_mq._EXTRA_DANGEROUS_SINKS):
        regex_objects.append((f"_EXTRA_DANGEROUS_SINKS[{i}]", pat))

    payloads = [
        "a" * 65536,
        " " * 65536,
        'FromSqlRaw("' + "a" * 65500,
        "public async Task " + "A," * 20000 + " foo(",
        "s3.put_object(" * 4500,
        'Bucket: aws.String("' + "x" * 65500,
        "Comment.where(" + '"' * 65000,
        "r.hset(" + "{a:1," * 10000,
        "var x = " + "a." * 32768 + "b;",
        "foo.bar_" * 8192,
        "a()." * 16000 + "b;",
        "A::" * 20000 + "B",
        "a.b." * 16000 + "Add(",
    ]
    for name, pat in regex_objects:
        for idx, data in enumerate(payloads):
            t0 = time.perf_counter()
            pat.search(data)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 50.0, f"{name} took {elapsed_ms:.1f}ms on payload[{idx}]"

    # End-to-end 64KB dotted-chain checks against real _extract_writes_and_reads.
    from app.services.audit_engine.second_order.models import _RepoModelIndex

    dotted_cs = "var x = " + "a." * 32768 + "b;\n"
    dotted_js_s3 = (
        'import { S3Client } from "@aws-sdk/client-s3";\nconst x = ' + "a." * 32768 + "b;\n"
    )
    dotted_js_redis = 'import { createClient } from "redis";\nconst x = ' + "a." * 32768 + "b;\n"
    dotted_rb = "x = " + "A::" * 20000 + "B\n"
    for rel, content in (
        ("Controllers/FooController.cs", dotted_cs),
        ("app.js", dotted_js_s3),
        ("cache.js", dotted_js_redis),
        ("app/controllers/foo_controller.rb", dotted_rb),
    ):
        t0 = time.perf_counter()
        storage_and_mq._extract_writes_and_reads([(rel, content)], _RepoModelIndex())
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"_extract_writes_and_reads({rel}) took {elapsed_ms:.1f}ms"


def test_zero_type_ignore_in_owned_modules() -> None:
    for mod in (storage_and_mq, bridge_matcher):
        src = Path(mod.__file__).read_text(encoding="utf-8")
        assert "type: ignore" not in src, f"Found forbidden type: ignore in {mod.__file__}"
