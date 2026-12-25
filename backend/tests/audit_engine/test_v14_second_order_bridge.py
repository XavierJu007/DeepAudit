"""Tests for deterministic storage-mediated 2nd-order flow bridge analysis (Wave 14B)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from app.services.audit_engine import second_order_bridge as sob
from app.services.audit_engine.blackboard.models import AuditSlice
from app.services.audit_engine.second_order_bridge import (
    SecondOrderChain,
    SecondOrderReport,
    ServerOnlyStorageFact,
    StorageReadSink,
    StorageWriteSite,
    build_second_order_bridges,
)


@dataclass
class _FakeSymbol:
    file_path: str
    name: str
    qualified_name: str
    line_start: int
    line_end: int
    is_entrypoint: bool = False


@dataclass
class _FakeEdge:
    src_id: str
    dst_id: str


class _FakeSupergraph:
    def __init__(self) -> None:
        self.symbols: dict[str, _FakeSymbol] = {}
        self.by_file: dict[str, list[str]] = {}
        self.in_edges: dict[str, list[_FakeEdge]] = {}

    def add_symbol(self, sid: str, sym: _FakeSymbol) -> None:
        self.symbols[sid] = sym
        self.by_file.setdefault(sym.file_path, []).append(sid)
        self.in_edges.setdefault(sid, [])

    def add_edge(self, src_id: str, dst_id: str) -> None:
        self.in_edges.setdefault(dst_id, []).append(_FakeEdge(src_id=src_id, dst_id=dst_id))


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def test_public_exports_and_empty_repo(tmp_path: Path) -> None:
    expected = {
        "StorageWriteSite",
        "StorageReadSink",
        "SecondOrderChain",
        "ServerOnlyStorageFact",
        "SecondOrderReport",
        "build_second_order_bridges",
    }
    assert expected == set(sob.__all__)
    assert StorageWriteSite and StorageReadSink and SecondOrderChain
    assert ServerOnlyStorageFact and SecondOrderReport

    missing_report = build_second_order_bridges(tmp_path / "does_not_exist")
    assert missing_report.writes == []
    assert missing_report.read_sinks == []
    assert missing_report.second_order_chains == []
    assert missing_report.server_only_storage_facts == []
    assert missing_report.notes
    assert missing_report.to_slice_seeds() == []
    as_dict = missing_report.to_dict()
    assert as_dict["summary"]["second_order_chains"] == 0


def test_ruoyi_sys_user_online_server_only_fact_and_sys_job_chain(tmp_path: Path) -> None:
    # 1. Server-internal writer (AsyncFactory.java) -> sys_user_online.session_data
    _write(
        tmp_path,
        "src/main/resources/mapper/SysUserOnlineMapper.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.ruoyi.mapper.SysUserOnlineMapper">
  <insert id="saveOnline">
    INSERT INTO sys_user_online (session_id, login_name, session_data)
    VALUES (#{sessionId}, #{loginName}, #{sessionData})
  </insert>
  <select id="selectOnlineById">
    SELECT session_id, session_data FROM sys_user_online WHERE session_id = #{sessionId}
  </select>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/ruoyi/factory/AsyncFactory.java",
        """package com.ruoyi.factory;
public class AsyncFactory {
    private SysUserOnlineMapper onlineMapper;
    public void syncSessionToDb(OnlineSession session) {
        onlineMapper.saveOnline(session);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/ruoyi/shiro/OnlineSessionDAO.java",
        """package com.ruoyi.shiro;
import java.io.ObjectInputStream;
public class OnlineSessionDAO {
    private SysUserOnlineMapper onlineMapper;
    public Object doReadSession(String sessionId) throws Exception {
        SysUserOnline online = onlineMapper.selectOnlineById(sessionId);
        ObjectInputStream ois = new ObjectInputStream(online.getSessionData());
        return ois.readObject();
    }
}
""",
    )

    # 2. Externally writable writer -> sys_job.invoke_target -> reflection invoke (CWE-470)
    _write(
        tmp_path,
        "src/main/resources/mapper/SysJobMapper.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.ruoyi.mapper.SysJobMapper">
  <insert id="insertJob">
    INSERT INTO sys_job (job_id, invoke_target) VALUES (#{jobId}, #{invokeTarget})
  </insert>
  <select id="selectJobById">
    SELECT job_id, invoke_target FROM sys_job WHERE job_id = #{jobId}
  </select>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/ruoyi/controller/SysJobController.java",
        """package com.ruoyi.controller;
public class SysJobController {
    private SysJobMapper jobMapper;
    @PostMapping("/monitor/job/add")
    public int addSave(SysJob job) {
        return jobMapper.insertJob(job);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/ruoyi/util/JobInvokeUtil.java",
        """package com.ruoyi.util;
public class JobInvokeUtil {
    private SysJobMapper jobMapper;
    public void invokeMethod(Long jobId) throws Exception {
        SysJob job = jobMapper.selectJobById(jobId);
        Class<?> clazz = Class.forName(job.getInvokeTarget());
        clazz.getMethod("run").invoke(clazz.newInstance());
    }
}
""",
    )

    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/monitor/job/add",
                "file_path": "src/main/java/com/ruoyi/controller/SysJobController.java",
                "line": 5,
                "handler": "addSave",
            }
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)

    # sys_user_online must NOT form a 2nd-order chain, and MUST emit a ServerOnlyStorageFact
    assert not any(c.target_name == "sys_user_online" for c in report.second_order_chains)
    online_facts = [
        f
        for f in report.server_only_storage_facts
        if f.storage_kind == "sql" and f.target_name == "sys_user_online"
    ]
    assert len(online_facts) == 1
    assert "session_data" in online_facts[0].columns
    assert "src/main/java/com/ruoyi/factory/AsyncFactory.java" in online_facts[0].writer_files
    assert "server-internal" in online_facts[0].reason.lower()

    # sys_job MUST form a high-confidence 2nd-order chain
    job_chains = [c for c in report.second_order_chains if c.target_name == "sys_job"]
    assert len(job_chains) == 1
    assert job_chains[0].confidence == "high"
    assert job_chains[0].read_sink.cwe_id == "CWE-470"
    assert job_chains[0].write_site.external_writable is True
    assert job_chains[0].write_site.writer_routes == ["POST /monitor/job/add"]

    # to_slice_seeds() must be compatible with AuditSlice
    seeds = report.to_slice_seeds()
    assert len(seeds) == 1
    parsed = AuditSlice(**seeds[0])
    assert parsed.slice_type == "call_chain"
    assert parsed.priority == "P0"
    assert "POST /monitor/job/add" in parsed.entry_points


def test_server_only_fact_emitted_for_sensitive_column_without_read_sink(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/main/java/com/app/internal/AsyncFactory.java",
        """package com.app.internal;
public class AsyncFactory {
    public void recordSession(JdbcTemplate jdbcTemplate, byte[] data) {
        jdbcTemplate.update("INSERT INTO sys_user_online (session_id, session_data) VALUES (?, ?)", "s1", data);
    }
}
""",
    )
    report = build_second_order_bridges(tmp_path)
    assert report.second_order_chains == []
    facts = [f for f in report.server_only_storage_facts if f.target_name == "sys_user_online"]
    assert len(facts) == 1
    assert "session_data" in facts[0].columns
    assert facts[0].writer_files == ["src/main/java/com/app/internal/AsyncFactory.java"]


def test_java_jpa_jdbctemplate_and_mybatis_sqli(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/main/java/com/app/entity/CustomReport.java",
        """package com.app.entity;
@Entity
@Table(name = "custom_reports")
public class CustomReport {
    @Column(name = "cmd_payload")
    private String cmdPayload;
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/controller/ReportController.java",
        """package com.app.controller;
public class ReportController {
    private CustomReportRepository customReportRepo;
    @PostMapping("/reports")
    public void createReport(CustomReport r) {
        customReportRepo.save(r);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/service/ReportRunner.java",
        """package com.app.service;
public class ReportRunner {
    public void runReport(JdbcTemplate jdbcTemplate, long id) throws Exception {
        String cmd = jdbcTemplate.queryForObject("SELECT cmd_payload FROM custom_reports WHERE id = " + id, String.class);
        Runtime.getRuntime().exec(cmd);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/resources/mapper/AuditMapper.xml",
        """<mapper namespace="com.app.mapper.AuditMapper">
  <insert id="insertAudit">
    INSERT INTO audit_logs (order_col) VALUES (#{orderCol})
  </insert>
  <select id="listAudit">
    SELECT id FROM audit_logs ORDER BY ${orderCol}
  </select>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/controller/AuditController.java",
        """package com.app.controller;
public class AuditController {
    private AuditMapper auditMapper;
    @PostMapping("/audit")
    public void createAudit(String col) {
        auditMapper.insertAudit(col);
    }
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/reports",
                "file_path": "src/main/java/com/app/controller/ReportController.java",
                "line": 5,
                "handler": "createReport",
            },
            {
                "method": "POST",
                "path": "/audit",
                "file_path": "src/main/java/com/app/controller/AuditController.java",
                "line": 5,
                "handler": "createAudit",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    targets = {(c.target_name, c.read_sink.cwe_id) for c in report.second_order_chains}
    assert ("custom_reports", "CWE-78") in targets
    assert ("audit_logs", "CWE-89") in targets


def test_python_sqlalchemy_django_and_raw_sql(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/models.py",
        """
class SavedQuery(Base):
    __tablename__ = "saved_queries"
    query_sql = Column(String)

class EmailTemplate(models.Model):
    template_body = models.TextField()
    class Meta:
        db_table = "email_templates"
""",
    )
    _write(
        tmp_path,
        "app/views.py",
        """
import pickle

def create_saved_query(session, sql_text):
    session.add(SavedQuery(query_sql=sql_text))

def run_saved_query(session, cursor, qid):
    row = session.query(SavedQuery).filter_by(id=qid).first()
    cursor.execute(f"SELECT {row.query_sql}")

def create_template(body):
    EmailTemplate.objects.create(template_body=body)

def render_email(tid):
    tpl = EmailTemplate.objects.get(id=tid)
    return render_template_string(tpl.template_body)

def store_webhook(cursor, payload):
    cursor.execute("INSERT INTO webhooks (payload) VALUES (%s)", (payload,))

def replay_webhook(cursor, wid):
    cursor.execute("SELECT payload FROM webhooks WHERE id = %s", (wid,))
    row = cursor.fetchone()
    return pickle.loads(row[0])
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/queries",
                "file_path": "app/views.py",
                "line": 4,
                "handler": "create_saved_query",
            },
            {
                "method": "POST",
                "path": "/templates",
                "file_path": "app/views.py",
                "line": 11,
                "handler": "create_template",
            },
            {
                "method": "POST",
                "path": "/webhooks",
                "file_path": "app/views.py",
                "line": 18,
                "handler": "store_webhook",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    targets = {(c.target_name, c.read_sink.cwe_id) for c in report.second_order_chains}
    assert ("saved_queries", "CWE-89") in targets
    assert ("email_templates", "CWE-1336") in targets
    assert ("webhooks", "CWE-502") in targets


def test_go_gorm_and_database_sql(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "models/job.go",
        """package models
type CustomJob struct {
    ID  int
    Cmd string
}
func (CustomJob) TableName() string {
    return "custom_jobs"
}
""",
    )
    _write(
        tmp_path,
        "handlers/job_handler.go",
        """package handlers
import "os/exec"
func CreateJob(db *gorm.DB, cmd string) {
    job := CustomJob{Cmd: cmd}
    db.Create(&job)
}
func RunJob(db *gorm.DB, id int) {
    var job CustomJob
    db.First(&job, id)
    exec.Command("sh", "-c", job.Cmd).Run()
}
func SaveTemplate(db *sql.DB, body string) {
    db.Exec("INSERT INTO templates (body) VALUES (?)", body)
}
func RenderTemplate(db *sql.DB, id int) {
    row := db.Query("SELECT body FROM templates WHERE id = ?", id)
    _ = row
    // text/template usage
    t := text/template
    _ = t
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/jobs",
                "file_path": "handlers/job_handler.go",
                "line": 3,
                "handler": "CreateJob",
            },
            {
                "method": "POST",
                "path": "/templates",
                "file_path": "handlers/job_handler.go",
                "line": 12,
                "handler": "SaveTemplate",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    targets = {(c.target_name, c.read_sink.cwe_id) for c in report.second_order_chains}
    assert ("custom_jobs", "CWE-78") in targets
    assert ("templates", "CWE-1336") in targets


def test_node_ts_prisma_knex_typeorm_sequelize_and_map_negative_control(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "prisma/schema.prisma",
        """
model Report {
  id        Int    @id
  queryExpr String
  @@map("audit_reports")
}
""",
    )
    _write(
        tmp_path,
        "src/entities/Widget.ts",
        """
@Entity("widgets")
export class Widget {
  script: string;
}
""",
    )
    _write(
        tmp_path,
        "src/routes/api.ts",
        """
const Note = sequelize.define("notes", { html: DataTypes.TEXT });

export async function createReport(req, res) {
  await prisma.report.create({ data: { queryExpr: req.body.q } });
}
export async function runReport() {
  const rows = await prisma.report.findMany();
  return prisma.$queryRawUnsafe(rows[0].queryExpr);
}
export async function createJob(req, res) {
  await knex("jobs").insert({ cmd: req.body.cmd });
}
export async function runJob() {
  const rows = await knex("jobs").select("cmd");
  return child_process.exec(rows[0].cmd);
}
export async function createWidget(req, res) {
  const widgetRepo = dataSource.getRepository(Widget);
  await widgetRepo.save({ script: req.body.script });
}
export async function evalWidget() {
  const items = await widgetRepo.find();
  return eval(items[0].script);
}
export async function createNote(req, res) {
  const localMap = new Map();
  localMap.set("not_redis", "value");
  await Note.create({ html: req.body.html });
}
export async function renderNote() {
  const notes = await Note.findAll();
  return { dangerouslySetInnerHTML: { __html: notes[0].html } };
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/reports",
                "file_path": "src/routes/api.ts",
                "line": 4,
                "handler": "createReport",
            },
            {
                "method": "POST",
                "path": "/jobs",
                "file_path": "src/routes/api.ts",
                "line": 11,
                "handler": "createJob",
            },
            {
                "method": "POST",
                "path": "/widgets",
                "file_path": "src/routes/api.ts",
                "line": 18,
                "handler": "createWidget",
            },
            {
                "method": "POST",
                "path": "/notes",
                "file_path": "src/routes/api.ts",
                "line": 26,
                "handler": "createNote",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    targets = {(c.target_name, c.read_sink.cwe_id) for c in report.second_order_chains}
    assert ("audit_reports", "CWE-89") in targets
    assert ("jobs", "CWE-78") in targets
    assert ("widgets", "CWE-94") in targets
    assert ("notes", "CWE-79") in targets
    # Negative control: plain JS Map.set must not appear as a Redis write
    assert not any(w.storage_kind == "redis" for w in report.writes)


def test_redis_and_file_upload_bridges(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "py/redis_jobs.py",
        """
import pickle
import redis

r = redis.Redis()

def enqueue(job_id, blob):
    r.set("job:payload:" + job_id, blob)

def consume(job_id):
    raw = r.get("job:payload:" + job_id)
    return pickle.loads(raw)

def set_rule(expr):
    r.hset("cfg:rules", "expr", expr)

def run_rule():
    expr = r.hget("cfg:rules", "expr")
    return eval(expr)
""",
    )
    _write(
        tmp_path,
        "go/queue.go",
        """package queue
import (
    "os/exec"
    "github.com/redis/go-redis/v9"
)
func PushTask(rdb *redis.Client, payload string) {
    rdb.LPush(ctx, "task_queue", payload)
}
func PopTask(rdb *redis.Client) {
    cmd := rdb.LPop(ctx, "task_queue")
    exec.Command("sh", "-c", cmd).Run()
}
""",
    )
    _write(
        tmp_path,
        "java/UploadController.java",
        """package app;
import java.io.File;
import java.io.FileInputStream;
public class UploadController {
    private static final String UPLOAD_DIR = "/var/uploads";
    @PostMapping("/upload")
    public void upload(MultipartFile file, String name) throws Exception {
        file.transferTo(new File(UPLOAD_DIR, name));
    }
    public FileInputStream download(String name) throws Exception {
        return new FileInputStream(new File(UPLOAD_DIR, name));
    }
}
""",
    )
    _write(
        tmp_path,
        "py/file_cache.py",
        """
import pickle
def save_blob(name, data):
    with open(f"/data/blobs/{name}", "wb") as fh:
        fh.write(data)
def load_blob(name):
    with open(f"/data/blobs/{name}", "rb") as fh:
        return pickle.loads(fh.read())
""",
    )
    _write(
        tmp_path,
        "js/uploads.js",
        """
const UPLOAD_DIR = "/srv/avatars";
export function saveAvatar(name, buf) {
  fs.writeFileSync(path.join(UPLOAD_DIR, name), buf);
}
export function readAvatar(name) {
  return fs.readFileSync(path.join(UPLOAD_DIR, name));
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/enqueue",
                "file_path": "py/redis_jobs.py",
                "line": 7,
                "handler": "enqueue",
            },
            {
                "method": "POST",
                "path": "/rules",
                "file_path": "py/redis_jobs.py",
                "line": 14,
                "handler": "set_rule",
            },
            {
                "method": "POST",
                "path": "/tasks",
                "file_path": "go/queue.go",
                "line": 6,
                "handler": "PushTask",
            },
            {
                "method": "POST",
                "path": "/upload",
                "file_path": "java/UploadController.java",
                "line": 7,
                "handler": "upload",
            },
            {
                "method": "POST",
                "path": "/blobs",
                "file_path": "py/file_cache.py",
                "line": 3,
                "handler": "save_blob",
            },
            {
                "method": "POST",
                "path": "/avatars",
                "file_path": "js/uploads.js",
                "line": 3,
                "handler": "saveAvatar",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    chain_keys = {
        (c.storage_kind, c.target_name, c.read_sink.cwe_id) for c in report.second_order_chains
    }
    assert ("redis", "job:payload", "CWE-502") in chain_keys
    assert ("redis", "cfg:rules", "CWE-94") in chain_keys
    assert ("redis", "task_queue", "CWE-78") in chain_keys
    assert ("file", "var/uploads", "CWE-22") in chain_keys
    assert ("file", "data/blobs", "CWE-502") in chain_keys
    assert ("file", "srv/avatars", "CWE-22") in chain_keys


def test_call_supergraph_three_hop_vs_four_hop(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "svc/three_hop.py",
        """
def route_3(cursor, val):
    h1(cursor, val)
def h1(cursor, val):
    h2(cursor, val)
def h2(cursor, val):
    write_3(cursor, val)
def write_3(cursor, val):
    cursor.execute("INSERT INTO hops3 (cmd) VALUES (%s)", (val,))
def read_3(cursor):
    cursor.execute("SELECT cmd FROM hops3")
    exec(cursor.fetchone()[0])
""",
    )
    _write(
        tmp_path,
        "svc/four_hop.py",
        """
def route_4(cursor, val):
    g1(cursor, val)
def g1(cursor, val):
    g2(cursor, val)
def g2(cursor, val):
    g3(cursor, val)
def g3(cursor, val):
    write_4(cursor, val)
def write_4(cursor, val):
    cursor.execute("INSERT INTO hops4 (cmd) VALUES (%s)", (val,))
def read_4(cursor):
    cursor.execute("SELECT cmd FROM hops4")
    exec(cursor.fetchone()[0])
""",
    )
    sg = _FakeSupergraph()
    # 3 hops: route_3 -> h1 -> h2 -> write_3
    for sid, name, line in [
        ("r3", "route_3", 2),
        ("h1", "h1", 4),
        ("h2", "h2", 6),
        ("w3", "write_3", 8),
    ]:
        sg.add_symbol(
            sid,
            _FakeSymbol(
                "svc/three_hop.py", name, name, line, line + 1, is_entrypoint=(sid == "r3")
            ),
        )
    sg.add_edge("r3", "h1")
    sg.add_edge("h1", "h2")
    sg.add_edge("h2", "w3")

    # 4 hops: route_4 -> g1 -> g2 -> g3 -> write_4
    for sid, name, line in [
        ("r4", "route_4", 2),
        ("g1", "g1", 4),
        ("g2", "g2", 6),
        ("g3", "g3", 8),
        ("w4", "write_4", 10),
    ]:
        sg.add_symbol(
            sid,
            _FakeSymbol("svc/four_hop.py", name, name, line, line + 1, is_entrypoint=(sid == "r4")),
        )
    sg.add_edge("r4", "g1")
    sg.add_edge("g1", "g2")
    sg.add_edge("g2", "g3")
    sg.add_edge("g3", "w4")

    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/api/hops3",
                "file_path": "svc/three_hop.py",
                "line": 2,
                "handler": "route_3",
            },
            {
                "method": "POST",
                "path": "/api/hops4",
                "file_path": "svc/four_hop.py",
                "line": 2,
                "handler": "route_4",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix, call_supergraph=sg)

    w3 = next(w for w in report.writes if w.target_name == "hops3")
    w4 = next(w for w in report.writes if w.target_name == "hops4")
    assert w3.external_writable is True
    assert w3.writer_routes == ["POST /api/hops3"]
    assert w4.external_writable is False
    assert any(c.target_name == "hops3" for c in report.second_order_chains)
    assert not any(c.target_name == "hops4" for c in report.second_order_chains)
    assert any(f.target_name == "hops4" for f in report.server_only_storage_facts)


def test_symlink_containment_size_limit_and_determinism(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text(
        'def leak(c, v): c.execute("INSERT INTO escaped_secret (x) VALUES (%s)", (v,))\n',
        encoding="utf-8",
    )
    _write(
        repo,
        "app.py",
        'def save_item(c, v): c.execute("INSERT INTO items (payload) VALUES (%s)", (v,))\n',
    )
    (repo / "link.py").symlink_to(outside)
    (repo / "huge.py").write_bytes(b"#" * (512 * 1024 + 32))

    r1 = build_second_order_bridges(repo)
    r2 = build_second_order_bridges(repo)
    assert r1.to_dict() == r2.to_dict()
    assert not any(w.target_name == "escaped_secret" for w in r1.writes)
    joined_notes = " ".join(r1.notes).lower()
    assert "symlink" in joined_notes
    assert "exceeding" in joined_notes


def test_mybatis_include_and_constant_only_db_entity_save_emits_server_only_fact(
    tmp_path: Path,
) -> None:
    _write(
        tmp_path,
        "src/main/resources/mapper/SessionMapper.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.app.mapper.SessionMapper">
  <resultMap type="UserSession" id="UserSessionResult">
    <id property="sessionId" column="sessionId"/>
    <result property="sessionData" column="session_data"/>
  </resultMap>
  <sql id="selectSessionVo">
    select sessionId, login_name, status, session_data
    from app_user_session
  </sql>
  <sql id="cyclicFrag">
    <include refid="cyclicFrag"/>
  </sql>
  <select id="selectSessionById" resultMap="UserSessionResult">
    <include refid="selectSessionVo"/>
    where sessionId = #{sessionId}
  </select>
  <select id="selectCyclic" resultMap="UserSessionResult">
    <include refid="cyclicFrag"/>
  </select>
  <insert id="saveSession">
    replace into app_user_session(sessionId, login_name, status, session_data)
    values (#{sessionId}, #{loginName}, #{status}, #{sessionData,jdbcType=BLOB})
  </insert>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/resources/mapper/OtherMapper.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.app.mapper.OtherMapper">
  <select id="selectCrossRef">
    <include refid="com.app.mapper.SessionMapper.selectSessionVo"/>
    where status = #{status}
  </select>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/service/SessionServiceImpl.java",
        """package com.app.service;
public class SessionServiceImpl {
    private SessionMapper sessionDao;
    public UserSession selectSessionById(String sessionId) {
        return sessionDao.selectSessionById(sessionId);
    }
    public void saveSession(UserSession rec) {
        sessionDao.saveSession(rec);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/factory/AsyncFactory.java",
        """package com.app.factory;
public class AsyncFactory {
    public void syncSession(UserSession rec, byte[] raw) {
        rec.setSessionData(raw);
        SpringUtils.getBean(SessionServiceImpl.class).saveSession(rec);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/controller/SessionController.java",
        """package com.app.controller;
public class SessionController {
    private SessionServiceImpl sessionService;
    @PostMapping("/monitor/session/batchForceLogout")
    public void batchForceLogout(String ids) {
        for (String sessionId : Convert.toStrArray(ids)) {
            UserSession rec = sessionService.selectSessionById(sessionId);
            if (rec == null) {
                return;
            }
            rec.setStatus(OnlineStatus.off_line);
            rec.setSessionData(null);
            sessionService.saveSession(rec);
            sessionService.removeCache(rec.getLoginName(), sessionId);
        }
    }
}
""",
    )

    # 1. Verify MyBatis <sql>/<include> expansion (local, cross-mapper, cyclic-safe) & column normalization
    files, _ = sob._iter_safe_files(tmp_path)
    idx = sob._build_model_index(files)
    sel_stmt = idx.mybatis_stmts[("SessionMapper", "selectSessionById")]
    assert sel_stmt.table == "app_user_session"
    assert "session_id" in sel_stmt.columns
    assert "session_data" in sel_stmt.columns
    cross_stmt = idx.mybatis_stmts[("OtherMapper", "selectCrossRef")]
    assert cross_stmt.table == "app_user_session"
    cyclic_stmt = idx.mybatis_stmts[("SessionMapper", "selectCyclic")]
    assert cyclic_stmt.table == ""

    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/monitor/session/batchForceLogout",
                "file_path": "src/main/java/com/app/controller/SessionController.java",
                "line": 4,
                "handler": "batchForceLogout",
            }
        ]
    }
    sg = _FakeSupergraph()
    sg.add_symbol(
        "ctrl",
        _FakeSymbol(
            "src/main/java/com/app/controller/SessionController.java",
            "batchForceLogout",
            "SessionController.batchForceLogout",
            5,
            16,
            is_entrypoint=True,
        ),
    )
    sg.add_symbol(
        "svc",
        _FakeSymbol(
            "src/main/java/com/app/service/SessionServiceImpl.java",
            "saveSession",
            "SessionServiceImpl.saveSession",
            7,
            9,
        ),
    )
    sg.add_edge("ctrl", "svc")

    for graph in (None, sg):
        report = build_second_order_bridges(
            tmp_path, route_matrix=route_matrix, call_supergraph=graph
        )
        writes = [w for w in report.writes if w.target_name == "app_user_session"]
        assert writes and all(not w.external_writable for w in writes)
        assert all(w.writer_routes == [] for w in writes)
        assert not any(c.target_name == "app_user_session" for c in report.second_order_chains)
        facts = [
            f
            for f in report.server_only_storage_facts
            if f.storage_kind == "sql" and f.target_name == "app_user_session"
        ]
        assert len(facts) == 1
        assert "session_data" in facts[0].columns


def test_db_entity_save_negative_controls_stay_external_writable(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/main/resources/mapper/NegMapper.xml",
        """<mapper namespace="com.app.mapper.NegMapper">
  <insert id="saveBound">
    replace into bound_tbl(id, session_data) values (#{id}, #{sessionData})
  </insert>
  <insert id="saveMutated">
    replace into mutated_tbl(id, session_data) values (#{id}, #{sessionData})
  </insert>
  <insert id="saveAliased">
    replace into aliased_tbl(id, session_data) values (#{id}, #{sessionData})
  </insert>
</mapper>
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/service/NegService.java",
        """package com.app.service;
public class NegService {
    private NegMapper negMapper;
    public void saveBound(EntityA rec) { negMapper.saveBound(rec); }
    public void saveMutated(EntityB rec) { negMapper.saveMutated(rec); }
    public void saveAliased(EntityC rec) { negMapper.saveAliased(rec); }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/controller/NegController.java",
        """package com.app.controller;
public class NegController {
    private NegService negService;
    @PostMapping("/bound")
    public void bound(EntityA rec) {
        rec.setSessionData(null);
        negService.saveBound(rec);
    }
    @PostMapping("/mutated")
    public void mutated(String id, byte[] payload) {
        EntityB rec = negService.selectById(id);
        rec.setSessionData(payload);
        negService.saveMutated(rec);
    }
    @PostMapping("/aliased")
    public void aliased(String id, Object dto) {
        EntityC rec = negService.selectById(id);
        BeanUtils.copyProperties(dto, rec);
        rec.setSessionData(null);
        negService.saveAliased(rec);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/entity/UserToken.java",
        """package com.app.entity;
@Entity
@Table(name = "user_tokens")
public class UserToken {
    @Column(name = "status")
    private String status;
    @Column(name = "session_data")
    private String sessionData;
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/com/app/controller/TokenController.java",
        """package com.app.controller;
public class TokenController {
    private UserTokenRepository userTokenRepo;
    @PostMapping("/tokens/revoke")
    public void revokeToken(String tokenId) {
        UserToken rec = userTokenRepo.findById(tokenId);
        if (rec == null) {
            return;
        }
        rec.setStatus(TokenStatus.REVOKED);
        rec.setSessionData(null);
        userTokenRepo.save(rec);
    }
}
""",
    )
    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/bound",
                "file_path": "src/main/java/com/app/controller/NegController.java",
                "line": 4,
                "handler": "bound",
            },
            {
                "method": "POST",
                "path": "/mutated",
                "file_path": "src/main/java/com/app/controller/NegController.java",
                "line": 9,
                "handler": "mutated",
            },
            {
                "method": "POST",
                "path": "/aliased",
                "file_path": "src/main/java/com/app/controller/NegController.java",
                "line": 15,
                "handler": "aliased",
            },
            {
                "method": "POST",
                "path": "/tokens/revoke",
                "file_path": "src/main/java/com/app/controller/TokenController.java",
                "line": 4,
                "handler": "revokeToken",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix)
    for tbl in ("bound_tbl", "mutated_tbl", "aliased_tbl"):
        w = next(x for x in report.writes if x.target_name == tbl)
        assert w.external_writable is True, f"{tbl} should stay external_writable"
    tok_writes = [w for w in report.writes if w.target_name == "user_tokens"]
    assert tok_writes and all(not w.external_writable for w in tok_writes)
    assert any(f.target_name == "user_tokens" for f in report.server_only_storage_facts)
