"""Tests for multi-language static performance hotspot analyzer (v23)."""

from __future__ import annotations

from pathlib import Path

from app.services.audit_engine.performance_analyzer import analyze_performance_hotspots

_EXPECTED_FINDING_KEYS = {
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
_EXPECTED_METRIC_KEYS = {
    "files_scanned",
    "total_findings",
    "by_category",
    "by_severity",
    "n_plus_one_count",
    "blocking_async_count",
    "redos_count",
    "quadratic_count",
    "sql_orm_count",
}
_VALID_CATEGORIES = {"database", "io", "concurrency", "regex", "algorithmic", "memory"}
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _assert_schema(result: dict) -> None:
    assert set(result.keys()) == {"hotspots", "metrics_summary", "findings"}
    assert set(result["metrics_summary"].keys()) == _EXPECTED_METRIC_KEYS
    assert result["metrics_summary"]["total_findings"] == len(result["findings"])
    scores = list(result["hotspots"].values())
    assert scores == sorted(scores, reverse=True)
    for score in scores:
        assert 0.0 <= score <= 100.0
    for finding in result["findings"]:
        assert _EXPECTED_FINDING_KEYS.issubset(finding.keys())
        assert finding["issue_domain"] == "performance"
        assert finding["category"] in _VALID_CATEGORIES
        assert finding["severity"] in _VALID_SEVERITIES
        assert finding["line_start"] >= 1
        assert finding["line_end"] >= finding["line_start"]
        dm = finding["domain_metrics"]
        for key in ("bottleneck_kind", "complexity_before", "complexity_after", "expected_gain"):
            assert isinstance(dm[key], str) and dm[key]


def test_python_all_rules_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/service.py",
        """
import re
import time
import threading
import subprocess
import requests

CACHE = {}
ITEMS = []
lock = threading.Lock()

@app.get("/users")
async def get_users(user_ids, session, User, cursor, raw_list):
    for uid in user_ids:
        session.query(User).filter(User.id == uid).first()
        User.objects.get(id=uid)
        cursor.execute("SELECT * FROM orders WHERE user_id = %s", (uid,))
        requests.get(f"https://example.com/{uid}")
        subprocess.run(["ls", uid])
        open(f"/tmp/{uid}")
        re.compile(r"(a+)+")
        CACHE[uid] = uid
        ITEMS.append(uid)

    time.sleep(1)
    requests.get("https://example.com/slow")
    with lock:
        time.sleep(0.5)
        requests.post("https://example.com/hook")

    lock.acquire()
    open("/tmp/locked")
    lock.release()

    cursor.execute("SELECT id, name FROM audit_logs")
    rows = session.query(User).all()
    django_rows = User.objects.filter(active=True).all()

    out = ""
    for a in user_ids:
        out += a
        for b in raw_list:
            if a in raw_list:
                pass
    return rows, django_rows, out
""",
    )
    res = analyze_performance_hotspots(tmp_path)
    _assert_schema(res)
    types = {f["vulnerability_type"] for f in res["findings"]}
    assert "n_plus_one_query" in types
    assert "io_in_loop" in types
    assert "blocking_in_async" in types
    assert "regex_in_loop" in types
    assert "redos_pattern" in types
    assert "unbounded_query" in types
    assert "io_under_lock" in types
    assert "quadratic_lookup" in types
    assert "loop_string_concat" in types
    assert "unbounded_cache" in types
    assert res["metrics_summary"]["n_plus_one_count"] >= 3
    assert res["metrics_summary"]["blocking_async_count"] >= 2
    assert res["metrics_summary"]["redos_count"] >= 1
    assert res["metrics_summary"]["quadratic_count"] >= 2
    assert "app/service.py" in res["hotspots"]


def test_python_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/clean.py",
        """
import asyncio
import re
import aiofiles

SAFE_PATTERN = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$")
EVICTED_CACHE = {}

async def fetch_clean(ids, cursor, session, User, allowed_ids):
    allowed_set = set(allowed_ids)
    await asyncio.sleep(0.1)
    async with aiofiles.open("/tmp/x") as fh:
        data = await fh.read()
    cursor.execute("SELECT id, name FROM users LIMIT 50")
    cursor.execute("SELECT id, name FROM users WHERE id = %s", (1,))
    cursor.execute("SELECT COUNT(*) FROM users")
    limited = session.query(User).limit(50).all()
    sliced = User.objects.all()[:20]
    cursor.executemany("INSERT INTO logs(msg) VALUES (%s)", [(i,) for i in ids])

    total = 0
    for item in ids:
        total += 1
        if item in allowed_set:
            SAFE_PATTERN.match(item)
    return data, limited, sliced, total

@app.get("/cache")
def handle_cache(k, v):
    EVICTED_CACHE[k] = v
    if len(EVICTED_CACHE) > 100:
        EVICTED_CACHE.pop(k, None)
""",
    )
    res = analyze_performance_hotspots(tmp_path)
    _assert_schema(res)
    assert res["findings"] == [], f"Unexpected findings: {res['findings']}"
    assert res["metrics_summary"]["files_scanned"] == 1
    assert res["hotspots"] == {}


def test_js_ts_rules_and_negative_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/bad.ts",
        """
import fs from "fs";
import crypto from "crypto";

const responseCache = new Map<string, string>();
const reBad = /(.*)*([a-zA-Z]+)*/;

export async function handleUsers(req: any, res: any, ids: string[], others: string[]) {
  let out = "";
  fs.readFileSync("/tmp/cfg.json");
  crypto.pbkdf2Sync("pw", "salt", 1000, 32, "sha256");

  for (const id of ids) {
    out += id;
    await prisma.user.findUnique({ where: { id } });
    await fetch(`https://example.com/${id}`);
    new RegExp("(a+)+");
    responseCache.set(id, out);
    for (const other of others) {
      if (others.includes(id)) {
        break;
      }
    }
  }
  await prisma.user.findMany();
  await UserModel.find({});
  await db.query("SELECT * FROM events");
  window.addEventListener("resize", () => {});
  setInterval(() => {}, 1000);
  return { out, reBad };
}
""",
    )
    _write(
        tmp_path,
        "src/good.ts",
        """
const SAFE_RE = /^[a-z0-9-]+$/;

export async function goodHandler(ids: string[]) {
  const allowed = new Set(ids);
  const found = ids.find((x) => x === "a");
  const rows = await prisma.user.findMany({ take: 20 });
  const sqlRows = await db.query("SELECT id FROM users LIMIT 20");
  const fn = () => {};
  window.addEventListener("resize", fn);
  window.removeEventListener("resize", fn);
  const timer = setInterval(() => {}, 1000);
  clearInterval(timer);
  const match = SAFE_RE.exec("abc");
  return { allowed, found, rows, sqlRows, match };
}
""",
    )
    res = analyze_performance_hotspots(tmp_path)
    _assert_schema(res)
    bad_types = {f["vulnerability_type"] for f in res["findings"] if f["file_path"] == "src/bad.ts"}
    assert "n_plus_one_query" in bad_types
    assert "io_in_loop" in bad_types
    assert "blocking_in_async" in bad_types
    assert "regex_in_loop" in bad_types
    assert "redos_pattern" in bad_types
    assert "unbounded_query" in bad_types
    assert "quadratic_lookup" in bad_types
    assert "loop_string_concat" in bad_types
    assert "unbounded_cache" in bad_types
    assert "listener_leak" in bad_types
    assert [f for f in res["findings"] if f["file_path"] == "src/good.ts"] == []


def test_java_and_go_detection(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/UserService.java",
        """
class UserService {
    private static final Map<String, Object> CACHE = new HashMap<>();

    @GetMapping("/users")
    public String handleUsers(List<String> ids, List<String> otherList) {
        String out = "";
        synchronized (this) {
            Thread.sleep(100);
        }
        for (String id : ids) {
            out += id;
            Pattern.compile("(a+)+");
            userRepository.findById(id);
            for (String o : otherList) {
                if (otherList.contains(id)) {
                    break;
                }
            }
        }
        userRepository.findAll();
        CACHE.put("k", out);
        return out;
    }
}
""",
    )
    _write(
        tmp_path,
        "pkg/service.go",
        """
package svc

import (
    "net/http"
    "regexp"
    "time"
)

var globalCache = map[string]string{}

func UserHandler(w http.ResponseWriter, r *http.Request, ids []string) {
    s := ""
    mu.Lock()
    time.Sleep(time.Second)
    mu.Unlock()

    for _, id := range ids {
        s += id
        db.Where("id = ?", id).First(&user)
        http.Get("https://example.com/" + id)
        regexp.MustCompile("(a+)+")
        globalCache[id] = s
    }
    db.Find(&users)
    db.Query("SELECT id, email FROM users")
}
""",
    )
    res = analyze_performance_hotspots(tmp_path)
    _assert_schema(res)
    java_types = {f["vulnerability_type"] for f in res["findings"] if f["file_path"] == "src/UserService.java"}
    assert {
        "n_plus_one_query",
        "regex_in_loop",
        "redos_pattern",
        "unbounded_query",
        "io_under_lock",
        "quadratic_lookup",
        "loop_string_concat",
        "unbounded_cache",
    }.issubset(java_types)

    go_types = {f["vulnerability_type"] for f in res["findings"] if f["file_path"] == "pkg/service.go"}
    assert {
        "n_plus_one_query",
        "io_in_loop",
        "regex_in_loop",
        "redos_pattern",
        "unbounded_query",
        "io_under_lock",
        "loop_string_concat",
        "unbounded_cache",
    }.issubset(go_types)
    go_n1 = [f for f in res["findings"] if f["file_path"] == "pkg/service.go" and f["vulnerability_type"] == "n_plus_one_query"]
    assert len(go_n1) == 1


def test_skip_test_vendor_minified_symlink_and_max_files(tmp_path: Path) -> None:
    _write(tmp_path, "app/real.py", "import time\nasync def f():\n    time.sleep(1)\n")
    _write(tmp_path, "tests/test_skip.py", "import time\nasync def f():\n    time.sleep(1)\n")
    _write(tmp_path, "app/test_inline.py", "import time\nasync def f():\n    time.sleep(1)\n")
    _write(tmp_path, "app/skip_test.go", "package p\nfunc f(){ for { http.Get(\"x\") } }\n")
    _write(tmp_path, "vendor/dep.py", "import time\nasync def f():\n    time.sleep(1)\n")
    _write(tmp_path, "node_modules/pkg/index.js", "async function f(){ fs.readFileSync('a'); }\n")
    _write(tmp_path, "dist/app.min.js", "async function f(){fs.readFileSync('a');}")
    _write(tmp_path, "dist/bundle.js", "var a=1;" * 200)

    outside = tmp_path.parent / f"{tmp_path.name}_outside.py"
    outside.write_text("import time\nasync def f():\n    time.sleep(1)\n", encoding="utf-8")
    link_path = tmp_path / "app" / "linked.py"
    link_path.symlink_to(outside)
    try:
        res = analyze_performance_hotspots(tmp_path)
        _assert_schema(res)
        assert res["metrics_summary"]["files_scanned"] == 1
        assert list(res["hotspots"].keys()) == ["app/real.py"]

        res_zero = analyze_performance_hotspots(tmp_path, max_files=0)
        assert res_zero["metrics_summary"]["files_scanned"] == 0
        assert res_zero["findings"] == []
    finally:
        if outside.exists():
            outside.unlink()


def test_redos_detector_ignores_safe_patterns_and_catches_nested(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/regexes.py",
        """
import re
BAD_1 = re.compile(r"(a+)+")
BAD_2 = re.compile(r"(.*)*")
BAD_3 = re.compile(r"([a-zA-Z]+)*")
BAD_4 = re.compile(r"(?:\\w+){2,}")
GOOD_1 = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$")
GOOD_2 = re.compile(r"(?:https?://)?[\\w.-]+")
GOOD_3 = re.compile(r"(foo|bar)+")
""",
    )
    res = analyze_performance_hotspots(tmp_path)
    _assert_schema(res)
    redos_lines = [f["line_start"] for f in res["findings"] if f["vulnerability_type"] == "redos_pattern"]
    assert redos_lines == [3, 4, 5, 6]
