"""Tests for Rust performance bottleneck analyzer (v34 Wave 16)."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.performance_pkg.rust_analyzer import _analyze_rust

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


def _assert_findings_schema(findings: list[dict[str, Any]], expected_path: str) -> None:
    for finding in findings:
        assert _EXPECTED_KEYS.issubset(finding.keys())
        assert finding["issue_domain"] == "performance"
        assert finding["file_path"] == expected_path
        assert finding["category"] in _VALID_CATEGORIES
        assert finding["severity"] in _VALID_SEVERITIES
        assert isinstance(finding["line_start"], int) and finding["line_start"] >= 1
        assert isinstance(finding["line_end"], int) and finding["line_end"] >= finding["line_start"]
        dm = finding["domain_metrics"]
        for key in ("bottleneck_kind", "complexity_before", "complexity_after", "expected_gain"):
            assert isinstance(dm[key], str) and dm[key]


def test_blocking_calls_in_async_positive() -> None:
    code = """
use std::fs;
use std::net::UdpSocket;
use std::thread;
use reqwest::blocking::Client as BlockingClient;

pub async fn fetch_all(client: &BlockingClient) {
    let _ = std::fs::read_to_string("/etc/hosts");
    let _ = fs::File::open("/tmp/data.bin");
    thread::sleep(std::time::Duration::from_millis(50));
    let _ = reqwest::blocking::get("https://example.com");
    let _ = client.post("https://example.com/hook");
    let _ = std::net::TcpStream::connect("127.0.0.1:8080");
    let _ = UdpSocket::bind("127.0.0.1:0");
}

fn returns_future() -> impl std::future::Future<Output = ()> {
    async move {
        use std::thread::sleep;
        sleep(std::time::Duration::from_secs(1));
    }
}
"""
    findings = _analyze_rust("src/net.rs", code)
    _assert_findings_schema(findings, "src/net.rs")
    blocking = [f for f in findings if f["vulnerability_type"] == "blocking_in_async"]
    assert len(blocking) == 8
    assert all(f["rule_id"] == "perf-blocking-in-async" for f in blocking)
    assert all(f["severity"] == "high" for f in blocking)


def test_blocking_calls_negative_controls() -> None:
    code = """
use tokio::fs;
use tokio::net::TcpStream;
use tokio::time::sleep;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn sync_worker() {
    let _ = std::fs::read_to_string("/etc/hosts");
    std::thread::sleep(std::time::Duration::from_millis(10));
    let _ = reqwest::blocking::get("https://example.com");
    let _ = std::net::TcpStream::connect("127.0.0.1:80");
}

pub async fn async_clean() {
    let _ = fs::read_to_string("/tmp/ok").await;
    let _ = tokio::fs::read("/tmp/ok2").await;
    sleep(std::time::Duration::from_millis(5)).await;
    let _ = TcpStream::connect("127.0.0.1:80").await;
    let _ = reqwest::get("https://example.com").await;
    let _ = reqwest::Client::new().get("https://example.com").send().await;
    let _ = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
    let _ = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string("/etc/hosts")
    }).await;
    tokio::task::block_in_place(|| {
        std::thread::sleep(std::time::Duration::from_millis(1));
    });
    let _ = std::thread::spawn(|| {
        let _ = std::net::TcpListener::bind("127.0.0.1:0");
    });
}
"""
    findings = _analyze_rust("src/clean_async.rs", code)
    assert findings == [], f"Unexpected findings: {findings}"


def test_sync_lock_held_across_await_positive() -> None:
    code = """
use std::sync::{Mutex, RwLock};

pub async fn bad_mutex(mu: &Mutex<Vec<i32>>) {
    let mut guard = mu.lock().unwrap();
    guard.push(1);
    remote_notify().await;
}

pub async fn bad_rwlock_read_write(rw: &RwLock<String>) -> Result<(), ()> {
    let r = rw.read().expect("poisoned");
    fetch_url(&r).await;
    drop(r);
    let mut w = rw.write()?;
    w.push_str("ok");
    flush().await;
    Ok(())
}

pub async fn bad_if_let_and_match(mu: &Mutex<i32>) {
    if let Ok(mut g) = mu.lock() {
        *g += 1;
        notify().await;
    }
    match std::sync::Mutex::lock(mu) {
        Ok(guard) => {
            notify_val(*guard).await;
        }
        Err(_) => {}
    }
}

pub async fn bad_named_underscore_and_temp(mu: &Mutex<i32>) {
    let _guard = mu.lock().unwrap();
    step_one().await;
    drop(_guard);
    step_two(&*mu.lock().unwrap()).await;
}
"""
    findings = _analyze_rust("src/locks.rs", code)
    _assert_findings_schema(findings, "src/locks.rs")
    lock_findings = [f for f in findings if f["vulnerability_type"] == "lock_held_across_await"]
    assert len(lock_findings) == 7
    assert all(f["rule_id"] == "perf-rust-lock-across-await" for f in lock_findings)
    assert all(f["category"] == "concurrency" for f in lock_findings)
    assert all(f["severity"] == "high" for f in lock_findings)


def test_sync_lock_held_across_await_negative_controls() -> None:
    code = """
use std::io::{Read, Write};
use std::sync::{Mutex, RwLock};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::RwLock as AsyncRwLock;

pub async fn safe_drop_and_scope(
    mu: &Mutex<Vec<i32>>,
    rw: &RwLock<String>,
    amu: &AsyncMutex<i32>,
    arw: &AsyncRwLock<i32>,
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) {
    let mut guard = mu.lock().unwrap();
    guard.push(1);
    drop(guard);
    remote_notify().await;
    let snap = { let r = rw.read().unwrap(); r.clone() };
    send_snap(snap).await;
    let count = mu.lock().unwrap().len();
    send_count(count).await;
    let _ = mu.lock().unwrap();
    after_wildcard().await;
    let _g = get_mutex().await.lock().unwrap();
    drop(_g);
    let ag = amu.lock().await;
    remote_notify_val(*ag).await;
    if let Ok(tg) = amu.try_lock() { remote_notify_val(*tg).await; }
    let ar = arw.read().await;
    remote_notify_val(*ar).await;
    let mut buf = [0u8; 16];
    let _n = reader.read(&mut buf);
    let _w = writer.write(&buf);
    after_io().await;
}

fn sync_only(mu: &Mutex<i32>) { let _g = mu.lock().unwrap(); }
"""
    findings = _analyze_rust("src/safe_locks.rs", code)
    assert findings == [], f"Unexpected findings: {findings}"


def test_clone_in_loop_positive_and_negative_controls() -> None:
    code = """
use std::sync::{Arc, Rc};

pub fn hot_clones(items: &[String], cond: bool, shared: Arc<String>) -> Vec<String> {
    let outer_ok = items[0].clone();
    let mut out = vec![outer_ok];
    for item in items {
        out.push(item.clone());
    }
    while cond {
        let dup = out[0].clone();
        out.push(dup);
        break;
    }
    for x in items.clone() {
        let local_arc = Arc::new(x);
        let _ = Arc::clone(&shared);
        let _ = shared.clone();
        let _ = local_arc.clone();
        let _ = Rc::clone(&Rc::new(1));
    }
    'outer: loop {
        for _y in items {
            let nested_bad = out[0].clone();
            out.push(nested_bad);
        }
        break 'outer;
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_clone_ignored_in_cfg_test() {
        let v = vec![String::from("a")];
        for x in &v {
            let _ = x.clone();
        }
    }
}

#[tokio::test]
async fn test_attr_fn_ignored() {
    let v = vec![String::from("a")];
    for x in &v {
        let _ = x.clone();
        let _ = std::fs::read_to_string("/tmp/test");
    }
}
"""
    findings = _analyze_rust("src/clones.rs", code)
    _assert_findings_schema(findings, "src/clones.rs")
    clones = [f for f in findings if f["vulnerability_type"] == "clone_in_loop"]
    assert len(clones) == 3
    assert all(f["rule_id"] == "perf-rust-clone-in-loop" for f in clones)
    assert all(f["category"] == "memory" for f in clones)
    assert [
        f
        for f in findings
        if f["symbol_name"] in {"test_clone_ignored_in_cfg_test", "test_attr_fn_ignored"}
    ] == []


def test_n_plus_one_sqlx_and_diesel_positive_and_negative() -> None:
    code = """
use diesel::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

pub async fn bad_queries(ids: &[i64], pool: &sqlx::PgPool, conn: &mut PgConnection) {
    for id in ids {
        let _ = sqlx::query!("SELECT * FROM users WHERE id = $1", id)
            .fetch_one(pool)
            .await;
        let _ = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await;
        let _ = pool.fetch_all(raw_stmt).await;
        let _ = diesel::sql_query("SELECT * FROM orders WHERE uid = $1")
            .load::<Order>(conn);
        let _ = users::table.filter(users::id.eq(id)).first::<User>(conn);
        for sub in ids {
            let _ = diesel::insert_into(logs::table).values(sub).execute(conn);
        }
    }
}

pub async fn safe_batched_queries(
    ids: &[i64],
    pool: &sqlx::PgPool,
    conn: &mut PgConnection,
    counter: &AtomicUsize,
) {
    let _ = sqlx::query!("SELECT * FROM users WHERE id = ANY($1)", ids).fetch_all(pool).await;
    let _ = users::table.filter(users::id.eq_any(ids)).load::<User>(conn);
    let mut qb = sqlx::QueryBuilder::new("INSERT INTO items (id) ");
    for id in ids {
        qb.push_bind(id);
        let _ = ids.first();
        let _ = counter.load(Ordering::Relaxed);
    }
    let _ = qb.build().execute(pool).await;
}
"""
    findings = _analyze_rust("src/db.rs", code)
    _assert_findings_schema(findings, "src/db.rs")
    n1 = [f for f in findings if f["vulnerability_type"] == "n_plus_one_query"]
    assert len(n1) == 6
    assert all(f["symbol_name"] == "bad_queries" for f in n1)
    assert any(f["severity"] == "critical" and f["domain_metrics"]["loop_depth"] == 2 for f in n1)


def test_regex_new_in_loop_positive_and_negative_controls() -> None:
    code = """
use regex::{Regex, RegexBuilder, RegexSet};
use regex::Regex as Re;
use std::sync::{LazyLock, OnceLock};

static GLOBAL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\\d+$").unwrap());

pub fn bad_regex_loops(lines: &[&str]) -> usize {
    let mut hits = 0;
    for line in lines {
        let re = Regex::new(r"^[a-z]+$").unwrap();
        if re.is_match(line) {
            hits += 1;
        }
    }
    let mut idx = 0;
    while idx < lines.len() {
        let _ = RegexBuilder::new(r"foo").case_insensitive(true).build();
        let _ = RegexSet::new(["a", "b"]);
        let _ = Re::new(r"bar");
        idx += 1;
    }
    hits
}

pub fn good_regex_hoisted_and_oncelock(lines: &[&str]) -> usize {
    let precompiled = Regex::new(r"^[a-z]+$").unwrap();
    let mut hits = 0;
    for line in lines {
        static LOCAL_ONCE: OnceLock<Regex> = OnceLock::new();
        let re = LOCAL_ONCE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap());
        lazy_static! {
            static ref LAZY_RE: Regex = Regex::new(r"^ok$").unwrap();
        }
        if precompiled.is_match(line) || GLOBAL_RE.is_match(line) || re.is_match(line) || LAZY_RE.is_match(line) {
            hits += 1;
        }
    }
    hits
}
"""
    findings = _analyze_rust("src/regexes.rs", code)
    _assert_findings_schema(findings, "src/regexes.rs")
    rx = [f for f in findings if f["vulnerability_type"] == "regex_in_loop"]
    assert len(rx) == 4
    assert all(f["symbol_name"] == "bad_regex_loops" for f in rx)
    assert all("OnceLock" in f["remediation"] or "LazyLock" in f["remediation"] for f in rx)


def test_rust_comments_lifetimes_and_raw_strings_no_false_positives() -> None:
    code = r"""
// async fn fake() { std::fs::read_to_string("/etc/passwd"); }
/// Doc comment: `for x in v { x.clone(); Regex::new("a"); sqlx::query!("SELECT 1"); }`
/*
   Outer block comment
   /* nested block comment:
      async fn nested_fake(mu: &std::sync::Mutex<i32>) {
          let g = mu.lock().unwrap();
          work().await;
          std::thread::sleep(d);
      }
   */
   still inside outer comment: reqwest::blocking::get("https://example.com");
*/
pub struct Holder<'a, 'b: 'a> {
    pub raw_doc: &'a str,
    pub tag: &'b str,
}

impl<'a, 'b: 'a> Holder<'a, 'b> {
    pub async fn clean<'c>(&'a self, input: &'c str) -> &'a str {
        let _s1 = r#"async fn f() { std::fs::read("x"); for x in v { x.clone(); Regex::new("a"); } }"#;
        let _s2 = r##"sqlx::query!("SELECT 1"); mu.lock().unwrap(); foo().await;"##;
        let _s3 = br#"std::net::TcpStream::connect("127.0.0.1:80")"#;
        let _ch = 'a';
        let _ = input;
        self.raw_doc
    }
}
"""
    assert _analyze_rust("src/comments_raw.rs", code) == []
    assert _analyze_rust("src/empty.rs", "") == []


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("nested_braces", "fn f() " + "{ " * 16500 + "1;" + " }" * 16500),
        ("nested_parens", "fn f() { " + "(" * 33000 + "1" + ")" * 33000 + "; }"),
        (
            "nested_block_comments",
            "/* " * 11000 + 'std::fs::read("x")' + " */" * 11000 + "\nfn f() {}",
        ),
        ("raw_string_64k", 'fn f() { let s = r####"' + "std::fs::read(x); " * 3700 + '"####; }'),
        (
            "long_diesel_chain",
            "fn f(c: &mut C) { for _ in 0..1 { let _ = users::table"
            + ".filter(1)" * 6600
            + ".load(c); } }",
        ),
        ("chained_awaits", "async fn f(a: A) { let _ = a" + ".await" * 11000 + "; }"),
        ("many_lifetimes", "fn f<" + ", ".join(f"'a{i}" for i in range(10000)) + ">() {}"),
        ("unclosed_raw_64k", 'async fn f() { let s = r###"' + "a" * 65536),
        ("many_clones_64k", "fn f(v: Vec<String>) { for x in v { " + "x.clone(); " * 6000 + "} }"),
        (
            "guards_x_awaits_64k",
            "async fn f(m: &std::sync::Mutex<i32>) { "
            + "".join(f"let g{i} = m.lock().unwrap(); " for i in range(1100))
            + "a().await; " * 3000
            + "}",
        ),
        (
            "nested_call_closures_64k",
            "fn f() { " + "foo(|| " * 3000 + "1" + ")" * 3000 + "; }" + " " * 42000,
        ),
        ("nested_bare_closures_64k", "fn f() { " + "|| " * 6000 + "1; }" + " " * 48000),
        ("nested_fns_64k", "fn f() { " * 3000 + "1;" + " }" * 3000 + " " * 33000),
    ],
)
def test_adversarial_64kb_inputs_linear_time(label: str, payload: str) -> None:
    assert len(payload) >= 65_536
    # Warm parser cache once outside timed region, then verify strict < 50ms budget on >= 64KB.
    _analyze_rust("src/warmup.rs", "fn w() {}")
    t0 = time.perf_counter()
    res = _analyze_rust(f"src/{label}.rs", payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert isinstance(res, list)
    assert elapsed_ms < 50.0, f"{label} ({len(payload)} bytes) took {elapsed_ms:.2f}ms (>= 50ms)"
