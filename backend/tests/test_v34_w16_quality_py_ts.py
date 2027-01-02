"""Targeted unit, regression, negative-control, and 64KB performance tests for quality_pkg."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from app.services.audit_engine.quality_analyzer import analyze_code_quality
from app.services.audit_engine.quality_pkg.models import _AnalysisState, _SourceFile
from app.services.audit_engine.quality_pkg.python_analyzer import _analyze_python_file
from app.services.audit_engine.quality_pkg.ts_lang_analyzer import _analyze_ts_file

_REQUIRED_KEYS = {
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
_VALID_CATEGORIES = {
    "complexity",
    "structure",
    "duplication",
    "error_handling",
    "resource_leak",
    "architecture",
    "dead_code",
}
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _scan(tmp_path: Path, rel_path: str, code: str) -> list[dict[str, Any]]:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")
    res = analyze_code_quality(tmp_path)
    findings: list[dict[str, Any]] = res["findings"]
    for f in findings:
        assert _REQUIRED_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "quality"
        assert f["category"] in _VALID_CATEGORIES
        assert f["severity"] in _VALID_SEVERITIES
        assert f["line_start"] >= 1
        assert f["line_end"] >= f["line_start"]
    return findings


def _by_vtype(findings: list[dict[str, Any]], vtype: str) -> list[dict[str, Any]]:
    return [f for f in findings if f["vulnerability_type"] == vtype]


def test_python_mutable_default_positive_and_negative(tmp_path: Path) -> None:
    bad = "\n".join(
        [
            "from collections import defaultdict as dd",
            "def f1(a=[], *, kw={}):",
            "    return len(a) + len(kw)",
            "def f2(s=set(), b=list(), c=dd(int)):",
            "    return len(s) + len(b) + len(c)",
            "fn = lambda items=[1, 2]: len(items)",
        ]
    )
    f_bad = _scan(tmp_path / "bad", "m.py", bad)
    mut = _by_vtype(f_bad, "mutable_default_arg")
    assert {f["domain_metrics"]["param_name"] for f in mut} == {"a", "kw", "s", "b", "c", "items"}

    clean = "\n".join(
        [
            "def ok(x=None, tup=(1, 2), fs=frozenset(), label='a'):",
            "    return x if x is not None else list(tup)",
            "def dep(db=Depends(get_db)):",
            "    return db",
        ]
    )
    f_ok = _scan(tmp_path / "clean", "m.py", clean)
    assert _by_vtype(f_ok, "mutable_default_arg") == []


def test_python_shadow_builtin_positive_and_dataclass_negative(tmp_path: Path) -> None:
    bad = "\n".join(
        [
            "id = 'global-shadow'",
            "def handle(list, dict=None):",
            "    str = 'local'",
            "    for input in [1]:",
            "        pass",
            "    with ctx() as type:",
            "        return [len(str), type, input, list, dict]",
            "def try_shadow():",
            "    try:",
            "        work()",
            "    except ValueError as id:",
            "        return str(id)",
        ]
    )
    f_bad = _scan(tmp_path / "bad", "sh.py", bad)
    sh = _by_vtype(f_bad, "shadowed_builtin")
    names = {f["domain_metrics"]["builtin_name"] for f in sh}
    assert {"id", "list", "dict", "str", "input", "type"}.issubset(names)

    clean = "\n".join(
        [
            "from dataclasses import dataclass",
            "@dataclass",
            "class UserModel:",
            "    id: int",
            "    type: str = 'member'",
            "    list: tuple[int, ...] = ()",
            "    def bind(self, uid: int) -> int:",
            "        self.id = uid",
            "        return self.id",
        ]
    )
    f_ok = _scan(tmp_path / "clean", "sh.py", clean)
    assert _by_vtype(f_ok, "shadowed_builtin") == []


def test_python_missing_timeout_and_swallowed_except(tmp_path: Path) -> None:
    bad = "\n".join(
        [
            "import requests",
            "import httpx as hx",
            "def call_net(url: str):",
            "    requests.get(url)",
            "    hx.post(url, timeout=None)",
            "    sess = requests.Session()",
            "    sess.delete(url)",
            "    with hx.Client() as cli:",
            "        cli.put(url)",
            "def inside_import(url: str):",
            "    import requests as rq",
            "    rq.head(url)",
            "class Runner:",
            "    try:",
            "        setup()",
            "    except Exception:",
            "        pass",
            "def swallow_cases():",
            "    try:",
            "        a()",
            "    except:",
            "        'ignored'",
        ]
    )
    f_bad = _scan(tmp_path / "bad", "net.py", bad)
    to = _by_vtype(f_bad, "missing_timeout")
    assert len(to) == 5
    sw = _by_vtype(f_bad, "swallowed_exception")
    assert len(sw) == 2
    assert {f["severity"] for f in sw} == {"high", "medium"}

    clean = "\n".join(
        [
            "import requests",
            "import httpx",
            "def safe_net(url: str, cfg: dict[str, str], **kw):",
            "    r1 = requests.get(url, timeout=5)",
            "    r2 = requests.post(url, **kw)",
            "    with httpx.Client(timeout=10.0) as cli:",
            "        r3 = cli.get(url)",
            "    val = cfg.get('timeout')",
            "    try:",
            "        return (r1, r2, r3, val)",
            "    except ValueError as exc:",
            "        raise RuntimeError('failed') from exc",
        ]
    )
    f_ok = _scan(tmp_path / "clean", "net.py", clean)
    assert _by_vtype(f_ok, "missing_timeout") == []
    assert _by_vtype(f_ok, "swallowed_exception") == []


def test_ts_missing_timeout_and_empty_catch(tmp_path: Path) -> None:
    bad = "\n".join(
        [
            "try { initBoot(); } catch (e) { /* top-level skip */ }",
            "async function runBad(p: Promise<void>) {",
            "  await fetch('/api/v1');",
            "  await fetch('/api/v2', { signal: null });",
            "  await axios.get('/u');",
            "  await axios.post('/u', { a: 1 }, { timeout: 0 });",
            "  await axios('/api/v1');",
            "  await axios({ url: '/api/v1' });",
            "  const cli = axios.create({ baseURL: '/b' });",
            "  await cli.get('/items');",
            "  try { work(); } catch (err) { /* empty comment */ }",
            "  try { work(); } catch { ; }",
            "  await p.catch(() => {});",
            "}",
        ]
    )
    f_bad = _scan(tmp_path / "bad", "net.ts", bad)
    to = _by_vtype(f_bad, "missing_timeout")
    assert len(to) == 7
    sw = _by_vtype(f_bad, "swallowed_exception")
    # 1 top-level catch + 1 in-fn comment catch + 1 semicolon catch + 1 .catch(() => {})
    assert len(sw) == 4

    clean = "\n".join(
        [
            "async function runOk(opts: RequestInit, signal: AbortSignal, p: Promise<number>) {",
            "  await fetch('/api/1', { signal: AbortSignal.timeout(3000) });",
            "  await fetch('/api/2', { signal });",
            "  await fetch('/api/3', { ...opts });",
            "  await axios.get('/u', { timeout: 5000 });",
            "  await axios('/api/v1', { timeout: 2000 });",
            "  await axios({ url: '/api/v1', timeout: 2000 });",
            "  const cli = axios.create({ timeout: 2500 });",
            "  await cli.get('/items');",
            "  try { work(); } catch (err) { console.error(err); }",
            "  const val = await p.catch(() => 0);",
            "  return val;",
            "}",
        ]
    )
    f_ok = _scan(tmp_path / "clean", "net.ts", clean)
    assert _by_vtype(f_ok, "missing_timeout") == []
    assert _by_vtype(f_ok, "swallowed_exception") == []


def test_ts_nested_promise_and_floating_promise(tmp_path: Path) -> None:
    bad = "\n".join(
        [
            "async function persistAudit(): Promise<void> { return; }",
            "const bgTask = async () => 1;",
            "class Worker {",
            "  async flush(): Promise<void> { return; }",
            "  run(p: Promise<number>): void {",
            "    fetch('/ping', { signal: AbortSignal.timeout(1000) });",
            "    new Promise(() => {});",
            "    Promise.all([p]);",
            "    persistAudit();",
            "    bgTask();",
            "    this.flush();",
            "    (async () => { await persistAudit(); })();",
            "    p.then((x) => x + 1);",
            "  }",
            "}",
            "function deepThen(a: Promise<number>): Promise<number> {",
            "  return a.then((x) => {",
            "    return a.then((y) => {",
            "      return a.then((z) => x + y + z);",
            "    });",
            "  });",
            "}",
        ]
    )
    f_bad = _scan(tmp_path / "bad", "prom.ts", bad)
    fp = _by_vtype(f_bad, "floating_promise")
    assert len(fp) == 8
    np = _by_vtype(f_bad, "nested_promise_chain")
    assert len(np) == 1
    assert np[0]["domain_metrics"]["promise_nesting_depth"] == 3
    assert np[0]["severity"] == "medium"

    clean = "\n".join(
        [
            "async function persistAudit(): Promise<void> { return; }",
            "async function runClean(p: Promise<number>): Promise<number> {",
            "  await fetch('/ok', { signal: AbortSignal.timeout(1000) });",
            "  void persistAudit();",
            "  const r = await p.then((x) => x + 1).then((y) => y * 2).then((z) => z + 3);",
            "  await p.then((x) => x, (e) => 0);",
            "  const shallow = await p.then((x) => p.then((y) => x + y));",
            "  return r + shallow;",
            "}",
        ]
    )
    f_ok = _scan(tmp_path / "clean", "prom.ts", clean)
    assert _by_vtype(f_ok, "floating_promise") == []
    assert _by_vtype(f_ok, "nested_promise_chain") == []


def test_64kb_adversarial_inputs_under_50ms() -> None:
    py_block = (
        "def f_{i}(x=[], id=1):\n    requests.get('https://x.invalid', timeout=2)\n    return x\n"
    )
    py_chunks: list[str] = ["import requests\n"]
    i = 0
    while sum(len(c) for c in py_chunks) < 66_000:
        py_chunks.append(py_block.format(i=i))
        i += 1
    py_text = "".join(py_chunks)
    assert len(py_text.encode("utf-8")) >= 65_536
    py_src = _SourceFile(
        rel_path="adv.py", language="python", text=py_text, lines=py_text.splitlines()
    )
    py_state = _AnalysisState()
    t0 = time.perf_counter()
    _analyze_python_file(py_src, py_state)
    py_elapsed = time.perf_counter() - t0
    assert py_elapsed < 0.05, f"Python 64KB took {py_elapsed * 1000:.1f}ms"
    assert len(_by_vtype(py_state.findings, "mutable_default_arg")) == i

    ts_unit = (
        "async function g_{i}(p: Promise<number>) {{\n"
        "  await fetch('/ok', {{ signal: AbortSignal.timeout(1000) }});\n"
        "  try {{ work(); }} catch (e) {{ console.error(e); }}\n"
        "  return p.then((a) => a + 1).then((b) => b + 2).then((c) => c + 3);\n"
        "}}\n"
    )
    ts_chunks: list[str] = []
    j = 0
    while sum(len(c) for c in ts_chunks) < 66_000:
        ts_chunks.append(ts_unit.format(i=j))
        j += 1
    ts_text = "".join(ts_chunks)
    assert len(ts_text.encode("utf-8")) >= 65_536
    ts_src = _SourceFile(
        rel_path="adv.ts", language="typescript", text=ts_text, lines=ts_text.splitlines()
    )
    ts_state = _AnalysisState()
    t1 = time.perf_counter()
    _analyze_ts_file(ts_src, ts_state)
    ts_elapsed = time.perf_counter() - t1
    assert ts_elapsed < 0.05, f"TS 64KB took {ts_elapsed * 1000:.1f}ms"
    assert _by_vtype(ts_state.findings, "nested_promise_chain") == []
    assert _by_vtype(ts_state.findings, "missing_timeout") == []

    chain_text = "const x = Promise.resolve(0)" + ".then((v) => v + 1)" * 3500 + ";\n"
    assert len(chain_text.encode("utf-8")) >= 65_536
    chain_src = _SourceFile(
        rel_path="chain.ts",
        language="typescript",
        text=chain_text,
        lines=chain_text.splitlines(),
    )
    chain_state = _AnalysisState()
    t2 = time.perf_counter()
    _analyze_ts_file(chain_src, chain_state)
    chain_elapsed = time.perf_counter() - t2
    assert chain_elapsed < 0.05, f"TS 64KB flat chain took {chain_elapsed * 1000:.1f}ms"
    assert _by_vtype(chain_state.findings, "nested_promise_chain") == []

    # Regression #1555: nested .then() O(D^2), assignment/object ntext O(N^2), Python RecursionError
    adversarial_ts = [
        ("ts_nested_then_62k", "p" + ".then(()=>p" * 5200 + ".then(()=>1)" + ")" * 5200 + ";\n"),
        ("ts_chain_assign_65k", "a = " * 16384 + "1;\n"),
        ("ts_nested_timeout_66k", "fetch(u,{timeout:" * 3500 + "1" + "})" * 3500 + ";\n"),
    ]
    for label, text in adversarial_ts:
        s_in = _SourceFile(
            rel_path=f"{label}.ts", language="typescript", text=text, lines=text.splitlines()
        )
        s_out = _AnalysisState()
        t_start = time.perf_counter()
        _analyze_ts_file(s_in, s_out)
        ms = (time.perf_counter() - t_start) * 1000.0
        assert ms < 50.0, f"{label} took {ms:.2f}ms"
        if label == "ts_nested_then_62k":
            np = _by_vtype(s_out.findings, "nested_promise_chain")
            assert len(np) == 1 and np[0]["domain_metrics"]["promise_nesting_depth"] == 5201

    for py_label, deep_py in [
        ("py_add_16k", "x = " + "1 + " * 16000 + "1\n"),
        ("py_attr_2k", "x" + ".a" * 2000 + "()\n"),
    ]:
        p_in = _SourceFile(
            rel_path=f"{py_label}.py", language="python", text=deep_py, lines=deep_py.splitlines()
        )
        p_out = _AnalysisState()
        t_p = time.perf_counter()
        _analyze_python_file(p_in, p_out)
        assert (time.perf_counter() - t_p) < 0.05
