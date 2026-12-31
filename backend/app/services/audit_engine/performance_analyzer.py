"""Deterministic multi-language static performance bottleneck analyzer.

Scans Python (stdlib ``ast``) and JavaScript/TypeScript, Java, Go (tree-sitter
via :mod:`app.services.audit_engine.ast_context`) for common latency, database,
concurrency, regex, algorithmic, and memory performance anti-patterns.
"""

from __future__ import annotations

import ast
import os
import re
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.audit_engine.ast_context import (
    _detect_language,
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _normalize_rel,
    _py_call_name,
    _py_dotted_name,
    _ts_args,
    _ts_call_callee,
    _walk_ts,
)
from app.services.audit_engine.scale_scheduler import prioritize_repo_files

_SOURCE_SUFFIXES = frozenset({".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java"})
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "vendor",
        "third_party",
        "coverage",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "fixtures",
        "migrations",
        ".next",
        ".nuxt",
        "out",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)
_SKIP_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.py$|_test\.go$|(?:\.|_)(?:test|spec)\.[cm]?[jt]sx?$"
    r"|Tests?\.java$|\.min\.(?:js|css)$|\.bundle\.js$|\.d\.ts$)",
    re.I,
)
_MAX_FILE_BYTES = 512 * 1024

_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 30.0,
    "high": 20.0,
    "medium": 10.0,
    "low": 5.0,
}

# ---------------------------------------------------------------------------
# Rule / pattern constants
# ---------------------------------------------------------------------------

_PY_HTTP_LIBS = frozenset({"requests", "httpx"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})
_PY_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_PY_FILE_PATH_METHODS = frozenset({"read_text", "read_bytes", "write_text", "write_bytes"})
_PY_DB_RECEIVER_RE = re.compile(
    r"(?:^|\.)(?:session|db_session|db|tx|conn|connection|cur|cursor|engine|pool|sql|dao|repo|repository|entity_manager)$",
    re.I,
)
_PY_BULK_METHODS = frozenset(
    {
        "executemany",
        "bulk_create",
        "bulk_update",
        "bulk_insert_mappings",
        "bulk_update_mappings",
        "bulk_save_objects",
        "insert_many",
        "update_many",
        "delete_many",
        "create_many",
        "in_bulk",
    }
)
_PY_DJANGO_QUERY_METHODS = frozenset(
    {"get", "filter", "exclude", "all", "count", "exists", "first", "last", "create", "update", "delete"}
)
_PY_ORM_TERMINAL_METHODS = frozenset({"all", "first", "one", "one_or_none", "scalar", "scalars", "get"})
_PY_SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.I)

_JS_DB_METHODS = frozenset(
    {
        "findUnique",
        "findUniqueOrThrow",
        "findFirst",
        "findFirstOrThrow",
        "findMany",
        "findOne",
        "findById",
        "findByPk",
        "findAll",
        "findOneAndUpdate",
    }
)
_JS_DB_RECEIVER_RE = re.compile(
    r"(?:^|\.)(?:db|pool|client|conn|connection|knex|sequelize|prisma|tx|repo|repository|entityManager|manager|mysql|pg|sqlite)$",
    re.I,
)
_JS_SYNC_FS_FUNCS = frozenset(
    {
        "readFileSync",
        "writeFileSync",
        "existsSync",
        "appendFileSync",
        "statSync",
        "readdirSync",
        "mkdirSync",
        "unlinkSync",
        "copyFileSync",
        "openSync",
    }
)
_JS_LOOP_FS_FUNCS = _JS_SYNC_FS_FUNCS | frozenset({"readFile", "writeFile", "appendFile"})
_JS_SYNC_PROC_FUNCS = frozenset({"execSync", "spawnSync", "execFileSync"})
_JS_PROC_FUNCS = _JS_SYNC_PROC_FUNCS | frozenset({"exec", "spawn", "execFile"})
_JS_SYNC_CRYPTO_FUNCS = frozenset({"pbkdf2Sync", "scryptSync", "generateKeyPairSync"})
_JS_ITER_METHODS = frozenset({"forEach", "map", "flatMap", "filter", "some", "every", "reduce"})

_JAVA_REPO_RE = re.compile(r"(?:repository|repo|dao)$", re.I)
_JAVA_MAPPER_RE = re.compile(r"mapper$", re.I)
_JAVA_EM_RE = re.compile(r"(?:entityManager|em)$", re.I)
_JAVA_JDBC_RE = re.compile(r"(?:jdbcTemplate|namedParameterJdbcTemplate|conn|connection|stmt|statement)$", re.I)

_GO_GORM_METHODS = frozenset({"First", "Last", "Take", "Find", "Where", "Raw"})
_GO_SQL_METHODS = frozenset(
    {"Query", "QueryRow", "QueryContext", "QueryRowContext", "Exec", "ExecContext"}
)
_GO_DB_RECEIVER_RE = re.compile(r"(?:^|\.)(?:db|tx|gorm|conn|sqlDB|store|repo)$", re.I)
_GO_HTTP_FUNCS = frozenset({"Get", "Post", "PostForm", "Head", "Do"})
_GO_OS_FILE_FUNCS = frozenset({"ReadFile", "WriteFile", "Open", "OpenFile", "Create"})

_LOCK_NAME_RE = re.compile(r"(?:lock|mutex|rlock|semaphore|rwlock|mu|mtx)", re.I)
_EVICTION_RE = re.compile(
    r"(?:lru_cache|ttlcache|lrucache|ordereddict|deque\([^)]*maxlen|removeeldestentry"
    r"|caffeine|cachebuilder|maxsize|max_size|evict|ttl|expire)",
    re.I,
)
_FAST_NAME_RE = re.compile(
    r"(?:(?:_set|_map|_dict|_cache|_lookup|_index)$|^(?:seen|visited|allowed|valid|known|keys|lookup|index)$)",
    re.I,
)
_STRING_NAME_RE = re.compile(
    r"(?:^(?:s|str|text|line|msg|message|path|url|uri|header|body|content|name|key|err|error|sql|query|html|xml|csv|buf|out|res|result|acc)$"
    r"|(?:_|\B)(?:str|text|line|msg|message|path|url|uri|header|body|content|name|key|err|error|sql|query|html|xml|csv))$",
    re.I,
)
_HANDLER_NAME_RE = re.compile(
    r"(?:handler|handle_|view|endpoint|controller|route|get_|post_|put_|patch_|delete_|fetch_|process_|serve)",
    re.I,
)

# Raw SQL unbounded SELECT matcher (excludes aggregates and bounded clauses).
_SQL_SELECT_FROM_RE = re.compile(r"(?is)\bSELECT\s+(.+?)\s+FROM\s+[`\"\[\]A-Za-z0-9_.]+")
_SQL_AGG_ONLY_RE = re.compile(
    r"(?is)^(?:\s*(?:COUNT|EXISTS|MAX|MIN|SUM|AVG)\s*\([^)]*\)|\s*1|\s*DISTINCT\s+COUNT\s*\([^)]*\))(?:\s+AS\s+\w+)?\s*$"
)
_SQL_BOUND_RE = re.compile(
    r"(?is)\b(?:LIMIT|TOP\s+\d+|FETCH\s+(?:FIRST|NEXT)|OFFSET|ROWNUM)\b"
)
_SQL_UNIQUE_WHERE_RE = re.compile(
    r"(?is)\bWHERE\b(?![^;]*\bOR\b)[^;]*\b(?:[a-z_]*id|uuid|slug|email|username|code|pk|key|token)\s*="
)

_PY_ROUTE_DECORATORS = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket"}
)
_JS_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "all", "use"})
_JAVA_ROUTE_ANNOTATIONS = frozenset(
    {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"}
)

_PY_MUTATION_METHODS = frozenset({"append", "extend", "add", "update", "setdefault"})
_JS_MUTATION_METHODS = frozenset({"push", "add", "set", "unshift"})
_JAVA_MUTATION_METHODS = frozenset({"put", "add", "putIfAbsent", "computeIfAbsent"})

_PY_CLEANUP_RE_FMT = r"(?:del\s+{n}\s*\[|{n}\.(?:pop|popitem|clear|remove)\s*\(|len\s*\(\s*{n}\s*\)\s*[<>]=?)"
_JS_CLEANUP_RE_FMT = r"(?:delete\s+{n}\s*\[|{n}\.(?:delete|clear|pop|shift|splice)\s*\(|{n}\.(?:size|length)\s*[<>]=?)"
_JAVA_CLEANUP_RE_FMT = r"(?:{n}\.(?:remove|clear|poll)\s*\(|{n}\.size\s*\(\s*\)\s*[<>]=?)"
_GO_CLEANUP_RE_FMT = r"(?:delete\s*\(\s*{n}\s*,|len\s*\(\s*{n}\s*\)\s*[<>]=?)"


# ---------------------------------------------------------------------------
# Finding constructor
# ---------------------------------------------------------------------------


def _make_finding(
    *,
    rule_id: str,
    vulnerability_type: str,
    category: str,
    severity: str,
    title: str,
    title_zh: str,
    file_path: str,
    line_start: int,
    line_end: int | None = None,
    symbol_name: str | None = None,
    summary: str,
    bottleneck_kind: str,
    complexity_before: str,
    complexity_after: str,
    expected_gain: str,
    remediation: str,
    extra_metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    domain_metrics: dict[str, Any] = {
        "bottleneck_kind": bottleneck_kind,
        "complexity_before": complexity_before,
        "complexity_after": complexity_after,
        "expected_gain": expected_gain,
    }
    if extra_metrics:
        domain_metrics.update(extra_metrics)
    return {
        "rule_id": rule_id,
        "issue_domain": "performance",
        "vulnerability_type": vulnerability_type,
        "category": category,
        "severity": severity,
        "title": title,
        "title_zh": title_zh,
        "file_path": file_path,
        "line_start": line_start,
        "line_end": max(line_start, line_end if line_end is not None else line_start),
        "symbol_name": symbol_name,
        "summary": summary,
        "domain_metrics": domain_metrics,
        "remediation": remediation,
    }


def _n_plus_one_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, call_desc: str, depth: int
) -> dict[str, Any]:
    sev = "critical" if depth >= 2 else "high"
    return _make_finding(
        rule_id="perf-n-plus-one",
        vulnerability_type="n_plus_one_query",
        category="database",
        severity=sev,
        title=f"N+1 database query inside loop ({call_desc})",
        title_zh=f"循环内存在 N+1 数据库查询（{call_desc}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Database query '{call_desc}' executes inside a loop (depth={depth}), causing per-item round-trips.",
        bottleneck_kind="n_plus_one_query",
        complexity_before=f"O(N^{depth}) DB round-trips" if depth >= 2 else "O(N) DB round-trips",
        complexity_after="O(1) batched query",
        expected_gain="Eliminates N-1 database round-trips; typically 5x-50x lower latency on collection sizes >= 20.",
        remediation="Batch lookups outside the loop using WHERE id IN (...), ORM eager loading (select_related/joinedload/include), or bulk queries.",
        extra_metrics={"loop_depth": depth},
    )


def _io_in_loop_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, call_desc: str, io_kind: str
) -> dict[str, Any]:
    sev = "high" if io_kind in {"network", "subprocess"} else "medium"
    return _make_finding(
        rule_id="perf-io-in-loop",
        vulnerability_type="io_in_loop",
        category="io",
        severity=sev,
        title=f"{io_kind.capitalize()} I/O inside loop ({call_desc})",
        title_zh=f"循环内执行阻塞式 {io_kind} I/O（{call_desc}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"{io_kind.capitalize()} call '{call_desc}' runs inside a loop, serializing latency across iterations.",
        bottleneck_kind=f"{io_kind}_in_loop",
        complexity_before=f"O(N) sequential {io_kind} calls",
        complexity_after=f"O(1) batched or bounded-concurrency {io_kind}",
        expected_gain="Reduces tail latency linearly with batching or bounded concurrency.",
        remediation="Batch requests/reads outside the loop or run independent I/O with bounded concurrency.",
        extra_metrics={"io_kind": io_kind},
    )


def _blocking_async_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, call_desc: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-blocking-in-async",
        vulnerability_type="blocking_in_async",
        category="concurrency",
        severity="high",
        title=f"Blocking synchronous call inside async function ({call_desc})",
        title_zh=f"异步函数内存在同步阻塞调用（{call_desc}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Synchronous call '{call_desc}' blocks the event loop thread inside async function '{symbol or '<anonymous>'}'.",
        bottleneck_kind="event_loop_blocking",
        complexity_before="Serializes entire event loop during call",
        complexity_after="Non-blocking async I/O or worker offload",
        expected_gain="Prevents event-loop stalls and p99 latency spikes under concurrent load.",
        remediation="Replace with async equivalents (e.g. asyncio.sleep, httpx.AsyncClient, aiofiles, fs.promises) or offload to a thread/worker pool.",
    )


def _regex_in_loop_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, call_desc: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-regex-in-loop",
        vulnerability_type="regex_in_loop",
        category="regex",
        severity="medium",
        title=f"Regex compiled inside loop ({call_desc})",
        title_zh=f"循环内重复编译正则表达式（{call_desc}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Regular expression compilation '{call_desc}' executes on every loop iteration.",
        bottleneck_kind="repeated_regex_compile",
        complexity_before="O(N) regex compilations",
        complexity_after="O(1) precompiled regex reuse",
        expected_gain="Avoids repeated pattern parsing and cache contention on hot loops.",
        remediation="Hoist regex compilation to module/class scope and reuse the compiled pattern inside the loop.",
    )


def _redos_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, source_api: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-redos-pattern",
        vulnerability_type="redos_pattern",
        category="regex",
        severity="high",
        title=f"Potential catastrophic backtracking (ReDoS) regex ({source_api})",
        title_zh=f"正则存在灾难性回溯风险（ReDoS，{source_api}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Regex pattern in '{source_api}' contains nested unbounded quantifiers that can trigger exponential backtracking.",
        bottleneck_kind="redos_backtracking",
        complexity_before="O(2^N) worst-case match time",
        complexity_after="O(N) linear-time pattern or RE2 engine",
        expected_gain="Prevents CPU exhaustion and DoS on crafted inputs.",
        remediation="Flatten nested quantifiers, use atomic groups/possessive quantifiers where supported, or switch to a linear-time engine (e.g. re2).",
    )


def _unbounded_query_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, query_kind: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-unbounded-query",
        vulnerability_type="unbounded_query",
        category="database",
        severity="medium",
        title=f"Unbounded query without LIMIT or pagination ({query_kind})",
        title_zh=f"缺少 LIMIT/分页的无界查询（{query_kind}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Query '{query_kind}' fetches rows without an explicit LIMIT/pagination bound or unique-key filter.",
        bottleneck_kind="unbounded_result_set",
        complexity_before="O(total_rows) memory & network transfer",
        complexity_after="O(page_size) bounded fetch",
        expected_gain="Caps memory usage and query transfer time as tables grow.",
        remediation="Add explicit LIMIT/OFFSET, keyset pagination, Pageable, or .limit()/.take() bounds.",
    )


def _io_under_lock_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, call_desc: str, lock_desc: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-io-under-lock",
        vulnerability_type="io_under_lock",
        category="concurrency",
        severity="high",
        title=f"Blocking I/O or sleep inside lock ({call_desc})",
        title_zh=f"持锁期间执行阻塞 I/O 或休眠（{call_desc}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Blocking call '{call_desc}' runs while holding lock '{lock_desc}', extending contention across threads/goroutines.",
        bottleneck_kind="lock_contention_io",
        complexity_before="Global lock held for full I/O latency",
        complexity_after="Critical section restricted to in-memory state",
        expected_gain="Removes lock convoy stalls and dramatically improves concurrent throughput.",
        remediation="Move sleep, network, database, and file I/O outside the lock critical section.",
    )


def _quadratic_lookup_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, detail: str, depth: int
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-quadratic-lookup",
        vulnerability_type="quadratic_lookup",
        category="algorithmic",
        severity="medium",
        title=f"Linear membership lookup inside loop ({detail})",
        title_zh=f"循环内线性查找导致 O(N^2) 开销（{detail}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Linear search '{detail}' inside a loop (depth={depth}) degrades to quadratic time on larger inputs.",
        bottleneck_kind="quadratic_membership",
        complexity_before="O(N^2)",
        complexity_after="O(N)",
        expected_gain="Turns quadratic scans into linear time using O(1) hash lookup.",
        remediation="Convert the target sequence to a Set/Map/dict once before the loop and perform hash lookups inside.",
        extra_metrics={"loop_depth": depth},
    )


def _loop_string_concat_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, target_name: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-loop-string-concat",
        vulnerability_type="loop_string_concat",
        category="algorithmic",
        severity="medium",
        title=f"String concatenation inside loop ({target_name} += ...)",
        title_zh=f"循环内字符串拼接（{target_name} += ...）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Repeated concatenation into immutable string '{target_name}' inside a loop causes quadratic copying.",
        bottleneck_kind="quadratic_string_concat",
        complexity_before="O(N^2)",
        complexity_after="O(N)",
        expected_gain="Avoids repeated allocations and copying on large iterations.",
        remediation="Accumulate fragments in a list/array and join once, or use StringBuilder / strings.Builder.",
    )


def _unbounded_cache_finding(
    rel_path: str, line: int, end_line: int, symbol: str | None, name: str
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-unbounded-cache",
        vulnerability_type="unbounded_cache",
        category="memory",
        severity="medium",
        title=f"Unbounded module-level collection mutated in handler ({name})",
        title_zh=f"处理函数中修改无界全局集合/缓存（{name}）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=symbol,
        summary=f"Module-level collection '{name}' grows inside '{symbol or 'handler'}' without visible eviction, max size, TTL, or LRU bound.",
        bottleneck_kind="unbounded_memory_growth",
        complexity_before="O(requests) unbounded memory growth",
        complexity_after="O(max_entries) bounded cache",
        expected_gain="Prevents monotonic RSS growth and eventual OOM kills.",
        remediation="Use a bounded LRU/TTL cache (e.g. functools.lru_cache, cachetools.TTLCache, Caffeine, or explicit max-size eviction).",
    )


def _listener_leak_finding(
    rel_path: str, line: int, end_line: int, api: str, cleanup_api: str, count: int
) -> dict[str, Any]:
    return _make_finding(
        rule_id="perf-listener-leak",
        vulnerability_type="listener_leak",
        category="memory",
        severity="medium",
        title=f"{api} without matching {cleanup_api} ({count} call(s))",
        title_zh=f"存在未清理的 {api}（缺少对应的 {cleanup_api}，共 {count} 处）",
        file_path=rel_path,
        line_start=line,
        line_end=end_line,
        symbol_name=None,
        summary=f"File calls {api} ({count} time(s)) without any matching {cleanup_api} cleanup in the same file.",
        bottleneck_kind="listener_or_timer_leak",
        complexity_before="Retained closures/timers accumulate across mounts",
        complexity_after="Deterministic cleanup on unmount/teardown",
        expected_gain="Prevents detached DOM trees, duplicate handlers, and leaked timers.",
        remediation=f"Pair {api} with {cleanup_api} in teardown/cleanup hooks (or pass AbortSignal / {{ once: true }} for listeners).",
        extra_metrics={"call_count": count},
    )


# ---------------------------------------------------------------------------
# Linear O(N) ReDoS nested-quantifier detector (no backtracking regex!)
# ---------------------------------------------------------------------------


def _read_quantifier(pattern: str, idx: int) -> tuple[bool, int]:
    """Return (is_unbounded_or_multi, next_idx) if pattern[idx] starts a quantifier."""
    n = len(pattern)
    if idx >= n:
        return False, idx
    ch = pattern[idx]
    if ch in {"+", "*"}:
        end = idx + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, end
    if ch == "{":
        j = idx + 1
        while j < n and pattern[j].isdigit():
            j += 1
        if j == idx + 1:
            return False, idx
        low = int(pattern[idx + 1 : j])
        if j < n and pattern[j] == "}":
            end = j + 1
            if end < n and pattern[end] in {"?", "+"}:
                end += 1
            return low >= 2, end
        if j < n and pattern[j] == ",":
            k = j + 1
            while k < n and pattern[k].isdigit():
                k += 1
            if k < n and pattern[k] == "}":
                high_str = pattern[j + 1 : k]
                end = k + 1
                if end < n and pattern[end] in {"?", "+"}:
                    end += 1
                if not high_str:
                    return True, end
                return int(high_str) >= 2, end
    return False, idx


def _has_redos_pattern(pattern: str) -> bool:
    """Detect nested unbounded/multi quantifiers in O(len(pattern)) time."""
    if not pattern or len(pattern) > 2048:
        return False
    # Stack entries: [has_inner_unbounded_quantifier]
    stack: list[bool] = [False]
    i = 0
    n = len(pattern)
    in_char_class = False

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            is_q, nxt = _read_quantifier(pattern, i)
            if is_q:
                stack[-1] = True
                i = nxt
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
                is_q, nxt = _read_quantifier(pattern, i + 1)
                if is_q:
                    stack[-1] = True
                    i = nxt
                    continue
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            continue
        if ch == "(":
            # Skip non-capturing / lookaround / flag group prefix so '?' isn't misread.
            i += 1
            if i < n and pattern[i] == "?":
                if i + 1 < n and pattern[i + 1] == ":":
                    i += 2
                elif i + 1 < n and pattern[i + 1] in {"=", "!"}:
                    i += 2
                elif i + 2 < n and pattern[i + 1] == "<" and pattern[i + 2] in {"=", "!"}:
                    i += 3
                elif i + 1 < n and pattern[i + 1] == "P" and i + 2 < n and pattern[i + 2] == "<":
                    end_gt = pattern.find(">", i + 3)
                    i = end_gt + 1 if end_gt != -1 else i + 3
                elif i + 1 < n and pattern[i + 1] == "<":
                    end_gt = pattern.find(">", i + 2)
                    i = end_gt + 1 if end_gt != -1 else i + 2
                else:
                    # Inline flags like (?i) or (?i:...)
                    end_colon = pattern.find(":", i + 1)
                    end_paren = pattern.find(")", i + 1)
                    if end_colon != -1 and (end_paren == -1 or end_colon < end_paren):
                        i = end_colon + 1
            stack.append(False)
            continue
        if ch == ")":
            inner_quant = stack.pop() if len(stack) > 1 else False
            is_q, nxt = _read_quantifier(pattern, i + 1)
            if inner_quant and is_q:
                return True
            if inner_quant or is_q:
                stack[-1] = True
            i = nxt if is_q else i + 1
            continue
        is_q, nxt = _read_quantifier(pattern, i + 1)
        if is_q:
            stack[-1] = True
            i = nxt
            continue
        i += 1
    return False


# ---------------------------------------------------------------------------
# Unbounded raw SQL helper
# ---------------------------------------------------------------------------


def _is_unbounded_sql_literal(sql: str) -> bool:
    if not sql or "SELECT" not in sql.upper() or "FROM" not in sql.upper():
        return False
    m = _SQL_SELECT_FROM_RE.search(sql)
    if not m:
        return False
    select_list = m.group(1).strip()
    if _SQL_AGG_ONLY_RE.match(select_list):
        return False
    if _SQL_BOUND_RE.search(sql):
        return False
    if _SQL_UNIQUE_WHERE_RE.search(sql):
        return False
    return True


def _strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
        return raw[1:-1]
    return raw


def _last_ident(dotted: str) -> str:
    return dotted.rsplit(".", 1)[-1] if "." in dotted else dotted


def _receiver_of(dotted: str) -> str:
    return dotted.rsplit(".", 1)[0] if "." in dotted else ""


# ---------------------------------------------------------------------------
# File discovery (skips test/vendor/minified/symlinks, enforces size cap)
# ---------------------------------------------------------------------------


def _is_minified(suffix: str, text: str) -> bool:
    if suffix not in {".js", ".mjs", ".cjs"}:
        return False
    if len(text) <= 1000:
        return False
    line_count = text.count("\n") + 1
    return line_count <= 5 and (len(text) / line_count) > 400


def _iter_source_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    if max_files <= 0 or not project_root.is_dir():
        return []
    root_resolved = project_root.resolve()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(project_root, topdown=True, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_DIRS]
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if _SKIP_FILE_RE.search(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in _SOURCE_SUFFIXES:
                continue
            fpath = cur / fname
            if fpath.is_symlink():
                continue
            resolved = fpath.resolve()
            if not resolved.is_relative_to(root_resolved):
                continue
            rel = _normalize_rel(resolved.relative_to(root_resolved).as_posix())
            if not rel:
                continue
            files.append((rel, resolved))
    return prioritize_repo_files(files, max_files=max_files)


def _read_source_file(path: Path) -> str | None:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _MAX_FILE_BYTES or b"\x00" in raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    if _is_minified(path.suffix.lower(), text):
        return None
    return text


# ---------------------------------------------------------------------------
# Python AST analyzer
# ---------------------------------------------------------------------------


def _py_is_string_expr(node: ast.expr | None, str_vars: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) == "str":
        return True
    if isinstance(node, ast.Name) and node.id in str_vars:
        return True
    return False


def _py_is_fast_collection_expr(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, (ast.Set, ast.Dict, ast.SetComp, ast.DictComp)):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) in {
        "set",
        "frozenset",
        "dict",
        "defaultdict",
        "Counter",
        "OrderedDict",
    }:
        return True
    return False


def _py_is_seq_expr(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, (ast.List, ast.Tuple, ast.ListComp)):
        return True
    if isinstance(node, ast.Call) and _py_call_name(node.func) in {"list", "tuple"}:
        return True
    return False


def _py_annotation_kind(ann: ast.expr | None) -> str | None:
    if ann is None:
        return None
    head = ann.value if isinstance(ann, ast.Subscript) else ann
    name = _tail_name(head)
    if name == "str":
        return "str"
    if name in {"set", "frozenset", "dict", "Set", "FrozenSet", "Dict", "Mapping", "MutableMapping"}:
        return "fast"
    if name in {"list", "tuple", "List", "Tuple", "Sequence", "MutableSequence"}:
        return "seq"
    return None


def _tail_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_is_lock_expr(node: ast.expr) -> bool:
    target = node.func if isinstance(node, ast.Call) else node
    dotted = _py_dotted_name(target)
    return bool(_LOCK_NAME_RE.search(dotted))


def _py_has_chain_call(node: ast.Call, method_names: frozenset[str]) -> bool:
    cur: ast.expr = node.func
    while isinstance(cur, ast.Attribute):
        inner = cur.value
        if isinstance(inner, ast.Call):
            if _py_call_name(inner.func) in method_names:
                return True
            cur = inner.func
        else:
            break
    return False


def _py_is_db_call(node: ast.Call, alias_map: dict[str, str]) -> bool:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    if name in _PY_BULK_METHODS:
        return False
    recv = _receiver_of(dotted)
    if name == "execute" and (
        _PY_DB_RECEIVER_RE.search(recv)
        or (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and _PY_SQL_KEYWORDS_RE.search(node.args[0].value)
        )
    ):
        return True
    if name == "query" and _PY_DB_RECEIVER_RE.search(recv):
        return True
    if name in {"scalars", "scalar", "raw"} and _PY_DB_RECEIVER_RE.search(recv):
        return True
    if name in _PY_DJANGO_QUERY_METHODS and (recv == "objects" or recv.endswith(".objects")):
        return True
    if name == "get" and _PY_DB_RECEIVER_RE.search(recv):
        return True
    return False


def _py_resolve_dotted(expr: ast.expr, alias_map: dict[str, str]) -> str:
    dotted = _py_dotted_name(expr)
    if not dotted:
        return ""
    head, *rest = dotted.split(".")
    resolved = alias_map.get(head, head)
    return ".".join([resolved, *rest]) if rest else resolved


def _py_classify_io_call(node: ast.Call, alias_map: dict[str, str]) -> tuple[str | None, str]:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    recv = _receiver_of(dotted)
    head = dotted.split(".", 1)[0]
    if head in _PY_HTTP_LIBS and name in _HTTP_METHODS:
        return "network", dotted
    if dotted.startswith("urllib.request.") and name in {"urlopen", "urlretrieve"}:
        return "network", dotted
    if head == "subprocess" and name in _PY_SUBPROCESS_FUNCS:
        return "subprocess", dotted
    if dotted in {"os.system", "os.popen"}:
        return "subprocess", dotted
    if dotted in {"open", "io.open", "builtins.open"}:
        return "file", dotted
    if name in _PY_FILE_PATH_METHODS and recv:
        return "file", dotted
    return None, dotted or name


def _py_is_blocking_in_async(node: ast.Call, alias_map: dict[str, str]) -> str | None:
    dotted = _py_resolve_dotted(node.func, alias_map)
    name = _py_call_name(node.func)
    head = dotted.split(".", 1)[0]
    if dotted == "time.sleep":
        return dotted
    if head in _PY_HTTP_LIBS and name in _HTTP_METHODS:
        return dotted
    if dotted.startswith("urllib.request.") and name in {"urlopen", "urlretrieve"}:
        return dotted
    if head == "subprocess" and name in _PY_SUBPROCESS_FUNCS:
        return dotted
    if dotted in {"open", "io.open", "builtins.open"}:
        return dotted
    return None


def _py_is_blocking_under_lock(node: ast.Call, alias_map: dict[str, str]) -> str | None:
    dotted = _py_resolve_dotted(node.func, alias_map)
    if dotted in {"time.sleep", "asyncio.sleep"}:
        return dotted
    io_kind, label = _py_classify_io_call(node, alias_map)
    if io_kind is not None:
        return label
    if _py_is_db_call(node, alias_map):
        return dotted or _py_call_name(node.func)
    return None


def _py_is_route_or_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _py_call_name(target) in _PY_ROUTE_DECORATORS:
            return True
    return bool(_HANDLER_NAME_RE.search(fn.name))


def _analyze_python(rel_path: str, source: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    alias_map: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".", 1)[0]
                alias_map[asname] = alias.name if alias.asname else asname
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                asname = alias.asname or alias.name
                alias_map[asname] = f"{node.module}.{alias.name}"

    # Track module-level mutable collections for unbounded_cache rule.
    module_collections: dict[str, int] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            val = stmt.value
            is_mutable = isinstance(val, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(val, ast.Call) and _py_call_name(val.func) in {"dict", "list", "set", "defaultdict"}
            )
            if is_mutable:
                module_collections[name] = stmt.lineno
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = stmt.value
            is_mutable = isinstance(val, (ast.Dict, ast.List, ast.Set)) or (
                isinstance(val, ast.Call) and _py_call_name(val.func) in {"dict", "list", "set", "defaultdict"}
            )
            if is_mutable:
                module_collections[stmt.target.id] = stmt.lineno

    has_global_eviction_by_var: dict[str, bool] = {}
    for var in module_collections:
        pat = re.compile(_PY_CLEANUP_RE_FMT.format(n=re.escape(var)))
        has_global_eviction_by_var[var] = bool(pat.search(source)) or bool(_EVICTION_RE.search(source))

    # Build parent map so we can suppress chained receiver calls and sliced queries.
    parent_map: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    reported_cache_vars: set[str] = set()

    def _is_db_chain_outer_call(call_node: ast.Call) -> bool:
        parent = parent_map.get(call_node)
        if isinstance(parent, ast.Attribute):
            grand = parent_map.get(parent)
            if isinstance(grand, ast.Call) and grand.func is parent and _py_is_db_call(grand, alias_map):
                return True
        return False

    def _walk(
        node: ast.AST,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
        fast_vars: set[str],
        seq_vars: set[str],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_str: set[str] = set()
            local_fast: set[str] = set()
            local_seq: set[str] = set()
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                kind = _py_annotation_kind(arg.annotation)
                if kind == "str":
                    local_str.add(arg.arg)
                elif kind == "fast":
                    local_fast.add(arg.arg)
                elif kind == "seq":
                    local_seq.add(arg.arg)
            fn_async = isinstance(node, ast.AsyncFunctionDef)
            fn_handler = _py_is_route_or_handler(node)
            active_lock: str | None = None
            for stmt in node.body:
                active_lock = _visit_stmt_with_acquire(
                    stmt,
                    active_lock,
                    fn_name=node.name,
                    is_async=fn_async,
                    is_handler=fn_handler,
                    loop_depth=0,
                    str_vars=local_str,
                    fast_vars=local_fast,
                    seq_vars=local_seq,
                )
            return

        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                _walk(
                    stmt,
                    fn_name=fn_name,
                    is_async=False,
                    is_handler=False,
                    loop_depth=0,
                    lock_name=None,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if _py_is_string_expr(node.value, str_vars):
                        str_vars.add(tgt.id)
                    if _py_is_fast_collection_expr(node.value):
                        fast_vars.add(tgt.id)
                        seq_vars.discard(tgt.id)
                    elif _py_is_seq_expr(node.value):
                        seq_vars.add(tgt.id)
                        fast_vars.discard(tgt.id)
                elif (
                    is_handler
                    and isinstance(tgt, ast.Subscript)
                    and isinstance(tgt.value, ast.Name)
                    and tgt.value.id in module_collections
                ):
                    cname = tgt.value.id
                    if cname not in reported_cache_vars and not has_global_eviction_by_var.get(cname):
                        reported_cache_vars.add(cname)
                        findings.append(
                            _unbounded_cache_finding(
                                rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, cname
                            )
                        )

        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            kind = _py_annotation_kind(node.annotation)
            if kind == "str" or _py_is_string_expr(node.value, str_vars):
                str_vars.add(node.target.id)
            if kind == "fast" or _py_is_fast_collection_expr(node.value):
                fast_vars.add(node.target.id)
            elif kind == "seq" or _py_is_seq_expr(node.value):
                seq_vars.add(node.target.id)

        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add) and loop_depth >= 1:
            if isinstance(node.target, ast.Name) and (
                node.target.id in str_vars or _py_is_string_expr(node.value, str_vars)
            ):
                if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float))):
                    findings.append(
                        _loop_string_concat_finding(
                            rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, node.target.id
                        )
                    )

        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            next_depth = loop_depth + 1
            for child in ast.iter_child_nodes(node):
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=next_depth if child is not getattr(node, "iter", None) else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            next_depth = loop_depth + 1
            for child in ast.iter_child_nodes(node):
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=next_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, (ast.With, ast.AsyncWith)):
            acquired_lock = lock_name
            for item in node.items:
                if _py_is_lock_expr(item.context_expr):
                    acquired_lock = _py_dotted_name(
                        item.context_expr.func if isinstance(item.context_expr, ast.Call) else item.context_expr
                    ) or "lock"
                _walk(
                    item.context_expr,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            active_lock = acquired_lock
            for stmt in node.body:
                active_lock = _visit_stmt_with_acquire(
                    stmt,
                    active_lock,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                    seq_vars=seq_vars,
                )
            return

        elif isinstance(node, ast.Compare) and loop_depth >= 1:
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
                rhs = node.comparators[0]
                is_quad = False
                detail = ""
                if isinstance(rhs, (ast.Set, ast.Dict)):
                    is_quad = False
                elif isinstance(rhs, (ast.List, ast.Tuple)) and len(rhs.elts) > 5:
                    is_quad = True
                    detail = "x in literal sequence"
                elif isinstance(rhs, ast.Name):
                    name = rhs.id
                    if name in fast_vars or _FAST_NAME_RE.search(name):
                        is_quad = False
                    elif name in seq_vars or (loop_depth >= 2 and not _STRING_NAME_RE.search(name)):
                        is_quad = True
                        detail = f"in {name}"
                elif isinstance(rhs, ast.Call) and _py_call_name(rhs.func) == "list":
                    is_quad = True
                    detail = "in list(...)"
                if is_quad:
                    findings.append(
                        _quadratic_lookup_finding(
                            rel_path, node.lineno, node.end_lineno or node.lineno, fn_name, detail, loop_depth
                        )
                    )

        elif isinstance(node, ast.Call):
            dotted = _py_resolve_dotted(node.func, alias_map)
            name = _py_call_name(node.func)
            line = node.lineno
            end_line = node.end_lineno or line

            # Unbounded cache mutation via method call (.append/.add/.update).
            if (
                is_handler
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in module_collections
                and name in _PY_MUTATION_METHODS
            ):
                cname = node.func.value.id
                if cname not in reported_cache_vars and not has_global_eviction_by_var.get(cname):
                    reported_cache_vars.add(cname)
                    findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, cname))

            # Regex compilation in loop & ReDoS pattern check.
            if dotted == "re.compile":
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
            if dotted in {
                "re.compile",
                "re.match",
                "re.search",
                "re.fullmatch",
                "re.sub",
                "re.subn",
                "re.findall",
                "re.finditer",
                "re.split",
            } and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if _has_redos_pattern(arg0.value):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # N+1 DB queries inside loops.
            is_db = _py_is_db_call(node, alias_map)
            if loop_depth >= 1 and is_db and not _is_db_chain_outer_call(node):
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted or name, loop_depth))

            # IO inside loops (when not already reported as DB).
            if loop_depth >= 1 and not is_db:
                io_kind, io_label = _py_classify_io_call(node, alias_map)
                if io_kind is not None:
                    findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            # Blocking sync calls inside async def.
            if is_async:
                blk = _py_is_blocking_in_async(node, alias_map)
                if blk is not None:
                    findings.append(_blocking_async_finding(rel_path, line, end_line, fn_name, blk))

            # Blocking IO / sleep under lock.
            if lock_name is not None:
                lk_call = _py_is_blocking_under_lock(node, alias_map)
                if lk_call is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, lk_call, lock_name))

            # Unbounded raw SQL or ORM .all().
            if name in {"execute", "raw"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Call) and _py_call_name(arg0.func) == "text" and arg0.args:
                    arg0 = arg0.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if _is_unbounded_sql_literal(arg0.value):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or name))
            elif name == "all" and isinstance(node.func, ast.Attribute):
                parent = parent_map.get(node)
                is_sliced = isinstance(parent, ast.Subscript)
                if not is_sliced:
                    recv = _py_resolve_dotted(node.func.value, alias_map)
                    has_bound = _py_has_chain_call(
                        node, frozenset({"limit", "slice", "offset", "fetch", "first", "one"})
                    )
                    if (recv == "objects" or recv.endswith(".objects")) and not has_bound:
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, f"{recv}.all()"))
                    elif (
                        _py_has_chain_call(node, frozenset({"query"}))
                        or re.search(r"\bobjects\.", ast.unparse(node.func.value))
                    ) and not has_bound:
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, "query().all()"))

        for child in ast.iter_child_nodes(node):
            _walk(
                child,
                fn_name=fn_name,
                is_async=is_async,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
                fast_vars=fast_vars,
                seq_vars=seq_vars,
            )

    def _visit_stmt_with_acquire(
        stmt: ast.stmt,
        active_lock: str | None,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        str_vars: set[str],
        fast_vars: set[str],
        seq_vars: set[str],
    ) -> str | None:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call_name = _py_call_name(stmt.value.func)
            dotted = _py_dotted_name(stmt.value.func)
            if call_name == "acquire" and _LOCK_NAME_RE.search(_receiver_of(dotted)):
                return _receiver_of(dotted) or "lock"
            if call_name == "release" and _LOCK_NAME_RE.search(_receiver_of(dotted)):
                return None
        _walk(
            stmt,
            fn_name=fn_name,
            is_async=is_async,
            is_handler=is_handler,
            loop_depth=loop_depth,
            lock_name=active_lock,
            str_vars=str_vars,
            fast_vars=fast_vars,
            seq_vars=seq_vars,
        )
        return active_lock

    module_str: set[str] = set()
    module_fast: set[str] = set()
    module_seq: set[str] = set()
    for stmt in tree.body:
        _walk(
            stmt,
            fn_name=None,
            is_async=False,
            is_handler=False,
            loop_depth=0,
            lock_name=None,
            str_vars=module_str,
            fast_vars=module_fast,
            seq_vars=module_seq,
        )
    return findings


# ---------------------------------------------------------------------------
# JS / TS analyzer (tree-sitter)
# ---------------------------------------------------------------------------


def _ts_is_async_fn(node: Any) -> bool:
    return any(c.type == "async" for c in node.children)


def _ts_fn_name(node: Any) -> str | None:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node).strip()
    parent = node.parent
    if parent is not None and parent.type == "variable_declarator":
        pname = parent.child_by_field_name("name")
        if pname is not None:
            return _node_text(pname).strip()
    return None


def _ts_is_req_res_handler(node: Any) -> bool:
    params = node.child_by_field_name("parameters")
    if params is None:
        return False
    ptxt = _node_text(params).lower()
    return ("req" in ptxt and "res" in ptxt) or "nextrequest" in ptxt


def _ts_is_route_callback(node: Any) -> bool:
    parent = node.parent
    if parent is None or parent.type != "arguments":
        return False
    call = parent.parent
    if call is None or call.type != "call_expression":
        return False
    _, method = _ts_call_callee(call)
    return method in _JS_ROUTE_METHODS


def _ts_has_chain_method(call_node: Any, names: frozenset[str]) -> bool:
    cur = call_node.parent
    while cur is not None:
        if cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            if prop is not None and _node_text(prop) in names:
                return True
            cur = cur.parent
        elif cur.type == "call_expression":
            cur = cur.parent
        elif cur.type == "await_expression":
            cur = cur.parent
        else:
            break
    return False


def _ts_is_db_call(dotted: str, method: str, args: list[Any]) -> bool:
    recv = _receiver_of(dotted)
    if method in {"bulkWrite", "createMany", "insertMany", "updateMany", "deleteMany"}:
        return False
    if method in _JS_DB_METHODS and (
        recv == "" or _JS_DB_RECEIVER_RE.search(recv) or "." in recv
    ):
        # Avoid matching Array.prototype.find / custom non-DB calls with callbacks.
        if method == "findAll" or method.startswith("find"):
            if args and args[0].type in {"arrow_function", "function_expression"}:
                return False
            return True
    if method in {"query", "execute"}:
        if _JS_DB_RECEIVER_RE.search(recv):
            return True
        if args and args[0].type in {"string", "template_string"}:
            if _PY_SQL_KEYWORDS_RE.search(_node_text(args[0])):
                return True
    return False


def _analyze_js_ts(rel_path: str, source: str, language: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser(language)
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    # Collect module-level mutable collections for unbounded_cache rule.
    module_collections: dict[str, int] = {}
    for stmt in root.named_children:
        if stmt.type == "export_statement":
            stmt = stmt.child_by_field_name("declaration") or stmt
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            for decl in stmt.named_children:
                if decl.type != "variable_declarator":
                    continue
                name_n = decl.child_by_field_name("name")
                val_n = decl.child_by_field_name("value")
                if name_n is None or val_n is None:
                    continue
                name = _node_text(name_n).strip()
                if val_n.type in {"object", "array"}:
                    module_collections[name] = _node_line(decl)
                elif val_n.type == "new_expression":
                    ctor = val_n.child_by_field_name("constructor")
                    if ctor is not None and _node_text(ctor).strip() in {"Map", "Set"}:
                        module_collections[name] = _node_line(decl)

    has_eviction_by_var = {
        var: bool(re.search(_JS_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in module_collections
    }
    reported_cache_vars: set[str] = set()

    # Listener / timer leak tracking per file.
    add_listeners: list[int] = []
    has_remove_listener = False
    set_intervals: list[int] = []
    has_clear_interval = False

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        str_vars: set[str],
        fast_vars: set[str],
    ) -> None:
        nonlocal has_remove_listener, has_clear_interval

        ntype = node.type

        if ntype in {"function_declaration", "method_definition", "arrow_function", "function_expression"}:
            local_name = _ts_fn_name(node) or fn_name
            fn_async = _ts_is_async_fn(node)
            fn_handler = (
                _ts_is_route_callback(node)
                or _ts_is_req_res_handler(node)
                or bool(local_name and _HANDLER_NAME_RE.search(local_name))
            )
            local_str: set[str] = set()
            local_fast: set[str] = set()
            # Check TS parameter type annotations for string/Set/Map.
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pname = p.child_by_field_name("pattern") or p.child_by_field_name("name")
                    ptype = p.child_by_field_name("type")
                    if pname is not None and ptype is not None:
                        pt = _node_text(ptype).lstrip(":").strip()
                        if pt == "string":
                            local_str.add(_node_text(pname).strip())
                        elif re.match(r"^(?:Set|Map)\b", pt):
                            local_fast.add(_node_text(pname).strip())
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=local_name,
                    is_async=fn_async,
                    is_handler=fn_handler,
                    loop_depth=loop_depth if _is_iter_callback(node) else 0,
                    str_vars=local_str,
                    fast_vars=local_fast,
                )
            return

        if ntype == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n is not None and val_n is not None:
                vname = _node_text(name_n).strip()
                if val_n.type in {"string", "template_string"}:
                    str_vars.add(vname)
                elif val_n.type == "new_expression":
                    ctor = val_n.child_by_field_name("constructor")
                    if ctor is not None and _node_text(ctor).strip() in {"Set", "Map"}:
                        fast_vars.add(vname)
                elif val_n.type == "object":
                    fast_vars.add(vname)

        elif ntype == "regex":
            pat_node = node.child_by_field_name("pattern")
            if pat_node is not None and _has_redos_pattern(_node_text(pat_node)):
                findings.append(
                    _redos_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, "regex literal")
                )

        elif ntype == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is not None and _node_text(ctor).strip() == "RegExp":
                if loop_depth >= 1:
                    findings.append(
                        _regex_in_loop_finding(
                            rel_path, _node_line(node), _node_end_line(node), fn_name, "new RegExp"
                        )
                    )
                args_n = node.child_by_field_name("arguments")
                if args_n is not None and args_n.named_children:
                    first = args_n.named_children[0]
                    if first.type == "string":
                        if _has_redos_pattern(_strip_quotes(_node_text(first))):
                            findings.append(
                                _redos_finding(
                                    rel_path, _node_line(node), _node_end_line(node), fn_name, "new RegExp"
                                )
                            )

        elif ntype == "augmented_assignment_expression" and loop_depth >= 1:
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and _node_text(op) == "+=" and left is not None and right is not None:
                lname = _node_text(left).strip()
                if lname in str_vars or right.type in {"string", "template_string"}:
                    if right.type != "number":
                        findings.append(
                            _loop_string_concat_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                            )
                        )

        elif ntype == "assignment_expression" and is_handler:
            left = node.child_by_field_name("left")
            if left is not None and left.type == "subscript_expression":
                obj = left.child_by_field_name("object")
                if obj is not None:
                    cname = _node_text(obj).strip()
                    if (
                        cname in module_collections
                        and cname not in reported_cache_vars
                        and not has_eviction_by_var.get(cname)
                    ):
                        reported_cache_vars.add(cname)
                        findings.append(
                            _unbounded_cache_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, cname
                            )
                        )

        elif ntype in {"for_statement", "for_in_statement", "while_statement", "do_statement"}:
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype == "call_expression":
            dotted, method = _ts_call_callee(node)
            args = _ts_args(node)
            line = _node_line(node)
            end_line = _node_end_line(node)
            recv = _receiver_of(dotted)

            # Listener/timer tracking.
            if method == "addEventListener":
                has_once_or_signal = False
                if len(args) >= 3:
                    opt_txt = _node_text(args[2])
                    if re.search(r"\b(?:once\s*:\s*true|signal\b)", opt_txt):
                        has_once_or_signal = True
                if not has_once_or_signal:
                    add_listeners.append(line)
            elif method == "removeEventListener":
                has_remove_listener = True
            elif dotted in {"setInterval", "window.setInterval", "globalThis.setInterval"}:
                set_intervals.append(line)
            elif dotted in {"clearInterval", "window.clearInterval", "globalThis.clearInterval"}:
                has_clear_interval = True

            # Unbounded cache mutation.
            if (
                is_handler
                and recv in module_collections
                and method in _JS_MUTATION_METHODS
                and recv not in reported_cache_vars
                and not has_eviction_by_var.get(recv)
            ):
                reported_cache_vars.add(recv)
                findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, recv))

            # Array iteration methods (.forEach/.map/.filter/...) increment loop depth for callback body.
            if method in _JS_ITER_METHODS and args:
                for idx, arg in enumerate(args):
                    if idx == 0 and arg.type in {"arrow_function", "function_expression"}:
                        _walk(
                            arg,
                            fn_name=fn_name,
                            is_async=is_async,
                            is_handler=is_handler,
                            loop_depth=loop_depth + 1,
                            str_vars=str_vars,
                            fast_vars=fast_vars,
                        )
                    else:
                        _walk(
                            arg,
                            fn_name=fn_name,
                            is_async=is_async,
                            is_handler=is_handler,
                            loop_depth=loop_depth,
                            str_vars=str_vars,
                            fast_vars=fast_vars,
                        )
                return

            # N+1 DB queries inside loops.
            is_db = _ts_is_db_call(dotted, method, args)
            if loop_depth >= 1 and is_db:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted or method, loop_depth))

            # IO inside loops.
            if loop_depth >= 1 and not is_db:
                io_kind: str | None = None
                if method == "fetch" and (recv == "" or recv in {"window", "globalThis"}):
                    io_kind = "network"
                elif recv == "axios" or dotted == "axios":
                    io_kind = "network"
                elif method in _JS_LOOP_FS_FUNCS and (recv in {"", "fs", "fsPromises", "fsp"} or recv.endswith(".promises")):
                    io_kind = "file"
                elif method in _JS_PROC_FUNCS and recv in {"", "child_process", "cp"}:
                    io_kind = "subprocess"
                if io_kind is not None:
                    findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, dotted or method, io_kind))

            # Blocking sync calls inside async function.
            if is_async:
                is_blocking = (
                    (method in _JS_SYNC_FS_FUNCS and recv in {"", "fs"})
                    or (method in _JS_SYNC_PROC_FUNCS and recv in {"", "child_process", "cp"})
                    or (method in _JS_SYNC_CRYPTO_FUNCS and recv in {"", "crypto"})
                )
                if is_blocking:
                    findings.append(_blocking_async_finding(rel_path, line, end_line, fn_name, dotted or method))

            # Quadratic linear membership lookup inside nested loop.
            if loop_depth >= 2 and method in {"includes", "indexOf"} and recv:
                recv_tail = _last_ident(recv)
                if (
                    recv_tail not in fast_vars
                    and recv_tail not in str_vars
                    and not _FAST_NAME_RE.search(recv_tail)
                    and not _STRING_NAME_RE.search(recv_tail)
                ):
                    findings.append(
                        _quadratic_lookup_finding(rel_path, line, end_line, fn_name, f"{recv}.{method}()", loop_depth)
                    )

            # Unbounded raw SQL or ORM query.
            if method in {"query", "execute", "raw"} and args and args[0].type in {"string", "template_string"}:
                if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[0]))):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "findMany":
                has_take = bool(args and re.search(r"\btake\s*:", _node_text(args[0])))
                if not has_take and not _ts_has_chain_method(node, frozenset({"limit", "slice", "take"})):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "find" and (
                len(args) == 0 or _node_text(args[0]).replace(" ", "").replace("\n", "") == "{}"
            ):
                if not _ts_has_chain_method(node, frozenset({"limit", "slice", "take"})):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "findAll" and len(args) == 0:
                findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_async=is_async,
                is_handler=is_handler,
                loop_depth=loop_depth,
                str_vars=str_vars,
                fast_vars=fast_vars,
            )

    def _is_iter_callback(fn_node: Any) -> bool:
        parent = fn_node.parent
        if parent is None or parent.type != "arguments":
            return False
        call = parent.parent
        if call is None or call.type != "call_expression":
            return False
        _, method = _ts_call_callee(call)
        return method in _JS_ITER_METHODS

    _walk(
        root,
        fn_name=None,
        is_async=False,
        is_handler=False,
        loop_depth=0,
        str_vars=set(),
        fast_vars=set(),
    )

    if add_listeners and not has_remove_listener:
        findings.append(
            _listener_leak_finding(
                rel_path, add_listeners[0], add_listeners[0], "addEventListener", "removeEventListener", len(add_listeners)
            )
        )
    if set_intervals and not has_clear_interval:
        findings.append(
            _listener_leak_finding(
                rel_path, set_intervals[0], set_intervals[0], "setInterval", "clearInterval", len(set_intervals)
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Java analyzer (tree-sitter)
# ---------------------------------------------------------------------------


def _java_call_info(node: Any) -> tuple[str, str, list[Any]]:
    name_n = node.child_by_field_name("name")
    obj_n = node.child_by_field_name("object")
    args_n = node.child_by_field_name("arguments")
    method = _node_text(name_n).strip() if name_n is not None else ""
    obj = _node_text(obj_n).strip() if obj_n is not None else ""
    dotted = f"{obj}.{method}" if obj else method
    args = list(args_n.named_children) if args_n is not None else []
    return dotted, method, args


def _java_is_db_call(dotted: str, method: str) -> bool:
    recv = _receiver_of(dotted)
    recv_tail = _last_ident(recv)
    if method in {"saveAll", "deleteAll", "saveAllAndFlush"}:
        return False
    if _JAVA_REPO_RE.search(recv_tail) and (
        method.startswith(("find", "get", "query", "select", "count", "exists"))
    ):
        return True
    if _JAVA_EM_RE.search(recv_tail) and method in {"find", "createQuery", "createNativeQuery", "persist", "merge"}:
        return True
    if _JAVA_MAPPER_RE.search(recv_tail) and (
        method.startswith(("select", "find", "get", "query", "insert", "update", "delete"))
    ):
        return True
    if _JAVA_JDBC_RE.search(recv_tail) and (
        method.startswith(("query", "execute")) or method in {"prepareStatement", "update"}
    ):
        return True
    return False


def _java_is_io_call(dotted: str, method: str) -> tuple[str | None, str]:
    recv = _receiver_of(dotted)
    if method in {"readAllBytes", "readAllLines", "readString", "write", "writeString", "lines"} and recv.endswith("Files"):
        return "file", dotted
    if method in {"send", "getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "openConnection", "openStream"}:
        return "network", dotted
    if method == "exec" and "getRuntime" in recv:
        return "subprocess", dotted
    return None, dotted


def _java_method_has_modifier(node: Any, mod: str) -> bool:
    for child in node.children:
        if child.type == "modifiers" and mod in _node_text(child).split():
            return True
    return False


def _java_method_is_handler(node: Any) -> bool:
    for child in node.children:
        if child.type == "modifiers":
            txt = _node_text(child)
            if any(f"@{ann}" in txt for ann in _JAVA_ROUTE_ANNOTATIONS):
                return True
    name_n = node.child_by_field_name("name")
    return bool(name_n is not None and _HANDLER_NAME_RE.search(_node_text(name_n)))


def _analyze_java(rel_path: str, source: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser("java")
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    static_collections: dict[str, int] = {}
    for node in _walk_ts(root):
        if node.type == "field_declaration" and _java_method_has_modifier(node, "static"):
            type_n = node.child_by_field_name("type")
            type_txt = _node_text(type_n) if type_n is not None else ""
            if re.search(r"\b(?:Map|HashMap|List|ArrayList|Set|HashSet|ConcurrentHashMap)\b", type_txt):
                for decl in node.named_children:
                    if decl.type == "variable_declarator":
                        n = decl.child_by_field_name("name")
                        if n is not None:
                            static_collections[_node_text(n).strip()] = _node_line(decl)

    has_eviction_by_var = {
        var: bool(re.search(_JAVA_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in static_collections
    }
    reported_cache_vars: set[str] = set()

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
        fast_vars: set[str],
    ) -> None:
        ntype = node.type

        if ntype == "method_declaration":
            name_n = node.child_by_field_name("name")
            mname = _node_text(name_n).strip() if name_n is not None else fn_name
            mlock = "synchronized method" if _java_method_has_modifier(node, "synchronized") else None
            local_str: set[str] = set()
            local_fast: set[str] = set()
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pt = _node_text(p.child_by_field_name("type")) if p.child_by_field_name("type") else ""
                    pn = _node_text(p.child_by_field_name("name")).strip() if p.child_by_field_name("name") else ""
                    if pt == "String" and pn:
                        local_str.add(pn)
                    elif re.search(r"\b(?:Set|HashSet|TreeSet|LinkedHashSet|Map|HashMap|ConcurrentHashMap)\b", pt) and pn:
                        local_fast.add(pn)
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=mname,
                    is_handler=_java_method_is_handler(node),
                    loop_depth=0,
                    lock_name=mlock,
                    str_vars=local_str,
                    fast_vars=local_fast,
                )
            return

        if ntype == "local_variable_declaration":
            type_n = node.child_by_field_name("type")
            ttext = _node_text(type_n) if type_n is not None else ""
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    dn = decl.child_by_field_name("name")
                    if dn is None:
                        continue
                    vname = _node_text(dn).strip()
                    if ttext == "String":
                        str_vars.add(vname)
                    elif re.search(r"\b(?:Set|HashSet|TreeSet|LinkedHashSet|Map|HashMap|ConcurrentHashMap)\b", ttext):
                        fast_vars.add(vname)

        elif ntype == "synchronized_statement":
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    lock_name="synchronized",
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype in {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}:
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype == "assignment_expression" and loop_depth >= 1:
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and _node_text(op) == "+=" and left is not None and right is not None:
                lname = _node_text(left).strip()
                if lname in str_vars or right.type == "string_literal":
                    findings.append(
                        _loop_string_concat_finding(
                            rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                        )
                    )

        elif ntype == "object_creation_expression":
            type_n = node.child_by_field_name("type")
            tname = _node_text(type_n).strip() if type_n is not None else ""
            if loop_depth >= 1 and tname in {"FileInputStream", "FileOutputStream", "FileReader", "FileWriter"}:
                findings.append(
                    _io_in_loop_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, tname, "file")
                )
            if lock_name is not None and tname in {"FileInputStream", "FileOutputStream", "FileReader", "FileWriter"}:
                findings.append(
                    _io_under_lock_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, tname, lock_name)
                )

        elif ntype == "method_invocation":
            dotted, method, args = _java_call_info(node)
            recv = _receiver_of(dotted)
            line = _node_line(node)
            end_line = _node_end_line(node)

            # Unbounded static cache mutation.
            if (
                is_handler
                and recv in static_collections
                and method in _JAVA_MUTATION_METHODS
                and recv not in reported_cache_vars
                and not has_eviction_by_var.get(recv)
            ):
                reported_cache_vars.add(recv)
                findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, recv))

            # Regex compile in loop & ReDoS.
            if dotted == "Pattern.compile":
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
                if args and args[0].type == "string_literal":
                    if _has_redos_pattern(_strip_quotes(_node_text(args[0]))):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # N+1 DB queries.
            is_db = _java_is_db_call(dotted, method)
            if loop_depth >= 1 and is_db:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted, loop_depth))

            # IO in loop.
            io_kind, io_label = _java_is_io_call(dotted, method)
            if loop_depth >= 1 and not is_db and io_kind is not None:
                findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            # IO or sleep under lock (Object.wait releases lock, so exclude it).
            if lock_name is not None:
                if dotted == "Thread.sleep" or is_db or io_kind is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, dotted, lock_name))

            # Quadratic lookup inside nested loop.
            if loop_depth >= 2 and method in {"contains", "indexOf"} and recv:
                recv_tail = _last_ident(recv)
                if (
                    recv_tail not in fast_vars
                    and recv_tail not in str_vars
                    and not _FAST_NAME_RE.search(recv_tail)
                    and not _STRING_NAME_RE.search(recv_tail)
                ):
                    findings.append(
                        _quadratic_lookup_finding(rel_path, line, end_line, fn_name, f"{recv}.{method}()", loop_depth)
                    )

            # Unbounded query: findAll() without Pageable or raw SELECT without LIMIT.
            if method == "findAll" and len(args) == 0 and _JAVA_REPO_RE.search(_last_ident(recv)):
                findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, f"{dotted}()"))
            elif method in {"createNativeQuery", "prepareStatement", "query"} and args and args[0].type == "string_literal":
                if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[0]))):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
                fast_vars=fast_vars,
            )

    _walk(
        root,
        fn_name=None,
        is_handler=False,
        loop_depth=0,
        lock_name=None,
        str_vars=set(),
        fast_vars=set(),
    )
    return findings


# ---------------------------------------------------------------------------
# Go analyzer (tree-sitter)
# ---------------------------------------------------------------------------


def _go_base_receiver(dotted: str) -> str:
    """Return the receiver before any chained method call (e.g. 's.db.Where(...).First' -> 's.db')."""
    head = dotted.split("(", 1)[0]
    return _receiver_of(head)


def _go_is_db_call(dotted: str, method: str) -> bool:
    recv = _go_base_receiver(dotted)
    if method in _GO_GORM_METHODS and (
        _GO_DB_RECEIVER_RE.search(recv) or _GO_DB_RECEIVER_RE.search(_receiver_of(recv))
    ):
        return True
    if method in _GO_SQL_METHODS and _GO_DB_RECEIVER_RE.search(recv):
        return True
    return False


def _go_classify_io_call(dotted: str, method: str) -> tuple[str | None, str]:
    recv = _receiver_of(dotted)
    if recv == "http" and method in _GO_HTTP_FUNCS:
        return "network", dotted
    if recv.endswith("client") and method in {"Do", "Get", "Post"}:
        return "network", dotted
    if recv in {"os", "ioutil"} and method in _GO_OS_FILE_FUNCS:
        return "file", dotted
    if recv == "exec" and method in {"Command", "CommandContext"}:
        return "subprocess", dotted
    return None, dotted


def _go_is_handler(fn_node: Any, fn_name: str | None) -> bool:
    params = fn_node.child_by_field_name("parameters")
    if params is not None:
        ptxt = _node_text(params)
        if "ResponseWriter" in ptxt or "gin.Context" in ptxt or "echo.Context" in ptxt:
            return True
    return bool(fn_name and _HANDLER_NAME_RE.search(fn_name))


def _analyze_go(rel_path: str, source: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser("go")
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    # Package-level mutable maps/slices.
    pkg_collections: dict[str, int] = {}
    for stmt in root.named_children:
        if stmt.type == "var_declaration":
            for spec in stmt.named_children:
                if spec.type != "var_spec":
                    continue
                name_n = spec.child_by_field_name("name")
                val_n = spec.child_by_field_name("value")
                if name_n is None or val_n is None:
                    continue
                vtxt = _node_text(val_n)
                if "map[" in vtxt or "[]" in vtxt:
                    pkg_collections[_node_text(name_n).strip()] = _node_line(spec)

    has_eviction_by_var = {
        var: bool(re.search(_GO_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in pkg_collections
    }
    reported_cache_vars: set[str] = set()

    def _walk_stmt_list(
        stmt_list: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        initial_lock: str | None,
        str_vars: set[str],
    ) -> None:
        active_lock = initial_lock
        for stmt in stmt_list.named_children:
            if stmt.type == "expression_statement" and stmt.named_children:
                inner = stmt.named_children[0]
                if inner.type == "call_expression":
                    dotted, method = _ts_call_callee(inner)
                    recv = _receiver_of(dotted)
                    if method in {"Lock", "RLock"} and _LOCK_NAME_RE.search(recv):
                        active_lock = recv or "mu"
                        continue
                    if method in {"Unlock", "RUnlock"} and _LOCK_NAME_RE.search(recv):
                        active_lock = None
                        continue
            _walk(
                stmt,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=active_lock,
                str_vars=str_vars,
            )

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
    ) -> None:
        ntype = node.type

        if ntype in {"function_declaration", "method_declaration", "func_literal"}:
            name_n = node.child_by_field_name("name")
            local_name = _node_text(name_n).strip() if name_n is not None else fn_name
            local_str: set[str] = set()
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pt = p.child_by_field_name("type")
                    pn = p.child_by_field_name("name")
                    if pt is not None and _node_text(pt).strip() == "string" and pn is not None:
                        local_str.add(_node_text(pn).strip())
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=local_name,
                    is_handler=_go_is_handler(node, local_name),
                    loop_depth=0,
                    lock_name=None,
                    str_vars=local_str,
                )
            return

        if ntype == "statement_list":
            _walk_stmt_list(
                node,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                initial_lock=lock_name,
                str_vars=str_vars,
            )
            return

        if ntype == "short_var_declaration":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and right.named_children:
                r0 = right.named_children[0]
                if r0.type in {"interpreted_string_literal", "raw_string_literal"} and left.named_children:
                    str_vars.add(_node_text(left.named_children[0]).strip())

        elif ntype == "assignment_statement":
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and left is not None and right is not None:
                op_txt = _node_text(op)
                if op_txt == "+=" and loop_depth >= 1 and left.named_children and right.named_children:
                    lname = _node_text(left.named_children[0]).strip()
                    r0 = right.named_children[0]
                    if lname in str_vars or r0.type in {"interpreted_string_literal", "raw_string_literal"}:
                        findings.append(
                            _loop_string_concat_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                            )
                        )
                elif op_txt == "=" and is_handler and left.named_children:
                    l0 = left.named_children[0]
                    if l0.type == "index_expression":
                        operand = l0.child_by_field_name("operand")
                        if operand is not None:
                            cname = _node_text(operand).strip()
                            if (
                                cname in pkg_collections
                                and cname not in reported_cache_vars
                                and not has_eviction_by_var.get(cname)
                            ):
                                reported_cache_vars.add(cname)
                                findings.append(
                                    _unbounded_cache_finding(
                                        rel_path, _node_line(node), _node_end_line(node), fn_name, cname
                                    )
                                )

        elif ntype == "for_statement":
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                )
            return

        elif ntype == "call_expression":
            dotted, method = _ts_call_callee(node)
            args = _ts_args(node)
            line = _node_line(node)
            end_line = _node_end_line(node)

            # Regex compilation in loop & ReDoS.
            if dotted in {"regexp.MustCompile", "regexp.Compile"}:
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
            if dotted in {"regexp.MustCompile", "regexp.Compile", "regexp.MatchString", "regexp.Match"} and args:
                if args[0].type in {"interpreted_string_literal", "raw_string_literal"}:
                    if _has_redos_pattern(_strip_quotes(_node_text(args[0]))):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # Avoid duplicate reports for chained GORM calls like db.Where(...).First(...).
            parent = node.parent
            is_chained_recv = parent is not None and parent.type == "selector_expression" and (
                parent.parent is not None
                and parent.parent.type == "call_expression"
                and _go_is_db_call(*_ts_call_callee(parent.parent))
            )

            is_db = _go_is_db_call(dotted, method)
            if loop_depth >= 1 and is_db and not is_chained_recv:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted, loop_depth))

            io_kind, io_label = _go_classify_io_call(dotted, method)
            if loop_depth >= 1 and not is_db and io_kind is not None:
                findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            if lock_name is not None:
                if dotted == "time.Sleep" or (is_db and not is_chained_recv) or io_kind is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, dotted, lock_name))

            # Unbounded raw SQL or GORM Find without Limit/First/Where(id=).
            if method in {"Query", "QueryContext", "Raw"}:
                sql_arg_idx = 1 if method == "QueryContext" and len(args) >= 2 else 0
                if sql_arg_idx < len(args) and args[sql_arg_idx].type in {
                    "interpreted_string_literal",
                    "raw_string_literal",
                }:
                    if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[sql_arg_idx]))):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))
            elif method == "Find" and (
                _GO_DB_RECEIVER_RE.search(_go_base_receiver(dotted))
                or _GO_DB_RECEIVER_RE.search(_receiver_of(_go_base_receiver(dotted)))
            ):
                chain_text = _node_text(node)
                if not re.search(r"\.(?:Limit|First|Last|Take)\s*\(", chain_text):
                    if not re.search(r'(?i)Where\s*\(\s*["`][^"`]*\b(?:id|uuid|email|slug|key)\s*=', chain_text):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
            )

    _walk(
        root,
        fn_name=None,
        is_handler=False,
        loop_depth=0,
        lock_name=None,
        str_vars=set(),
    )
    return findings


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def analyze_performance_hotspots(project_root: Path, *, max_files: int = 2500) -> dict[str, Any]:
    """Analyze a repository directory for multi-language performance bottlenecks."""
    root = Path(project_root)
    files = _iter_source_files(root, max_files)
    all_findings: list[dict[str, Any]] = []
    files_scanned = 0

    for rel_path, full_path in files:
        source = _read_source_file(full_path)
        if source is None:
            continue
        files_scanned += 1
        lang = _detect_language(rel_path)
        if lang == "python":
            all_findings.extend(_analyze_python(rel_path, source))
        elif lang in {"javascript", "typescript", "tsx"}:
            all_findings.extend(_analyze_js_ts(rel_path, source, lang))
        elif lang == "java":
            all_findings.extend(_analyze_java(rel_path, source))
        elif lang == "go":
            all_findings.extend(_analyze_go(rel_path, source))

    # Normalize per-file hotspot scores to 0..100, sorted descending.
    raw_scores: dict[str, float] = {}
    by_category: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    n_plus_one_count = 0
    blocking_async_count = 0
    redos_count = 0
    quadratic_count = 0

    for finding in all_findings:
        fp = finding["file_path"]
        sev = finding["severity"]
        vtype = finding["vulnerability_type"]
        raw_scores[fp] = raw_scores.get(fp, 0.0) + _SEVERITY_WEIGHTS.get(sev, 5.0)
        by_category[finding["category"]] += 1
        by_severity[sev] += 1
        if vtype == "n_plus_one_query":
            n_plus_one_count += 1
        elif vtype == "blocking_in_async":
            blocking_async_count += 1
        elif vtype == "redos_pattern":
            redos_count += 1
        elif vtype in {"quadratic_lookup", "loop_string_concat"}:
            quadratic_count += 1

    hotspots = {
        fp: round(min(100.0, score), 1)
        for fp, score in sorted(raw_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    }

    return {
        "hotspots": hotspots,
        "metrics_summary": {
            "files_scanned": files_scanned,
            "total_findings": len(all_findings),
            "by_category": dict(by_category),
            "by_severity": dict(by_severity),
            "n_plus_one_count": n_plus_one_count,
            "blocking_async_count": blocking_async_count,
            "redos_count": redos_count,
            "quadratic_count": quadratic_count,
        },
        "findings": all_findings,
    }
