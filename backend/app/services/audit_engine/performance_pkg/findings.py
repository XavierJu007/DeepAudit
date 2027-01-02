"""Structured finding builders for multi-language performance bottlenecks."""

from __future__ import annotations

from typing import Any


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
