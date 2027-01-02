"""Cross-language SQL & ORM performance bottleneck analyzer."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable
from typing import Any

from .findings import _make_finding

_EmitFn = Callable[[str, int, str], None]

_LANG_SPEC = "sql:sql,.sql python:python,py,.py javascript:javascript,js,jsx,.js,.jsx,.mjs,.cjs typescript:typescript,ts,tsx,.ts,.tsx java:java,.java go:go,golang,.go php:php,.php csharp:csharp,c#,cs,.cs ruby:ruby,rb,.rb rust:rust,rs,.rs"
_LANG_MAP = {k: g.split(":")[0] for g in _LANG_SPEC.split() for k in g.split(":")[1].split(",")}

# Linear-time regexes (zero nested quantifiers or unbounded lookaheads).
_CI_PATS: dict[str, str] = {
    "hint": r"\b(?:SELECT|I?LIKE|OFFSET|ORDER\s+BY|LIMIT)\b",
    "star": r"\bSELECT\s+(?:DISTINCT\s+)?(?:\w+\.)?\*\s+FROM\s+([`\"\[\]A-Za-z0-9_.]+)",
    "exists": r"\bEXISTS\s*\(\s*$",
    "bound": r"\b(?:LIMIT\s+(?!ALL\b)|TOP\s*\(?\s*\d+|FETCH\s+(?:FIRST|NEXT)\b|ROWNUM\b)",
    "where": r"\bWHERE\b",
    "or": r"\bOR\b",
    "ueq": r"\b(?:\w+\.)?([A-Za-z_]\w*)\s*=",
    "wild": r"\bI?LIKE\s+(?:N?'|CONCAT\s*\(\s*'|')%",
    "off": r"(?:\bOFFSET\s*(?:(\d+)|(\?|\$\d+|:\w+|%s|@\w+|\{[^}\n]{0,40}\}|\$\{[^}\n]{0,40}\}|#\{[^}\n]{0,40}\}|$))|\bLIMIT\s+(?:(\d+)|(\?|\$\d+|:\w+|%s|@\w+))\s*,\s*(?:\d+|\?|\$\d+|:\w+|%s|@\w+))",
    "keyset": r"(?:\b(?:keyset|cursor|after_id|before_id|last_id|next_cursor|page_token|seek_id)\b|\b(?:\w+\.)?id\s*[<>]\s*(?:\?|\$\d+|:\w+|%s|@\w+|\d+))",
    "rand": r"\bORDER\s+BY\b[^;\n]{0,120}\b(?:RAND(?:OM)?|NEWID|DBMS_RANDOM\.VALUE)\s*\(\s*\)",
    "orm_rand": r"(?:\.order_by\s*\(\s*(?:['\"]\?['\"]|func\.rand(?:om)?\s*\(\s*\))|->inRandomOrder\s*\(\s*\)|\.OrderBy\s*\([^;\n]{0,80}Guid\.NewGuid\s*\(\s*\)|\.order(?:ByRaw)?\s*\([^;\n]{0,40}['\"](?:RAND(?:OM)?|NEWID)\s*\(\s*\)['\"])",
    "orm_bnd": r"(?:\.(?:limit|take|slice|paginate|simplePaginate|cursorPaginate|page|chunk|find_each|in_batches)\s*\(|->(?:limit|take|paginate|simplePaginate|cursorPaginate|chunk)\s*\(|\.(?:Limit|Take|Paginate)\s*\(|\b(?:take|limit|pageSize|per_page|maxResults)\s*[:=]|\b(?:Paginator|paginate|PageRequest|Pageable|pageable)\b|\[\s*:\s*[^\]\n]+\])",
    "eager": r"(?:\b(?:select_related|prefetch_related|joinedload|selectinload|subqueryload|contains_eager|immediateload|eager_load|find_with_related|find_also_related)\b|\.(?:Include|ThenInclude|Preload|Joins|includes|preload)\s*\(|(?:->|::)with\s*\(|\b(?:include|relations)\s*:|\bJOIN\s+FETCH\b|@EntityGraph\b)",
    "orm_ctx": r"(?:\b(?:objects|session|prisma|db|tx|gorm|_?context|repo|repository|knex|sequelize|findMany|ToList|Find|query|where|select|table)\b|::|\.(?:limit|Limit|take|Take|all)\s*\()",
    "todo": r"\b(?:TODO|FIXME|HACK|XXX|BUG|PERF|WARN(?:ING)?)\b",
    "n1_kw": r"\b(?:n\+1|lazy[- _]?load(?:ing)?|select_related|prefetch_related|joinedload|selectinload|subqueryload|preload|include|eager[- _]?load|join\s+fetch)\b",
    "miss": r"(?:\b(?:missing|without|needs?|forgot)\s+(?:a\s+)?(?:select_related|prefetch_related|joinedload|selectinload|subqueryload|\.?include|\.?preload|eager[- _]?load(?:ing)?|join\s+fetch)\b|\blazy[- _]?load(?:ing)?\b[^\n]{0,80}\b(?:n\+1|query|queries|loop)\b|\bn\+1\b[^\n]{0,80}\blazy[- _]?load(?:ing)?\b)",
    "safe_c": r"\b(?:fixed|resolved|no\s+longer|not\s+an?\s+n\+1|no\s+n\+1|already\s+uses?|avoids?\s+n\+1|prevents?\s+n\+1|safe\s*:)\b",
}
_R = {k: re.compile(p, re.I) for k, p in _CI_PATS.items()}
_CS_PATS: dict[str, str] = {
    "orm_wild": r"\.i?like\s*\(\s*[frbFRB]?['\"]%",
    "py_orm": r"(?:\.objects\b|\b(?:session|db|tx|conn)\.(?:query|scalars|execute)\b|\bselect\s*\()",
    "orm_off": r"(?:(?:\.|->)(?:offset|Offset|skip|Skip)\s*\(\s*([^)\n]{1,60})\)|\bskip\s*:\s*([^,}\n]{1,40}))",
    "assign": r"(?:(?:const|let|var|final|auto)\s+|(?:List|IEnumerable|Vec)<[^>\n]{1,40}>\s+|\$)?([A-Za-z_]\w*)(?:\s*:\s*[^=\n]{1,40})?\s*(?::=|=)\s*(?:await\s+)?([^\n;]+)",
    "go_find": r"\b(?:db|tx|gorm|conn|store|repo)\b[^\n;]{0,160}\.Find\s*\(\s*&([A-Za-z_]\w*)",
    "orm_rhs": r"(?:\.objects\.|session\.(?:query|scalars|execute)\s*\(|prisma\.\w+\.findMany\b|\.findAll\s*\(|\b(?:_?db|_?context|_?ctx)\.[A-Z]\w*|::(?:where|limit|all|query|order)\b|\b[A-Z]\w*\.(?:where|limit|all|order)\b|(?:Repo|Repository|Dao)\.find\w*\s*\(|::table\b|::find\s*\()",
}
_C = {k: re.compile(p) for k, p in _CS_PATS.items()}
_ORM_UNBOUNDED_PATS: dict[str, str] = {
    "python": r"\.all\s*\(\s*\)",
    "javascript": r"(?:(?:\w+\.)+findMany\s*\(|(?:[A-Z]\w*|(?:\w+\.)*(?:model|Model|repo|Repo|repository|Repository|collection\([^)\n]{0,40}\)))\.find\s*\(\s*(?:\{\s*\})?\s*\)|(?:[A-Z]\w*|\w+(?:Repo|Repository|Model))\.findAll\s*\()",
    "java": r"(?:[A-Z]\w*|\w+(?:Repo|Repository|Dao|DAO))\.findAll\s*\(",
    "go": r"\b(?:db|tx|gorm|conn|store|repo)\b[^;\n]{0,120}\.Find\s*\(\s*&",
    "php": r"(?:[A-Z][A-Za-z0-9_\\]*::all\s*\(\s*\)|(?:[A-Z][A-Za-z0-9_\\]*::(?:query|where|table)|DB::table)\b[^;\n]{0,140}->get\s*\(\s*\))",
    "csharp": r"\b(?:_?db|_?context|_?ctx|repo|repository)\.[A-Z]\w*\b[^;\n]{0,140}\.ToList(?:Async)?\s*\(\s*\)",
    "ruby": r"\b[A-Z]\w*(?:\.(?:where|order|active|published)\([^)\n]{0,80}\))*\.all\b(?!\?)",
    "rust": r"(?:\w+::table\b[^;\n]{0,120}\.load(?:::<[^>\n]{1,40}>)?\s*\(|[A-Z]\w*::find\s*\(\s*\)[^;\n]{0,100}\.all\s*\()",
}
_ORM_UNBOUNDED = {k: re.compile(p) for k, p in _ORM_UNBOUNDED_PATS.items()}
_LOOPS: tuple[tuple[re.Pattern[str], bool], ...] = (
    (re.compile(r"^\s*for\s+([A-Za-z_]\w*)\s+in\s+&?(.+?)\s*[:{]\s*$"), False),
    (re.compile(r"^\s*for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(.+?)\s*\)\s*\{?"), False),
    (re.compile(r"^\s*foreach\s*\(\s*(?:var|\w+)\s+(\w+)\s+in\s+(.+?)\s*\)"), False),
    (re.compile(r"^\s*for\s*\(\s*\w+\s+(\w+)\s*:\s*(.+?)\s*\)"), False),
    (re.compile(r"^\s*for\s+\w+\s*,\s*(\w+)\s*:=\s*range\s+(.+?)\s*\{"), False),
    (re.compile(r"^\s*foreach\s*\(\s*\$(\w+)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)\s*\)"), True),
    (re.compile(r"(\w+(?:\([^)\n]{0,60}\))?)\.each\s+(?:do|\{)\s*\|(\w+)\|"), True),
    (re.compile(r"(\w+)\.(?:forEach|map)\s*\(\s*(?:async\s+)?\(?\s*(\w+)"), True),
)
_UNIQUE_COLS = frozenset("id uuid guid pk email username slug".split())
_SF = "id uuid name title email username slug status code type text body description summary content message msg url path key value amount price total count created_at updated_at deleted_at timestamp date time createdAt updatedAt Id Name Title Email Status CreatedAt UpdatedAt Date Time Amount Price Code Text Body Url Path Value Key Class"
_SM = "strip lower upper title split join replace format startswith endswith encode decode isoformat strftime trim toLowerCase toUpperCase toString toFixed ToString ToLower ToUpper Trim Format String to_string as_str unwrap clone is_empty isEmpty equals Equals compareTo hashCode to_s to_i to_f downcase upcase chomp"
_LT = ".all( .filter( .count( .first( .exists( Association( .Collection( .Reference( find_related( )->get( )->first( )->count("
_SCALAR_FIELDS, _SCALAR_METHODS, _LAZY_TOKENS = (
    frozenset(_SF.split()),
    frozenset(_SM.split()),
    tuple(_LT.split()),
)
_TP = "sql:['\"/-] py:['\"#] rb:['\"#=] php:['\"/#] c:['\"`/]"
_TRIGS = {kv.split(":")[0]: re.compile(kv.split(":")[1]) for kv in _TP.split()}
_SPECS: dict[str, str] = {
    "perf-sql-select-star-unbounded": "sql_select_star_unbounded|medium|unbounded_select_star|Unbounded SELECT * query|无界 SELECT * 查询|SELECT * fetches all columns/rows without LIMIT/TOP/FETCH FIRST or a unique-ID WHERE filter.|O(total_rows * all_columns) I/O|O(page_size * needed_columns) bounded projection|Reduces transfer size and avoids covering-index misses.|Select only needed columns and add LIMIT/TOP/FETCH FIRST or unique-key WHERE.",
    "perf-sql-leading-wildcard-like": "sql_leading_wildcard_like|high|full_table_scan_wildcard|Leading-wildcard LIKE/ILIKE full table scan|前导通配符 LIKE/ILIKE 导致全表扫描|Leading '%' wildcard disables B-tree index prefix scans and forces a full table scan.|O(total_rows) sequential scan|O(log N) prefix B-tree or trigram/FTS lookup|Avoids full table scans (10x-1000x faster queries).|Remove leading '%' for prefix matching or use a GIN/pg_trgm or full-text index.",
    "perf-sql-deep-offset": "sql_deep_offset_pagination|medium|deep_offset_pagination|Deep OFFSET pagination scans skipped rows|深分页 OFFSET 扫描并丢弃大量跳过行|OFFSET/skip pagination without a keyset cursor degrades linearly with page depth.|O(offset + limit) rows scanned|O(log N + limit) keyset/cursor index seek|Keeps deep-page latency constant instead of linear.|Use keyset cursor pagination (e.g. WHERE id > :cursor ORDER BY id LIMIT :size).",
    "perf-sql-order-by-random": "sql_order_by_random|high|random_full_sort|ORDER BY RAND()/RANDOM()/NEWID() full table sort|ORDER BY RAND()/RANDOM()/NEWID() 触发全表随机排序|Random ordering evaluates every row and performs an O(N log N) filesort even with LIMIT.|O(N log N) full-table random sort|O(log N) TABLESAMPLE or indexed ID seek|Eliminates full-table sorts and CPU spikes.|Use TABLESAMPLE, precomputed random keys, or indexed primary-key range sampling.",
    "perf-orm-unbounded-query": "unbounded_query|medium|unbounded_result_set|Unbounded ORM query without limit/take/paginate|缺少 limit/take/分页约束的无界 ORM 查询|ORM collection query loads all rows without limit, take, slice, or pagination bounds.|O(total_rows) memory & transfer|O(page_size) bounded page fetch|Caps memory usage and query latency as tables grow.|Add .limit()/.take()/take:/paginate()/PageRequest bounds or stream in batches.",
    "perf-orm-lazy-load-n-plus-one": "n_plus_one_query|high|lazy_load_n_plus_one|Lazy-load / missing eager-loading N+1 relation access|延迟加载或缺少预加载导致的 N+1 查询|Loop relation access or hint indicates N+1 lazy-load queries missing eager loading.|O(N) lazy-load DB queries|O(1) eager-loaded query|Eliminates N-1 per-row lazy-load database round-trips.|Use select_related/prefetch_related, joinedload, .Include(), .Preload(), .includes(), ->with(), or JOIN FETCH.",
}


def _line_offsets(text: str) -> list[int]:
    offs, idx = [0], text.find("\n")
    while idx != -1:
        offs.append(idx + 1)
        idx = text.find("\n", idx + 1)
    return offs


def _scan_string(src: str, pos: int, ch: str, lang: str) -> tuple[int, str]:
    n = len(src)
    if ch in "'\"" and lang in {"python", "java"} and src[pos : pos + 3] == ch * 3:
        cl = src.find(ch * 3, pos + 3)
        return (n if cl == -1 else cl + 3), src[pos + 3 : cl if cl != -1 else n]
    verb, j = (lang == "csharp" and ch == '"' and pos > 0 and src[pos - 1] == "@"), pos + 1
    while j < n:
        c = src[j]
        if c == "\\" and ch != "`" and lang != "sql" and not verb:
            j += 2
            continue
        if c == ch:
            if (lang == "sql" or verb) and j + 1 < n and src[j + 1] == ch:
                j += 2
                continue
            return j + 1, src[pos + 1 : j]
        j += 1
    return n, src[pos + 1 : n]


def _block_end(src: str, pos: int, lang: str) -> int:
    n = len(src)
    if lang != "rust":
        cl = src.find("*/", pos + 2)
        return n if cl == -1 else cl + 2
    depth, j = 1, pos + 2
    while j < n - 1 and depth > 0:
        p2 = src[j : j + 2]
        depth += 1 if p2 == "/*" else -1 if p2 == "*/" else 0
        j += 2 if p2 in {"/*", "*/"} else 1
    return j if depth == 0 else n


def _strip_and_extract(
    src: str, lang: str, offs: list[int]
) -> tuple[str, list[tuple[int, str]], list[tuple[int, str]]]:
    """Single-pass O(N) comment stripper and SQL statement/string extractor."""
    mode = {"sql": "sql", "python": "py", "ruby": "rb", "php": "php"}.get(lang, "c")
    trig, n, i = _TRIGS[mode], len(src), 0
    out, cmts, raw = [], [], []
    while i < n:
        if (m := trig.search(src, i)) is None:
            out.append(src[i:])
            break
        pos = m.start()
        if pos > i:
            out.append(src[i:pos])
        ch, nxt = src[pos], src[pos + 1] if pos + 1 < n else ""
        is_sl = ch == "/" and mode in {"c", "php"} and nxt == "/"
        is_lc = is_sl or (ch == "-" and lang == "sql" and nxt == "-")
        is_hc = ch == "#" and mode in {"py", "rb", "php"} and not (lang == "php" and nxt == "[")
        at_bol = pos == 0 or src[pos - 1] == "\n"
        if is_lc or is_hc:
            nl = src.find("\n", pos)
            end = n if nl == -1 else nl
        elif ch == "/" and mode in {"sql", "c", "php"} and nxt == "*":
            end = _block_end(src, pos, lang)
        elif ch == "=" and lang == "ruby" and at_bol and src.startswith("=begin", pos):
            em = src.find("\n=end", pos + 6)
            end = n if em == -1 else em + 5
        elif ch in "'\"`":
            esc_ok = src[pos + 1] == "\\" and src.find("'", pos + 2, min(n, pos + 12)) != -1
            rs_ch = pos + 2 < n and (esc_ok or (src[pos + 2] == "'" and src[pos + 1] != "\n"))
            if (ch == "'" and lang == "rust" and not rs_ch) or (
                ch == "`" and lang not in {"javascript", "typescript", "go"}
            ):
                out.append(ch)
                i = pos + 1
                continue
            end, inner = _scan_string(src, pos, ch, lang)
            out.append(src[pos:end])
            if lang != "sql" and end - pos >= 6:
                raw.append(
                    (
                        pos,
                        end,
                        inner.replace("\\'", "'").replace('\\"', '"') if "\\" in inner else inner,
                    )
                )
            i = end
            continue
        else:
            out.append(ch)
            i = pos + 1
            continue
        ck = src[pos:end]
        cmts.append((bisect_right(offs, pos), ck))
        out.append("\n" * ck.count("\n") if "\n" in ck else " " * len(ck))
        i = end
    stripped = "".join(out)
    return stripped, cmts, _extract_segments(stripped, lang, offs, raw)


def _extract_segments(
    stripped: str, lang: str, offs: list[int], raw: list[tuple[int, int, str]]
) -> list[tuple[int, str]]:
    if lang == "sql":
        stmts, st, q, k, mlen = [], 0, "", 0, len(stripped)
        while k < mlen:
            c = stripped[k]
            if q:
                if c == q and k + 1 < mlen and stripped[k + 1] == q:
                    k += 2
                    continue
                q = "" if c == q else q
            elif c in "'\"":
                q = c
            elif c == ";":
                if stripped[st:k].strip():
                    stmts.append((bisect_right(offs, st), stripped[st:k]))
                st = k + 1
            k += 1
        if stripped[st:].strip():
            stmts.append((bisect_right(offs, st), stripped[st:]))
        return stmts
    segs, idx, cnt = [], 0, len(raw)
    joiners = {"", "+", ".", "f", "r", "fr", "rf", "b", "u"}
    while idx < cnt:
        s0, e0, part = raw[idx]
        parts = [part]
        while idx + 1 < cnt and stripped[e0 : raw[idx + 1][0]].strip() in joiners:
            idx += 1
            e0 = raw[idx][1]
            parts.append(raw[idx][2])
        comb = "".join(parts)
        if _R["hint"].search(comb):
            segs.append((bisect_right(offs, s0), comb))
        idx += 1
    return segs


def _stmt_window(code: str, start: int, end: int) -> str:
    lo, hi = max(0, start - 360), min(len(code), end + 360)
    pos, depth = start, 0
    while pos > lo:
        ch = code[pos - 1]
        depth += 1 if ch in ")]}" else -1 if ch in "([{" and depth > 0 else 0
        if depth == 0 and ch == ";":
            break
        if depth == 0 and ch == "\n":
            after = code[pos : min(hi, end)].lstrip(" \t")
            before = code[lo : pos - 1].rstrip(" \t")
            if not after.startswith((".", "->")) and not before.endswith(tuple("\\.({[,")):
                break
        pos -= 1
    fpos, fdepth = end, code[start:end].count("(") - code[start:end].count(")")
    while fpos < hi:
        ch = code[fpos]
        fdepth += 1 if ch in "([{" else -1 if ch in ")]}" and fdepth > 0 else 0
        nxt = code[fpos + 1 : hi].lstrip(" \t")
        if fdepth == 0 and (ch == ";" or (ch == "\n" and not nxt.startswith((".", "->", "[")))):
            break
        fpos += 1
    return code[pos:fpos]


def _is_unique_where(tail: str, table_raw: str) -> bool:
    wm = _R["where"].search(tail)
    if wm is None or _R["or"].search(tail[wm.end() :]):
        return False
    tbl = table_raw.strip('`"[]').rsplit(".", 1)[-1].lower()
    sing = tbl[:-1] if tbl.endswith("s") and len(tbl) > 2 else tbl
    ids = _UNIQUE_COLS | {f"{sing}_id", f"{tbl}_id"}
    return any(c.group(1).lower() in ids for c in _R["ueq"].finditer(tail[wm.end() :]))


def _scan_sql(segs: list[tuple[int, str]], emit: _EmitFn) -> None:
    for base, seg in segs:
        so = _line_offsets(seg)
        stars = list(_R["star"].finditer(seg))
        if stars:
            last_bound = -1
            for bm in _R["bound"].finditer(seg):
                last_bound = bm.start()
            for idx, m in enumerate(stars):
                pre = seg[max(0, m.start() - 24) : m.start()]
                if _R["exists"].search(pre) or last_bound >= m.start():
                    continue
                nxt_pos = stars[idx + 1].start() if idx + 1 < len(stars) else len(seg)
                if not _is_unique_where(seg[m.start() : nxt_pos], m.group(1)):
                    ln = base + bisect_right(so, m.start()) - 1
                    emit("perf-sql-select-star-unbounded", ln, m.group(1))
        for m in _R["wild"].finditer(seg):
            emit("perf-sql-leading-wildcard-like", base + bisect_right(so, m.start()) - 1, "")
        if not _R["keyset"].search(seg):
            for m in _R["off"].finditer(seg):
                num = m.group(1) or m.group(3)
                dyn = m.group(2) if m.group(2) is not None else m.group(4)
                if (num is not None and int(num) > 0) or (num is None and dyn is not None):
                    emit("perf-sql-deep-offset", base + bisect_right(so, m.start()) - 1, "")
        for m in _R["rand"].finditer(seg):
            emit("perf-sql-order-by-random", base + bisect_right(so, m.start()) - 1, "")


def _scan_orm(stripped: str, lang: str, offs: list[int], emit: _EmitFn) -> None:
    for m in _C["orm_wild"].finditer(stripped):
        emit("perf-sql-leading-wildcard-like", bisect_right(offs, m.start()), "")
    for m in _R["orm_rand"].finditer(stripped):
        emit("perf-sql-order-by-random", bisect_right(offs, m.start()), "")
    if (pat := _ORM_UNBOUNDED.get("javascript" if lang == "typescript" else lang)) is not None:
        for m in pat.finditer(stripped):
            win = _stmt_window(stripped, m.start(), m.end())
            non_orm = lang == "python" and not _C["py_orm"].search(win)
            if not non_orm and not _R["orm_bnd"].search(win):
                emit("perf-orm-unbounded-query", bisect_right(offs, m.start()), "")
    for m in _C["orm_off"].finditer(stripped):
        if (m.group(1) or m.group(2) or "").strip() != "0":
            win = _stmt_window(stripped, m.start(), m.end())
            if _R["orm_ctx"].search(win) and not _R["keyset"].search(win):
                emit("perf-sql-deep-offset", bisect_right(offs, m.start()), "")


def _loop_body(lines: list[str], start: int, lang: str) -> str:
    end, hdr = min(len(lines), start + 40), lines[start]
    if lang == "python":
        base, body = len(hdr) - len(hdr.lstrip(" \t")), []
        for ln in lines[start + 1 : end]:
            if ln.strip() and len(ln) - len(ln.lstrip(" \t")) <= base:
                break
            body.append(ln)
        return "\n".join(body)
    opened, depth = "{" in hdr, hdr.count("{") - hdr.count("}")
    if opened and depth <= 0:
        return hdr[hdr.find("{") :]
    body, rb_depth = [], 1
    for ln in lines[start + 1 : end]:
        if lang == "ruby":
            st = ln.strip()
            rb_depth += bool(re.search(r"\b(?:do|if|unless|case|while|until|for|def)\b", st))
            rb_depth -= bool(re.match(r"^end\b", st))
            if rb_depth <= 0:
                break
            body.append(ln)
        else:
            opened, depth = opened or ("{" in ln), depth + ln.count("{") - ln.count("}")
            body.append(ln)
            if opened and depth <= 0:
                break
    return "\n".join(body)


def _has_rel_access(body: str, loop_var: str, unbatched: bool) -> bool:
    v = re.escape(loop_var)
    lazy = rf"(?:\b{v}\.\w+\.(?:all|filter|count|first|exists)\s*\(|\${v}->\w+\(\)->(?:get|first|count|all)\s*\(|\.Association\s*\([^)\n]{{1,40}}\)\.(?:Find|Count)\s*\(|\bEntry\s*\(\s*{v}\s*\)\.(?:Collection|Reference)\s*\(|\b{v}\.find_related\s*\()"
    if re.search(lazy, body):
        return True
    if not unbatched:
        return False
    prop = rf"(?:\b{v}\.([A-Za-z_]\w*)\.([A-Za-z_]\w*)|\${v}->([A-Za-z_]\w*)->([A-Za-z_]\w*))"
    java = rf"\b{v}\.get([A-Z]\w*)\s*\(\s*\)\.(?:get[A-Z]\w*|size|stream|isEmpty|iterator|forEach)\s*\("
    coll = rf"(?:\b(?:in|of|range)\s+{v}\.(\w+)|\blen\s*\(\s*{v}\.(\w+)\s*\)|\b{v}\.(\w+)\.(?:each|forEach|map|length|Count|size)\b)"
    for m in re.finditer(prop, body):
        r, a = m.group(1) or m.group(3) or "", m.group(2) or m.group(4) or ""
        if r not in _SCALAR_FIELDS and a not in _SCALAR_METHODS:
            return True
    if any(m.group(1) not in _SCALAR_FIELDS for m in re.finditer(java, body)):
        return True
    return any(
        (m.group(1) or m.group(2) or m.group(3) or "") not in _SCALAR_FIELDS
        for m in re.finditer(coll, body)
    )


def _scan_lazy_n1(
    stripped: str, cmts: list[tuple[int, str]], lang: str, offs: list[int], emit: _EmitFn
) -> None:
    for cline, ct in cmts:
        todo_hit = _R["todo"].search(ct) and _R["n1_kw"].search(ct)
        if todo_hit or (_R["miss"].search(ct) and not _R["safe_c"].search(ct)):
            emit("perf-orm-lazy-load-n-plus-one", cline, "hint comment")
    lines, queried = stripped.splitlines(), {}
    for idx, line in enumerate(lines):
        if (gm := _C["go_find"].search(line)) is not None:
            win = _stmt_window(stripped, offs[idx], offs[idx] + len(line))
            queried[gm.group(1)] = bool(_R["eager"].search(win))
        elif (am := _C["assign"].search(line)) is not None and _C["orm_rhs"].search(am.group(2)):
            win = _stmt_window(stripped, offs[idx], offs[idx] + len(line))
            eg = idx > 0 and "@EntityGraph" in lines[idx - 1]
            queried[am.group(1)] = bool(_R["eager"].search(win) or eg)
    has_lazy = any(t in stripped for t in _LAZY_TOKENS)
    any_un = any(not e for e in queried.values())
    if not has_lazy and not any_un and not _C["orm_rhs"].search(stripped):
        return
    for idx, line in enumerate(lines):
        lv, it = None, None
        for pat, rev in _LOOPS:
            if (lm := pat.search(line)) is not None:
                g1, g2 = lm.group(1).strip(), lm.group(2).strip()
                it, lv = (g1, g2) if rev else (g2, g1)
                break
        if lv is None or it is None:
            continue
        base = it.lstrip("$&").split(".", 1)[0].split("(", 1)[0].strip()
        if queried.get(base) is True:
            continue
        inline_un = bool(_C["orm_rhs"].search(it)) and not bool(_R["eager"].search(it))
        unbatched = queried.get(base) is False or inline_un
        if (unbatched or has_lazy) and _has_rel_access(_loop_body(lines, idx, lang), lv, unbatched):
            emit("perf-orm-lazy-load-n-plus-one", idx + 1, lv)


def _analyze_sql_orm(rel_path: str, source: str, language: str) -> list[dict[str, Any]]:
    """Analyze SQL files and embedded SQL/ORM code for database performance bottlenecks."""
    dot = rel_path.rfind(".")
    ext_lang = _LANG_MAP.get(rel_path[dot:].lower()) if dot != -1 else None
    lang = _LANG_MAP.get(language.strip().lower()) or ext_lang
    if lang is None or not source:
        return []
    offs = _line_offsets(source)
    stripped, cmts, segs = _strip_and_extract(source, lang, offs)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    def emit(rid: str, line: int, detail: str = "") -> None:
        if (rid, line) in seen:
            return
        seen.add((rid, line))
        vt, sev, bk, title, tzh, summ, bef, aft, gain, rem = _SPECS[rid].split("|")
        t_en, t_zh = (f"{title} ({detail})", f"{tzh}（{detail}）") if detail else (title, tzh)
        findings.append(
            _make_finding(
                rule_id=rid,
                vulnerability_type=vt,
                category="database",
                severity=sev,
                title=t_en,
                title_zh=t_zh,
                file_path=rel_path,
                line_start=line,
                line_end=line,
                symbol_name=None,
                summary=summ,
                bottleneck_kind=bk,
                complexity_before=bef,
                complexity_after=aft,
                expected_gain=gain,
                remediation=rem,
            )
        )

    _scan_sql(segs, emit)
    if lang != "sql":
        _scan_orm(stripped, lang, offs, emit)
        _scan_lazy_n1(stripped, cmts, lang, offs, emit)
    return findings
