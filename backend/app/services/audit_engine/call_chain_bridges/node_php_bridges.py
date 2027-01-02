"""TypeScript / Node.js and PHP enterprise call-chain bridges.

Zero imports from ``call_chain_engine`` (duck-types ``CallSupergraph`` helpers).

TypeScript / Node.js bridges:
- Next.js ``"use server"`` Server Actions (file-level and inline function-level):
  marks exported async actions as external entrypoints and links imported/JSX
  call sites (``action={fn}``, ``formAction={fn}``, ``useActionState``, direct
  calls) to the action symbol as ``async_task``.
- NestJS constructor & property DI (``constructor(private readonly svc: Foo)``,
  ``@Inject(...)``, ``@Module`` ``provide``/``useClass`` bindings), ``@UseGuards``
  / ``@UsePipes`` middleware & guard attachment, ``EventEmitter2``
  (``@OnEvent`` <-> ``emit``/``emitAsync`` as ``event_topic``), and Bull/BullMQ
  (``@InjectQueue``/``new Queue`` + ``queue.add``/``addBulk`` -> ``@Processor``
  ``@Process`` / ``WorkerHost.process`` / ``new Worker`` / ``queue.process`` as
  ``async_task``).

PHP bridges:
- ThinkPHP ``Route::rule/get/post/put/patch/delete/any`` -> controller action
  entrypoints (supporting ``Controller/action``, ``module/Controller/action``,
  ``Controller@action``, ``[Controller::class, 'action']``, and chained
  ``->middleware(...)``), plus ``Db::query`` / ``Db::execute`` / ``whereRaw``
  dynamic SQL metadata with strict parameterized-binding negative filtering.
- Laravel ``Job::dispatch*`` / ``Bus::dispatch*`` / ``dispatch(...)`` ->
  ``Job::handle`` (``async_task``), ``Event::listen`` / ``$listen`` /
  ``event(new FooEvent(...))`` / ``Event::dispatch`` -> ``Listener::handle``
  (``event_topic``), and Controller ``__construct`` ``$this->middleware(...)``
  (respecting ``->only(...)`` and ``->except(...)``) -> ``middleware`` edges &
  auth guard attachment.
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Protocol

    class _PhpBridgeGraph(Protocol):
        symbols: Mapping[str, Any]
        classes_by_name: Mapping[str, Sequence[str]]
        methods_by_class: Mapping[str, Mapping[str, Sequence[str]]]
        imports_by_file: Mapping[
            str, Sequence[tuple[str | None, str | None, str | None, str | None]]
        ]

# ---------------------------------------------------------------------------
# Shared TS / Node.js patterns
# ---------------------------------------------------------------------------
_USE_SERVER_LINE_RE = re.compile(r"""^\s*['"]use server['"]\s*;?\s*(?://.*)?$""")
_TS_EXPORT_ASYNC_RE = re.compile(
    r"\bexport\s+(?:default\s+)?(?:async\s+function\b|"
    r"(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*async\b)"
)
_TS_EXPORT_LIST_RE = re.compile(r"\bexport\s*\{([^}]+)\}")
_TS_EXPORT_DEFAULT_ID_RE = re.compile(r"\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;?")

_NEXT_JSX_ACTION_RE = re.compile(
    r"\b(?:action|formAction)\s*=\s*\{\s*(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\}"
)
_NEXT_HOOK_ACTION_RE = re.compile(
    r"\b(?:useActionState|useFormState)\s*\(\s*(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)"
)
_TS_CALL_SITE_RE = re.compile(r"\b(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(")

_NEST_INJECT_PARAM_RE = re.compile(
    r"@Inject\s*\(\s*([^)]+?)\s*\)\s*"
    r"(?:(?:private|protected|public|readonly)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*[!?]?(?:\s*:\s*([A-Za-z_$][\w$]*))?"
)
_NEST_CTOR_PROP_RE = re.compile(
    r"(?:(?:private|protected|public|readonly)\s+)+([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)"
)
_NEST_CTOR_PARAM_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)")
_NEST_THIS_ASSIGN_VAR_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?")
_NEST_THIS_CALL_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(")
_NEST_PROVIDER_OBJ_RE = re.compile(
    r"\{\s*provide\s*:\s*(['\"`]?[A-Za-z_$][\w$.:-]*['\"`]?)\s*,\s*useClass\s*:\s*([A-Za-z_$][\w$]*)",
    re.S,
)
_NEST_USE_GUARDS_RE = re.compile(r"@UseGuards\s*\(([^)]+)\)")
_NEST_USE_PIPES_RE = re.compile(r"@UsePipes\s*\(([^)]+)\)")
_NEST_ROUTE_DEC_RE = re.compile(r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(")

_NEST_ON_EVENT_SINGLE_RE = re.compile(r"""@OnEvent\s*\(\s*(['"`])([^'"`${}]{1,120})\1""")
_NEST_ON_EVENT_ARRAY_RE = re.compile(r"@OnEvent\s*\(\s*\[([^\]]+)\]")
_NEST_ON_EVENT_CONST_RE = re.compile(r"@OnEvent\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]")
_NEST_EMIT_LITERAL_RE = re.compile(r"""\b(?:emit|emitAsync)\s*\(\s*(['"`])([^'"`${}]{1,120})\1""")
_NEST_EMIT_CONST_RE = re.compile(r"\b(?:emit|emitAsync)\s*\(\s*([A-Z][A-Z0-9_]*)\s*[,)]")
_TS_CONST_STR_RE = re.compile(
    r"""\b(?:const|readonly)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`])([^'"`${}]{1,120})\2"""
)

_BULL_INJECT_QUEUE_RE = re.compile(
    r"""@InjectQueue\s*\(\s*(['"`])([^'"`]+)\1\s*\)\s*(?:(?:private|protected|public|readonly)\s+)*([A-Za-z_$][\w$]*)"""
)
_BULL_NEW_QUEUE_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+Queue\s*\(\s*(['"`])([^'"`]+)\2"""
)
_BULL_THIS_QUEUE_RE = re.compile(
    r"""\bthis\.([A-Za-z_$][\w$]*)\s*=\s*new\s+Queue\s*\(\s*(['"`])([^'"`]+)\2"""
)
_BULL_PROCESSOR_RE = re.compile(
    r"""@Processor\s*\(\s*(?:['"`]([^'"`]+)['"`]|\{[^}]*name\s*:\s*['"`]([^'"`]+)['"`])"""
)
_BULL_PROCESS_DEC_RE = re.compile(
    r"""@Process\s*\(\s*(?:(?:['"`]([^'"`]+)['"`]|\{[^}]*name\s*:\s*['"`]([^'"`]+)['"`]))?\s*\)"""
)
_BULL_QUEUE_ADD_RE = re.compile(r"""\b(?:this\.)?([A-Za-z_$][\w$]*)\.(add|addBulk)\s*\(""")
_BULL_NEW_WORKER_RE = re.compile(r"""\bnew\s+Worker\s*(?:<[^>]*>)?\s*\(\s*(['"`])([^'"`]+)\1\s*,""")
_BULL_QUEUE_PROCESS_RE = re.compile(r"\b(?:this\.)?([A-Za-z_$][\w$]*)\.process\s*\(")

_TS_ZOD_PARSE_RE = re.compile(r"(?:\.safeParse\s*\(|\b(?:z\.|[A-Za-z_]\w*Schema\.)parse\s*\()")
_TS_PRISMA_SAFE_RE = re.compile(
    r"\bprisma\.[A-Za-z_]\w*\.(?:findUnique|findFirst|findMany|create|update|delete|upsert|count)\s*\("
    r"|\bPrisma\.sql\s*`"
)
_TS_PRISMA_UNSAFE_RE = re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(")

# ---------------------------------------------------------------------------
# PHP ThinkPHP & Laravel patterns
# ---------------------------------------------------------------------------
_PHP_ROUTE_RE = re.compile(
    r"\bRoute::(rule|get|post|put|patch|delete|any|match)\s*\(",
    re.I,
)
_PHP_ROUTE_MW_RE = re.compile(r"->middleware\s*\(([^)]+)\)")
_PHP_STATIC_SQL_CALL_RE = re.compile(
    r"(?:\\?Db::(query|execute)|->(whereRaw|havingRaw|orderRaw|selectRaw))\s*\("
)
_PHP_SQL_VAR_ASSIGN_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*([^;]+);")
_PHP_PREPARE_RE = re.compile(r"->prepare\s*\(\s*(['\"])([^'\"]*)\1\s*\)")
_PHP_SAFE_GUARD_RE = re.compile(r"\b(?:basename|escapeshellarg|escapeshellcmd|in_array)\s*\(")

_LARAVEL_JOB_STATIC_DISPATCH_RE = re.compile(
    r"(?:\\?[A-Za-z_\\][\w\\]*\\)?([A-Z][A-Za-z0-9_]*)::(?:dispatch|dispatchSync|dispatchAfterResponse|dispatchIf|dispatchUnless)\s*\("
)
_LARAVEL_BUS_DISPATCH_RE = re.compile(
    r"\b(?:(?:Bus|Queue)::(?:dispatch|dispatchSync|dispatchNow|push)|(?:\$this->)?dispatch(?:_sync|_now)?)\s*\("
)
_LARAVEL_BUS_CHAIN_RE = re.compile(r"\bBus::chain\s*\(\s*\[([^\]]+)\]")
_PHP_NEW_CLASS_RE = re.compile(r"\bnew\s+\\?([A-Za-z_\\][\w\\]*)\s*\(")
_PHP_VAR_NEW_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*new\s+\\?([A-Za-z_\\][\w\\]*)\s*\(")

_LARAVEL_EVENT_LISTEN_RE = re.compile(r"\bEvent::listen\s*\(")
_LARAVEL_EVENT_CALL_RE = re.compile(r"\b(?:event|Event::dispatch)\s*\(")
_LARAVEL_LISTEN_MAP_RE = re.compile(
    r"\\?([A-Za-z_\\][\w\\]*)::class\s*=>\s*\[([^\]]+)\]",
    re.S,
)
_LARAVEL_CTRL_MW_RE = re.compile(r"\$this->middleware\s*\(")
_LARAVEL_KERNEL_ALIAS_RE = re.compile(
    r"""['"]([A-Za-z_][\w.:-]*)['"]\s*=>\s*\\?([A-Za-z_\\][\w\\]*)::class"""
)
_LARAVEL_AUTH_MW_RE = re.compile(
    r"(?:^|:|\.)(?:auth|sanctum|passport|verified|can|role|permission|jwt|admin|guard|signed)\b"
    r"|(?:Auth|Guard|Permission|Role|Jwt|Admin|Verify|Authorize)",
    re.I,
)
_PHP_TYPE_HINT_RE = re.compile(r"\??\\?([A-Z][A-Za-z0-9_\\]*)\s+\$[A-Za-z_]\w*")

_SKIP_CALLEE_NAMES = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "throw",
        "new",
        "typeof",
        "await",
        "async",
        "function",
        "console",
        "log",
        "error",
        "warn",
        "info",
        "debug",
        "Promise",
        "Array",
        "Object",
        "String",
        "Number",
        "Boolean",
        "JSON",
        "Date",
        "Math",
        "Error",
        "Map",
        "Set",
        "require",
        "import",
    }
)


def _add_edge(
    graph: Any,
    src_id: str,
    dst_id: str,
    edge_kind: str,
    line: int,
    *,
    confidence: float = 0.85,
    detail: str = "",
    evidence: str = "",
    approximate: bool = False,
    upgrade_direct: bool = False,
    record_middleware: bool | None = None,
) -> bool:
    if src_id == dst_id:
        return False
    add_bridge = getattr(graph, "add_bridge_edge", None)
    if callable(add_bridge):
        return bool(
            add_bridge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=detail,
                evidence=evidence,
                approximate=approximate,
                upgrade_direct=upgrade_direct,
                record_middleware=record_middleware,
            )
        )
    rendered = detail
    if evidence and evidence not in rendered:
        rendered = f"{rendered} ({evidence})" if rendered else evidence
    if approximate and "[approximate]" not in rendered:
        rendered = f"{rendered} [approximate]" if rendered else "[approximate]"
    upgrade = getattr(graph, "_upgrade_or_add_edge", None)
    if callable(upgrade):
        added = bool(
            upgrade(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=rendered,
            )
        )
        should_record_mw = (
            edge_kind == "middleware" if record_middleware is None else record_middleware
        )
        if added and should_record_mw and hasattr(graph, "_route_middleware"):
            mw_list = graph._route_middleware[src_id]
            if dst_id not in mw_list:
                mw_list.append(dst_id)
        return added
    return False


def _add_guard(
    graph: Any,
    symbol_id: str,
    *,
    kind: str,
    file_path: str,
    line: int,
    symbol: str = "",
    detail: str = "",
) -> None:
    fn = getattr(graph, "add_bridge_guard", None)
    if callable(fn):
        fn(
            symbol_id,
            kind=kind,
            file_path=file_path,
            line=line,
            symbol=symbol,
            detail=detail,
        )


def _record_metadata(graph: Any, bucket: str, item: dict[str, Any]) -> None:
    meta = getattr(graph, "_bridge_metadata", None)
    if meta is None:
        meta = {}
        try:
            graph._bridge_metadata = meta
        except AttributeError:
            return
    entries = meta.setdefault(bucket, [])
    if item not in entries:
        entries.append(item)


def _file_symbols(graph: Any, syms_by_file: dict[str, list[Any]], rel: str) -> list[Any]:
    raw = syms_by_file.get(rel)
    if raw:
        if isinstance(raw[0], str):
            return [graph.symbols[sid] for sid in raw if sid in graph.symbols]
        return list(raw)
    return [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]


def _get_lines(graph: Any, file_lines: dict[str, list[str]], rel: str) -> list[str]:
    lines = file_lines.get(rel)
    if lines is not None:
        return lines
    reader = getattr(graph, "_read_lines", None)
    return reader(rel) if callable(reader) else []


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Extract content inside balanced ``(...)`` starting at ``open_idx``; returns ``(inner, close_idx)``."""
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    close_idx = open_idx
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if in_quote is not None:
            if depth >= 1:
                buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            if depth >= 1:
                buf.append(ch)
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                close_idx = idx
                break
        if depth >= 1:
            buf.append(ch)
    return "".join(buf), close_idx


def _split_top_level_args(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in text:
        if in_quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_php_type(name: str) -> str:
    cleaned = name.strip().lstrip("?\\")
    return cleaned.rsplit("\\", 1)[-1].strip()


def _strip_quotes(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"', "`"}:
        return s[1:-1]
    return s


def _is_static_php_string_expr(expr: str) -> bool:
    """Return True iff ``expr`` is a single static PHP string literal without interpolation or concat."""
    s = expr.strip()
    if len(s) < 2 or s[0] not in {"'", '"'} or s[-1] != s[0]:
        return False
    quote = s[0]
    escaped = False
    for idx in range(1, len(s) - 1):
        ch = s[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == quote:
            # Closing quote appeared before the end -> concatenation or multiple tokens.
            return False
        if quote == '"' and ch == "$":
            nxt = s[idx + 1] if idx + 1 < len(s) - 1 else ""
            if nxt.isalpha() or nxt in {"_", "{"}:
                return False
        if quote == '"' and ch == "{" and idx + 1 < len(s) - 1 and s[idx + 1] == "$":
            return False
    return True


def _resolve_php_class_id(graph: _PhpBridgeGraph, from_file: str, raw_name: str) -> str | None:
    clean = _strip_php_type(raw_name)
    if not clean:
        return None
    imported = {res for _, _, _, res in graph.imports_by_file.get(from_file, ()) if res}
    cands = [
        cid for cid in graph.classes_by_name.get(clean, ()) if graph.symbols[cid].language == "php"
    ]
    if not cands:
        # ThinkPHP convention: route 'user/search' may target `User` or `UserController`.
        lower_targets = {clean.lower(), f"{clean.lower()}controller"}
        cands = [
            cid
            for cname, cids in graph.classes_by_name.items()
            if cname.lower() in lower_targets
            for cid in cids
            if graph.symbols[cid].language == "php"
        ]
    if not cands:
        return None
    for cid in cands:
        if graph.symbols[cid].file_path == from_file:
            return cid
    for cid in cands:
        if graph.symbols[cid].file_path in imported:
            return cid
    return cands[0]


def _resolve_php_method_id(
    graph: _PhpBridgeGraph,
    from_file: str,
    raw_class: str,
    method_name: str,
    *,
    fallback_methods: tuple[str, ...] = (),
) -> str | None:
    cid = _resolve_php_class_id(graph, from_file, raw_class)
    if cid is None:
        return None
    methods = graph.methods_by_class.get(cid, {})
    for mname in (method_name, *fallback_methods):
        mids = methods.get(mname, ())
        if mids:
            return mids[0]
        # PHP method names are case-insensitive.
        for existing_name, existing_mids in methods.items():
            if existing_name.lower() == mname.lower() and existing_mids:
                return existing_mids[0]
    return None


def _file_has_top_level_use_server(lines: list[str]) -> bool:
    in_block_comment = False
    for raw in lines[:30]:
        line = raw.strip()
        if not line:
            continue
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
            continue
        if line.startswith("//"):
            continue
        if line.startswith("/*"):
            if "*/" not in line[2:]:
                in_block_comment = True
            continue
        return bool(_USE_SERVER_LINE_RE.match(raw))
    return False


def _symbol_has_inline_use_server(lines: list[str], sym: Any) -> bool:
    start = max(0, sym.line_start - 1)
    end = min(len(lines), sym.line_end, sym.line_start + 5)
    for idx in range(start, end):
        if _USE_SERVER_LINE_RE.match(lines[idx]):
            return True
    return False


def _wildcard_event_matches(pattern: str, topic: str) -> bool:
    if pattern == "**":
        return True
    parts = pattern.split(".")
    regex_parts: list[str] = []
    for p in parts:
        if p == "**":
            regex_parts.append(r".+")
        elif p == "*":
            regex_parts.append(r"[^.]+")
        else:
            regex_parts.append(re.escape(p))
    return bool(re.fullmatch(r"\.".join(regex_parts), topic))


def _decorator_blob(sym: Any, lines: list[str], lookback: int = 4) -> str:
    decs = " ".join(str(d) for d in sym.decorators)
    prefix_lines: list[str] = []
    idx = sym.line_start - 2
    steps = 0
    while idx >= 0 and steps < lookback:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//"):
            idx -= 1
            continue
        if stripped.startswith("@"):
            prefix_lines.append(lines[idx])
            idx -= 1
            steps += 1
            continue
        break
    prefix_lines.reverse()
    cur_line = lines[sym.line_start - 1] if 0 < sym.line_start <= len(lines) else ""
    return "\n".join(filter(None, [decs, *prefix_lines, cur_line, sym.signature]))


def _extract_inline_callback_targets(
    graph: Any,
    rel: str,
    body_text: str,
    caller_id: str | None,
) -> list[str]:
    targets: list[str] = []
    imported = {res for _, _, _, res in graph.imports_by_file.get(rel, ()) if res}
    for m in _TS_CALL_SITE_RE.finditer(body_text):
        callee = m.group(2)
        if callee in _SKIP_CALLEE_NAMES:
            continue
        cand = graph._find_preferred_symbol(rel, callee)
        if not cand or cand == caller_id:
            continue
        csym = graph.symbols[cand]
        if csym.kind not in {"function", "method"} or csym.family != "javascript":
            continue
        if csym.file_path == rel or csym.file_path in imported:
            if cand not in targets:
                targets.append(cand)
    return targets


# ---------------------------------------------------------------------------
# TypeScript / Node.js enterprise bridges
# ---------------------------------------------------------------------------
def _apply_ts_node_bridges(
    graph: Any,
    ts_files: list[tuple[str, list[Any], list[str]]],
    *,
    max_impls: int,
) -> None:
    if not ts_files:
        return

    # 1. Next.js "use server" Server Actions discovery.
    server_actions_by_file: dict[str, dict[str, str]] = defaultdict(dict)  # file -> {name: sid}
    server_action_defaults: dict[str, str] = {}  # file -> default action sid
    all_server_actions_by_name: dict[str, list[str]] = defaultdict(list)
    inline_actions_by_file: dict[str, dict[str, str]] = defaultdict(dict)

    # 2. NestJS @Module provider token -> concrete class map & const string tables.
    nest_token_to_class: dict[str, str] = {}
    ts_consts_by_file: dict[str, dict[str, str]] = defaultdict(dict)

    # 3. NestJS EventEmitter2 emitters & @OnEvent listeners.
    nest_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    nest_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    nest_wildcard_listeners: list[tuple[str, str, int]] = []

    # 4. Bull / BullMQ queue producers & consumers.
    # producer: (caller_id, rel, lineno, queue_name, job_name)
    bull_producers: list[tuple[str, str, int, str, str]] = []
    # consumer: (queue_name, job_name, target_sid, is_inline_approx)
    bull_consumers: list[tuple[str, str, str, bool]] = []
    file_queue_vars: dict[tuple[str, str], str] = {}  # (rel, var_name) -> queue_name
    class_queue_fields: dict[tuple[str, str], str] = {}  # (class_id, field_name) -> queue_name
    global_queue_vars: dict[str, str] = {}

    # Pass A: Collect module-level providers, constants, queue declarations, and Next.js Server Actions.
    for rel, syms, lines in ts_files:
        source = "\n".join(lines)

        for cname, _q, cval in _TS_CONST_STR_RE.findall(source):
            ts_consts_by_file[rel][cname] = cval

        for raw_token, use_cls in _NEST_PROVIDER_OBJ_RE.findall(source):
            clean_tok = _strip_quotes(raw_token)
            if clean_tok and use_cls in graph.classes_by_name:
                nest_token_to_class[clean_tok] = use_cls

        for qvar, _q, qname in _BULL_NEW_QUEUE_RE.findall(source):
            file_queue_vars[(rel, qvar)] = qname
            global_queue_vars.setdefault(qvar, qname)

        # Next.js "use server" detection.
        file_is_use_server = _file_has_top_level_use_server(lines)
        reexported_names: set[str] = set()
        default_export_name: str | None = None
        if file_is_use_server:
            for exp_list in _TS_EXPORT_LIST_RE.findall(source):
                for part in exp_list.split(","):
                    tok = part.strip().split(" as ")[0].strip()
                    if tok:
                        reexported_names.add(tok)
            if m_def := _TS_EXPORT_DEFAULT_ID_RE.search(source):
                default_export_name = m_def.group(1)

        for sym in syms:
            if sym.kind not in {"function", "method"} or sym.is_declaration:
                continue
            header_slice = "\n".join(
                lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_start + 2)]
            )
            if file_is_use_server and sym.parent_name is None:
                is_exported = (
                    bool(_TS_EXPORT_ASYNC_RE.search(header_slice))
                    or bool(re.search(r"\bexport\b", header_slice))
                    or sym.name in reexported_names
                    or sym.name == default_export_name
                )
                is_async = bool(re.search(r"\basync\b", sym.signature + "\n" + header_slice))
                if is_exported and is_async:
                    sym.is_entrypoint = True
                    server_actions_by_file[rel][sym.name] = sym.symbol_id
                    all_server_actions_by_name[sym.name].append(sym.symbol_id)
                    if "export default" in header_slice or sym.name == default_export_name:
                        server_action_defaults[rel] = sym.symbol_id
            elif _symbol_has_inline_use_server(lines, sym):
                sym.is_entrypoint = True
                inline_actions_by_file[rel][sym.name] = sym.symbol_id
                if sym.parent_name is None:
                    server_actions_by_file[rel][sym.name] = sym.symbol_id
                    all_server_actions_by_name[sym.name].append(sym.symbol_id)

    # Pass B: Per-file NestJS DI, Guards, EventEmitter2, Bull/BullMQ, and Next.js client bindings.
    for rel, syms, lines in ts_files:
        source = "\n".join(lines)
        consts = ts_consts_by_file.get(rel, {})
        local_classes = {
            sym.name: sym.symbol_id for sym in syms if sym.kind in {"class", "interface"}
        }

        # --- NestJS Constructor & @Inject DI + @UseGuards/@UsePipes + @Processor/@Process + @OnEvent ---
        for _cname, cid in local_classes.items():
            cnode = graph.symbols[cid]
            class_chunk = "\n".join(
                lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
            )
            c_blob = _decorator_blob(cnode, lines)
            di_fields: dict[str, list[str]] = defaultdict(list)

            def _record_ts_di(
                field_name: str,
                type_name: str,
                _cid: str = cid,
                _di_fields: dict[str, list[str]] = di_fields,
            ) -> None:
                clean = type_name.strip()
                if not clean or clean not in graph.classes_by_name:
                    return
                if clean not in _di_fields[field_name]:
                    _di_fields[field_name].append(clean)
                if hasattr(graph, "_di_field_types"):
                    existing = graph._di_field_types[(_cid, field_name)]
                    if clean not in existing:
                        existing.append(clean)

            # @InjectQueue on constructor / class fields
            for _q, qname, fname in _BULL_INJECT_QUEUE_RE.findall(class_chunk):
                class_queue_fields[(cid, fname)] = qname
            for fname, _q, qname in _BULL_THIS_QUEUE_RE.findall(class_chunk):
                class_queue_fields[(cid, fname)] = qname

            # @Inject(Token) on properties or constructor params
            for raw_tok, fname, declared_type in _NEST_INJECT_PARAM_RE.findall(class_chunk):
                tok = _strip_quotes(raw_tok)
                resolved_cls = nest_token_to_class.get(tok)
                if resolved_cls:
                    _record_ts_di(fname, resolved_cls)
                elif tok in graph.classes_by_name:
                    _record_ts_di(fname, tok)
                if declared_type:
                    _record_ts_di(fname, declared_type)

            # Class-level and constructor parameter properties (private readonly svc: FooService)
            for fname, tname in _NEST_CTOR_PROP_RE.findall(class_chunk):
                _record_ts_di(fname, tname)

            # Constructor parameter -> `this.field = param` bindings
            for ctor_id in graph.methods_by_class.get(cid, {}).get("constructor", ()):
                csym = graph.symbols[ctor_id]
                ctor_body = "\n".join(
                    lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                )
                param_types: dict[str, str] = {}
                if paren := re.search(r"\((.*)\)", csym.signature, re.S):
                    for pname, tname in _NEST_CTOR_PARAM_RE.findall(paren.group(1)):
                        if tname in graph.classes_by_name:
                            param_types[pname] = tname
                for fname, rhs in _NEST_THIS_ASSIGN_VAR_RE.findall(ctor_body):
                    if rhs in param_types:
                        _record_ts_di(fname, param_types[rhs])

            # Class-level @UseGuards / @UsePipes
            class_guards: list[tuple[str, int]] = []
            class_pipes: list[tuple[str, int]] = []
            for gm in _NEST_USE_GUARDS_RE.finditer(c_blob):
                class_guards.append((gm.group(1).strip(), cnode.line_start))
            for pm in _NEST_USE_PIPES_RE.finditer(c_blob):
                class_pipes.append((pm.group(1).strip(), cnode.line_start))

            # @Processor('queue-name')
            proc_queue = ""
            if proc_m := _BULL_PROCESSOR_RE.search(c_blob):
                proc_queue = (proc_m.group(1) or proc_m.group(2) or "").strip()

            has_explicit_process_dec = False
            class_methods = [
                graph.symbols[mid]
                for mlist in graph.methods_by_class.get(cid, {}).values()
                for mid in mlist
            ]

            for msym in class_methods:
                mid = msym.symbol_id
                m_blob = _decorator_blob(msym, lines)
                m_lines = lines[max(0, msym.line_start - 1) : min(len(lines), msym.line_end)]

                # Wire `this.<di_field>.<method>(...)` calls directly so DI bindings work
                # regardless of bridge execution order.
                if di_fields:
                    for offset, bline in enumerate(m_lines):
                        call_line = msym.line_start + offset
                        for fname, callee_m in _NEST_THIS_CALL_RE.findall(bline):
                            for tname in di_fields.get(fname, ()):
                                type_ids = graph._resolve_type_ids(rel, tname, "javascript")
                                for tid in type_ids:
                                    target_mids = list(
                                        graph.methods_by_class.get(tid, {}).get(callee_m, ())
                                    )
                                    if target_mids:
                                        for tmid in target_mids[:max_impls]:
                                            _add_edge(
                                                graph,
                                                mid,
                                                tmid,
                                                "di_binding",
                                                call_line,
                                                confidence=0.88,
                                                detail=f"nest_di:{fname}->{tname}.{callee_m}",
                                                upgrade_direct=True,
                                            )
                                    else:
                                        for sub_id in graph.class_impls.get(tid, ())[:max_impls]:
                                            for sub_mid in graph.methods_by_class.get(
                                                sub_id, {}
                                            ).get(callee_m, ()):
                                                _add_edge(
                                                    graph,
                                                    mid,
                                                    sub_mid,
                                                    "di_binding",
                                                    call_line,
                                                    confidence=0.78,
                                                    detail=f"nest_di:{fname}->{graph.symbols[sub_id].name}.{callee_m}",
                                                    upgrade_direct=True,
                                                )

                # NestJS @UseGuards / @UsePipes on route handlers or guarded methods
                method_guards = list(class_guards)
                for gm in _NEST_USE_GUARDS_RE.finditer(m_blob):
                    method_guards.append((gm.group(1).strip(), msym.line_start))
                method_pipes = list(class_pipes)
                for pm in _NEST_USE_PIPES_RE.finditer(m_blob):
                    method_pipes.append((pm.group(1).strip(), msym.line_start))

                is_route_method = bool(_NEST_ROUTE_DEC_RE.search(m_blob)) or msym.is_entrypoint
                if is_route_method or _NEST_USE_GUARDS_RE.search(m_blob):
                    for raw_g, gline in method_guards:
                        _add_guard(
                            graph,
                            mid,
                            kind="auth_check",
                            file_path=rel,
                            line=gline,
                            symbol=msym.qualified_name,
                            detail=f"@UseGuards({raw_g[:100]})",
                        )
                        for part in raw_g.split(","):
                            tok = part.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if not tok or not re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                continue
                            target_id = None
                            for gcid in graph.classes_by_name.get(tok, ()):
                                can_act = graph.methods_by_class.get(gcid, {}).get(
                                    "canActivate", ()
                                )
                                target_id = can_act[0] if can_act else gcid
                                break
                            if target_id is None:
                                target_id = graph._find_preferred_symbol(rel, tok)
                            if target_id and target_id != mid:
                                _add_edge(
                                    graph,
                                    mid,
                                    target_id,
                                    "middleware",
                                    gline,
                                    confidence=0.9,
                                    detail=f"nest_guard:{tok}",
                                    record_middleware=True,
                                )
                if is_route_method or _NEST_USE_PIPES_RE.search(m_blob):
                    for raw_p, pline in method_pipes:
                        if re.search(r"Validation|Zod|Parse|Sanitize|Pipe", raw_p, re.I):
                            _add_guard(
                                graph,
                                mid,
                                kind="sanitizer",
                                file_path=rel,
                                line=pline,
                                symbol=msym.qualified_name,
                                detail=f"@UsePipes({raw_p[:100]})",
                            )

                # NestJS EventEmitter2 @OnEvent(...)
                on_event_topics: list[str] = []
                for _q, topic in _NEST_ON_EVENT_SINGLE_RE.findall(m_blob):
                    on_event_topics.append(topic.strip())
                for arr_body in _NEST_ON_EVENT_ARRAY_RE.findall(m_blob):
                    for _q, topic in re.findall(r"""(['"`])([^'"`${}]{1,120})\1""", arr_body):
                        on_event_topics.append(topic.strip())
                for const_name in _NEST_ON_EVENT_CONST_RE.findall(m_blob):
                    if const_name in consts:
                        on_event_topics.append(consts[const_name])
                for topic in dict.fromkeys(t for t in on_event_topics if t):
                    if "*" in topic:
                        nest_wildcard_listeners.append((topic, mid, msym.line_start))
                    else:
                        nest_listeners[topic].append((mid, msym.line_start))

                # Bull @Process('job') / @Process()
                for pm in _BULL_PROCESS_DEC_RE.finditer(m_blob):
                    has_explicit_process_dec = True
                    job_name = (pm.group(1) or pm.group(2) or "").strip()
                    bull_consumers.append((proc_queue, job_name, mid, False))

            # BullMQ WorkerHost: @Processor('queue') class with `process(job)` method
            if proc_queue and not has_explicit_process_dec:
                for pmid in graph.methods_by_class.get(cid, {}).get("process", ()):
                    if not graph.symbols[pmid].is_declaration:
                        bull_consumers.append((proc_queue, "", pmid, False))

        # --- Per-symbol Zod / Prisma safe sanitizer guards ---
        for sym in syms:
            if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                continue
            body_text = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
            if m := _TS_ZOD_PARSE_RE.search(body_text):
                ln = sym.line_start + body_text.count("\n", 0, m.start())
                _add_guard(
                    graph,
                    sym.symbol_id,
                    kind="sanitizer",
                    file_path=rel,
                    line=ln,
                    symbol=sym.qualified_name,
                    detail="zod_validation",
                )
            if _TS_PRISMA_SAFE_RE.search(body_text) and not _TS_PRISMA_UNSAFE_RE.search(body_text):
                m = _TS_PRISMA_SAFE_RE.search(body_text)
                assert m is not None
                ln = sym.line_start + body_text.count("\n", 0, m.start())
                _add_guard(
                    graph,
                    sym.symbol_id,
                    kind="sanitizer",
                    file_path=rel,
                    line=ln,
                    symbol=sym.qualified_name,
                    detail="prisma_parameterized_query",
                )

        # --- EventEmitter2 emit / emitAsync calls ---
        for lineno, line_text in enumerate(lines, 1):
            for _q, topic in _NEST_EMIT_LITERAL_RE.findall(line_text):
                caller = graph._enclosing_symbol(rel, lineno)
                if caller is not None:
                    nest_emitters[topic.strip()].append((caller.symbol_id, lineno))
            for const_name in _NEST_EMIT_CONST_RE.findall(line_text):
                if const_name in consts:
                    caller = graph._enclosing_symbol(rel, lineno)
                    if caller is not None:
                        nest_emitters[consts[const_name]].append((caller.symbol_id, lineno))

        # --- Bull / BullMQ queue.add / addBulk producers ---
        for m in _BULL_QUEUE_ADD_RE.finditer(source):
            qvar, method_name = m.groups()
            lineno = source.count("\n", 0, m.start()) + 1
            caller = graph._enclosing_symbol(rel, lineno)
            if caller is None:
                continue
            args_text, _ = _extract_balanced_parens(source, m.end() - 1)
            qname = ""
            if caller.parent_name and caller.parent_name in local_classes:
                qname = class_queue_fields.get((local_classes[caller.parent_name], qvar), "")
            if not qname:
                qname = file_queue_vars.get((rel, qvar), "") or global_queue_vars.get(qvar, "")

            if method_name == "addBulk":
                job_names = [
                    j.strip()
                    for _q, j in re.findall(r"""name\s*:\s*(['"`])([^'"`]+)\1""", args_text)
                ]
                for jname in job_names or [""]:
                    bull_producers.append((caller.symbol_id, rel, lineno, qname, jname))
            else:
                args = _split_top_level_args(args_text)
                jname = ""
                if args and re.match(r"""^['"`][^'"`${}]+['"`]$""", args[0]):
                    jname = _strip_quotes(args[0]).strip()
                elif args and args[0] in consts:
                    jname = consts[args[0]]
                if qname or jname:
                    bull_producers.append((caller.symbol_id, rel, lineno, qname, jname))

        # --- BullMQ `new Worker('queue', handlerOrArrow)` consumers ---
        for m in _BULL_NEW_WORKER_RE.finditer(source):
            qname = m.group(2).strip()
            lineno = source.count("\n", 0, m.start()) + 1
            open_paren = source.find("(", m.start())
            if open_paren < 0:
                continue
            args_text, _ = _extract_balanced_parens(source, open_paren)
            args = _split_top_level_args(args_text)
            if len(args) < 2:
                continue
            handler_arg = args[1].strip()
            encl = graph._enclosing_symbol(rel, lineno)
            if re.match(r"^(?:this\.)?[A-Za-z_$][\w$.]*$", handler_arg):
                hname = handler_arg.rsplit(".", 1)[-1]
                hsid = graph._find_preferred_symbol(rel, hname)
                if hsid:
                    bull_consumers.append((qname, "", hsid, False))
            else:
                # Inline arrow / function expression callback.
                callees = _extract_inline_callback_targets(
                    graph, rel, handler_arg, encl.symbol_id if encl else None
                )
                for csid in callees[:max_impls]:
                    bull_consumers.append((qname, "", csid, True))
                if encl is not None and not callees:
                    bull_consumers.append((qname, "", encl.symbol_id, True))

        # --- Bull `queue.process(['job',] handlerOrArrow)` consumers ---
        for m in _BULL_QUEUE_PROCESS_RE.finditer(source):
            qvar = m.group(1)
            lineno = source.count("\n", 0, m.start()) + 1
            encl = graph._enclosing_symbol(rel, lineno)
            args_text, _ = _extract_balanced_parens(source, m.end() - 1)
            args = _split_top_level_args(args_text)
            if not args:
                continue
            qname = ""
            if encl and encl.parent_name and encl.parent_name in local_classes:
                qname = class_queue_fields.get((local_classes[encl.parent_name], qvar), "")
            if not qname:
                qname = file_queue_vars.get((rel, qvar), "") or global_queue_vars.get(qvar, "")
            jname = ""
            handler_arg = args[-1].strip()
            if len(args) >= 2 and re.match(r"""^['"`][^'"`${}]+['"`]$""", args[0]):
                jname = _strip_quotes(args[0]).strip()
            if not qname and not jname:
                continue
            if re.match(r"^(?:this\.)?[A-Za-z_$][\w$.]*$", handler_arg):
                hname = handler_arg.rsplit(".", 1)[-1]
                hsid = graph._find_preferred_symbol(rel, hname)
                if hsid:
                    bull_consumers.append((qname, jname, hsid, False))
            else:
                callees = _extract_inline_callback_targets(
                    graph, rel, handler_arg, encl.symbol_id if encl else None
                )
                for csid in callees[:max_impls]:
                    bull_consumers.append((qname, jname, csid, True))
                if encl is not None and not callees:
                    bull_consumers.append((qname, jname, encl.symbol_id, True))

        # --- Next.js Server Action client / imported call site linking ---
        if server_actions_by_file or inline_actions_by_file:
            local_action_map: dict[str, str] = dict(inline_actions_by_file.get(rel, {}))
            namespace_action_map: dict[str, dict[str, str]] = {}

            for mod, imp_name, alias, resolved in graph.imports_by_file.get(rel, ()):
                target_file = resolved
                if not target_file and mod:
                    clean_mod = re.sub(r"^[@~]/", "", mod.strip()).lstrip("./")
                    for candidate_file in server_actions_by_file:
                        stem = posixpath.splitext(candidate_file)[0]
                        if stem == clean_mod or stem.endswith("/" + clean_mod):
                            target_file = candidate_file
                            break
                if target_file and target_file in server_actions_by_file:
                    file_actions = server_actions_by_file[target_file]
                    if imp_name == "*" and alias:
                        namespace_action_map[alias] = file_actions
                    elif imp_name == "default" and alias:
                        def_sid = server_action_defaults.get(target_file)
                        if def_sid:
                            local_action_map[alias] = def_sid
                    elif imp_name and imp_name in file_actions:
                        local_action_map[alias or imp_name] = file_actions[imp_name]
                elif imp_name and len(all_server_actions_by_name.get(imp_name, ())) == 1:
                    local_action_map[alias or imp_name] = all_server_actions_by_name[imp_name][0]

            if local_action_map or namespace_action_map:
                for lineno, line_text in enumerate(lines, 1):
                    stripped_line = line_text.lstrip()
                    if stripped_line.startswith(("import ", "export ")):
                        continue
                    is_fn_decl = bool(re.match(r"^(?:async\s+)?function\b", stripped_line))
                    caller = graph._enclosing_symbol(rel, lineno)
                    if caller is None:
                        continue
                    matched_sids: list[str] = []
                    pats = (
                        (_NEXT_JSX_ACTION_RE, _NEXT_HOOK_ACTION_RE)
                        if is_fn_decl
                        else (_NEXT_JSX_ACTION_RE, _NEXT_HOOK_ACTION_RE, _TS_CALL_SITE_RE)
                    )
                    for pat in pats:
                        for ns, ident in pat.findall(line_text):
                            if ns and ns in namespace_action_map:
                                sid = namespace_action_map[ns].get(ident)
                                if sid:
                                    matched_sids.append(sid)
                            elif not ns and ident in local_action_map:
                                matched_sids.append(local_action_map[ident])
                    for action_sid in dict.fromkeys(matched_sids):
                        if action_sid != caller.symbol_id:
                            action_sym = graph.symbols[action_sid]
                            _add_edge(
                                graph,
                                caller.symbol_id,
                                action_sid,
                                "async_task",
                                lineno,
                                confidence=0.9,
                                detail=f"next_server_action:{action_sym.name}",
                                upgrade_direct=True,
                            )

    # Pass C: Wire NestJS EventEmitter2 edges.
    for topic, emits in nest_emitters.items():
        exact_subs = nest_listeners.get(topic, ())
        for src_id, lineno in emits:
            for dst_id, _ in exact_subs[:max_impls]:
                _add_edge(
                    graph,
                    src_id,
                    dst_id,
                    "event_topic",
                    lineno,
                    confidence=0.88,
                    detail=f"nest_event:{topic}",
                )
            for pattern, dst_id, _ in nest_wildcard_listeners[:max_impls]:
                if _wildcard_event_matches(pattern, topic):
                    _add_edge(
                        graph,
                        src_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.72,
                        detail=f"nest_event_wildcard:{pattern}<-{topic}",
                        approximate=True,
                    )

    # Pass D: Wire Bull / BullMQ edges (strict priority: queue+job > queue-wide > job-only).
    if bull_producers and bull_consumers:
        for caller_id, _rel, lineno, qname, jname in bull_producers:
            exact: list[tuple[str, float, str, bool]] = []
            queue_wide: list[tuple[str, float, str, bool]] = []
            job_only: list[tuple[str, float, str, bool]] = []
            for cq, cj, target_sid, is_inline in bull_consumers:
                if qname and cq == qname and jname and cj == jname:
                    exact.append((target_sid, 0.9, f"bull_job:{qname}/{jname}", is_inline))
                elif qname and cq == qname and not cj:
                    label = f"bullmq_worker:{qname}/{jname}" if jname else f"bullmq_worker:{qname}"
                    queue_wide.append((target_sid, 0.86, label, is_inline or bool(jname)))
                elif jname and cj == jname and (not qname or not cq):
                    job_only.append((target_sid, 0.82, f"bull_job:{jname}", True))

            chosen = exact or queue_wide or job_only
            for target_sid, conf, detail, approx in chosen[:max_impls]:
                if caller_id != target_sid:
                    _add_edge(
                        graph,
                        caller_id,
                        target_sid,
                        "async_task",
                        lineno,
                        confidence=conf,
                        detail=detail,
                        approximate=approx,
                    )


# ---------------------------------------------------------------------------
# PHP ThinkPHP & Laravel enterprise bridges
# ---------------------------------------------------------------------------
def _parse_php_string_list(text: str) -> list[str]:
    return [m.group(2) for m in re.finditer(r"""(['"])([^'"]+)\1""", text)]


def _parse_php_middleware_targets(raw: str) -> list[tuple[str, bool]]:
    """Return ``[(token, is_class_ref), ...]`` from a PHP middleware argument expression."""
    out: list[tuple[str, bool]] = []
    for cls_m in re.finditer(r"\\?([A-Za-z_\\][\w\\]*)::class\b", raw):
        out.append((_strip_php_type(cls_m.group(1)), True))
    for str_val in _parse_php_string_list(raw):
        tok = str_val.strip()
        if tok:
            out.append((tok, False))
    return out


def _apply_php_bridges(
    graph: Any,
    php_files: list[tuple[str, list[Any], list[str]]],
    *,
    max_impls: int,
) -> None:
    if not php_files:
        return

    # Collect Laravel Kernel middleware aliases & EventServiceProvider::$listen maps first.
    kernel_mw_aliases: dict[str, str] = {}
    # event_key (EventClass or string topic) -> list[(target_sid, approx, label)]
    laravel_event_listeners: dict[str, list[tuple[str, bool, str]]] = defaultdict(list)
    # (caller_id, rel, lineno, event_key)
    laravel_event_dispatchers: list[tuple[str, str, int, str]] = []
    # (caller_id, rel, lineno, job_cls)
    laravel_job_dispatchers: list[tuple[str, str, int, str]] = []
    # Auto-discover fallback: EventClass -> list[Listener::handle sid]
    autodiscover_listeners: dict[str, list[str]] = defaultdict(list)

    # Pass A: Kernel aliases, EventServiceProvider::$listen, Event::listen, Listener auto-discovery.
    for rel, syms, lines in php_files:
        source = "\n".join(lines)

        if "Middleware" in source or "Kernel" in rel:
            for alias, cls_ref in _LARAVEL_KERNEL_ALIAS_RE.findall(source):
                kernel_mw_aliases[alias] = _strip_php_type(cls_ref)

        # EventServiceProvider::$listen = [ Event::class => [ Listener::class, ... ] ]
        if "$listen" in source:
            for ev_cls_raw, listener_block in _LARAVEL_LISTEN_MAP_RE.findall(source):
                ev_cls = _strip_php_type(ev_cls_raw)
                for l_cls_raw in re.findall(r"\\?([A-Za-z_\\][\w\\]*)::class", listener_block):
                    l_cls = _strip_php_type(l_cls_raw)
                    mid = _resolve_php_method_id(
                        graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                    )
                    if mid:
                        laravel_event_listeners[ev_cls].append((mid, False, l_cls))

        # Event::listen(...)
        for m in _LARAVEL_EVENT_LISTEN_RE.finditer(source):
            lineno = source.count("\n", 0, m.start()) + 1
            args_text, _ = _extract_balanced_parens(source, m.end() - 1)
            args = _split_top_level_args(args_text)
            if len(args) < 2:
                continue
            ev_arg = args[0].strip()
            listener_arg = args[1].strip()

            ev_key = ""
            if cls_m := re.search(r"\\?([A-Za-z_\\][\w\\]*)::class", ev_arg):
                ev_key = _strip_php_type(cls_m.group(1))
            elif re.match(r"""^['"][^'"]+['"]$""", ev_arg):
                ev_key = _strip_quotes(ev_arg).strip()
            if not ev_key:
                continue

            # Listener can be Listener::class, [Listener::class, 'method'], [L1::class, L2::class],
            # 'Listener@method', or closure `function (...) { ... }`.
            if pair_m := re.fullmatch(
                r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                listener_arg,
            ):
                l_cls = _strip_php_type(pair_m.group(1))
                l_meth = pair_m.group(2)
                mid = _resolve_php_method_id(graph, rel, l_cls, l_meth)
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, f"{l_cls}::{l_meth}"))
            elif "::class" in listener_arg:
                for l_cls_raw in re.findall(r"\\?([A-Za-z_\\][\w\\]*)::class", listener_arg):
                    l_cls = _strip_php_type(l_cls_raw)
                    mid = _resolve_php_method_id(
                        graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                    )
                    if mid:
                        laravel_event_listeners[ev_key].append((mid, False, l_cls))
            elif at_m := re.search(
                r"""['"]\\?([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['"]""", listener_arg
            ):
                l_cls = _strip_php_type(at_m.group(1))
                l_meth = at_m.group(2)
                mid = _resolve_php_method_id(graph, rel, l_cls, l_meth)
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, f"{l_cls}::{l_meth}"))
            elif str_cls_m := re.fullmatch(r"""['"]\\?([A-Za-z_\\][\w\\]*)['"]""", listener_arg):
                l_cls = _strip_php_type(str_cls_m.group(1))
                mid = _resolve_php_method_id(
                    graph, rel, l_cls, "handle", fallback_methods=("__invoke",)
                )
                if mid:
                    laravel_event_listeners[ev_key].append((mid, False, l_cls))
            elif re.match(r"^(?:static\s+)?(?:function|fn)\b", listener_arg):
                encl = graph._enclosing_symbol(rel, lineno)
                if encl is not None:
                    laravel_event_listeners[ev_key].append((encl.symbol_id, True, "closure"))

        # Auto-discovery candidates: class method `handle(FooEvent $event)`
        for sym in syms:
            if sym.kind == "method" and sym.name == "handle" and not sym.is_declaration:
                if paren := re.search(r"\(([^)]*)\)", sym.signature):
                    for raw_t in _PHP_TYPE_HINT_RE.findall(paren.group(1)):
                        ev_t = _strip_php_type(raw_t)
                        if ev_t and ev_t not in {"Request", "Closure", "Throwable", "Exception"}:
                            if sym.symbol_id not in autodiscover_listeners[ev_t]:
                                autodiscover_listeners[ev_t].append(sym.symbol_id)

    # Pass B: ThinkPHP routes & dynamic SQL metadata, Laravel Job/Event dispatches, Controller middleware.
    for rel, syms, lines in php_files:
        source = "\n".join(lines)

        # --- 1. ThinkPHP & Laravel Route::rule/get/post/put/patch/delete/any ---
        if "Route::" in source:
            for rm in _PHP_ROUTE_RE.finditer(source):
                verb = rm.group(1).lower()
                lineno = source.count("\n", 0, rm.start()) + 1
                args_text, close_idx = _extract_balanced_parens(source, rm.end() - 1)
                args = _split_top_level_args(args_text)
                target_idx = 2 if verb == "match" else 1
                if len(args) <= target_idx:
                    continue
                target_arg = args[target_idx].strip()
                # Also grab chained calls up to semicolon for `->middleware(...)`.
                semi_idx = source.find(";", close_idx)
                chain_tail = source[close_idx : semi_idx if semi_idx >= 0 else close_idx + 200]

                route_mid: str | None = None
                if arr_m := re.search(
                    r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                    target_arg,
                ):
                    route_mid = _resolve_php_method_id(graph, rel, arr_m.group(1), arr_m.group(2))
                elif at_m := re.search(
                    r"""['"]\\?([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['"]""", target_arg
                ):
                    route_mid = _resolve_php_method_id(graph, rel, at_m.group(1), at_m.group(2))
                elif slash_m := re.fullmatch(
                    r"""['"]([A-Za-z_][\w./\\]*)/([A-Za-z_]\w*)['"]""", target_arg
                ):
                    ctrl_part = (
                        slash_m.group(1).replace("\\", "/").replace(".", "/").rsplit("/", 1)[-1]
                    )
                    meth_name = slash_m.group(2)
                    route_mid = _resolve_php_method_id(graph, rel, ctrl_part, meth_name)

                if route_mid is not None:
                    graph.symbols[route_mid].is_entrypoint = True
                    encl = graph._enclosing_symbol(rel, lineno)
                    if encl is not None and encl.kind == "route" and encl.symbol_id != route_mid:
                        _add_edge(
                            graph,
                            encl.symbol_id,
                            route_mid,
                            "direct",
                            lineno,
                            confidence=0.92,
                            detail="php_route_target",
                        )
                    # Link chained ->middleware(...) (supports both Class::class and 'alias')
                    for mw_m in _PHP_ROUTE_MW_RE.finditer(chain_tail):
                        for mw_tok, is_cls in _parse_php_middleware_targets(mw_m.group(1)):
                            base_tok = mw_tok.split(":", 1)[0]
                            resolved_cls = (
                                mw_tok if is_cls else kernel_mw_aliases.get(base_tok, base_tok)
                            )
                            mw_target = _resolve_php_method_id(
                                graph, rel, resolved_cls, "handle", fallback_methods=("__invoke",)
                            ) or _resolve_php_class_id(graph, rel, resolved_cls)
                            if mw_target and mw_target != route_mid:
                                _add_edge(
                                    graph,
                                    route_mid,
                                    mw_target,
                                    "middleware",
                                    lineno,
                                    confidence=0.88,
                                    detail=f"php_route_middleware:{resolved_cls}",
                                    record_middleware=True,
                                )
                            if _LARAVEL_AUTH_MW_RE.search(mw_tok):
                                _add_guard(
                                    graph,
                                    route_mid,
                                    kind="auth_check",
                                    file_path=rel,
                                    line=lineno,
                                    symbol=graph.symbols[route_mid].qualified_name,
                                    detail=f"route_middleware:{mw_tok}",
                                )

        # --- 2. ThinkPHP Db::query / Db::execute / whereRaw dynamic SQL metadata ---
        for m in _PHP_STATIC_SQL_CALL_RE.finditer(source):
            call_name = f"Db::{m.group(1)}" if m.group(1) else str(m.group(2))
            lineno = source.count("\n", 0, m.start()) + 1
            args_text, _ = _extract_balanced_parens(source, m.end() - 1)
            args = _split_top_level_args(args_text)
            if not args:
                continue
            caller = graph._enclosing_symbol(rel, lineno)
            arg0 = args[0].strip()
            has_bindings = len(args) >= 2

            is_static = _is_static_php_string_expr(arg0)
            if not is_static and re.fullmatch(r"\$[A-Za-z_]\w*", arg0) and caller is not None:
                # Check if `$sql` was assigned a pure static literal earlier in the same function.
                var_name = arg0[1:]
                prefix_body = "\n".join(lines[max(0, caller.line_start - 1) : max(0, lineno - 1)])
                assigned_exprs = [
                    rhs.strip()
                    for lhs, rhs in _PHP_SQL_VAR_ASSIGN_RE.findall(prefix_body)
                    if lhs == var_name
                ]
                if assigned_exprs and all(_is_static_php_string_expr(e) for e in assigned_exprs):
                    is_static = True

            if is_static:
                if has_bindings and caller is not None:
                    _add_guard(
                        graph,
                        caller.symbol_id,
                        kind="sanitizer",
                        file_path=rel,
                        line=lineno,
                        symbol=caller.qualified_name,
                        detail=f"thinkphp_parameterized_sql:{call_name}",
                    )
                continue

            line_preview = lines[lineno - 1].strip()[:160] if 0 < lineno <= len(lines) else ""
            _record_metadata(
                graph,
                "thinkphp_dynamic_sql",
                {
                    "file_path": rel,
                    "line": lineno,
                    "symbol_id": caller.symbol_id if caller is not None else None,
                    "symbol": caller.qualified_name if caller is not None else "",
                    "call": call_name,
                    "dynamic": True,
                    "parameterized": False,
                    "cwe_id": "CWE-89",
                    "evidence": line_preview,
                },
            )

        # --- 3. PHP per-symbol safe sanitizer guards (prepare / basename / in_array) ---
        for sym in syms:
            if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                continue
            body_text = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
            for pm in _PHP_PREPARE_RE.finditer(body_text):
                literal_sql = pm.group(1) + pm.group(2) + pm.group(1)
                if _is_static_php_string_expr(literal_sql):
                    ln = sym.line_start + body_text.count("\n", 0, pm.start())
                    _add_guard(
                        graph,
                        sym.symbol_id,
                        kind="sanitizer",
                        file_path=rel,
                        line=ln,
                        symbol=sym.qualified_name,
                        detail="php_prepared_statement",
                    )
                    break
            if gm := _PHP_SAFE_GUARD_RE.search(body_text):
                ln = sym.line_start + body_text.count("\n", 0, gm.start())
                _add_guard(
                    graph,
                    sym.symbol_id,
                    kind="sanitizer",
                    file_path=rel,
                    line=ln,
                    symbol=sym.qualified_name,
                    detail=f"php_sanitizer:{gm.group(0).rstrip('(').strip()}",
                )

        # --- 4. Laravel Job::dispatch / Bus::dispatch & Event::dispatch / event(new ...) ---
        for sym in syms:
            if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                continue
            start_idx = max(0, sym.line_start - 1)
            end_idx = min(len(lines), sym.line_end)
            sym_body = "\n".join(lines[start_idx:end_idx])
            local_new_types: dict[str, str] = {}
            for vname, raw_cls in _PHP_VAR_NEW_RE.findall(sym_body):
                local_new_types[vname] = _strip_php_type(raw_cls)

            # Static Foo::dispatch(...) — distinguish Jobs (have handle) vs Events (have listeners).
            for dm in _LARAVEL_JOB_STATIC_DISPATCH_RE.finditer(sym_body):
                cls_name = dm.group(1)
                if cls_name in {"Bus", "Event", "Queue"}:
                    continue
                lineno = sym.line_start + sym_body.count("\n", 0, dm.start())
                if _resolve_php_method_id(
                    graph, rel, cls_name, "handle", fallback_methods=("__invoke",)
                ):
                    laravel_job_dispatchers.append((sym.symbol_id, rel, lineno, cls_name))
                elif cls_name in laravel_event_listeners or cls_name in autodiscover_listeners:
                    laravel_event_dispatchers.append((sym.symbol_id, rel, lineno, cls_name))

            # Bus::dispatch(...) / Queue::push(...) / dispatch(...) / $this->dispatch(...)
            for bm in _LARAVEL_BUS_DISPATCH_RE.finditer(sym_body):
                lineno = sym.line_start + sym_body.count("\n", 0, bm.start())
                args_text, _ = _extract_balanced_parens(sym_body, bm.end() - 1)
                args = _split_top_level_args(args_text)
                if not args:
                    continue
                arg0 = args[0].strip()
                job_cls = ""
                if new_m := _PHP_NEW_CLASS_RE.search(arg0):
                    job_cls = _strip_php_type(new_m.group(1))
                elif cls_m := re.search(r"\\?([A-Za-z_\\][\w\\]*)::class", arg0):
                    job_cls = _strip_php_type(cls_m.group(1))
                elif var_m := re.fullmatch(r"\$([A-Za-z_]\w*)", arg0):
                    job_cls = local_new_types.get(var_m.group(1), "")
                if job_cls:
                    laravel_job_dispatchers.append((sym.symbol_id, rel, lineno, job_cls))

            # Bus::chain([new JobA(...), new JobB(...)])
            for cm in _LARAVEL_BUS_CHAIN_RE.finditer(sym_body):
                lineno = sym.line_start + sym_body.count("\n", 0, cm.start())
                for raw_cls in _PHP_NEW_CLASS_RE.findall(cm.group(1)):
                    laravel_job_dispatchers.append(
                        (sym.symbol_id, rel, lineno, _strip_php_type(raw_cls))
                    )

            # event(new FooEvent(...)) / Event::dispatch(new FooEvent(...)) / Event::dispatch('topic')
            for em in _LARAVEL_EVENT_CALL_RE.finditer(sym_body):
                lineno = sym.line_start + sym_body.count("\n", 0, em.start())
                args_text, _ = _extract_balanced_parens(sym_body, em.end() - 1)
                args = _split_top_level_args(args_text)
                if not args:
                    continue
                arg0 = args[0].strip()
                ev_key = ""
                if new_m := _PHP_NEW_CLASS_RE.search(arg0):
                    ev_key = _strip_php_type(new_m.group(1))
                elif var_m := re.fullmatch(r"\$([A-Za-z_]\w*)", arg0):
                    ev_key = local_new_types.get(var_m.group(1), "")
                elif re.match(r"""^['"][^'"]+['"]$""", arg0):
                    ev_key = _strip_quotes(arg0).strip()
                if ev_key:
                    laravel_event_dispatchers.append((sym.symbol_id, rel, lineno, ev_key))

        # --- 5. Laravel Controller `$this->middleware(...)` in `__construct` ---
        local_classes = {
            sym.name: sym.symbol_id for sym in syms if sym.kind in {"class", "interface"}
        }
        for _cname, cid in local_classes.items():
            ctors = graph.methods_by_class.get(cid, {}).get("__construct", ())
            if not ctors:
                continue
            action_mids = [
                mid
                for mname, mlist in graph.methods_by_class.get(cid, {}).items()
                if not mname.startswith("__")
                for mid in mlist
                if not graph.symbols[mid].is_declaration
            ]
            if not action_mids:
                continue

            for ctor_id in ctors:
                csym = graph.symbols[ctor_id]
                ctor_body = "\n".join(
                    lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                )
                for mwm in _LARAVEL_CTRL_MW_RE.finditer(ctor_body):
                    lineno = csym.line_start + ctor_body.count("\n", 0, mwm.start())
                    args_text, close_idx = _extract_balanced_parens(ctor_body, mwm.end() - 1)
                    semi_idx = ctor_body.find(";", close_idx)
                    tail = ctor_body[close_idx : semi_idx if semi_idx >= 0 else close_idx + 160]

                    only_set: set[str] | None = None
                    except_set: set[str] = set()
                    if only_m := re.search(r"->only\s*\(([^)]+)\)", tail):
                        only_set = set(_parse_php_string_list(only_m.group(1)))
                    if exc_m := re.search(r"->except\s*\(([^)]+)\)", tail):
                        except_set = set(_parse_php_string_list(exc_m.group(1)))

                    targets = _parse_php_middleware_targets(args_text)
                    if not targets:
                        continue

                    for action_mid in action_mids:
                        action_sym = graph.symbols[action_mid]
                        if only_set is not None and action_sym.name not in only_set:
                            continue
                        if action_sym.name in except_set:
                            continue

                        for mw_tok, is_cls in targets:
                            base_tok = mw_tok.split(":", 1)[0]
                            resolved_cls = (
                                mw_tok if is_cls else kernel_mw_aliases.get(base_tok, base_tok)
                            )
                            mw_target = (
                                _resolve_php_method_id(
                                    graph,
                                    rel,
                                    resolved_cls,
                                    "handle",
                                    fallback_methods=("__invoke",),
                                )
                                or _resolve_php_class_id(graph, rel, resolved_cls)
                                or graph._find_preferred_symbol(rel, resolved_cls)
                            )
                            if mw_target and mw_target != action_mid:
                                _add_edge(
                                    graph,
                                    action_mid,
                                    mw_target,
                                    "middleware",
                                    lineno,
                                    confidence=0.9,
                                    detail=f"laravel_ctrl_middleware:{resolved_cls}",
                                    record_middleware=True,
                                )
                            if _LARAVEL_AUTH_MW_RE.search(mw_tok):
                                _add_guard(
                                    graph,
                                    action_mid,
                                    kind="auth_check",
                                    file_path=rel,
                                    line=lineno,
                                    symbol=action_sym.qualified_name,
                                    detail=f"$this->middleware({mw_tok})",
                                )

    # Pass C: Wire Laravel Job::dispatch -> Job::handle (`async_task`).
    for caller_id, rel, lineno, job_cls in laravel_job_dispatchers:
        handle_mid = _resolve_php_method_id(
            graph, rel, job_cls, "handle", fallback_methods=("__invoke",)
        )
        if handle_mid and handle_mid != caller_id:
            _add_edge(
                graph,
                caller_id,
                handle_mid,
                "async_task",
                lineno,
                confidence=0.9,
                detail=f"laravel_job:{job_cls}::handle",
                upgrade_direct=True,
            )

    # Pass D: Wire Laravel Event -> Listener::handle (`event_topic`).
    for caller_id, _rel, lineno, ev_key in laravel_event_dispatchers:
        explicit_subs = laravel_event_listeners.get(ev_key)
        if explicit_subs:
            for dst_id, is_approx, label in explicit_subs[:max_impls]:
                if caller_id != dst_id:
                    _add_edge(
                        graph,
                        caller_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.82 if is_approx else 0.9,
                        detail=f"laravel_event:{ev_key}->{label}",
                        approximate=is_approx,
                    )
        else:
            auto_subs = autodiscover_listeners.get(ev_key, ())
            for dst_id in auto_subs[:max_impls]:
                if caller_id != dst_id:
                    _add_edge(
                        graph,
                        caller_id,
                        dst_id,
                        "event_topic",
                        lineno,
                        confidence=0.82,
                        detail=f"laravel_event_autodiscover:{ev_key}",
                        approximate=True,
                    )


def apply_node_php_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> None:
    """Wire TypeScript/Node.js (Next.js, NestJS, Bull/BullMQ) and PHP (ThinkPHP, Laravel) bridges."""
    max_impls = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))
    all_files = list(
        dict.fromkeys([*file_lines.keys(), *syms_by_file.keys(), *graph.by_file.keys()])
    )

    ts_files: list[tuple[str, list[Any], list[str]]] = []
    php_files: list[tuple[str, list[Any], list[str]]] = []

    for rel in all_files:
        syms = _file_symbols(graph, syms_by_file, rel)
        if syms:
            lang = syms[0].language
        else:
            ext = posixpath.splitext(rel)[1].lower()
            if ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                lang = "typescript"
            elif ext == ".php":
                lang = "php"
            else:
                continue
        if lang in {"typescript", "javascript"}:
            lines = _get_lines(graph, file_lines, rel)
            if lines:
                ts_files.append((rel, syms, lines))
        elif lang == "php":
            lines = _get_lines(graph, file_lines, rel)
            if lines:
                php_files.append((rel, syms, lines))

    _apply_ts_node_bridges(graph, ts_files, max_impls=max_impls)
    _apply_php_bridges(graph, php_files, max_impls=max_impls)
