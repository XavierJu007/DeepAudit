"""Data models, constants, normalization, and safe file iteration for second-order analysis."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from . import _so_attr

_MAX_FILE_BYTES = 512 * 1024

_MAX_SCAN_FILES = 4000

_MAX_SNIPPET_CHARS = 220

_MAX_CHAINS = 200

_MAX_CALL_HOPS = 3

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".gradle",
        ".mvn",
        ".idea",
        "vendor",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "testdata",
        "fixtures",
        "e2e",
    }
)

_TEST_FILE_RE = re.compile(
    r"^(?:test_.*\.py|.*_test\.(?:py|go)|.*\.(?:test|spec)\.[cm]?[jt]sx?"
    r"|.*Tests?\.java|conftest\.py)$"
)

_SOURCE_SUFFIXES = frozenset(
    {".java", ".py", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".xml", ".prisma"}
)

_SQL_NOISE_TABLES = frozenset(
    {
        "select",
        "from",
        "where",
        "into",
        "set",
        "values",
        "value",
        "table",
        "dual",
        "information_schema",
        "true",
        "false",
        "null",
        "as",
        "and",
        "or",
        "not",
        "limit",
        "order",
        "group",
        "by",
        "join",
        "inner",
        "left",
        "right",
        "outer",
        "on",
        "using",
        "exists",
        "only",
        "if",
        "temp",
        "temporary",
        "ignore",
        "replace",
        "low_priority",
        "delayed",
        "high_priority",
    }
)

_TABLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")

_SENSITIVE_COL_RE = re.compile(
    r"(?:session_?data|serialized_\w*|payload|invoke_?target|cron_?expr(?:ession)?|"
    r"script(?:_body|_code)?|command|cmd|raw_?sql|query_?sql|template(?:_body)?|"
    r"expression|expr|pickle_?data|object_?data|marshaled_\w*|deser_\w*)",
    re.IGNORECASE,
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:session|serialized|payload|invoke|job|task|queue|command|script|template|pickle|object)",
    re.IGNORECASE,
)

_DANGEROUS_SINKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "deserialization",
        "CWE-502",
        re.compile(
            r"\b(?:ObjectInputStream|readObject|readUnshared|XMLDecoder|XStream|"
            r"SerializationUtils\.deserialize|deserialize|JSON\.parseObject|"
            r"pickle\.loads?|marshal\.loads|jsonpickle\.decode|dill\.loads|"
            r"yaml\.(?:load|unsafe_load|full_load)|new\s+Yaml\s*\(|js-yaml\.load|"
            r"node-serialize|unserialize|HessianInput|readClassAndObject)\s*\("
        ),
    ),
    (
        "command_injection",
        "CWE-78",
        re.compile(
            r"\b(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|ProcessBuilder|"
            r"subprocess\.(?:Popen|run|call|check_output|check_call)|"
            r"os\.(?:system|popen)|exec\.Command(?:Context)?|"
            r"child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|"
            r"\bexecSync|\bexecFile)\s*\("
        ),
    ),
    (
        "ssti",
        "CWE-1336",
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|Environment\.from_string|"
            r"SpelExpressionParser|parseExpression|Ognl\.getValue|OgnlUtil\.getValue|"
            r"Velocity\.evaluate|ejs\.render|pug\.render|handlebars\.compile|"
            r"nunjucks\.renderString|lodash\.template|text/template)\b"
        ),
    ),
    (
        "code_eval",
        "CWE-94",
        re.compile(
            r"\b(?:eval|new\s+Function|ScriptEngine\.eval|GroovyShell\.evaluate|"
            r"MVEL\.eval|vm\.runIn(?:New|This)?Context|__import__|importlib\.import_module)\s*\("
            r"|(?<![.\w])exec\s*\("
        ),
    ),
    (
        "reflection_invoke",
        "CWE-470",
        re.compile(
            r"\b(?:Class\.forName|getDeclaredMethod|getMethod)\s*\("
            r"|\.\s*invoke\s*\("
        ),
    ),
    (
        "ssrf",
        "CWE-918",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|"
            r"urllib\.request\.urlopen|fetch|axios\.(?:get|post|put|request)|"
            r"http\.(?:Get|Post|NewRequest|NewRequestWithContext)|"
            r"RestTemplate|WebClient|URL\.openConnection)\s*\("
        ),
    ),
    (
        "stored_xss",
        "CWE-79",
        re.compile(
            r"\b(?:mark_safe|Markup|dangerouslySetInnerHTML|v-html|innerHTML|"
            r"outerHTML|document\.write|template\.HTML)\b"
        ),
    ),
    (
        "sql_injection",
        "CWE-89",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:\$queryRawUnsafe|\$executeRawUnsafe|whereRaw)\s*\("
            r"|\b(?:execute|executemany|query|raw|Raw|Exec|Query)\s*\(\s*"
            r"(?:f[\"']|[\"'][^\"']*[\"']\s*%\s|[\"'][^\"']*\.format\s*\(|"
            r"[^)\n]*\+\s*[A-Za-z_]|`[^`]*\$\{|fmt\.Sprintf)"
        ),
    ),
    (
        "path_traversal",
        "CWE-22",
        re.compile(r"\b(?:send_file|sendFile|http\.ServeFile)\s*\("),
    ),
)

_INTERNAL_WRITER_RE = re.compile(
    r"(?:asyncfactory|asynctask|asyncmanager|scheduled|scheduler|cronjob|timertask|"
    r"sessiondao|sessionlistener|sessionmanager|onlinesession|syncsession|"
    r"logininfor|operlog|auditlog|backgroundworker|daemon|seeder|migration|"
    r"bootstrap|initdata|healthcheck|metrics|collector|queueconsumer|eventlistener)",
    re.IGNORECASE,
)

_INTERNAL_ANNOT_RE = re.compile(
    r"@(?:Scheduled|Async|EventListener|PostConstruct|Cron|Celery|periodic_task)\b"
)

_CONTROLLER_FILE_RE = re.compile(
    r"(?:^|/)(?:controllers?|routes?|routers?|endpoints?|views?|api|handlers?)(?:/|[._-])|"
    r"(?:Controller|Router|Routes|Handler|Endpoint|View)\.(?:java|py|go|[jt]sx?)$",
    re.IGNORECASE,
)

_ROUTE_ANNOT_RE = re.compile(
    r"(?:@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|"
    r"@(?:app|router|bp|api)\.(?:get|post|put|delete|patch|route|api_route)\b|"
    r"\b(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\(\s*[\"']/|"
    r"\.(?:GET|POST|PUT|DELETE|PATCH|HandleFunc)\s*\(\s*[\"']/)",
)

_GENERIC_CALLER_NAMES = frozenset(
    {
        "save",
        "update",
        "insert",
        "create",
        "delete",
        "remove",
        "find",
        "select",
        "query",
        "get",
        "set",
        "put",
        "add",
        "write",
        "read",
        "load",
        "run",
        "execute",
        "exec",
        "handle",
        "process",
        "sync",
        "init",
        "start",
        "stop",
        "close",
        "open",
        "copy",
        "merge",
        "build",
    }
)

_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}

_GO_CTX_ARG_RE = re.compile(
    r"^(?:ctx|context\.Background\(\)|context\.TODO\(\)|[\w.]+\.Context\(\))$"
)


@dataclass(frozen=True)
class StorageWriteSite:
    """A single discovered write site to SQL, Redis, or file/upload storage."""

    storage_kind: str
    target_name: str
    columns: list[str]
    file_path: str
    line_start: int
    symbol: str
    external_writable: bool
    writer_routes: list[str]
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "file_path": self.file_path,
            "line_start": self.line_start,
            "symbol": self.symbol,
            "external_writable": self.external_writable,
            "writer_routes": list(self.writer_routes),
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class StorageReadSink:
    """A storage read flowing into a dangerous sink (or unsafe upload read)."""

    storage_kind: str
    target_name: str
    columns: list[str]
    sink_kind: str
    cwe_id: str
    file_path: str
    line_start: int
    symbol: str
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "sink_kind": self.sink_kind,
            "cwe_id": self.cwe_id,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "symbol": self.symbol,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class SecondOrderChain:
    """A linked externally writable storage write -> dangerous read sink chain."""

    chain_id: str
    storage_kind: str
    target_name: str
    write_site: StorageWriteSite
    read_sink: StorageReadSink
    confidence: str
    title: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "write_site": self.write_site.to_dict(),
            "read_sink": self.read_sink.to_dict(),
            "confidence": self.confidence,
            "title": self.title,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class ServerOnlyStorageFact:
    """Evidence that a storage target has only server-internal writers."""

    storage_kind: str
    target_name: str
    columns: list[str]
    writer_files: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "writer_files": list(self.writer_files),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SecondOrderReport:
    """Complete deterministic report produced by ``build_second_order_bridges``."""

    writes: list[StorageWriteSite] = field(default_factory=list)
    read_sinks: list[StorageReadSink] = field(default_factory=list)
    second_order_chains: list[SecondOrderChain] = field(default_factory=list)
    server_only_storage_facts: list[ServerOnlyStorageFact] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "writes": [w.to_dict() for w in self.writes],
            "read_sinks": [r.to_dict() for r in self.read_sinks],
            "second_order_chains": [c.to_dict() for c in self.second_order_chains],
            "server_only_storage_facts": [f.to_dict() for f in self.server_only_storage_facts],
            "notes": list(self.notes),
            "summary": {
                "writes": len(self.writes),
                "external_writable_writes": sum(1 for w in self.writes if w.external_writable),
                "read_sinks": len(self.read_sinks),
                "second_order_chains": len(self.second_order_chains),
                "server_only_storage_facts": len(self.server_only_storage_facts),
            },
        }

    def to_slice_seeds(self) -> list[dict[str, Any]]:
        """Convert discovered 2nd-order chains into AuditSlice-compatible seeds."""
        seeds: list[dict[str, Any]] = []
        for chain in self.second_order_chains:
            target_files = sorted({chain.write_site.file_path, chain.read_sink.file_path})
            entry_points = list(chain.write_site.writer_routes) or [
                f"{chain.write_site.file_path}:{chain.write_site.line_start}:{chain.write_site.symbol}"
            ]
            priority = "P0" if chain.confidence == "high" else "P1"
            seeds.append(
                {
                    "slice_id": f"second_order_{chain.chain_id}",
                    "slice_type": "call_chain",
                    "title": chain.title,
                    "priority": priority,
                    "target_files": target_files,
                    "entry_points": entry_points,
                    "signal_ids": [],
                    "chain_id": chain.chain_id,
                    "storage_kind": chain.storage_kind,
                    "target_name": chain.target_name,
                    "sink_kind": chain.read_sink.sink_kind,
                    "cwe_id": chain.read_sink.cwe_id,
                    "confidence": chain.confidence,
                }
            )
        return seeds


@dataclass
class _SymbolSpan:
    name: str
    short_name: str
    line_start: int
    line_end: int
    decorators: str = ""


@dataclass
class _RawWrite:
    storage_kind: str
    target_name: str
    columns: list[str]
    file_path: str
    line_start: int
    symbol: str
    snippet: str
    via_heuristic: bool = False
    is_xml_mapper: bool = False
    mapper_key: tuple[str, str] | None = None
    explicit_internal: bool = False
    has_route_annot: bool = False


@dataclass
class _MyBatisStmt:
    kind: str  # insert | update | select | delete
    namespace_short: str
    stmt_id: str
    table: str
    columns: list[str]
    file_path: str
    line_start: int
    has_interp: bool
    snippet: str


@dataclass
class _RepoModelIndex:
    model_to_table: dict[str, str] = field(default_factory=dict)
    table_columns: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    mybatis_stmts: dict[tuple[str, str], _MyBatisStmt] = field(default_factory=dict)
    mybatis_by_id: dict[str, list[_MyBatisStmt]] = field(default_factory=lambda: defaultdict(list))


@dataclass
class _RouteIndex:
    routes_by_file: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    routes_by_file_handler: dict[tuple[str, str], list[str]] = field(
        default_factory=lambda: defaultdict(list)
    )
    has_routes: bool = False


def _camel_to_snake(name: str) -> str:
    s1 = cast(str, _so_attr("re", re).sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name))
    return cast(str, _so_attr("re", re).sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)).lower()


def _short_symbol(symbol: str) -> str:
    cleaned = symbol.strip()
    if "." in cleaned:
        return cleaned.rsplit(".", 1)[-1]
    if "::" in cleaned:
        return cleaned.rsplit("::", 1)[-1]
    return cleaned


def _clip_snippet(text: str) -> str:
    compact = cast(str, _so_attr("re", re).sub(r"\s+", " ", text).strip())
    if len(compact) <= _so_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS):
        return compact
    return compact[: _so_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS) - 3].rstrip() + "..."


def _normalize_rel_path(raw: str | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _normalize_table_name(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = raw.strip().strip("`'\"[]")
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    cleaned = cleaned.strip().strip("`'\"[]").lower()
    if cleaned in _so_attr("_SQL_NOISE_TABLES", _SQL_NOISE_TABLES) or not _so_attr(
        "_TABLE_NAME_RE", _TABLE_NAME_RE
    ).match(cleaned):
        return ""
    return cleaned


def _normalize_column(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = raw.strip().strip("`'\"[]")
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    cleaned = cleaned.strip().strip("`'\"[]")
    if not cleaned or not _so_attr("re", re).match(r"^[A-Za-z_][A-Za-z0-9_]*$", cleaned):
        return ""
    return _so_attr("_camel_to_snake", _camel_to_snake)(cleaned)


def _split_top_level_args(arg_text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in arg_text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote:
            buf.append(ch)
            if ch == "\\":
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
            buf.append(ch)
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _redis_key_and_field_args(expr: str) -> tuple[str, str]:
    parts = _so_attr("_split_top_level_args", _split_top_level_args)(expr)
    if not parts:
        return "", ""
    idx = 1 if len(parts) > 1 and _so_attr("_GO_CTX_ARG_RE", _GO_CTX_ARG_RE).match(parts[0]) else 0
    key_arg = parts[idx] if idx < len(parts) else ""
    field_arg = parts[idx + 1] if idx + 1 < len(parts) else ""
    return key_arg, field_arg


def _normalize_redis_key(expr: str, constants: dict[str, str]) -> str:
    first_arg, _ = _so_attr("_redis_key_and_field_args", _redis_key_and_field_args)(expr)
    first_arg = first_arg.strip()
    if not first_arg:
        return ""
    # Resolve simple constant identifier or constant + suffix.
    const_match = _so_attr("re", re).match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+|\s*$)", first_arg)
    if const_match and const_match.group(1) in constants:
        raw = constants[const_match.group(1)]
    else:
        raw = _so_attr("_extract_static_prefix", _extract_static_prefix)(first_arg, constants)
    if not raw:
        return ""
    raw = cast(
        str,
        _so_attr("re", re).sub(r"(?:\$\{[^}]*\}|\{[^}]*\}|%[sdv]|:[*]|:\s*$)", "", raw),
    )
    raw = raw.lower().strip().strip(":-_/.* ")
    raw = cast(str, _so_attr("re", re).sub(r"[:/\s]+", ":", raw))
    raw = cast(str, _so_attr("re", re).sub(r"[^a-z0-9:_-]", "", raw)).strip(":-_")
    if len(raw) < 2 or raw in {"key", "id", "val", "value", "data", "tmp"}:
        return ""
    return raw[:64]


def _normalize_file_target(expr: str, constants: dict[str, str]) -> str:
    # Handle join helpers (os.path.join, path.join, filepath.Join, Paths.get, new File)
    first_arg = _so_attr("_split_first_arg", _split_first_arg)(expr).strip()
    if not first_arg:
        return ""
    join_inner = _so_attr("re", re).match(
        r"^(?:os\.path\.join|path\.join|filepath\.Join|Paths\.get|new\s+File|Path)\s*\((.+)",
        first_arg,
    )
    if join_inner:
        first_arg = _so_attr("_split_first_arg", _split_first_arg)(join_inner.group(1)).strip()
    # Handle pathlib `UPLOAD_DIR / filename`
    slash_match = _so_attr("re", re).match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*/", first_arg)
    if slash_match and slash_match.group(1) in constants:
        raw = constants[slash_match.group(1)]
    else:
        raw = _so_attr("_extract_static_prefix", _extract_static_prefix)(first_arg, constants)
    if not raw:
        return ""
    raw = raw.replace("\\", "/")
    raw = _so_attr("re", re).sub(r"(?:\$\{[^}]*\}|\{[^}]*\}|%[sdv]).*$", "", raw)
    raw = _so_attr("re", re).sub(r"/+", "/", raw).strip().lstrip("./").rstrip("/").lower()
    if not raw or len(raw) < 2 or raw in {"r", "rb", "w", "wb", "a", "ab", "utf-8", "utf8"}:
        return ""
    # Strip overly generic OS root prefixes so "/var/app/uploads" and "app/uploads" normalize cleanly.
    parts = [p for p in raw.split("/") if p and p not in {".", ".."}]
    if not parts:
        return ""
    if len(parts) > 2:
        parts = parts[-2:]
    return "/".join(parts)[:80]


def _extract_static_prefix(expr: str, constants: dict[str, str]) -> str:
    stripped = expr.strip()
    if stripped.startswith(("fmt.Sprintf(", "sprintf(", "String.format(")):
        inner = stripped.split("(", 1)[1]
        stripped = _so_attr("_split_first_arg", _split_first_arg)(inner).strip()
    # Literal string (optionally followed by + var / format / etc.)
    lit = _so_attr("re", re).match(r"^[fFrRbBuU]?([\"'`])([^\"'`]*)", stripped)
    if lit:
        return cast(str, lit.group(2))
    # Bare identifier matching a known constant.
    ident = _so_attr("re", re).match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", stripped)
    if ident and ident.group(1) in constants:
        return constants[ident.group(1)]
    # String literal inside a second nested join or concatenation.
    nested = _so_attr("re", re).search(r"[\"']([^\"'\n]{2,100})[\"']", stripped)
    if nested:
        return cast(str, nested.group(1))
    return ""


def _split_first_arg(arg_text: str) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in arg_text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote:
            buf.append(ch)
            if ch == "\\":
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
            buf.append(ch)
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            break
        else:
            buf.append(ch)
    return "".join(buf)


def _iter_safe_files(repo_root: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Safely enumerate repository source files with strict symlink containment."""
    notes: list[str] = []
    if not repo_root.exists() or not repo_root.is_dir():
        return [], ["repo_root is not an existing directory"]
    root = repo_root.resolve()
    files: list[tuple[str, str]] = []
    skipped_symlinks = 0
    skipped_large = 0
    capped = False

    for dirpath, dirnames, filenames in _so_attr("os", os).walk(root, followlinks=False):
        cur_dir = _so_attr("Path", Path)(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _so_attr("_SKIP_DIRS", _SKIP_DIRS):
                continue
            cand = cur_dir / d
            if cand.is_symlink():
                skipped_symlinks += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if len(files) >= _so_attr("_MAX_SCAN_FILES", _MAX_SCAN_FILES):
                capped = True
                break
            if _so_attr("_TEST_FILE_RE", _TEST_FILE_RE).match(fname):
                continue
            suffix = _so_attr("Path", Path)(fname).suffix.lower()
            if suffix not in _so_attr("_SOURCE_SUFFIXES", _SOURCE_SUFFIXES):
                continue
            path = cur_dir / fname
            if path.is_symlink():
                skipped_symlinks += 1
                continue
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                skipped_symlinks += 1
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(_so_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES) + 1)
            except OSError:
                continue
            if len(raw) > _so_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES):
                skipped_large += 1
                continue
            if b"\x00" in raw:
                continue
            rel = resolved.relative_to(root).as_posix()
            text = raw.decode("utf-8", errors="ignore")
            if suffix == ".xml" and "<mapper" not in text.lower():
                continue
            files.append((rel, text))
        if capped:
            break

    if skipped_symlinks:
        notes.append(f"Skipped {skipped_symlinks} symlink or out-of-root path(s).")
    if skipped_large:
        notes.append(
            f"Skipped {skipped_large} file(s) exceeding {_so_attr('_MAX_FILE_BYTES', _MAX_FILE_BYTES)} bytes."
        )
    if capped:
        notes.append(f"File scan capped at {_so_attr('_MAX_SCAN_FILES', _MAX_SCAN_FILES)} files.")
    return files, notes
