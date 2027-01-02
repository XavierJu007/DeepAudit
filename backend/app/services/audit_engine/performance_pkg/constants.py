"""Rule, regex, and file-discovery constants for the performance analyzer."""

from __future__ import annotations

import re

_SOURCE_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".java",
        ".php",
        ".phtml",
        ".rs",
        ".cs",
        ".sql",
    }
)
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
