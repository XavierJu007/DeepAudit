"""Constants, thresholds, and language rules for code quality analysis."""

from __future__ import annotations

import re

_SUPPORTED_LANGUAGES = frozenset(
    {"python", "javascript", "typescript", "tsx", "java", "go", "csharp", "ruby", "rust", "php"}
)
_MAX_FILE_BYTES = 512 * 1024
_CLONE_WINDOW = 12
_MAX_CLONE_CLUSTERS = 50
_MAX_CYCLE_FINDINGS = 50

_CYCLOMATIC_THRESHOLD = 12
_COGNITIVE_THRESHOLD = 15
_OVERSIZED_LOC_THRESHOLD = 80
_GOD_CLASS_METHOD_THRESHOLD = 15
_LONG_PARAM_THRESHOLD = 7
_DEEP_NESTING_THRESHOLD = 5

_SEVERITY_WEIGHT = {
    "critical": 25.0,
    "high": 15.0,
    "medium": 8.0,
    "low": 3.0,
}

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "vendor",
        "third_party",
        "dist",
        "build",
        "out",
        "target",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "coverage",
        "migrations",
        "alembic",
        "site-packages",
        "bower_components",
        "generated",
        "gen",
        "__generated__",
        "tests",
        "test",
        "__tests__",
        "spec",
        "specs",
        "fixtures",
        "e2e",
        "testdata",
    }
)

_SKIP_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.py$|^conftest\.py$"
    r"|\.(?:test|spec|e2e|stories)\.[cm]?[jt]sx?$"
    r"|\.d\.ts$"
    r"|_test\.go$|\.pb\.go$|_gen\.go$|_pb2\.py$"
    r"|\.(?:min|bundle|chunk)\.[cm]?js$"
    r"|\.(?:generated|gen)\.[cm]?[jt]sx?$"
    r"|(?:Test|Tests|IT|Spec)\.java$)",
)

_GENERATED_HEADER_RE = re.compile(r"code generated.*do not edit|@generated\b", re.I)

_PY_RESOURCE_CALLS = frozenset({"open", "builtins.open", "sqlite3.connect", "socket.socket"})

_JAVA_RESOURCE_TYPES = frozenset(
    {
        "InputStream",
        "OutputStream",
        "FileInputStream",
        "FileOutputStream",
        "BufferedInputStream",
        "BufferedOutputStream",
        "DataInputStream",
        "DataOutputStream",
        "ObjectInputStream",
        "ObjectOutputStream",
        "Reader",
        "Writer",
        "BufferedReader",
        "BufferedWriter",
        "FileReader",
        "FileWriter",
        "Connection",
        "Statement",
        "PreparedStatement",
        "CallableStatement",
        "ResultSet",
        "Socket",
        "ServerSocket",
        "Scanner",
        "ZipFile",
        "Closeable",
    }
)
_JAVA_RESOURCE_FACTORY_METHODS = frozenset(
    {
        "getConnection",
        "createStatement",
        "prepareStatement",
        "prepareCall",
        "executeQuery",
        "newBufferedReader",
        "newBufferedWriter",
        "newInputStream",
        "newOutputStream",
    }
)

_GO_RESOURCE_CALLS = frozenset(
    {
        "os.Open",
        "os.OpenFile",
        "os.Create",
        "http.Get",
        "http.Post",
        "http.PostForm",
        "http.Head",
        "sql.Open",
    }
)
_GO_RESOURCE_METHODS = frozenset({"Query", "QueryContext", "Do"})
_GO_ERR_PKGS: dict[str, frozenset[str]] = {
    "os": frozenset(
        {
            "Open",
            "OpenFile",
            "Create",
            "ReadFile",
            "WriteFile",
            "Remove",
            "RemoveAll",
            "Rename",
            "Mkdir",
            "MkdirAll",
            "Chmod",
            "Chown",
            "Stat",
            "Truncate",
        }
    ),
    "io": frozenset({"Copy", "ReadAll", "WriteString", "CopyN"}),
    "ioutil": frozenset({"ReadFile", "WriteFile", "ReadAll"}),
    "json": frozenset({"Unmarshal", "Marshal", "MarshalIndent"}),
    "xml": frozenset({"Unmarshal", "Marshal"}),
    "yaml": frozenset({"Unmarshal", "Marshal"}),
    "sql": frozenset({"Open"}),
    "http": frozenset({"Get", "Post", "PostForm", "Head", "ListenAndServe"}),
    "exec": frozenset({"Command", "CommandContext"}),
    "filepath": frozenset({"Walk", "WalkDir"}),
}
_GO_ERR_METHODS = frozenset(
    {
        "Close",
        "Flush",
        "Sync",
        "Commit",
        "Scan",
        "Query",
        "QueryContext",
        "Exec",
        "ExecContext",
        "Prepare",
        "Decode",
        "Encode",
        "Run",
        "Start",
        "Wait",
        "Output",
        "CombinedOutput",
        "Do",
    }
)

_STRING_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')
_NUM_LIT_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_WS_RE = re.compile(r"\s+")
_TRIVIAL_LINE_RE = re.compile(r"^[\{\}\[\]\(\);,\s]+$|^pass$|^end$|^break$|^continue$")
_IMPORT_LINE_RE = re.compile(
    r"^(?:import\b|from\s+\S+\s+import\b|package\s+\S+|using\s+\S+|export\s*\{)"
)

_TS_FUNC_TYPES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "method_declaration",
        "constructor_declaration",
        "func_literal",
    }
)
_TS_LOOP_TYPES = frozenset(
    {
        "for_statement",
        "for_in_statement",
        "enhanced_for_statement",
        "while_statement",
        "do_statement",
    }
)
_TS_SWITCH_TYPES = frozenset(
    {
        "switch_statement",
        "switch_expression",
        "expression_switch_statement",
        "type_switch_statement",
        "select_statement",
    }
)
_TS_CASE_TYPES = frozenset(
    {
        "switch_case",
        "switch_block_statement_group",
        "expression_case",
        "communication_case",
        "type_case",
    }
)
_TS_TERNARY_TYPES = frozenset({"ternary_expression", "conditional_expression"})
_TS_LOGICAL_OPS = frozenset({"&&", "||", "??"})
_TS_BLOCK_TYPES = frozenset(
    {
        "statement_block",
        "block",
        "statement_list",
        "switch_case",
        "switch_default",
        "switch_block_statement_group",
    }
)
_TS_TERMINATOR_TYPES = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
_TS_IMPORT_EXTS = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_TS_INDEX_FILES = ("/index.ts", "/index.tsx", "/index.js", "/index.jsx")
