"""Deterministic multi-language code quality and maintainability analyzer.

Performs zero-LLM static analysis across Python (stdlib ``ast``) and
JavaScript/TypeScript, Java, and Go (tree-sitter via ``ast_context``):
1. Cyclomatic complexity (>= 12) and cognitive complexity (>= 15) hotspots.
2. Structural issues: oversized functions (> 80 LOC), god classes (> 15 methods),
   long parameter lists (>= 7 params), and deep nesting (>= 5 levels).
3. Structural duplicate code clones (>= 12 normalized non-trivial lines).
4. Swallowed exceptions and ignored critical IO/DB/JSON/exec errors.
5. Unclosed resources (Python, Java, Go).
6. Cross-module circular imports/dependency cycles and unreachable code.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import stat
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from .ast_context import (
    _detect_language,
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _ts_args,
    _ts_call_callee,
    _walk_ts,
)

_SUPPORTED_LANGUAGES = frozenset({"python", "javascript", "typescript", "tsx", "java", "go"})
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


@dataclass
class _SourceFile:
    rel_path: str
    language: str
    text: str
    lines: list[str]
    imports: list[tuple[str, int, str]] = field(default_factory=list)
    # (specifier, line, kind) where kind in {"py_abs", "py_rel:<level>", "js_rel", "go_pkg"}


@dataclass
class _AnalysisState:
    findings: list[dict[str, Any]] = field(default_factory=list)
    max_cyclomatic: int = 0
    max_cognitive: int = 0

    def record_complexity(self, cyclomatic: int, cognitive: int) -> None:
        if cyclomatic > self.max_cyclomatic:
            self.max_cyclomatic = cyclomatic
        if cognitive > self.max_cognitive:
            self.max_cognitive = cognitive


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
    line_end: int,
    symbol_name: str | None,
    summary: str,
    domain_metrics: dict[str, Any],
    remediation: str,
) -> dict[str, Any]:
    start = max(1, int(line_start))
    end = max(start, int(line_end))
    return {
        "rule_id": rule_id,
        "issue_domain": "quality",
        "vulnerability_type": vulnerability_type,
        "category": category,
        "severity": severity,
        "title": title,
        "title_zh": title_zh,
        "file_path": file_path,
        "line_start": start,
        "line_end": end,
        "symbol_name": symbol_name,
        "summary": summary,
        "domain_metrics": domain_metrics,
        "remediation": remediation,
    }


def _should_skip_file(filename: str) -> bool:
    return bool(_SKIP_FILE_RE.search(filename))


def _is_minified_text(language: str, text: str) -> bool:
    if language not in {"javascript", "typescript", "tsx"}:
        return False
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    if len(lines) <= 5 and max(len(ln) for ln in lines) > 2000:
        return True
    avg_len = sum(len(ln) for ln in lines) / len(lines)
    return avg_len > 400


def _collect_source_files(root: Path, max_files: int) -> list[_SourceFile]:
    if max_files <= 0 or not root.is_dir():
        return []
    sources: list[_SourceFile] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS
            and not d.startswith(".")
            and not (current_dir / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(sources) >= max_files:
                return sources
            if _should_skip_file(fname):
                continue
            fpath = current_dir / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > _MAX_FILE_BYTES:
                continue
            try:
                resolved = fpath.resolve()
                rel = resolved.relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            language = _detect_language(rel)
            if language not in _SUPPORTED_LANGUAGES:
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            if _GENERATED_HEADER_RE.search(text[:500]) or _is_minified_text(language, text):
                continue
            sources.append(
                _SourceFile(
                    rel_path=rel,
                    language=language,
                    text=text,
                    lines=text.splitlines(),
                )
            )
    return sources


def _count_code_lines(lines: list[str], start_line: int, end_line: int, language: str) -> int:
    comment_prefix = "#" if language == "python" else "//"
    count = 0
    in_block = False
    upper = min(len(lines), end_line)
    for idx in range(max(0, start_line - 1), upper):
        stripped = lines[idx].strip()
        if not stripped:
            continue
        if language != "python":
            if in_block:
                if "*/" in stripped:
                    in_block = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped[2:]:
                    in_block = True
                continue
        if stripped.startswith(comment_prefix):
            continue
        count += 1
    return count


def _emit_complexity_and_structure(
    state: _AnalysisState,
    *,
    file_path: str,
    symbol_name: str,
    start_line: int,
    end_line: int,
    cyclomatic: int,
    cognitive: int,
    loc: int,
    param_count: int,
    max_depth: int,
    deepest_line: int,
) -> None:
    state.record_complexity(cyclomatic, cognitive)
    span_lines = max(1, end_line - start_line + 1)

    if cyclomatic >= _CYCLOMATIC_THRESHOLD:
        sev = "critical" if cyclomatic >= 30 else ("high" if cyclomatic >= 20 else "medium")
        state.findings.append(
            _make_finding(
                rule_id="qual-high-cyclomatic",
                vulnerability_type="high_cyclomatic_complexity",
                category="complexity",
                severity=sev,
                title=f"High cyclomatic complexity in {symbol_name} ({cyclomatic})",
                title_zh=f"函数 {symbol_name} 圈复杂度过高 ({cyclomatic})",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` has cyclomatic complexity {cyclomatic} "
                    f"(threshold >= {_CYCLOMATIC_THRESHOLD}), raising regression and testing cost."
                ),
                domain_metrics={"cyclomatic_complexity": cyclomatic, "loc": loc},
                remediation=(
                    "Extract cohesive helper functions, replace branching chains with lookup "
                    "tables or early returns, and cover each independent branch with unit tests."
                ),
            )
        )

    if cognitive >= _COGNITIVE_THRESHOLD:
        sev = "critical" if cognitive >= 40 else ("high" if cognitive >= 25 else "medium")
        state.findings.append(
            _make_finding(
                rule_id="qual-high-cognitive",
                vulnerability_type="high_cognitive_complexity",
                category="complexity",
                severity=sev,
                title=f"High cognitive complexity in {symbol_name} ({cognitive})",
                title_zh=f"函数 {symbol_name} 认知复杂度过高 ({cognitive})",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` has cognitive complexity {cognitive} "
                    f"(threshold >= {_COGNITIVE_THRESHOLD}), driven by nested control flow."
                ),
                domain_metrics={"cognitive_complexity": cognitive, "loc": loc},
                remediation=(
                    "Flatten nested conditionals using guard clauses and decompose inner loops "
                    "or state transitions into clearly named sub-functions."
                ),
            )
        )

    if loc > _OVERSIZED_LOC_THRESHOLD:
        sev = "high" if loc > 150 else "medium"
        state.findings.append(
            _make_finding(
                rule_id="qual-oversized-function",
                vulnerability_type="oversized_function",
                category="structure",
                severity=sev,
                title=f"Oversized function {symbol_name} ({loc} LOC)",
                title_zh=f"函数 {symbol_name} 过长 ({loc} 行)",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` spans {loc} non-trivial lines "
                    f"(threshold > {_OVERSIZED_LOC_THRESHOLD})."
                ),
                domain_metrics={"loc": loc, "span_lines": span_lines},
                remediation=(
                    "Split distinct responsibilities (validation, orchestration, persistence, "
                    "formatting) into smaller single-purpose functions."
                ),
            )
        )

    if param_count >= _LONG_PARAM_THRESHOLD:
        sev = "medium" if param_count >= 10 else "low"
        state.findings.append(
            _make_finding(
                rule_id="qual-long-param-list",
                vulnerability_type="long_parameter_list",
                category="structure",
                severity=sev,
                title=f"Long parameter list in {symbol_name} ({param_count} params)",
                title_zh=f"函数 {symbol_name} 参数过多 ({param_count} 个)",
                file_path=file_path,
                line_start=start_line,
                line_end=start_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` declares {param_count} parameters "
                    f"(threshold >= {_LONG_PARAM_THRESHOLD})."
                ),
                domain_metrics={"param_count": param_count},
                remediation=(
                    "Group related parameters into a typed options/config object or dataclass "
                    "to reduce call-site errors and simplify evolution."
                ),
            )
        )

    if max_depth >= _DEEP_NESTING_THRESHOLD:
        sev = "high" if max_depth >= 7 else "medium"
        state.findings.append(
            _make_finding(
                rule_id="qual-deep-nesting",
                vulnerability_type="deep_nesting",
                category="structure",
                severity=sev,
                title=f"Deep nesting in {symbol_name} (depth {max_depth})",
                title_zh=f"函数 {symbol_name} 嵌套过深 ({max_depth} 层)",
                file_path=file_path,
                line_start=deepest_line,
                line_end=deepest_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` reaches nesting depth {max_depth} "
                    f"(threshold >= {_DEEP_NESTING_THRESHOLD})."
                ),
                domain_metrics={"nesting_depth": max_depth},
                remediation=(
                    "Invert conditions to return/continue early and extract inner loop bodies "
                    "into helper functions to keep nesting shallow."
                ),
            )
        )


def _emit_god_class(
    state: _AnalysisState,
    *,
    file_path: str,
    class_name: str,
    start_line: int,
    end_line: int,
    method_count: int,
) -> None:
    if method_count <= _GOD_CLASS_METHOD_THRESHOLD:
        return
    sev = "high" if method_count > 25 else "medium"
    state.findings.append(
        _make_finding(
            rule_id="qual-god-class",
            vulnerability_type="god_class",
            category="structure",
            severity=sev,
            title=f"God class {class_name} ({method_count} methods)",
            title_zh=f"类 {class_name} 职责过重 ({method_count} 个方法)",
            file_path=file_path,
            line_start=start_line,
            line_end=end_line,
            symbol_name=class_name,
            summary=(
                f"Class/type `{class_name}` defines {method_count} methods "
                f"(threshold > {_GOD_CLASS_METHOD_THRESHOLD})."
            ),
            domain_metrics={"method_count": method_count},
            remediation=(
                "Decompose cohesive subsets of methods into focused collaborator classes "
                "or modules following the single-responsibility principle."
            ),
        )
    )


# ---------------------------------------------------------------------------
# Python AST analysis
# ---------------------------------------------------------------------------


def _py_is_type_checking(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _py_dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_count_boolop_sequences(node: ast.BoolOp) -> int:
    """Count contiguous same-operator runs inside a boolean expression."""
    runs = 0

    def _walk(expr: ast.expr, parent_op: type[ast.boolop] | None) -> None:
        nonlocal runs
        if isinstance(expr, ast.BoolOp):
            cur_op = type(expr.op)
            if cur_op is not parent_op:
                runs += 1
            for val in expr.values:
                _walk(val, cur_op)

    _walk(node, None)
    return runs


def _py_is_wildcard_case(case: ast.match_case) -> bool:
    pat = case.pattern
    return isinstance(pat, ast.MatchAs) and pat.pattern is None and pat.name is None


def _py_is_elif(node: ast.If, lines: list[str]) -> bool:
    idx = node.lineno - 1
    return 0 <= idx < len(lines) and lines[idx].lstrip().startswith("elif")


def _py_function_metrics(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: list[str],
    *,
    is_method: bool,
) -> tuple[int, int, int, int, int]:
    """Return (cyclomatic, cognitive, param_count, max_depth, deepest_line)."""
    cyclomatic = 1
    cognitive = 0
    max_depth = 0
    deepest_line = fn_node.lineno
    fn_name = fn_node.name

    raw_params = [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args)]
    if is_method and raw_params and raw_params[0] in {"self", "cls"}:
        raw_params = raw_params[1:]
    param_count = len(raw_params) + len(fn_node.args.kwonlyargs)

    def _note_depth(depth: int, lineno: int) -> None:
        nonlocal max_depth, deepest_line
        if depth > max_depth:
            max_depth = depth
            deepest_line = lineno

    def _walk(node: ast.AST, depth: int, in_boolop: bool = False) -> None:
        nonlocal cyclomatic, cognitive
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, ast.Lambda):
            _walk(node.body, depth + 1, False)
            return
        if isinstance(node, ast.If):
            cyclomatic += 1
            if _py_is_elif(node, lines):
                cognitive += 1
                next_depth = depth
            else:
                cognitive += 1 + depth
                next_depth = depth + 1
                _note_depth(next_depth, node.lineno)
            _walk(node.test, depth, False)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            if node.orelse:
                if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If) and _py_is_elif(
                    node.orelse[0], lines
                ):
                    _walk(node.orelse[0], next_depth, False)
                else:
                    cognitive += 1
                    for stmt in node.orelse:
                        _walk(stmt, next_depth, False)
            return
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            if isinstance(node, ast.While):
                _walk(node.test, depth, False)
            else:
                _walk(node.iter, depth, False)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            if node.orelse:
                cognitive += 1
                for stmt in node.orelse:
                    _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.ExceptHandler):
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            for stmt in node.body:
                _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.Match):
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, node.lineno)
            for case in node.cases:
                if not _py_is_wildcard_case(case):
                    cyclomatic += 1
                for stmt in case.body:
                    _walk(stmt, next_depth, False)
            return
        if isinstance(node, ast.IfExp):
            cyclomatic += 1
            cognitive += 1 + depth
            _walk(node.test, depth, False)
            _walk(node.body, depth + 1, False)
            _walk(node.orelse, depth + 1, False)
            return
        if isinstance(node, ast.BoolOp):
            cyclomatic += max(0, len(node.values) - 1)
            if not in_boolop:
                cognitive += _py_count_boolop_sequences(node)
            for val in node.values:
                _walk(val, depth, True)
            return
        if isinstance(node, ast.comprehension):
            cyclomatic += 1 + len(node.ifs)
            _walk(node.iter, depth, False)
            for cond in node.ifs:
                _walk(cond, depth, False)
            return
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == fn_name:
                cognitive += 1
            elif (
                is_method
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
                and node.func.attr == fn_name
            ):
                cognitive += 1
        for child in ast.iter_child_nodes(node):
            _walk(child, depth, False)

    for stmt in fn_node.body:
        _walk(stmt, 0, False)
    return cyclomatic, cognitive, param_count, max_depth, deepest_line


def _py_is_swallowed_except(handler: ast.ExceptHandler) -> bool:
    if not handler.body:
        return True
    for stmt in handler.body:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            continue
        return False
    return True


def _py_check_unreachable_in_block(
    stmts: list[ast.stmt], file_path: str, symbol_name: str | None, state: _AnalysisState
) -> None:
    for idx, stmt in enumerate(stmts):
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            if idx + 1 < len(stmts):
                first_dead = stmts[idx + 1]
                last_dead = stmts[-1]
                dead_start = first_dead.lineno
                dead_end = last_dead.end_lineno or last_dead.lineno
                dead_lines = max(1, dead_end - dead_start + 1)
                state.findings.append(
                    _make_finding(
                        rule_id="qual-unreachable-code",
                        vulnerability_type="unreachable_code",
                        category="dead_code",
                        severity="medium" if dead_lines >= 5 else "low",
                        title=f"Unreachable code after {type(stmt).__name__.lower()}",
                        title_zh=f"{type(stmt).__name__.lower()} 之后存在不可达代码",
                        file_path=file_path,
                        line_start=dead_start,
                        line_end=dead_end,
                        symbol_name=symbol_name,
                        summary=(
                            f"{dead_lines} line(s) immediately follow an unconditional "
                            f"`{type(stmt).__name__.lower()}` statement and can never execute."
                        ),
                        domain_metrics={"dead_lines": dead_lines},
                        remediation=(
                            "Remove the dead statements or move the terminating control-flow "
                            "statement behind the intended condition."
                        ),
                    )
                )
            break


def _py_check_scope_resources(
    body: list[ast.stmt],
    file_path: str,
    symbol_name: str | None,
    state: _AnalysisState,
) -> None:
    """Detect Python open/sqlite3.connect/socket.socket/Lock.acquire lacking with or close/release."""
    safe_vars: set[str] = set()
    closed_vars: set[str] = set()
    released_vars: set[str] = set()
    with_call_ids: set[int] = set()
    returned_call_ids: set[int] = set()
    returned_vars: set[str] = set()

    def _iter_scope(node: ast.AST):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        yield node
        for child in ast.iter_child_nodes(node):
            yield from _iter_scope(child)

    def _collect_context_refs(expr: ast.expr) -> None:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                with_call_ids.add(id(sub))
            elif isinstance(sub, ast.Name):
                safe_vars.add(sub.id)

    nodes: list[ast.AST] = []
    for stmt in body:
        nodes.extend(_iter_scope(stmt))

    for node in nodes:
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                _collect_context_refs(item.context_expr)
        elif isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Call):
                returned_call_ids.add(id(node.value))
            elif isinstance(node.value, ast.Name):
                returned_vars.add(node.value.id)
            elif isinstance(node.value, (ast.Tuple, ast.List)):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Name):
                        returned_vars.add(elt.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "close":
                target = _py_dotted_name(node.func.value)
                if target:
                    closed_vars.add(target)
            elif node.func.attr == "release":
                target = _py_dotted_name(node.func.value)
                if target:
                    released_vars.add(target)

    # Track direct assignment targets for each call expression in the scope.
    assigned_target: dict[int, str] = {}
    skip_attr_assign: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigned_target[id(node.value)] = tgt.id
                elif isinstance(tgt, ast.Attribute):
                    skip_attr_assign.add(id(node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
            if isinstance(node.target, ast.Name):
                assigned_target[id(node.value)] = node.target.id
            elif isinstance(node.target, ast.Attribute):
                skip_attr_assign.add(id(node.value))

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        if id(node) in with_call_ids or id(node) in returned_call_ids or id(node) in skip_attr_assign:
            continue
        dotted = _py_dotted_name(node.func)
        kind: str | None = None
        expected_close = "close"
        severity = "medium"
        if dotted in _PY_RESOURCE_CALLS:
            kind = dotted
            if dotted in {"sqlite3.connect", "socket.socket"}:
                severity = "high"
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "acquire":
            # Distinguish lock.acquire() / Lock().acquire() from unrelated acquire() calls.
            recv = node.func.value
            recv_name = _py_dotted_name(recv)
            if isinstance(recv, ast.Call):
                callee = _py_dotted_name(recv.func)
                if callee.endswith(("Lock", "RLock", "Semaphore", "BoundedSemaphore")):
                    kind = f"{callee}().acquire"
                    expected_close = "release"
                    severity = "high"
            elif recv_name and ("lock" in recv_name.lower() or "sem" in recv_name.lower()):
                if recv_name in released_vars:
                    continue
                state.findings.append(
                    _make_finding(
                        rule_id="qual-unclosed-resource",
                        vulnerability_type="resource_leak",
                        category="resource_leak",
                        severity="high",
                        title=f"Lock acquired without matching release: {recv_name}.acquire()",
                        title_zh=f"锁 {recv_name}.acquire() 缺少对应的 release()",
                        file_path=file_path,
                        line_start=node.lineno,
                        line_end=node.end_lineno or node.lineno,
                        symbol_name=symbol_name,
                        summary=(
                            f"`{recv_name}.acquire()` is called outside a `with` block and has "
                            "no matching `.release()` in the same scope."
                        ),
                        domain_metrics={"resource_api": f"{recv_name}.acquire"},
                        remediation=(
                            f"Use `with {recv_name}:` or wrap the critical section in "
                            f"`try: ... finally: {recv_name}.release()`."
                        ),
                    )
                )
                continue
        if kind is None:
            continue
        var = assigned_target.get(id(node))
        if var is not None:
            if var in safe_vars or var in returned_vars:
                continue
            if expected_close == "close" and var in closed_vars:
                continue
            if expected_close == "release" and var in released_vars:
                continue
        state.findings.append(
            _make_finding(
                rule_id="qual-unclosed-resource",
                vulnerability_type="resource_leak",
                category="resource_leak",
                severity=severity,
                title=f"Unclosed resource from {kind}()",
                title_zh=f"资源未正确关闭：{kind}()",
                file_path=file_path,
                line_start=node.lineno,
                line_end=node.end_lineno or node.lineno,
                symbol_name=symbol_name,
                summary=(
                    f"`{kind}()` is opened outside a `with` context manager without a matching "
                    f"`.{expected_close}()` in the same scope."
                ),
                domain_metrics={"resource_api": kind},
                remediation=(
                    f"Manage `{kind}()` with a `with` statement or ensure "
                    f"`.{expected_close}()` runs in a `finally` block."
                ),
            )
        )


def _analyze_python_file(src: _SourceFile, state: _AnalysisState) -> None:
    try:
        tree = ast.parse(src.text, filename=src.rel_path)
    except SyntaxError:
        return

    # Collect module-level imports (excluding TYPE_CHECKING blocks and function bodies).
    def _collect_imports(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.If):
                if _py_is_type_checking(stmt):
                    _collect_imports(stmt.orelse)
                else:
                    _collect_imports(stmt.body)
                    _collect_imports(stmt.orelse)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    src.imports.append((alias.name, stmt.lineno, "py_abs"))
            elif isinstance(stmt, ast.ImportFrom):
                base = stmt.module or ""
                kind = f"py_rel:{stmt.level}" if stmt.level > 0 else "py_abs"
                if base:
                    src.imports.append((base, stmt.lineno, kind))
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    sub = f"{base}.{alias.name}" if base else alias.name
                    src.imports.append((sub, stmt.lineno, kind))
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _collect_imports(stmt.body)
                for h in stmt.handlers:
                    _collect_imports(h.body)
                _collect_imports(stmt.orelse)
                _collect_imports(stmt.finalbody)

    _collect_imports(tree.body)
    _py_check_unreachable_in_block(tree.body, src.rel_path, None, state)
    _py_check_scope_resources(tree.body, src.rel_path, None, state)

    def _walk_body_checks(stmts: list[ast.stmt], sym: str | None) -> None:
        _py_check_unreachable_in_block(stmts, src.rel_path, sym, state)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                _walk_body_checks(stmt.body, sym)
                if stmt.orelse:
                    _walk_body_checks(stmt.orelse, sym)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _walk_body_checks(stmt.body, sym)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                _walk_body_checks(stmt.body, sym)
                for h in stmt.handlers:
                    if _py_is_swallowed_except(h):
                        exc_desc = ast.unparse(h.type) if h.type is not None else "bare except"
                        sev = (
                            "high"
                            if h.type is None
                            else ("medium" if exc_desc in {"Exception", "BaseException"} else "low")
                        )
                        state.findings.append(
                            _make_finding(
                                rule_id="qual-swallowed-exception",
                                vulnerability_type="swallowed_exception",
                                category="error_handling",
                                severity=sev,
                                title=f"Swallowed exception ({exc_desc})",
                                title_zh=f"异常被静默吞掉 ({exc_desc})",
                                file_path=src.rel_path,
                                line_start=h.lineno,
                                line_end=h.end_lineno or h.lineno,
                                symbol_name=sym,
                                summary=(
                                    f"Exception handler for `{exc_desc}` only contains `pass`/`...` "
                                    "without logging, handling, or re-raising."
                                ),
                                domain_metrics={"exception_type": exc_desc},
                                remediation=(
                                    "Log the exception with context, handle the specific failure "
                                    "mode, or re-raise it instead of silently suppressing errors."
                                ),
                            )
                        )
                    _walk_body_checks(h.body, sym)
                if stmt.orelse:
                    _walk_body_checks(stmt.orelse, sym)
                if stmt.finalbody:
                    _walk_body_checks(stmt.finalbody, sym)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    _walk_body_checks(case.body, sym)

    def _visit_def(node: ast.AST, class_prefix: str = "") -> None:
        if isinstance(node, ast.ClassDef):
            methods = [
                item
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            _emit_god_class(
                state,
                file_path=src.rel_path,
                class_name=f"{class_prefix}{node.name}",
                start_line=node.lineno,
                end_line=node.end_lineno or node.lineno,
                method_count=len(methods),
            )
            for item in node.body:
                _visit_def(item, class_prefix=f"{class_prefix}{node.name}.")
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            full_name = f"{class_prefix}{node.name}"
            end_line = node.end_lineno or node.lineno
            cyc, cog, params, max_depth, deepest_line = _py_function_metrics(
                node, src.lines, is_method=bool(class_prefix)
            )
            loc = _count_code_lines(src.lines, node.lineno, end_line, "python")
            _emit_complexity_and_structure(
                state,
                file_path=src.rel_path,
                symbol_name=full_name,
                start_line=node.lineno,
                end_line=end_line,
                cyclomatic=cyc,
                cognitive=cog,
                loc=loc,
                param_count=params,
                max_depth=max_depth,
                deepest_line=deepest_line,
            )
            _walk_body_checks(node.body, full_name)
            _py_check_scope_resources(node.body, src.rel_path, full_name, state)
            for stmt in node.body:
                for child in _py_direct_nested_defs(stmt):
                    _visit_def(child, class_prefix=f"{full_name}.")
            return
        if hasattr(node, "body") and isinstance(node.body, list):
            for stmt in node.body:
                _visit_def(stmt, class_prefix=class_prefix)

    def _py_direct_nested_defs(stmt: ast.AST) -> list[ast.AST]:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return [stmt]
        found: list[ast.AST] = []
        for child in ast.iter_child_nodes(stmt):
            found.extend(_py_direct_nested_defs(child))
        return found

    _walk_body_checks(tree.body, None)
    for stmt in tree.body:
        _visit_def(stmt)


# ---------------------------------------------------------------------------
# Tree-sitter analysis (JS/TS, Java, Go)
# ---------------------------------------------------------------------------


def _ts_is_else_if(node: Any) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "else_clause":
        return True
    if parent.type == "if_statement":
        alt = parent.child_by_field_name("alternative")
        return alt is not None and alt.id == node.id
    return False


def _ts_is_default_case(node: Any) -> bool:
    if node.type == "switch_block_statement_group":
        for c in node.named_children:
            if c.type == "switch_label" and _node_text(c).strip() == "default":
                return True
    return False


def _ts_binary_op(node: Any) -> str:
    op = node.child_by_field_name("operator")
    if op is not None:
        return _node_text(op).strip()
    for c in node.children:
        if not c.is_named:
            txt = _node_text(c).strip()
            if txt in _TS_LOGICAL_OPS:
                return txt
    return ""


def _ts_count_logical_runs(node: Any) -> int:
    runs = 0

    def _walk(expr: Any, prev_op: str | None) -> None:
        nonlocal runs
        if expr.type == "parenthesized_expression" and expr.named_children:
            _walk(expr.named_children[0], prev_op)
            return
        if expr.type == "binary_expression":
            op = _ts_binary_op(expr)
            if op in _TS_LOGICAL_OPS:
                if op != prev_op:
                    runs += 1
                left = expr.child_by_field_name("left")
                right = expr.child_by_field_name("right")
                if left is not None:
                    _walk(left, op)
                if right is not None:
                    _walk(right, op)

    _walk(node, None)
    return runs


def _ts_param_count(fn_node: Any, language: str) -> int:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is None:
        return 0
    if language == "go":
        total = 0
        for decl in params_node.named_children:
            if decl.type == "parameter_declaration":
                names = decl.children_by_field_name("name")
                total += len(names) if names else 1
            elif decl.type == "variadic_parameter_declaration":
                total += 1
        return total
    return len(params_node.named_children)


def _ts_function_name(fn_node: Any) -> str:
    name_node = fn_node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node)
    parent = fn_node.parent
    if parent is not None and parent.type == "variable_declarator":
        vname = parent.child_by_field_name("name")
        if vname is not None:
            return _node_text(vname)
    return f"<anonymous:{_node_line(fn_node)}>"


def _ts_function_metrics(
    fn_node: Any, body_node: Any, fn_name: str, language: str
) -> tuple[int, int, int, int, int]:
    cyclomatic = 1
    cognitive = 0
    max_depth = 0
    deepest_line = _node_line(fn_node)
    param_count = _ts_param_count(fn_node, language)

    def _note_depth(depth: int, lineno: int) -> None:
        nonlocal max_depth, deepest_line
        if depth > max_depth:
            max_depth = depth
            deepest_line = lineno

    def _walk(node: Any, depth: int, in_logical: bool = False) -> None:
        nonlocal cyclomatic, cognitive
        ntype = node.type
        if ntype in _TS_FUNC_TYPES and node.id != fn_node.id:
            return
        if ntype == "if_statement":
            cyclomatic += 1
            is_else_if = _ts_is_else_if(node)
            if is_else_if:
                cognitive += 1
                next_depth = depth
            else:
                cognitive += 1 + depth
                next_depth = depth + 1
                _note_depth(next_depth, _node_line(node))
            cond = node.child_by_field_name("condition")
            if cond is not None:
                _walk(cond, depth, False)
            conseq = node.child_by_field_name("consequence")
            if conseq is not None:
                _walk(conseq, next_depth, False)
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                if alt.type == "else_clause":
                    alt_body = alt.named_children[0] if alt.named_children else None
                    if alt_body is not None and alt_body.type == "if_statement":
                        _walk(alt_body, next_depth, False)
                    elif alt_body is not None:
                        cognitive += 1
                        _walk(alt_body, next_depth, False)
                elif alt.type == "if_statement":
                    _walk(alt, next_depth, False)
                else:
                    cognitive += 1
                    _walk(alt, next_depth, False)
            return
        if ntype in _TS_LOOP_TYPES:
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, _node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in _TS_SWITCH_TYPES:
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, _node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in _TS_CASE_TYPES:
            if not _ts_is_default_case(node):
                cyclomatic += 1
            for child in node.named_children:
                _walk(child, depth, False)
            return
        if ntype == "catch_clause":
            cyclomatic += 1
            cognitive += 1 + depth
            next_depth = depth + 1
            _note_depth(next_depth, _node_line(node))
            for child in node.named_children:
                _walk(child, next_depth, False)
            return
        if ntype in _TS_TERNARY_TYPES:
            cyclomatic += 1
            cognitive += 1 + depth
            for child in node.named_children:
                _walk(child, depth + 1, False)
            return
        if ntype == "parenthesized_expression":
            for child in node.named_children:
                _walk(child, depth, in_logical)
            return
        if ntype == "binary_expression":
            op = _ts_binary_op(node)
            if op in _TS_LOGICAL_OPS:
                cyclomatic += 1
                if not in_logical:
                    cognitive += _ts_count_logical_runs(node)
                for child in node.named_children:
                    _walk(child, depth, True)
                return
        if ntype in {"call_expression", "method_invocation"} and not fn_name.startswith("<"):
            callee = (
                _node_text(node.child_by_field_name("name"))
                if ntype == "method_invocation" and node.child_by_field_name("name") is not None
                else _ts_call_callee(node)[1]
            )
            if callee == fn_name:
                cognitive += 1
        for child in node.named_children:
            _walk(child, depth, False)

    _walk(body_node, 0, False)
    return cyclomatic, cognitive, param_count, max_depth, deepest_line


def _ts_check_empty_catch(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    for node in _walk_ts(body_node):
        if node.type != "catch_clause":
            continue
        if node.parent is not None and _ts_enclosing_func_id(node) != _ts_enclosing_func_id(body_node):
            continue
        catch_body = next(
            (c for c in node.named_children if c.type in {"statement_block", "block"}),
            None,
        )
        if catch_body is None:
            continue
        stmts = [c for c in catch_body.named_children if c.type != "comment"]
        if not stmts:
            state.findings.append(
                _make_finding(
                    rule_id="qual-swallowed-exception",
                    vulnerability_type="swallowed_exception",
                    category="error_handling",
                    severity="medium",
                    title="Empty catch block swallows exception",
                    title_zh="空的 catch 代码块静默吞掉异常",
                    file_path=file_path,
                    line_start=_node_line(node),
                    line_end=_node_end_line(node),
                    symbol_name=symbol_name,
                    summary="Empty `catch` block silently discards runtime errors without logging or handling.",
                    domain_metrics={"exception_type": "catch"},
                    remediation=(
                        "Log the error with context, rethrow/propagate it, or implement explicit "
                        "recovery logic inside the catch block."
                    ),
                )
            )


def _ts_enclosing_func_id(node: Any) -> int:
    cur = node.parent
    while cur is not None:
        if cur.type in _TS_FUNC_TYPES:
            return cur.id
        cur = cur.parent
    return -1


def _ts_check_unreachable(
    body_node: Any, file_path: str, symbol_name: str, language: str, state: _AnalysisState
) -> None:
    owner_id = _ts_enclosing_func_id(body_node)
    seen_blocks: set[int] = set()

    for node in _walk_ts(body_node):
        if node.type not in _TS_BLOCK_TYPES or node.id in seen_blocks:
            continue
        if _ts_enclosing_func_id(node) != owner_id:
            continue
        seen_blocks.add(node.id)
        stmts = [
            c
            for c in node.named_children
            if c.type not in {"comment", "empty_statement", "switch_label"}
            and not (language in {"javascript", "typescript", "tsx"} and c.type == "function_declaration")
        ]
        # In switch_case / switch_default, skip the case expression itself (first child for switch_case).
        if node.type == "switch_case" and stmts:
            stmts = stmts[1:]
        for idx, stmt in enumerate(stmts):
            if stmt.type in _TS_TERMINATOR_TYPES:
                if idx + 1 < len(stmts):
                    dead_start = _node_line(stmts[idx + 1])
                    dead_end = _node_end_line(stmts[-1])
                    dead_lines = max(1, dead_end - dead_start + 1)
                    term = stmt.type.removesuffix("_statement")
                    state.findings.append(
                        _make_finding(
                            rule_id="qual-unreachable-code",
                            vulnerability_type="unreachable_code",
                            category="dead_code",
                            severity="medium" if dead_lines >= 5 else "low",
                            title=f"Unreachable code after {term}",
                            title_zh=f"{term} 之后存在不可达代码",
                            file_path=file_path,
                            line_start=dead_start,
                            line_end=dead_end,
                            symbol_name=symbol_name,
                            summary=(
                                f"{dead_lines} line(s) follow an unconditional `{term}` statement "
                                "and can never execute."
                            ),
                            domain_metrics={"dead_lines": dead_lines},
                            remediation=(
                                "Remove unreachable statements or guard the terminating statement "
                                "with the intended condition."
                            ),
                        )
                    )
                break


def _java_base_type(type_node: Any) -> str:
    if type_node is None:
        return ""
    raw = _node_text(type_node).split("<", 1)[0].strip()
    return raw.rsplit(".", 1)[-1]


def _java_check_resources(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    closed_vars: set[str] = set()
    returned_vars: set[str] = set()

    for node in _walk_ts(body_node):
        if node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            obj_node = node.child_by_field_name("object")
            if name_node is not None and _node_text(name_node) == "close" and obj_node is not None:
                closed_vars.add(_node_text(obj_node).strip())
            elif name_node is not None and _node_text(name_node) == "closeQuietly":
                for arg in _ts_args(node):
                    closed_vars.add(_node_text(arg).strip())
        elif node.type == "return_statement" and node.named_children:
            returned_vars.add(_node_text(node.named_children[0]).strip())

    for node in _walk_ts(body_node):
        if node.type != "local_variable_declaration":
            continue
        type_node = node.child_by_field_name("type")
        base_type = _java_base_type(type_node)
        for decl in node.named_children:
            if decl.type != "variable_declarator":
                continue
            vname_node = decl.child_by_field_name("name")
            val_node = decl.child_by_field_name("value")
            if vname_node is None or val_node is None:
                continue
            var_name = _node_text(vname_node).strip()
            resource_kind: str | None = None
            if base_type in _JAVA_RESOURCE_TYPES:
                resource_kind = base_type
            elif val_node.type == "object_creation_expression":
                ctor_type = _java_base_type(val_node.child_by_field_name("type"))
                if ctor_type in _JAVA_RESOURCE_TYPES:
                    resource_kind = ctor_type
            elif val_node.type == "method_invocation":
                mname = val_node.child_by_field_name("name")
                if mname is not None and _node_text(mname) in _JAVA_RESOURCE_FACTORY_METHODS:
                    resource_kind = _node_text(mname)
            if resource_kind is None:
                continue
            if var_name in closed_vars or var_name in returned_vars:
                continue
            sev = "high" if resource_kind in {"Connection", "Statement", "PreparedStatement", "CallableStatement", "ResultSet", "Socket", "ServerSocket", "getConnection", "createStatement", "prepareStatement", "executeQuery"} else "medium"
            state.findings.append(
                _make_finding(
                    rule_id="qual-unclosed-resource",
                    vulnerability_type="resource_leak",
                    category="resource_leak",
                    severity=sev,
                    title=f"Unclosed Java resource {var_name} ({resource_kind})",
                    title_zh=f"Java 资源未关闭：{var_name} ({resource_kind})",
                    file_path=file_path,
                    line_start=_node_line(node),
                    line_end=_node_end_line(node),
                    symbol_name=symbol_name,
                    summary=(
                        f"Resource `{var_name}` ({resource_kind}) is not declared in a "
                        "try-with-resources block and has no matching `.close()` call."
                    ),
                    domain_metrics={"resource_api": resource_kind},
                    remediation=(
                        "Declare the resource in a `try (...) { ... }` block so it is always "
                        "closed automatically, even when exceptions occur."
                    ),
                )
            )


def _go_is_ignored_err_call(call_node: Any) -> str | None:
    dotted, tail = _ts_call_callee(call_node)
    if "." in dotted:
        pkg = dotted.rsplit(".", 1)[0]
        if pkg in _GO_ERR_PKGS and tail in _GO_ERR_PKGS[pkg]:
            return dotted
    if tail in _GO_ERR_METHODS:
        return dotted or tail
    return None


def _go_check_errors_and_resources(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    owner_id = _ts_enclosing_func_id(body_node)
    deferred_closed: set[str] = set()
    returned_vars: set[str] = set()

    for node in _walk_ts(body_node):
        if _ts_enclosing_func_id(node) != owner_id:
            continue
        if node.type == "defer_statement":
            txt = _node_text(node)
            match = re.search(r"\b([A-Za-z_]\w*)(?:\.Body)?\.Close\s*\(", txt)
            if match:
                deferred_closed.add(match.group(1))
        elif node.type == "return_statement":
            for child in node.named_children:
                if child.type == "expression_list":
                    for expr in child.named_children:
                        if expr.type == "identifier":
                            returned_vars.add(_node_text(expr))

    for node in _walk_ts(body_node):
        if _ts_enclosing_func_id(node) != owner_id:
            continue
        if node.type not in {"assignment_statement", "short_var_declaration"}:
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            continue
        lhs_items = [_node_text(c).strip() for c in left.named_children]
        rhs_items = right.named_children
        if not lhs_items or not rhs_items or rhs_items[0].type != "call_expression":
            continue
        call = rhs_items[0]
        dotted, tail = _ts_call_callee(call)

        # Ignored error return: `_ = os.Remove(...)` or `f, _ := os.Open(...)`
        if lhs_items[-1] == "_":
            err_api = _go_is_ignored_err_call(call)
            if err_api is not None:
                state.findings.append(
                    _make_finding(
                        rule_id="qual-swallowed-exception",
                        vulnerability_type="swallowed_exception",
                        category="error_handling",
                        severity="medium",
                        title=f"Ignored error return from {err_api}()",
                        title_zh=f"忽略了 {err_api}() 的错误返回值",
                        file_path=file_path,
                        line_start=_node_line(node),
                        line_end=_node_end_line(node),
                        symbol_name=symbol_name,
                        summary=(
                            f"The error return value of `{err_api}()` is discarded with `_`."
                        ),
                        domain_metrics={"exception_type": "ignored_error", "resource_api": err_api},
                        remediation=(
                            "Capture and check the returned `err` value, propagating or logging "
                            "failures explicitly."
                        ),
                    )
                )

        # Resource leak: missing `defer <var>.Close()` or `defer <var>.Body.Close()`
        first_var = lhs_items[0]
        is_res = dotted in _GO_RESOURCE_CALLS or (
            tail in _GO_RESOURCE_METHODS and "." in dotted
        )
        if is_res and first_var != "_" and first_var not in deferred_closed and first_var not in returned_vars:
            state.findings.append(
                _make_finding(
                    rule_id="qual-unclosed-resource",
                    vulnerability_type="resource_leak",
                    category="resource_leak",
                    severity="high" if dotted in {"sql.Open", "http.Get", "http.Post"} or tail in {"Query", "QueryContext", "Do"} else "medium",
                    title=f"Go resource {first_var} from {dotted}() missing defer Close()",
                    title_zh=f"Go 资源 {first_var} ({dotted}) 缺少 defer Close()",
                    file_path=file_path,
                    line_start=_node_line(node),
                    line_end=_node_end_line(node),
                    symbol_name=symbol_name,
                    summary=(
                        f"Resource `{first_var}` returned by `{dotted}()` has no matching "
                        "`defer *.Close()` in the same function."
                    ),
                    domain_metrics={"resource_api": dotted},
                    remediation=(
                        f"Check the error first and immediately register `defer {first_var}.Close()` "
                        "(or `defer resp.Body.Close()` for HTTP responses)."
                    ),
                )
            )


def _go_receiver_type(method_node: Any) -> str:
    recv = method_node.child_by_field_name("receiver")
    if recv is None:
        return ""
    raw = _node_text(recv).strip("() ")
    if not raw:
        return ""
    parts = raw.split()
    type_part = parts[-1].lstrip("*")
    return type_part.split("[", 1)[0]


def _analyze_ts_file(src: _SourceFile, state: _AnalysisState) -> None:
    parser = _get_ts_parser(src.language)
    if parser is None:
        return
    tree = parser.parse(src.text.encode("utf-8", errors="replace"))
    root = tree.root_node

    # 1. Local imports for dependency cycle detection.
    if src.language in {"javascript", "typescript", "tsx"}:
        for node in root.named_children:
            if node.type == "import_statement":
                if any(c.type == "type" and not c.is_named for c in node.children):
                    continue
                src_node = node.child_by_field_name("source")
                if src_node is not None:
                    spec = _node_text(src_node).strip("'\"`")
                    if spec.startswith(("./", "../")):
                        src.imports.append((spec, _node_line(node), "js_rel"))
            elif node.type == "export_statement":
                src_node = node.child_by_field_name("source")
                if src_node is not None:
                    spec = _node_text(src_node).strip("'\"`")
                    if spec.startswith(("./", "../")):
                        src.imports.append((spec, _node_line(node), "js_rel"))
        for node in _walk_ts(root):
            if node.type == "call_expression":
                dotted, tail = _ts_call_callee(node)
                if tail == "require" and dotted == "require":
                    args = _ts_args(node)
                    if args and args[0].type == "string":
                        spec = _node_text(args[0]).strip("'\"`")
                        if spec.startswith(("./", "../")):
                            src.imports.append((spec, _node_line(node), "js_rel"))
    elif src.language == "go":
        for node in _walk_ts(root):
            if node.type == "import_spec":
                path_node = node.child_by_field_name("path")
                if path_node is not None:
                    spec = _node_text(path_node).strip('"')
                    if spec:
                        src.imports.append((spec, _node_line(node), "go_pkg"))

    # 2. God classes / Go receiver types with > 15 methods.
    go_methods: dict[str, list[Any]] = defaultdict(list)
    for node in _walk_ts(root):
        if src.language in {"javascript", "typescript", "tsx"} and node.type == "class_declaration":
            cname_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if cname_node is not None and body is not None:
                mcount = sum(1 for c in body.named_children if c.type == "method_definition")
                _emit_god_class(
                    state,
                    file_path=src.rel_path,
                    class_name=_node_text(cname_node),
                    start_line=_node_line(node),
                    end_line=_node_end_line(node),
                    method_count=mcount,
                )
        elif src.language == "java" and node.type == "class_declaration":
            cname_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if cname_node is not None and body is not None:
                mcount = sum(
                    1
                    for c in body.named_children
                    if c.type in {"method_declaration", "constructor_declaration"}
                )
                _emit_god_class(
                    state,
                    file_path=src.rel_path,
                    class_name=_node_text(cname_node),
                    start_line=_node_line(node),
                    end_line=_node_end_line(node),
                    method_count=mcount,
                )
        elif src.language == "go" and node.type == "method_declaration":
            recv = _go_receiver_type(node)
            if recv:
                go_methods[recv].append(node)

    for recv, methods in sorted(go_methods.items()):
        _emit_god_class(
            state,
            file_path=src.rel_path,
            class_name=recv,
            start_line=_node_line(methods[0]),
            end_line=_node_end_line(methods[-1]),
            method_count=len(methods),
        )

    # 3. Functions & methods.
    for node in _walk_ts(root):
        if node.type not in _TS_FUNC_TYPES:
            continue
        body = node.child_by_field_name("body")
        if body is None or body.type not in {"statement_block", "block"}:
            continue
        fn_name = _ts_function_name(node)
        start_line = _node_line(node)
        end_line = _node_end_line(node)
        # Skip anonymous single-line arrows for structural noise unless complex.
        cyc, cog, params, max_depth, deepest_line = _ts_function_metrics(
            node, body, fn_name, src.language
        )
        loc = _count_code_lines(src.lines, start_line, end_line, src.language)
        _emit_complexity_and_structure(
            state,
            file_path=src.rel_path,
            symbol_name=fn_name,
            start_line=start_line,
            end_line=end_line,
            cyclomatic=cyc,
            cognitive=cog,
            loc=loc,
            param_count=params,
            max_depth=max_depth,
            deepest_line=deepest_line,
        )
        _ts_check_unreachable(body, src.rel_path, fn_name, src.language, state)
        if src.language in {"javascript", "typescript", "tsx", "java"}:
            _ts_check_empty_catch(body, src.rel_path, fn_name, state)
        if src.language == "java":
            _java_check_resources(body, src.rel_path, fn_name, state)
        elif src.language == "go":
            _go_check_errors_and_resources(body, src.rel_path, fn_name, state)


# ---------------------------------------------------------------------------
# Structural duplicate code clone detection
# ---------------------------------------------------------------------------


def _normalize_file_lines(src: _SourceFile) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    in_block = False
    in_py_doc: str | None = None
    for idx, raw_line in enumerate(src.lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if src.language == "python":
            if in_py_doc is not None:
                if in_py_doc in stripped:
                    in_py_doc = None
                continue
            if stripped.startswith(('"""', "'''")):
                quote = stripped[:3]
                if stripped.count(quote) == 1:
                    in_py_doc = quote
                continue
            line = raw_line.split("#", 1)[0].strip()
        else:
            if in_block:
                if "*/" in stripped:
                    in_block = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped[2:]:
                    in_block = True
                continue
            line = re.sub(r"//.*$", "", raw_line).strip()
        if not line or _TRIVIAL_LINE_RE.match(line) or _IMPORT_LINE_RE.match(line):
            continue
        norm = _STRING_LIT_RE.sub("STR", line)
        norm = _NUM_LIT_RE.sub("NUM", norm)
        norm = _WS_RE.sub(" ", norm).strip()
        if norm and not _TRIVIAL_LINE_RE.match(norm):
            out.append((idx, norm))
    return out


def _detect_code_clones(sources: list[_SourceFile], state: _AnalysisState) -> int:
    norm_by_file: dict[str, list[tuple[int, str]]] = {}
    buckets: dict[str, list[tuple[str, int]]] = defaultdict(list)

    for src in sources:
        norm_lines = _normalize_file_lines(src)
        if len(norm_lines) < _CLONE_WINDOW:
            continue
        norm_by_file[src.rel_path] = norm_lines
        tokens = [t for _, t in norm_lines]
        for idx in range(len(tokens) - _CLONE_WINDOW + 1):
            window = tokens[idx : idx + _CLONE_WINDOW]
            if len(set(window)) < 6 or sum(len(w) for w in window) < 120:
                continue
            digest = hashlib.blake2b("\n".join(window).encode("utf-8"), digest_size=12).hexdigest()
            buckets[digest].append((src.rel_path, idx))

    # Build maximal non-overlapping clone span groups.
    covered: set[tuple[str, int, str, int]] = set()
    parent: dict[tuple[str, int, int], tuple[str, int, int]] = {}

    def _find(x: tuple[str, int, int]) -> tuple[str, int, int]:
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def _union(a: tuple[str, int, int], b: tuple[str, int, int]) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for _digest, occs in sorted(buckets.items()):
        if len(occs) < 2:
            continue
        # Deduplicate overlapping occurrences in the same file within this bucket.
        filtered: list[tuple[str, int]] = []
        last_by_file: dict[str, int] = {}
        for fpath, idx in sorted(occs):
            if fpath in last_by_file and idx - last_by_file[fpath] < _CLONE_WINDOW:
                continue
            last_by_file[fpath] = idx
            filtered.append((fpath, idx))
        if len(filtered) < 2:
            continue
        # Extend matching runs pairwise against the anchor occurrence.
        fa, ia = filtered[0]
        la = norm_by_file[fa]
        for fb, ib in filtered[1:]:
            if (fa, ia, fb, ib) in covered:
                continue
            lb = norm_by_file[fb]
            length = _CLONE_WINDOW
            while (
                ia + length < len(la)
                and ib + length < len(lb)
                and la[ia + length][1] == lb[ib + length][1]
                and not (fa == fb and ia + length >= ib)
            ):
                length += 1
            for offset in range(1, length - _CLONE_WINDOW + 1):
                covered.add((fa, ia + offset, fb, ib + offset))
            span_a = (fa, ia, ia + length - 1)
            span_b = (fb, ib, ib + length - 1)
            parent.setdefault(span_a, span_a)
            parent.setdefault(span_b, span_b)
            _union(span_a, span_b)

    clusters_map: dict[tuple[str, int, int], list[tuple[str, int, int]]] = defaultdict(list)
    for span in parent:
        clusters_map[_find(span)].append(span)

    # Sort clusters by impact (lines * occurrences) descending, keeping non-subsumed clusters.
    clusters = sorted(
        clusters_map.values(),
        key=lambda spans: (-(spans[0][2] - spans[0][1] + 1) * len(spans), sorted(spans)[0]),
    )
    emitted_spans: list[tuple[str, int, int]] = []
    cluster_count = 0

    for spans in clusters:
        if cluster_count >= _MAX_CLONE_CLUSTERS:
            break
        # Deduplicate overlapping spans within the same file, keeping the longest span.
        deduped: list[tuple[str, int, int]] = []
        for span in sorted(set(spans), key=lambda sp: (sp[0], -(sp[2] - sp[1]), sp[1])):
            sf, ss, se = span
            if any(df == sf and not (se < ds or ss > de) for df, ds, de in deduped):
                continue
            deduped.append(span)
        uniq = sorted(deduped)
        if len(uniq) < 2:
            continue
        # Skip clusters whose primary span is heavily contained inside a larger emitted span.
        p_file, p_s, p_e = uniq[0]
        if any(ef == p_file and es <= p_s and p_e <= ee for ef, es, ee in emitted_spans):
            continue
        emitted_spans.extend(uniq)
        cluster_count += 1
        cid = f"clone-{cluster_count}"
        clone_lines = p_e - p_s + 1
        locations: list[tuple[str, int, int]] = []
        for fpath, s_idx, e_idx in uniq:
            norm_lines = norm_by_file[fpath]
            locations.append((fpath, norm_lines[s_idx][0], norm_lines[e_idx][0]))
        primary_file, primary_start, primary_end = locations[0]
        peer_locations = [f"{fp}:{ls}-{le}" for fp, ls, le in locations[1:]]
        sev = "high" if clone_lines >= 30 or len(locations) >= 4 else "medium"
        state.findings.append(
            _make_finding(
                rule_id="qual-duplicate-code",
                vulnerability_type="duplicate_code",
                category="duplication",
                severity=sev,
                title=f"Duplicate code block ({clone_lines} lines across {len(locations)} locations)",
                title_zh=f"重复代码块（{clone_lines} 行，共 {len(locations)} 处）",
                file_path=primary_file,
                line_start=primary_start,
                line_end=primary_end,
                symbol_name=cid,
                summary=(
                    f"Structural clone `{cid}` repeats {clone_lines} normalized non-trivial lines "
                    f"at {len(locations)} locations (peers: {', '.join(peer_locations[:5])})."
                ),
                domain_metrics={
                    "clone_cluster_id": cid,
                    "clone_lines": clone_lines,
                    "occurrence_count": len(locations),
                    "peer_locations": peer_locations,
                },
                remediation=(
                    "Extract the duplicated logic into a shared helper function or module and "
                    "parameterize the minor literal differences."
                ),
            )
        )
    return cluster_count


# ---------------------------------------------------------------------------
# Cross-module circular import / dependency cycle detection
# ---------------------------------------------------------------------------


def _read_go_module_prefix(root: Path) -> str | None:
    for candidate in (root / "go.mod", root / "backend" / "go.mod"):
        if candidate.is_file() and not candidate.is_symlink():
            try:
                with candidate.open("rb") as fh:
                    raw = fh.read(4096)
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("module "):
                    return stripped.split(None, 1)[1].strip().strip('"')
    return None


def _build_dependency_graph(
    sources: list[_SourceFile], root: Path
) -> tuple[dict[str, set[str]], dict[tuple[str, str], int]]:
    file_set = {s.rel_path for s in sources}
    # Python module suffix index: dotted name -> rel_path
    py_index: dict[str, str] = {}
    py_by_suffix: dict[str, list[str]] = defaultdict(list)
    for s in sources:
        if s.language != "python":
            continue
        p = PurePosixPath(s.rel_path)
        parts = list(p.with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue
        full_mod = ".".join(parts)
        py_index[full_mod] = s.rel_path
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            py_by_suffix[suffix].append(s.rel_path)

    # Go package dir -> representative file path (sorted first).
    go_pkg_files: dict[str, list[str]] = defaultdict(list)
    for s in sources:
        if s.language == "go":
            pkg_dir = PurePosixPath(s.rel_path).parent.as_posix()
            go_pkg_files[pkg_dir].append(s.rel_path)
    go_pkg_rep = {d: sorted(fs)[0] for d, fs in go_pkg_files.items()}
    go_mod_prefix = _read_go_module_prefix(root) if go_pkg_rep else None

    adj: dict[str, set[str]] = defaultdict(set)
    edge_line: dict[tuple[str, str], int] = {}

    def _add_edge(src_file: str, dst_file: str, line: int) -> None:
        if src_file == dst_file:
            return
        adj[src_file].add(dst_file)
        edge_line.setdefault((src_file, dst_file), line)

    for s in sources:
        cur_dir = PurePosixPath(s.rel_path).parent
        for spec, line, kind in s.imports:
            if kind == "py_abs":
                target = py_index.get(spec)
                if target is None:
                    matches = py_by_suffix.get(spec, [])
                    target = matches[0] if len(matches) == 1 else None
                if target is not None:
                    _add_edge(s.rel_path, target, line)
            elif kind.startswith("py_rel:"):
                level = int(kind.split(":", 1)[1])
                base_parts = list(cur_dir.parts) if cur_dir.as_posix() != "." else []
                up = level - 1
                if up > 0:
                    base_parts = base_parts[: max(0, len(base_parts) - up)]
                rel_parts = [*base_parts, *spec.split(".")]
                cand = ".".join(p for p in rel_parts if p)
                target = py_index.get(cand)
                if target is not None:
                    _add_edge(s.rel_path, target, line)
            elif kind == "js_rel":
                raw_target = PurePosixPath(os.path.normpath((cur_dir / spec).as_posix())).as_posix()
                resolved: str | None = None
                cands = [raw_target + ext for ext in _TS_IMPORT_EXTS] + [
                    raw_target + idx for idx in _TS_INDEX_FILES
                ]
                if raw_target.endswith((".js", ".jsx", ".mjs", ".cjs")):
                    stem = raw_target.rsplit(".", 1)[0]
                    cands.extend([stem + ".ts", stem + ".tsx"])
                for cand in cands:
                    if cand in file_set:
                        resolved = cand
                        break
                if resolved is not None:
                    _add_edge(s.rel_path, resolved, line)
            elif kind == "go_pkg":
                src_pkg_dir = cur_dir.as_posix()
                src_rep = go_pkg_rep.get(src_pkg_dir, s.rel_path)
                dst_dir: str | None = None
                if go_mod_prefix and spec.startswith(go_mod_prefix + "/"):
                    cand_dir = spec[len(go_mod_prefix) + 1 :]
                    if cand_dir in go_pkg_rep:
                        dst_dir = cand_dir
                elif spec in go_pkg_rep:
                    dst_dir = spec
                else:
                    parts = spec.split("/")
                    for i in range(len(parts)):
                        suffix = "/".join(parts[i:])
                        if suffix in go_pkg_rep:
                            dst_dir = suffix
                            break
                if dst_dir is not None and dst_dir != src_pkg_dir:
                    _add_edge(src_rep, go_pkg_rep[dst_dir], line)

    return adj, edge_line


def _find_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def _strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlink[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)
        for nxt in sorted(adj.get(node, ())):
            if nxt not in indices:
                _strongconnect(nxt)
                lowlink[node] = min(lowlink[node], lowlink[nxt])
            elif nxt in on_stack:
                lowlink[node] = min(lowlink[node], indices[nxt])
        if lowlink[node] == indices[node]:
            comp: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                comp.append(member)
                if member == node:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for node in sorted(adj):
        if node not in indices:
            _strongconnect(node)
    return sccs


def _shortest_cycle_in_scc(scc: list[str], adj: dict[str, set[str]]) -> list[str] | None:
    scc_set = set(scc)
    start = scc[0]
    queue: deque[list[str]] = deque()
    seen: set[str] = set()
    for nxt in sorted(adj.get(start, ())):
        if nxt in scc_set:
            if nxt == start:
                return [start, start]
            queue.append([start, nxt])
            seen.add(nxt)
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in sorted(adj.get(cur, ())):
            if nxt not in scc_set:
                continue
            if nxt == start:
                return [*path, start]
            if nxt not in seen:
                seen.add(nxt)
                queue.append([*path, nxt])
    return None


def _detect_circular_dependencies(
    sources: list[_SourceFile], root: Path, state: _AnalysisState
) -> int:
    adj, edge_line = _build_dependency_graph(sources, root)
    sccs = _find_sccs(adj)
    count = 0
    for scc in sccs:
        if count >= _MAX_CYCLE_FINDINGS:
            break
        cycle = _shortest_cycle_in_scc(scc, adj)
        if not cycle or len(cycle) < 3:
            continue
        count += 1
        cycle_len = len(cycle) - 1
        src_file = cycle[0]
        dst_file = cycle[1]
        lineno = edge_line.get((src_file, dst_file), 1)
        sev = "high" if cycle_len >= 3 else "medium"
        chain_str = " -> ".join(cycle)
        state.findings.append(
            _make_finding(
                rule_id="qual-circular-dependency",
                vulnerability_type="circular_dependency",
                category="architecture",
                severity=sev,
                title=f"Circular dependency ({cycle_len} modules): {src_file}",
                title_zh=f"检测到循环依赖（{cycle_len} 个模块）：{src_file}",
                file_path=src_file,
                line_start=lineno,
                line_end=lineno,
                symbol_name=None,
                summary=f"Module dependency cycle detected: {chain_str}.",
                domain_metrics={
                    "cycle_path": cycle,
                    "cycle_length": cycle_len,
                    "scc_size": len(scc),
                },
                remediation=(
                    "Break the cycle by extracting shared types/helpers into a lower-level module, "
                    "inverting dependencies via interfaces, or deferring runtime-only imports."
                ),
            )
        )
    return count


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def analyze_code_quality(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Run deterministic multi-language code quality analysis under ``project_root``."""
    root = Path(project_root).resolve()
    sources = _collect_source_files(root, max_files)
    state = _AnalysisState()

    for src in sources:
        if src.language == "python":
            _analyze_python_file(src, state)
        else:
            _analyze_ts_file(src, state)

    clone_cluster_count = _detect_code_clones(sources, state)
    circular_dependency_count = _detect_circular_dependencies(sources, root, state)

    by_category: dict[str, int] = defaultdict(int)
    by_severity: dict[str, int] = defaultdict(int)
    raw_scores: dict[str, float] = defaultdict(float)

    for finding in state.findings:
        by_category[finding["category"]] += 1
        by_severity[finding["severity"]] += 1
        raw_scores[finding["file_path"]] += _SEVERITY_WEIGHT.get(finding["severity"], 3.0)

    hotspots = {
        path: round(min(100.0, score), 2)
        for path, score in sorted(raw_scores.items(), key=lambda kv: (-kv[1], kv[0]))
    }

    return {
        "hotspots": hotspots,
        "metrics_summary": {
            "files_scanned": len(sources),
            "total_findings": len(state.findings),
            "by_category": dict(sorted(by_category.items())),
            "by_severity": dict(sorted(by_severity.items())),
            "max_cyclomatic_complexity": state.max_cyclomatic,
            "max_cognitive_complexity": state.max_cognitive,
            "clone_cluster_count": clone_cluster_count,
            "circular_dependency_count": circular_dependency_count,
        },
        "findings": state.findings,
    }


__all__ = ["analyze_code_quality"]
