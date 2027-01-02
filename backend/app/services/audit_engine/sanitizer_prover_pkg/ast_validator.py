"""AST allowlist validator and Python sanitizer target extractor."""

from __future__ import annotations

import ast

from . import _sbp_attr

_ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "re",
        "urllib",
        "urllib.parse",
        "posixpath",
        "os.path",
        "pathlib",
        "html",
        "shlex",
        "unicodedata",
        "ipaddress",
        "string",
    }
)

_SAFE_BARE_MODULES: frozenset[str] = frozenset(
    {"re", "posixpath", "html", "shlex", "unicodedata", "ipaddress", "string"}
)

_SAFE_OS_PATH_ATTRS: frozenset[str] = frozenset(
    {
        "basename",
        "commonpath",
        "commonprefix",
        "dirname",
        "isabs",
        "join",
        "normcase",
        "normpath",
        "sep",
        "altsep",
        "split",
        "splitdrive",
        "splitext",
    }
)

_SAFE_URLLIB_PARSE_ATTRS: frozenset[str] = frozenset(
    {
        "parse_qs",
        "parse_qsl",
        "quote",
        "quote_plus",
        "unquote",
        "unquote_plus",
        "urlencode",
        "urljoin",
        "urlparse",
        "urlsplit",
        "urlunparse",
        "urlunsplit",
    }
)

_SAFE_PATHLIB_ATTRS: frozenset[str] = frozenset({"PurePath", "PurePosixPath", "PureWindowsPath"})

_SAFE_MODULE_EXPORTS: dict[str, frozenset[str]] = {
    "os.path": _SAFE_OS_PATH_ATTRS,
    "urllib": frozenset({"parse"}),
    "urllib.parse": _SAFE_URLLIB_PARSE_ATTRS,
    "pathlib": _SAFE_PATHLIB_ATTRS,
    "re": frozenset(
        {
            "ASCII",
            "DOTALL",
            "I",
            "IGNORECASE",
            "M",
            "MULTILINE",
            "S",
            "UNICODE",
            "X",
            "VERBOSE",
            "A",
            "compile",
            "escape",
            "findall",
            "finditer",
            "fullmatch",
            "match",
            "search",
            "split",
            "sub",
            "subn",
        }
    ),
    "posixpath": _SAFE_OS_PATH_ATTRS,
    "html": frozenset({"escape", "unescape"}),
    "shlex": frozenset({"join", "quote", "split"}),
    "unicodedata": frozenset({"category", "is_normalized", "normalize"}),
    "ipaddress": frozenset(
        {
            "IPv4Address",
            "IPv4Network",
            "IPv6Address",
            "IPv6Network",
            "ip_address",
            "ip_network",
        }
    ),
    "string": frozenset(
        {
            "ascii_letters",
            "ascii_lowercase",
            "ascii_uppercase",
            "digits",
            "hexdigits",
            "octdigits",
            "printable",
            "punctuation",
            "whitespace",
        }
    ),
}

_SAFE_BUILTIN_NAMES: frozenset[str] = frozenset(
    {
        "abs",
        "all",
        "any",
        "bool",
        "bytearray",
        "bytes",
        "chr",
        "dict",
        "enumerate",
        "filter",
        "float",
        "frozenset",
        "int",
        "isinstance",
        "len",
        "list",
        "map",
        "max",
        "min",
        "ord",
        "range",
        "repr",
        "reversed",
        "set",
        "sorted",
        "str",
        "sum",
        "tuple",
        "zip",
        "Exception",
        "IndexError",
        "KeyError",
        "TypeError",
        "UnicodeError",
        "ValueError",
    }
)

_BLOCKED_CALL_NAMES: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "classmethod",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "hasattr",
        "help",
        "input",
        "locals",
        "memoryview",
        "object",
        "open",
        "print",
        "property",
        "quit",
        "setattr",
        "staticmethod",
        "super",
        "type",
        "vars",
    }
)

_BLOCKED_ATTRS: frozenset[str] = frozenset(
    {
        "ag_code",
        "ag_frame",
        "chmod",
        "chown",
        "co_code",
        "co_consts",
        "cr_code",
        "cr_frame",
        "execv",
        "exists",
        "expanduser",
        "expandvars",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "fork",
        "format",
        "format_map",
        "func_closure",
        "func_code",
        "func_globals",
        "gi_code",
        "gi_frame",
        "glob",
        "hardlink_to",
        "is_dir",
        "is_file",
        "is_symlink",
        "iterdir",
        "kill",
        "lstat",
        "mkdir",
        "mro",
        "open",
        "popen",
        "read",
        "read_bytes",
        "read_text",
        "realpath",
        "abspath",
        "relpath",
        "rename",
        "rglob",
        "rmdir",
        "resolve",
        "samefile",
        "spawn",
        "stat",
        "subclasses",
        "symlink_to",
        "system",
        "tb_frame",
        "tb_next",
        "touch",
        "unlink",
        "urlopen",
        "urlretrieve",
        "write",
        "write_bytes",
        "write_text",
    }
)

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Import,
    ast.ImportFrom,
    ast.alias,
    ast.Return,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.If,
    ast.For,
    ast.While,
    ast.Break,
    ast.Continue,
    ast.Pass,
    ast.Expr,
    ast.Raise,
    ast.Try,
    ast.ExceptHandler,
    ast.BoolOp,
    ast.BinOp,
    ast.UnaryOp,
    ast.IfExp,
    ast.Dict,
    ast.Set,
    ast.List,
    ast.Tuple,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.Compare,
    ast.Call,
    ast.FormattedValue,
    ast.JoinedStr,
    ast.Constant,
    ast.Attribute,
    ast.Subscript,
    ast.Slice,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.And,
    ast.Or,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.LShift,
    ast.RShift,
    ast.BitOr,
    ast.BitXor,
    ast.BitAnd,
    ast.Invert,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
    ast.keyword,
)

_ALLOWED_EXCEPTION_NAMES: frozenset[str] = frozenset(
    {"ValueError", "TypeError", "KeyError", "IndexError", "UnicodeError", "Exception"}
)


class _SafeASTValidator(ast.NodeVisitor):
    """Explicit allowlist validator for strictly pure, safe single-function Python sanitizers."""

    def __init__(self) -> None:
        self.error: str | None = None
        self.module_aliases: dict[str, str] = {}
        self.imported_symbols: set[str] = set()
        self.func_defs: list[ast.FunctionDef] = []

    def _fail(self, reason: str) -> None:
        if self.error is None:
            self.error = reason

    def generic_visit(self, node: ast.AST) -> None:
        if self.error is not None:
            return
        allowed_nodes = _sbp_attr("_ALLOWED_AST_NODES", _ALLOWED_AST_NODES)
        if not isinstance(node, allowed_nodes):
            self._fail(f"disallowed AST construct: {type(node).__name__}")
            return
        super().generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        allowed_imports = _sbp_attr("_ALLOWED_IMPORTS", _ALLOWED_IMPORTS)
        for alias in node.names:
            name = alias.name
            if name not in allowed_imports:
                self._fail(f"disallowed import: {name}")
                return
            if name == "os.path":
                bound = alias.asname or "os"
                self.module_aliases[bound] = "os.path" if alias.asname else "os"
            elif name == "urllib.parse":
                bound = alias.asname or "urllib"
                self.module_aliases[bound] = "urllib.parse" if alias.asname else "urllib"
            else:
                self.module_aliases[alias.asname or name] = name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        allowed_imports = _sbp_attr("_ALLOWED_IMPORTS", _ALLOWED_IMPORTS)
        safe_exports = _sbp_attr("_SAFE_MODULE_EXPORTS", _SAFE_MODULE_EXPORTS)
        if node.level != 0 or not node.module or node.module not in allowed_imports:
            self._fail(f"disallowed from-import: {node.module or '<relative>'}")
            return
        allowed_attrs = safe_exports.get(node.module, frozenset())
        for alias in node.names:
            if alias.name == "*" or alias.name not in allowed_attrs:
                self._fail(f"disallowed imported symbol: {node.module}.{alias.name}")
                return
            bound = alias.asname or alias.name
            if node.module == "urllib" and alias.name == "parse":
                self.module_aliases[bound] = "urllib.parse"
            else:
                self.imported_symbols.add(bound)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.decorator_list:
            self._fail("decorators are not allowed in concrete sandbox")
            return
        if node.name.startswith("__"):
            self._fail(f"disallowed function name: {node.name}")
            return
        self.func_defs.append(node)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id.startswith("__"):
            self._fail(f"disallowed identifier: {node.id}")
            return
        blocked_calls = _sbp_attr("_BLOCKED_CALL_NAMES", _BLOCKED_CALL_NAMES)
        if isinstance(node.ctx, ast.Load) and node.id in blocked_calls:
            self._fail(f"disallowed builtin/name: {node.id}")
            return

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr.startswith("__"):
            self._fail(f"disallowed dunder attribute: {node.attr}")
            return
        blocked_attrs = _sbp_attr("_BLOCKED_ATTRS", _BLOCKED_ATTRS)
        safe_exports = _sbp_attr("_SAFE_MODULE_EXPORTS", _SAFE_MODULE_EXPORTS)
        if node.attr in blocked_attrs:
            self._fail(f"disallowed attribute access: {node.attr}")
            return
        # Enforce explicit export allowlist for imported modules/packages.
        if isinstance(node.value, ast.Name) and node.value.id in self.module_aliases:
            mod_name = self.module_aliases[node.value.id]
            if mod_name == "os":
                if node.attr != "path":
                    self._fail(f"disallowed os attribute: {node.attr}")
                    return
            elif mod_name == "urllib":
                if node.attr != "parse":
                    self._fail(f"disallowed urllib attribute: {node.attr}")
                    return
            elif node.attr not in safe_exports.get(mod_name, frozenset()):
                self._fail(f"disallowed module attribute: {mod_name}.{node.attr}")
                return
        elif (
            isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id in self.module_aliases
        ):
            pkg = self.module_aliases[node.value.value.id]
            sub = f"{pkg}.{node.value.attr}"
            if sub in safe_exports and node.attr not in safe_exports[sub]:
                self._fail(f"disallowed submodule attribute: {sub}.{node.attr}")
                return
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        blocked_calls = _sbp_attr("_BLOCKED_CALL_NAMES", _BLOCKED_CALL_NAMES)
        blocked_attrs = _sbp_attr("_BLOCKED_ATTRS", _BLOCKED_ATTRS)
        if isinstance(node.func, ast.Name) and node.func.id in blocked_calls:
            self._fail(f"disallowed call: {node.func.id}")
            return
        if isinstance(node.func, ast.Attribute) and node.func.attr in blocked_attrs:
            self._fail(f"disallowed method call: {node.func.attr}")
            return
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        allowed_exceptions = _sbp_attr("_ALLOWED_EXCEPTION_NAMES", _ALLOWED_EXCEPTION_NAMES)
        if node.type is not None:
            if isinstance(node.type, ast.Name) and node.type.id not in allowed_exceptions:
                self._fail(f"disallowed exception handler type: {node.type.id}")
                return
            if isinstance(node.type, ast.Tuple):
                for elt in node.type.elts:
                    if not isinstance(elt, ast.Name) or elt.id not in allowed_exceptions:
                        self._fail("disallowed exception handler tuple")
                        return
        self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        allowed_exceptions = _sbp_attr("_ALLOWED_EXCEPTION_NAMES", _ALLOWED_EXCEPTION_NAMES)
        if node.exc is not None:
            exc_name = None
            if isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name):
                exc_name = node.exc.func.id
            elif isinstance(node.exc, ast.Name):
                exc_name = node.exc.id
            if exc_name not in allowed_exceptions:
                self._fail("disallowed raise target")
                return
        self.generic_visit(node)


def _extract_free_vars(expr: ast.expr) -> set[str]:
    safe_builtins = _sbp_attr("_SAFE_BUILTIN_NAMES", _SAFE_BUILTIN_NAMES)
    safe_bare = _sbp_attr("_SAFE_BARE_MODULES", _SAFE_BARE_MODULES)
    names: set[str] = set()
    for node in ast.walk(expr):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            names.add(node.id)
    # Exclude names that are only accessed as top-level allowed module roots or builtins.
    return {
        n
        for n in names
        if n not in safe_builtins and n not in safe_bare and n not in {"urllib", "os"}
    }


def _prepare_python_target(
    snippet: str,
    requested_func_name: str,
) -> tuple[str | None, str | None, str | None]:
    """Validate and return (sanitized_source, entry_func_name, rejection_reason)."""
    ast_mod = _sbp_attr("ast", ast)
    try:
        tree = ast_mod.parse(snippet)
    except SyntaxError:
        return None, None, "snippet failed ast.parse"
    except UnicodeError:
        return None, None, "snippet contains invalid Unicode"
    except RecursionError:
        return None, None, "snippet AST exceeds recursion limit"

    # Reject disallowed imports/calls immediately before attempting expression wrapping.
    validator_cls = _sbp_attr("_SafeASTValidator", _SafeASTValidator)
    try:
        validator = validator_cls()
        validator.visit(tree)
        if validator.error is not None:
            return None, None, validator.error

        top_funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
        if top_funcs:
            if len(validator.func_defs) != 1 and not requested_func_name:
                return None, None, "expected a single pure sanitizer function"
            target_fn: ast.FunctionDef | None = None
            if requested_func_name:
                for fn in top_funcs:
                    if fn.name == requested_func_name:
                        target_fn = fn
                        break
            if target_fn is None:
                if len(top_funcs) != 1:
                    return None, None, "multiple functions found and requested name not matched"
                target_fn = top_funcs[0]
            if target_fn.args.kwonlyargs:
                return None, None, "keyword-only parameters are not supported"
            pos_args = list(target_fn.args.posonlyargs) + list(target_fn.args.args)
            required_args = len(pos_args) - len(target_fn.args.defaults)
            if required_args != 1:
                return None, None, f"expected 1 required parameter, got {required_args}"
            # Allow only imports, simple constant/regex assignments, and the target function at top level.
            for stmt in tree.body:
                if isinstance(
                    stmt, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign, ast.Pass)
                ):
                    continue
                if stmt is target_fn:
                    continue
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    continue
                return None, None, f"disallowed top-level statement: {type(stmt).__name__}"
            return ast_mod.unparse(tree), target_fn.name, None

        # Bare expression mode (e.g. `html.escape(s, quote=True)`, `re.match(r"^[a-z]+$", s)`).
        if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
            expr = tree.body[0].value
            free_vars = _sbp_attr("_extract_free_vars", _extract_free_vars)(expr)
            if len(free_vars) != 1:
                return (
                    None,
                    None,
                    f"bare expression must reference exactly 1 input variable, found {len(free_vars)}",
                )
            param = next(iter(free_vars))
            imports: list[str] = []
            used_names = {n.id for n in ast_mod.walk(expr) if isinstance(n, ast.Name)}
            safe_bare = _sbp_attr("_SAFE_BARE_MODULES", _SAFE_BARE_MODULES)
            for mod in sorted(safe_bare):
                if mod in used_names:
                    imports.append(f"import {mod}")
            if "urllib" in used_names:
                imports.append("import urllib.parse")
            if "os" in used_names:
                imports.append("import os.path")
            wrapped = "\n".join(
                [*imports, f"def __probe_entry({param}):", f"    return {ast_mod.unparse(expr)}"]
            )
            wrapped_tree = ast_mod.parse(wrapped)
            wrapped_validator = validator_cls()
            # Allow our internal wrapper function name temporarily.
            entry_def = wrapped_tree.body[-1]
            if not isinstance(entry_def, ast.FunctionDef):
                return None, None, "wrapped expression did not produce a function"
            entry_def.name = "sanitizer_entry"
            wrapped_validator.visit(wrapped_tree)
            if wrapped_validator.error is not None:
                return None, None, wrapped_validator.error
            return ast_mod.unparse(wrapped_tree), "sanitizer_entry", None
    except RecursionError:
        return None, None, "snippet AST exceeds recursion limit"

    return None, None, "snippet does not define a single function or single-input expression"
