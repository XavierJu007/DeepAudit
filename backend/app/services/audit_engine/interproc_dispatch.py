"""Field-sensitive access paths, virtual dispatch / DI resolution, and closure capture extraction.

Kept strictly standalone (stdlib + tree-sitter only) so both
``taint_flow_multilang`` and ``interproc_taint`` can import from it without
introducing import cycles.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tree_sitter import Node

_COMMENT_TYPES = frozenset(
    {"comment", "line_comment", "block_comment", "multiline_comment", "doc_comment"}
)
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_QUOTED_STR_RE = re.compile(r"""^['"`]([^'"`]+)['"`]$""")
_GETTER_RE = re.compile(r"^get([A-Z]\w*)$")
_IS_GETTER_RE = re.compile(r"^is([A-Z]\w*)$")
_KEY_LOOKUP_METHODS = frozenset(
    {
        "get",
        "Get",
        "Query",
        "DefaultQuery",
        "PostForm",
        "DefaultPostForm",
        "Param",
        "FormValue",
        "PostFormValue",
        "Header",
        "GetHeader",
        "header",
        "query",
        "param",
        "input",
        "cookie",
        "Cookie",
        "GetParameter",
        "getParameter",
        "getHeader",
        "getAttribute",
        "getProperty",
        "optString",
        "getString",
    }
)
_TRANSPARENT_CHAIN_METHODS = frozenset({"URL", "Query", "Form", "Values", "Headers", "Cookies"})
_GO_INTERFACE_RE = re.compile(
    r"\btype\s+([A-Za-z_]\w*)\s+interface\s*\{([^}]*)\}",
    re.S,
)
_GO_IFACE_METHOD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*\(", re.M)
_GO_METHOD_RE = re.compile(
    r"\bfunc\s*\(\s*[A-Za-z_]\w*\s+\*?([A-Za-z_]\w*)\s*\)\s*([A-Za-z_]\w*)\s*\(",
)
_GO_FIELD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_][\w.]*)", re.M)
_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+struct\s*\{([^}]*)\}", re.S)

_JAVA_CLASS_DECL_RE = re.compile(
    r"((?:@\w+(?:\([^)]*\))?\s*)*)"
    r"(?:public|protected|private|\s)*(?:abstract|final|\s)*"
    r"(class|interface|record)\s+([A-Za-z_]\w*)"
    r"(?:\s*<[^>]+>)?"
    r"(?:\s+extends\s+([A-Za-z_][\w.<>,\s]*))?"
    r"(?:\s+implements\s+([A-Za-z_][\w.<>,\s]*))?"
    r"\s*\{",
)
_JAVA_SPRING_BEAN_RE = re.compile(r"@(?:Service|Component|Repository|Controller|RestController)\b")
_JAVA_AUTOWIRED_FIELD_RE = re.compile(
    r"@(?:Autowired|Inject|Resource)\b(?:\([^)]*\))?\s*"
    r"(?:(?:private|protected|public|final)\s+)*"
    r"([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
)
_JAVA_FIELD_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public)\s+(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
    re.M,
)
_JAVA_METHOD_RE = re.compile(
    r"(?:public|protected|private|abstract|default|static|\s)*"
    r"(?:<[^>]+>\s+)?[A-Za-z_][\w.<>\[\]?]*\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*"
    r"(?:throws\s+[^{;]+)?([;{])",
)

_TS_CLASS_DECL_RE = re.compile(
    r"((?:@\w+(?:\([^)]*\))?\s*)*)"
    r"(?:export\s+)?(?:default\s+)?(?:abstract\s+)?"
    r"(class|interface)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s*<[^>]+>)?"
    r"(?:\s+extends\s+([A-Za-z_$][\w$.<>,\s]*))?"
    r"(?:\s+implements\s+([A-Za-z_$][\w$.<>,\s]*))?"
    r"\s*\{",
)
_TS_INJECTABLE_RE = re.compile(r"@Injectable\s*(?:\([^)]*\))?")
_TS_CTOR_PARAM_RE = re.compile(
    r"(?:@Inject\s*\(\s*(['\"]?[\w$]+['\"]?)\s*\)\s*)?"
    r"(?:(?:private|protected|public|readonly)\s+)+"
    r"([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_NEST_PROVIDER_RE = re.compile(
    r"provide\s*:\s*['\"]?([A-Za-z_$][\w$]*)['\"]?\s*,\s*useClass\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_PROP_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public|readonly|\s)*([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)\s*[;=]",
    re.M,
)

_PY_CLASS_DECL_RE = re.compile(
    r"^\s*class\s+([A-Za-z_]\w*)(?:\s*\(([^)]*)\))?\s*:",
    re.M,
)
_PY_FASTAPI_DEPENDS_RE = re.compile(
    r"([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.\[\],\s]*))?\s*=\s*Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)"
    r"|([A-Za-z_]\w*)\s*:\s*Annotated\s*\[\s*([A-Za-z_][\w.]*)\s*,\s*Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*\]",
)
_PY_RETURN_NEW_RE = re.compile(r"\b(?:return|yield)\s+([A-Za-z_]\w*)\s*\(")
_PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", re.M)

_CS_CLASS_DECL_RE = re.compile(
    r"(?:public|internal|private|protected|\s)*(?:sealed|abstract|partial|\s)*"
    r"(class|interface|record)\s+([A-Za-z_]\w*)(?:\s*<[^>]+>)?"
    r"(?:\s*:\s*([^{;]+))?",
)
_CS_DI_GENERIC_RE = re.compile(
    r"\bAdd(?:Scoped|Singleton|Transient)\s*<\s*([A-Za-z_][\w.]*)\s*,\s*([A-Za-z_][\w.]*)\s*>",
)
_CS_DI_TYPEOF_RE = re.compile(
    r"\bAdd(?:Scoped|Singleton|Transient)\s*\(\s*typeof\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*,\s*typeof\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*\)",
)
_CS_FIELD_ASSIGN_RE = re.compile(
    r"\b(?:this\.)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;",
)
_CS_FIELD_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public|internal|\s)*(?:readonly\s+)?([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
    re.M,
)

_PHP_CLASS_DECL_RE = re.compile(
    r"\b(class|interface)\s+([A-Za-z_]\w*)"
    r"(?:\s+extends\s+([A-Za-z_\\,\s]+))?"
    r"(?:\s+implements\s+([A-Za-z_\\,\s]+))?",
)
_RUST_IMPL_FOR_RE = re.compile(
    r"\bimpl(?:<[^>]*>)?\s+([A-Za-z_][\w:]*)(?:<[^>]*>)?\s+for\s+([A-Za-z_]\w*)",
)
_RUST_TRAIT_RE = re.compile(r"\btrait\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*\{")

_JAVA_SKIP_BASES = frozenset({"Object", "Serializable", "Cloneable", "Comparable", "AutoCloseable"})
_MAX_DISPATCH_IMPLS = 6


@dataclass(frozen=True, slots=True)
class AccessPath:
    """Canonicalized field/subscript/getter access path."""

    root: str
    segments: tuple[str, ...] = ()

    @property
    def canonical(self) -> str:
        if not self.segments:
            return self.root
        return f"{self.root}.{'.'.join(self.segments)}"

    @property
    def field_path(self) -> str:
        return ".".join(self.segments)

    def append(self, segment: str) -> AccessPath:
        clean = segment.strip()
        if not clean:
            return self
        return AccessPath(root=self.root, segments=(*self.segments, clean))

    def matches(self, other: AccessPath, *, allow_prefix: bool = True) -> bool:
        return access_paths_match(self.canonical, other.canonical, allow_prefix=allow_prefix)


def _node_text(node: Node | None) -> str:
    if node is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _strip_quotes(raw: str) -> str | None:
    m = _QUOTED_STR_RE.match(raw.strip())
    return m.group(1) if m else None


def _normalize_getter_name(name: str) -> str | None:
    m = _GETTER_RE.match(name)
    if m:
        tail = m.group(1)
        return tail[0].lower() + tail[1:]
    m = _IS_GETTER_RE.match(name)
    if m:
        tail = m.group(1)
        return tail[0].lower() + tail[1:]
    return None


def _tokenize_access_chain(raw: str) -> list[str] | None:
    """Split an expression like ``dto["user"]->getName()`` into canonical segments."""
    text = raw.strip()
    if not text:
        return None
    # Strip outer parens and leading C/Rust borrow/deref operators.
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        balanced = True
        for i, ch in enumerate(text):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(text) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            text = text[1:-1].strip()
        else:
            break
    text = text.lstrip("*&").strip()
    if not text:
        return None

    segments: list[str] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if ch.isspace() or ch in {"?", "!"}:
            i += 1
            continue
        if ch == "." or (ch == "-" and i + 1 < n and text[i + 1] == ">"):
            i += 2 if ch == "-" else 1
            continue
        if ch == "[":
            end = text.find("]", i + 1)
            if end == -1:
                return None
            inner = text[i + 1 : end].strip()
            quoted = _strip_quotes(inner)
            if quoted is not None and re.match(r"^[A-Za-z0-9_$-]+$", quoted):
                segments.append(quoted)
            elif inner.isdigit():
                segments.append(inner)
            else:
                return None
            i = end + 1
            continue
        if ch == "(":
            # Parse argument list of the immediately preceding method segment.
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                return None
            arg_txt = text[i + 1 : j - 1].strip()
            if not segments:
                return None
            last_seg = segments[-1]
            if not arg_txt:
                getter_prop = _normalize_getter_name(last_seg)
                if getter_prop is not None:
                    segments[-1] = getter_prop
                elif last_seg in _TRANSPARENT_CHAIN_METHODS:
                    # e.g. r.URL.Query().Get("cmd") -> drop empty Query() marker
                    segments.pop()
                else:
                    # Non-getter zero-arg call (e.g. .strip(), .trim()) terminates chain?
                    # Only treat as access path if receiver is already established and it's a getter.
                    return None
            elif last_seg in _KEY_LOOKUP_METHODS:
                first_arg = arg_txt.split(",", 1)[0].strip()
                quoted = _strip_quotes(first_arg)
                if quoted is not None and re.match(r"^[A-Za-z0-9_$.-]+$", quoted):
                    segments[-1] = quoted
                else:
                    return None
            else:
                return None
            i = j
            continue
        if ch.isalpha() or ch in {"_", "$"}:
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in {"_", "$"}):
                j += 1
            ident = text[i:j]
            if not segments:
                segments.append(ident)
            else:
                segments.append(ident)
            i = j
            continue
        return None

    return segments if segments else None


def parse_access_path(raw: str | Node | None, lang: str = "") -> AccessPath | None:
    """Parse a raw expression string or Tree-sitter node into an ``AccessPath``."""
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw
    else:
        ntype = raw.type
        if ntype in {
            "identifier",
            "simple_identifier",
            "variable_name",
            "interpolated_identifier",
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
            "subscript",
            "subscript_expression",
            "index_expression",
            "element_access_expression",
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "member_call_expression",
            "parenthesized_expression",
            "argument",
        }:
            text = _node_text(raw)
        else:
            return None

    parts = _tokenize_access_chain(text)
    if not parts:
        return None
    root = parts[0]
    if lang == "php" and root.startswith("$"):
        pass
    elif not _IDENT_RE.match(root):
        return None
    return AccessPath(root=root, segments=tuple(parts[1:]))


def canonicalize_access_path(raw: str | Node | None, lang: str = "") -> str | None:
    """Canonicalize field, subscript, and getter access chains across languages.

    Examples:
        ``dto.user.bio`` -> ``"dto.user.bio"``
        ``req["body"]["cmd"]`` -> ``"req.body.cmd"``
        ``ctx.Query("q")`` -> ``"ctx.q"``
        ``user.getName()`` -> ``"user.name"``
    """
    parsed = parse_access_path(raw, lang=lang)
    return parsed.canonical if parsed is not None else None


def split_access_path(path: str | None) -> tuple[str, str]:
    """Split canonical path into ``(root_var, relative_field_path)``."""
    if not path:
        return "", ""
    norm = canonicalize_access_path(path) or path.strip()
    if "." not in norm:
        return norm, ""
    root, rest = norm.split(".", 1)
    return root, rest


def join_access_path(base: str, field_path: str) -> str:
    """Join a variable/base path and a relative field path."""
    if not field_path:
        return base
    if not base:
        return field_path
    return f"{base}.{field_path}"


def access_paths_match(
    src_path: str | None,
    dst_path: str | None,
    *,
    allow_prefix: bool = True,
) -> bool:
    """Check whether taint at ``src_path`` reaches ``dst_path`` with strict sibling isolation.

    Segment-wise comparison guarantees ``dto.raw`` matches ``dto.raw`` and
    ``dto.raw.nested``, never ``dto.safe`` and never ``dto.raw_id``.
    """
    if src_path is None or dst_path is None:
        return False
    src_norm = canonicalize_access_path(src_path) if src_path != "" else ""
    dst_norm = canonicalize_access_path(dst_path) if dst_path != "" else ""
    if src_norm is None or dst_norm is None:
        return False
    if src_norm == "" or dst_norm == "":
        return True
    src_parts = tuple(src_norm.split("."))
    dst_parts = tuple(dst_norm.split("."))
    if src_parts == dst_parts:
        return True
    if not allow_prefix:
        return False
    if len(src_parts) < len(dst_parts):
        return dst_parts[: len(src_parts)] == src_parts
    return src_parts[: len(dst_parts)] == dst_parts


def field_paths_match(src_field: str, dst_field: str) -> bool:
    """Match caller/callee relative field paths (``""`` represents the whole object)."""
    if not src_field or not dst_field:
        return True
    return access_paths_match(src_field, dst_field, allow_prefix=True)


def extract_field_literals(node: Node, lang: str) -> list[tuple[str, Node]]:
    """Extract literal field/key -> value node pairs from dict/object/struct literals."""
    pairs: list[tuple[str, Node]] = []
    ntype = node.type
    if ntype in {"dictionary", "object"}:
        for child in node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                if key_node is None or val_node is None:
                    continue
                k_raw = _node_text(key_node).strip()
                key = _strip_quotes(k_raw) or (k_raw if _IDENT_RE.match(k_raw) else None)
                if key:
                    pairs.append((key, val_node))
            elif child.type == "shorthand_property_identifier":
                key = _node_text(child).strip()
                if key and _IDENT_RE.match(key):
                    pairs.append((key, child))
    elif ntype == "composite_literal" and lang == "go":
        body = node.child_by_field_name("body")
        if body is not None:
            for child in body.named_children:
                if child.type == "keyed_element":
                    named = [c for c in child.named_children if c.type not in _COMMENT_TYPES]
                    if len(named) >= 2:
                        k_raw = _node_text(named[0]).strip()
                        key = _strip_quotes(k_raw) or (k_raw if _IDENT_RE.match(k_raw) else None)
                        if key:
                            pairs.append((key, named[1]))
    elif ntype == "struct_expression" and lang == "rust":
        body = node.child_by_field_name("body")
        if body is not None:
            for child in body.named_children:
                if child.type == "field_initializer":
                    f_node = child.child_by_field_name("field")
                    v_node = child.child_by_field_name("value")
                    if f_node is not None and v_node is not None:
                        key = _node_text(f_node).strip()
                        if _IDENT_RE.match(key):
                            pairs.append((key, v_node))
                elif child.type == "shorthand_field_initializer":
                    key = _node_text(child).strip()
                    if _IDENT_RE.match(key):
                        pairs.append((key, child))
    elif ntype == "array_creation_expression" and lang == "php":
        for child in node.named_children:
            if child.type == "array_element_initializer":
                named = [c for c in child.named_children if c.type not in _COMMENT_TYPES]
                if len(named) >= 2:
                    key = _strip_quotes(_node_text(named[0]).strip())
                    if key:
                        pairs.append((key, named[1]))
    return pairs


def extract_closure_hops(
    lang: str,
    root: Node,
    *,
    rel_path: str,
    line_start: int,
    line_offset: int,
    enclosing_symbol: str,
    param_names: list[str],
    file_lines: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Extract structured closure, callback, and async capture hops from a function AST."""
    hops: list[dict[str, Any]] = []
    seen: set[tuple[str, int, tuple[str, ...]]] = set()
    outer_vars = set(param_names)
    for child in _walk_shallow_bindings(root, lang):
        outer_vars.add(child)

    def _abs_line(node: Node) -> int:
        rel = max(1, node.start_point.row + 1 - line_offset)
        return line_start + rel - 1

    def _snippet(abs_ln: int, node: Node) -> str:
        if file_lines and 1 <= abs_ln <= len(file_lines):
            return " ".join(file_lines[abs_ln - 1].strip().split())[:200]
        return " ".join(_node_text(node).strip().split())[:200]

    def _closure_params(node: Node) -> set[str]:
        found: set[str] = set()
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if params is not None:
            for ident in _iter_param_idents(params, lang):
                found.add(ident)
        return found

    def _captured_in(body: Node | None, local_params: set[str]) -> list[str]:
        if body is None:
            return []
        used: set[str] = set()
        stack = [body]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENT_TYPES:
                continue
            if cur.type in {"identifier", "simple_identifier", "variable_name"}:
                name = _node_text(cur).strip()
                if name in outer_vars and name not in local_params:
                    used.add(name)
            else:
                stack.extend(cur.named_children)
        return sorted(used)

    def _emit(kind: str, node: Node, captured: list[str]) -> None:
        ln = _abs_line(node)
        key = (kind, ln, tuple(captured))
        if key in seen:
            return
        seen.add(key)
        hops.append(
            {
                "kind": kind,
                "file": rel_path,
                "line": ln,
                "enclosing_symbol": enclosing_symbol,
                "captured_vars": captured,
                "snippet": _snippet(ln, node),
            }
        )

    def _walk(node: Node, is_root_fn: bool = False) -> None:
        if node.type in _COMMENT_TYPES:
            return
        ntype = node.type
        if lang == "python":
            if ntype == "lambda":
                lparams = _closure_params(node)
                _emit("py_lambda", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "function_definition" and not is_root_fn:
                lparams = _closure_params(node)
                _emit("py_nested_def", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await":
                _emit("await", node, _captured_in(node, set()))
        elif lang in {"javascript", "typescript"}:
            if ntype == "arrow_function":
                lparams = _closure_params(node)
                _emit("js_arrow", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "function_expression" and not is_root_fn:
                lparams = _closure_params(node)
                _emit("js_callback", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await_expression":
                _emit("await", node, _captured_in(node, set()))
            elif ntype == "call_expression":
                fn = node.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":
                    prop = _node_text(fn.child_by_field_name("property")).strip()
                    if prop in {"then", "catch", "finally"}:
                        _emit("promise_then", node, _captured_in(node, set()))
        elif lang in {"java", "kotlin"}:
            if ntype == "lambda_expression":
                lparams = _closure_params(node)
                _emit("java_lambda", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "method_reference":
                _emit("java_method_ref", node, _captured_in(node, set()))
        elif lang == "go":
            if ntype == "go_statement":
                _emit("go_goroutine", node, _captured_in(node, set()))
            elif ntype == "func_literal":
                lparams = _closure_params(node)
                _emit("go_func_literal", node, _captured_in(node.child_by_field_name("body"), lparams))
        elif lang == "rust":
            if ntype == "closure_expression":
                lparams = _closure_params(node)
                _emit("rust_closure", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await_expression":
                _emit("rust_await", node, _captured_in(node, set()))
        elif lang == "csharp":
            if ntype == "lambda_expression":
                lparams = _closure_params(node)
                _emit("csharp_lambda", node, _captured_in(node.child_by_field_name("body"), lparams))
            elif ntype == "await_expression":
                _emit("await", node, _captured_in(node, set()))
        elif lang == "php":
            if ntype in {"anonymous_function_creation_expression", "arrow_function"}:
                lparams = _closure_params(node)
                _emit("php_closure", node, _captured_in(node.child_by_field_name("body"), lparams))

        for child in node.named_children:
            _walk(child, is_root_fn=False)

    _walk(root, is_root_fn=True)
    return hops


def _iter_param_idents(params_node: Node, lang: str) -> list[str]:
    idents: list[str] = []
    if params_node.type in {"identifier", "simple_identifier", "variable_name"}:
        return [_node_text(params_node).strip()]
    stack = [params_node]
    while stack:
        cur = stack.pop(0)
        if cur.type in _COMMENT_TYPES:
            continue
        if cur.type == "type_annotation":
            continue
        if cur.type in {"identifier", "simple_identifier", "variable_name"}:
            name = _node_text(cur).strip()
            if name and (lang == "php" or _IDENT_RE.match(name)):
                idents.append(name)
            continue
        name_node = cur.child_by_field_name("name") or cur.child_by_field_name("pattern")
        if name_node is not None and cur.type in {
            "parameter",
            "typed_parameter",
            "default_parameter",
            "required_parameter",
            "optional_parameter",
            "formal_parameter",
            "parameter_declaration",
            "simple_parameter",
        }:
            stack.append(name_node)
            continue
        stack.extend(cur.named_children)
    return idents


def _walk_shallow_bindings(root: Node, lang: str) -> set[str]:
    """Collect local variable names assigned in ``root`` to identify captured vars."""
    names: set[str] = set()
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in _COMMENT_TYPES:
            continue
        if cur.type in {
            "assignment",
            "assignment_expression",
            "short_var_declaration",
            "assignment_statement",
        }:
            lhs = cur.child_by_field_name("left")
            if lhs is not None:
                if lhs.type == "expression_list":
                    for sub in lhs.named_children:
                        t = _node_text(sub).strip()
                        if _IDENT_RE.match(t):
                            names.add(t)
                else:
                    t = _node_text(lhs).strip()
                    if _IDENT_RE.match(t) or (lang == "php" and t.startswith("$")):
                        names.add(t)
        elif cur.type in {"variable_declarator", "init_declarator", "let_declaration"}:
            lhs = cur.child_by_field_name("name") or cur.child_by_field_name("pattern")
            if lhs is not None:
                t = _node_text(lhs).strip()
                if _IDENT_RE.match(t):
                    names.add(t)
        stack.extend(cur.named_children)
    return names


@dataclass(slots=True)
class DispatchEdge:
    """Resolved virtual dispatch or dependency-injection call edge."""

    src_id: str
    dst_id: str
    edge_kind: str  # "virtual_dispatch" | "di_injection"
    line: int
    confidence: float
    interface_name: str
    impl_name: str
    method_name: str
    framework: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_id": self.src_id,
            "dst_id": self.dst_id,
            "edge_kind": self.edge_kind,
            "line": self.line,
            "confidence": self.confidence,
            "interface_name": self.interface_name,
            "impl_name": self.impl_name,
            "method_name": self.method_name,
            "framework": self.framework,
            "detail": self.detail,
        }


def _strip_generic(type_name: str) -> str:
    base = re.sub(r"<.*>", "", type_name).strip()
    return base.rsplit(".", 1)[-1].rsplit("\\", 1)[-1].rsplit("::", 1)[-1].lstrip("*&").strip()


def _split_type_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            tok = _strip_generic("".join(buf))
            if tok and tok not in _JAVA_SKIP_BASES:
                out.append(tok)
            buf = []
            continue
        buf.append(ch)
    tail = _strip_generic("".join(buf))
    if tail and tail not in _JAVA_SKIP_BASES:
        out.append(tail)
    return out


@dataclass(slots=True)
class DispatchResolver:
    """Cross-language virtual dispatch and DI resolver bounded by ``max_impls``."""

    max_impls: int = _MAX_DISPATCH_IMPLS
    impls_by_interface: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    di_impls_by_interface: dict[str, list[tuple[str, str]]] = field(
        default_factory=lambda: defaultdict(list)
    )  # iface -> [(impl_name, framework)]
    interface_names: set[str] = field(default_factory=set)
    spring_beans: set[str] = field(default_factory=set)
    nestjs_injectables: set[str] = field(default_factory=set)
    fastapi_factories: dict[str, str] = field(default_factory=dict)  # factory_fn -> ConcreteClass
    depends_bindings: dict[tuple[str, str], tuple[str, str]] = field(
        default_factory=dict
    )  # (func_name, param_name) -> (provider_name, target_class_or_fn)
    param_types: dict[tuple[str, str, str], str] = field(
        default_factory=dict
    )  # (file_path, func_name, param_name) -> type_name
    field_types: dict[tuple[str, str], str] = field(
        default_factory=dict
    )  # (class_name, field_name) -> type_name
    methods_by_class: dict[tuple[str, str], list[str]] = field(
        default_factory=lambda: defaultdict(list)
    )  # (class_name, method_name) -> [symbol_id]
    functions_by_name: dict[str, list[str]] = field(
        default_factory=lambda: defaultdict(list)
    )
    abstract_symbol_ids: set[str] = field(default_factory=set)
    edges_by_src: dict[str, list[DispatchEdge]] = field(
        default_factory=lambda: defaultdict(list)
    )

    @classmethod
    def build(
        cls,
        symbols: dict[str, Any],
        node_ids: set[str],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        file_lines_cache: dict[str, list[str]],
        raw_out_edges: dict[str, list[Any]] | None = None,
        *,
        max_impls: int = _MAX_DISPATCH_IMPLS,
    ) -> DispatchResolver:
        resolver = cls(max_impls=max(1, int(max_impls)))
        resolver._index_symbols(symbols, node_ids, file_lines_cache)
        resolver._parse_sources(file_lines_cache, sym_rel_paths, sym_langs, node_ids)
        resolver._resolve_all_edges(
            symbols,
            node_ids,
            sym_rel_paths,
            sym_langs,
            file_lines_cache,
            raw_out_edges or {},
        )
        return resolver

    def _index_symbols(
        self,
        symbols: dict[str, Any],
        node_ids: set[str],
        file_lines_cache: dict[str, list[str]],
    ) -> None:
        for sid in sorted(node_ids):
            sym = symbols.get(sid)
            if sym is None:
                continue
            name = str(getattr(sym, "name", "") or "")
            parent = getattr(sym, "parent_name", None)
            if parent:
                self.methods_by_class[(str(parent), name)].append(sid)
            else:
                self.functions_by_name[name].append(sid)
            # Mark interface/abstract method declarations without a concrete body.
            rel = str(getattr(sym, "file_path", "") or "").replace("\\", "/").lstrip("./")
            lines = file_lines_cache.get(rel, [])
            ls = max(1, int(getattr(sym, "line_start", 1) or 1))
            le = min(len(lines), max(ls, int(getattr(sym, "line_end", ls) or ls))) if lines else ls
            if lines and 1 <= ls <= len(lines):
                body_txt = "\n".join(lines[ls - 1 : le]).strip()
                if body_txt.endswith(";") and "{" not in body_txt:
                    self.abstract_symbol_ids.add(sid)

    def _register_impl(self, iface: str, impl: str, *, di_framework: str = "") -> None:
        if not iface or not impl or iface == impl:
            return
        impls = self.impls_by_interface[iface]
        if impl not in impls:
            impls.append(impl)
        if di_framework:
            di_list = self.di_impls_by_interface[iface]
            pair = (impl, di_framework)
            if pair not in di_list:
                di_list.append(pair)

    def _parse_sources(
        self,
        file_lines_cache: dict[str, list[str]],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        node_ids: set[str],
    ) -> None:
        file_lang: dict[str, str] = {}
        for sid in node_ids:
            rel = sym_rel_paths.get(sid)
            lang = sym_langs.get(sid)
            if rel and lang and rel not in file_lang:
                file_lang[rel] = lang

        # Pass 1: collect types, interfaces, inheritance, DI registrations, Go structs/methods.
        go_interfaces: dict[str, set[str]] = {}
        go_struct_methods: dict[str, set[str]] = defaultdict(set)
        all_sources: dict[str, tuple[str, str]] = {}

        for rel in sorted(file_lines_cache):
            lines = file_lines_cache[rel]
            if not lines:
                continue
            lang = file_lang.get(rel, "")
            if not lang:
                suffix = Path(rel).suffix.lower()
                lang = {
                    ".py": "python",
                    ".java": "java",
                    ".kt": "kotlin",
                    ".ts": "typescript",
                    ".tsx": "typescript",
                    ".js": "javascript",
                    ".jsx": "javascript",
                    ".go": "go",
                    ".cs": "csharp",
                    ".php": "php",
                    ".rs": "rust",
                }.get(suffix, "")
            if not lang:
                continue
            src = "\n".join(lines)
            all_sources[rel] = (lang, src)

            if lang == "go":
                for m in _GO_INTERFACE_RE.finditer(src):
                    iname, body = m.group(1), m.group(2)
                    methods = set(_GO_IFACE_METHOD_RE.findall(body))
                    if methods:
                        go_interfaces[iname] = methods
                        self.interface_names.add(iname)
                for m in _GO_METHOD_RE.finditer(src):
                    sname, mname = m.group(1), m.group(2)
                    go_struct_methods[sname].add(mname)
                for m in _GO_STRUCT_RE.finditer(src):
                    sname, body = m.group(1), m.group(2)
                    for fm in _GO_FIELD_RE.finditer(body):
                        self.field_types[(sname, fm.group(1))] = _strip_generic(fm.group(2))

            elif lang in {"java", "kotlin"}:
                for m in _JAVA_CLASS_DECL_RE.finditer(src):
                    annos, kind, cname, ext, impls = (
                        m.group(1),
                        m.group(2),
                        m.group(3),
                        m.group(4),
                        m.group(5),
                    )
                    if kind == "interface":
                        self.interface_names.add(cname)
                    is_bean = bool(_JAVA_SPRING_BEAN_RE.search(annos))
                    if is_bean:
                        self.spring_beans.add(cname)
                    bases = _split_type_list(ext) + _split_type_list(impls)
                    for base in bases:
                        self._register_impl(
                            base,
                            cname,
                            di_framework="spring" if is_bean else "",
                        )
                    # Extract body slice (brace balanced) for field types & ctor DI.
                    body = _extract_brace_block(src, m.end() - 1)
                    if kind == "interface":
                        for mm in _JAVA_METHOD_RE.finditer(body):
                            pass
                    else:
                        for fm in _JAVA_AUTOWIRED_FIELD_RE.finditer(body):
                            self.field_types[(cname, fm.group(2))] = fm.group(1)
                        for fm in _JAVA_FIELD_DECL_RE.finditer(body):
                            self.field_types.setdefault((cname, fm.group(2)), fm.group(1))
                        # Constructor parameter injection.
                        ctor_re = re.compile(
                            rf"\b{re.escape(cname)}\s*\(([^)]*)\)\s*\{{",
                        )
                        for cm in ctor_re.finditer(body):
                            cparams = _parse_typed_params(cm.group(1), lang)
                            cbody = _extract_brace_block(body, cm.end() - 1)
                            for pname, ptype in cparams.items():
                                self.param_types[(rel, cname, pname)] = ptype
                            for am in _CS_FIELD_ASSIGN_RE.finditer(cbody):
                                f_name, p_name = am.group(1), am.group(2)
                                if p_name in cparams:
                                    self.field_types[(cname, f_name)] = cparams[p_name]

            elif lang in {"typescript", "javascript"}:
                for m in _TS_CLASS_DECL_RE.finditer(src):
                    annos, kind, cname, ext, impls = (
                        m.group(1),
                        m.group(2),
                        m.group(3),
                        m.group(4),
                        m.group(5),
                    )
                    if kind == "interface":
                        self.interface_names.add(cname)
                    is_inj = bool(_TS_INJECTABLE_RE.search(annos))
                    if is_inj:
                        self.nestjs_injectables.add(cname)
                    for base in _split_type_list(ext) + _split_type_list(impls):
                        self._register_impl(
                            base,
                            cname,
                            di_framework="nestjs" if is_inj else "",
                        )
                    body = _extract_brace_block(src, m.end() - 1)
                    for pm in _TS_PROP_DECL_RE.finditer(body):
                        self.field_types.setdefault((cname, pm.group(1)), pm.group(2))
                    ctor_m = re.search(r"\bconstructor\s*\(([^)]*)\)", body)
                    if ctor_m:
                        for cm in _TS_CTOR_PARAM_RE.finditer(ctor_m.group(1)):
                            token, pname, ptype = cm.group(1), cm.group(2), cm.group(3)
                            self.field_types[(cname, pname)] = ptype
                            self.param_types[(rel, "constructor", pname)] = ptype
                            if token:
                                clean_tok = token.strip("'\"")
                                self.field_types[(cname, pname)] = clean_tok
                for pm in _TS_NEST_PROVIDER_RE.finditer(src):
                    token, impl_cls = pm.group(1), pm.group(2)
                    self._register_impl(token, impl_cls, di_framework="nestjs")

            elif lang == "python":
                for m in _PY_CLASS_DECL_RE.finditer(src):
                    cname = m.group(1)
                    for base in _split_type_list(m.group(2)):
                        if base not in {"ABC", "Protocol", "object", "BaseModel"}:
                            self._register_impl(base, cname)
                for dm in _PY_DEF_RE.finditer(src):
                    fname = dm.group(1)
                    params_raw = _extract_balanced_parens(src, dm.end() - 1)
                    after_params = dm.end() + len(params_raw)
                    block = _extract_py_block(src, after_params)
                    ret_m = _PY_RETURN_NEW_RE.search(block)
                    if ret_m and fname not in {"__init__"}:
                        cand_cls = ret_m.group(1)
                        if cand_cls and cand_cls[0].isupper():
                            self.fastapi_factories[fname] = cand_cls
                    for dep_m in _PY_FASTAPI_DEPENDS_RE.finditer(params_raw):
                        if dep_m.group(1):
                            pname, ptype, prov = (
                                dep_m.group(1),
                                dep_m.group(2) or "",
                                dep_m.group(3),
                            )
                        else:
                            pname, ptype, prov = (
                                dep_m.group(4),
                                dep_m.group(5) or "",
                                dep_m.group(6),
                            )
                        prov_leaf = prov.rsplit(".", 1)[-1]
                        target_cls = self.fastapi_factories.get(prov_leaf, prov_leaf)
                        self.depends_bindings[(fname, pname)] = (prov_leaf, target_cls)
                        if ptype:
                            base_t = _strip_generic(ptype)
                            self.param_types[(rel, fname, pname)] = base_t
                        elif target_cls:
                            self.param_types[(rel, fname, pname)] = target_cls

            elif lang == "csharp":
                for m in _CS_CLASS_DECL_RE.finditer(src):
                    kind, cname, base_raw = m.group(1), m.group(2), m.group(3)
                    if kind == "interface":
                        self.interface_names.add(cname)
                    for base in _split_type_list(base_raw):
                        self._register_impl(base, cname)
                    # Find opening brace if present.
                    brace_pos = src.find("{", m.end())
                    if brace_pos != -1 and brace_pos - m.end() < 80:
                        body = _extract_brace_block(src, brace_pos)
                        for fm in _CS_FIELD_DECL_RE.finditer(body):
                            self.field_types.setdefault((cname, fm.group(2)), fm.group(1))
                        ctor_re = re.compile(rf"\b{re.escape(cname)}\s*\(([^)]*)\)\s*\{{")
                        for cm in ctor_re.finditer(body):
                            cparams = _parse_typed_params(cm.group(1), "csharp")
                            cbody = _extract_brace_block(body, cm.end() - 1)
                            for pname, ptype in cparams.items():
                                self.param_types[(rel, cname, pname)] = ptype
                            for am in _CS_FIELD_ASSIGN_RE.finditer(cbody):
                                f_name, p_name = am.group(1), am.group(2)
                                if p_name in cparams:
                                    self.field_types[(cname, f_name)] = cparams[p_name]
                for m in _CS_DI_GENERIC_RE.finditer(src):
                    self._register_impl(
                        _strip_generic(m.group(1)),
                        _strip_generic(m.group(2)),
                        di_framework="dotnet_di",
                    )
                for m in _CS_DI_TYPEOF_RE.finditer(src):
                    self._register_impl(
                        _strip_generic(m.group(1)),
                        _strip_generic(m.group(2)),
                        di_framework="dotnet_di",
                    )

            elif lang == "php":
                for m in _PHP_CLASS_DECL_RE.finditer(src):
                    kind, cname, ext, impls = m.group(1), m.group(2), m.group(3), m.group(4)
                    if kind == "interface":
                        self.interface_names.add(cname)
                    for base in _split_type_list(ext) + _split_type_list(impls):
                        self._register_impl(base, cname)

            elif lang == "rust":
                for m in _RUST_TRAIT_RE.finditer(src):
                    self.interface_names.add(m.group(1))
                for m in _RUST_IMPL_FOR_RE.finditer(src):
                    trait_name = _strip_generic(m.group(1))
                    struct_name = _strip_generic(m.group(2))
                    self._register_impl(trait_name, struct_name)

        # Second pass for Python FastAPI Depends where factory was defined in another file.
        for (fname, pname), (prov_leaf, target_cls) in list(self.depends_bindings.items()):
            resolved = self.fastapi_factories.get(prov_leaf, target_cls)
            self.depends_bindings[(fname, pname)] = (prov_leaf, resolved)

        # Go structural interface satisfaction.
        for iname, req_methods in sorted(go_interfaces.items()):
            for sname, have_methods in sorted(go_struct_methods.items()):
                if req_methods.issubset(have_methods):
                    self._register_impl(iname, sname)

    def _candidate_impls(self, type_name: str) -> list[tuple[str, str, str]]:
        """Return bounded ``[(impl_name, edge_kind, framework)]`` for ``type_name``."""
        base = _strip_generic(type_name)
        if not base:
            return []
        ordered: list[tuple[str, str, str]] = []
        seen: set[str] = set()

        # DI-registered / bean-annotated implementations come first.
        for impl, fw in sorted(self.di_impls_by_interface.get(base, ())):
            if impl not in seen:
                seen.add(impl)
                ordered.append((impl, "di_injection", fw))

        # Inheritance / structural interface implementations.
        for impl in sorted(self.impls_by_interface.get(base, ())):
            if impl not in seen:
                seen.add(impl)
                is_di = impl in self.spring_beans or impl in self.nestjs_injectables
                fw = (
                    "spring"
                    if impl in self.spring_beans
                    else "nestjs"
                    if impl in self.nestjs_injectables
                    else ""
                )
                ordered.append((impl, "di_injection" if is_di else "virtual_dispatch", fw))

        # Direct concrete class binding (e.g. FastAPI Depends(MyService) or @Injectable class).
        if not ordered and any(k[0] == base for k in self.methods_by_class):
            is_di = base in self.spring_beans or base in self.nestjs_injectables
            fw = (
                "spring"
                if base in self.spring_beans
                else "nestjs"
                if base in self.nestjs_injectables
                else ""
            )
            ordered.append((base, "di_injection" if is_di else "virtual_dispatch", fw))

        return ordered[: self.max_impls]

    def resolve_receiver_impls(
        self,
        *,
        file_path: str,
        caller_name: str,
        caller_parent: str | None,
        caller_signature: str,
        receiver_name: str,
        method_name: str,
    ) -> list[tuple[str, str, str, str, str]]:
        """Resolve ``receiver.method(...)`` -> ``[(dst_id, edge_kind, framework, iface, impl)]``."""
        clean_recv = receiver_name.strip().lstrip("$*&")
        for prefix in ("this.", "self.", "$this->"):
            if clean_recv.startswith(prefix):
                clean_recv = clean_recv[len(prefix) :]
        recv_leaf = clean_recv.rsplit(".", 1)[-1]

        target_type = ""
        explicit_di_fw = ""

        # Check FastAPI Depends binding directly on caller param.
        dep = self.depends_bindings.get((caller_name, recv_leaf))
        if dep is not None:
            _prov, target_cls = dep
            target_type = target_cls
            explicit_di_fw = "fastapi"

        if not target_type:
            target_type = self.param_types.get((file_path, caller_name, recv_leaf), "")
        if not target_type and caller_signature:
            sig_params = _parse_typed_params(
                _extract_sig_paren(caller_signature),
                "",
            )
            if recv_leaf in sig_params:
                target_type = sig_params[recv_leaf]
        if not target_type and caller_parent:
            target_type = self.field_types.get((caller_parent, recv_leaf), "")
        if not target_type and recv_leaf in self.impls_by_interface:
            target_type = recv_leaf

        if not target_type:
            return []

        results: list[tuple[str, str, str, str, str]] = []
        seen_dst: set[str] = set()
        for impl_name, edge_kind, fw in self._candidate_impls(target_type):
            if explicit_di_fw:
                edge_kind = "di_injection"
                fw = explicit_di_fw
            for dst_id in self.methods_by_class.get((impl_name, method_name), ()):
                if dst_id in self.abstract_symbol_ids or dst_id in seen_dst:
                    continue
                seen_dst.add(dst_id)
                results.append((dst_id, edge_kind, fw, _strip_generic(target_type), impl_name))
                if len(results) >= self.max_impls:
                    return results
        return results

    def _resolve_all_edges(
        self,
        symbols: dict[str, Any],
        node_ids: set[str],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        file_lines_cache: dict[str, list[str]],
        raw_out_edges: dict[str, list[Any]],
    ) -> None:
        call_re = re.compile(
            r"\b(?:this\.|self\.|\$this->)?([A-Za-z_]\w*)\s*(?:\.|->)\s*([A-Za-z_]\w*)\s*\("
        )
        seen_pair: set[tuple[str, str]] = set()

        for src_id in sorted(node_ids):
            sym = symbols.get(src_id)
            if sym is None:
                continue
            rel = sym_rel_paths.get(src_id, "")
            if not rel:
                continue
            lines = file_lines_cache.get(rel, [])
            if not lines:
                continue
            caller_name = str(getattr(sym, "name", "") or "")
            caller_parent = getattr(sym, "parent_name", None)
            caller_sig = str(getattr(sym, "signature", "") or "")
            ls = max(1, int(getattr(sym, "line_start", 1) or 1))
            le = min(len(lines), max(ls, int(getattr(sym, "line_end", ls) or ls)))
            body = "\n".join(lines[ls - 1 : le])

            # 1) FastAPI Depends(factory) edge so factory -> caller dependency is visible.
            for (fn_name, _pname), (prov_leaf, _target_cls) in self.depends_bindings.items():
                if fn_name != caller_name:
                    continue
                for prov_id in self.functions_by_name.get(prov_leaf, ()):
                    if prov_id != src_id and (src_id, prov_id) not in seen_pair:
                        seen_pair.add((src_id, prov_id))
                        self.edges_by_src[src_id].append(
                            DispatchEdge(
                                src_id=src_id,
                                dst_id=prov_id,
                                edge_kind="di_injection",
                                line=ls,
                                confidence=0.88,
                                interface_name=prov_leaf,
                                impl_name=prov_leaf,
                                method_name=prov_leaf,
                                framework="fastapi",
                                detail=f"Depends({prov_leaf})",
                            )
                        )

            # 2) Expand existing abstract/interface edges from CallSupergraph to concrete impls.
            for edge in raw_out_edges.get(src_id, ()):
                dst_id = str(getattr(edge, "dst_id", "") or "")
                dst_sym = symbols.get(dst_id)
                if dst_sym is None:
                    continue
                dst_parent = str(getattr(dst_sym, "parent_name", "") or "")
                dst_method = str(getattr(dst_sym, "name", "") or "")
                if not dst_parent:
                    continue
                if dst_parent not in self.impls_by_interface and dst_parent not in self.interface_names:
                    continue
                if dst_id not in self.abstract_symbol_ids and dst_parent not in self.interface_names:
                    continue
                eline = int(getattr(edge, "line", ls) or ls)
                for impl_name, ekind, fw in self._candidate_impls(dst_parent):
                    for impl_sid in self.methods_by_class.get((impl_name, dst_method), ()):
                        if impl_sid == src_id or impl_sid in self.abstract_symbol_ids:
                            continue
                        if (src_id, impl_sid) in seen_pair:
                            continue
                        seen_pair.add((src_id, impl_sid))
                        self.edges_by_src[src_id].append(
                            DispatchEdge(
                                src_id=src_id,
                                dst_id=impl_sid,
                                edge_kind=ekind,
                                line=eline,
                                confidence=0.85 if ekind == "di_injection" else 0.8,
                                interface_name=dst_parent,
                                impl_name=impl_name,
                                method_name=dst_method,
                                framework=fw,
                                detail=f"{dst_parent}.{dst_method} -> {impl_name}.{dst_method}",
                            )
                        )

            # 3) Resolve receiver.method(...) calls using DI/inheritance/Go interface maps.
            for m in call_re.finditer(body):
                recv_name, method_name = m.group(1), m.group(2)
                abs_line = ls + body[: m.start()].count("\n")
                resolved = self.resolve_receiver_impls(
                    file_path=rel,
                    caller_name=caller_name,
                    caller_parent=caller_parent,
                    caller_signature=caller_sig,
                    receiver_name=recv_name,
                    method_name=method_name,
                )
                for dst_id, ekind, fw, iface, impl in resolved:
                    if dst_id == src_id or (src_id, dst_id) in seen_pair:
                        continue
                    seen_pair.add((src_id, dst_id))
                    self.edges_by_src[src_id].append(
                        DispatchEdge(
                            src_id=src_id,
                            dst_id=dst_id,
                            edge_kind=ekind,
                            line=abs_line,
                            confidence=0.85 if ekind == "di_injection" else 0.8,
                            interface_name=iface,
                            impl_name=impl,
                            method_name=method_name,
                            framework=fw,
                            detail=f"{iface}.{method_name} -> {impl}.{method_name}",
                        )
                    )


def _extract_brace_block(text: str, open_brace_idx: int) -> str:
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return ""
    depth = 0
    for i in range(open_brace_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : i]
    return text[open_brace_idx + 1 :]


def _extract_balanced_parens(text: str, open_paren_idx: int) -> str:
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return ""
    depth = 0
    for i in range(open_paren_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
    return text[open_paren_idx + 1 :]


def _extract_py_block(text: str, after_sig_idx: int) -> str:
    colon = text.find(":", after_sig_idx)
    if colon == -1:
        return ""
    nl = text.find("\n", colon)
    if nl == -1:
        return text[colon + 1 :]
    lines = text[nl + 1 :].splitlines()
    if not lines:
        return ""
    out: list[str] = []
    base_indent: int | None = None
    for ln in lines:
        stripped = ln.strip()
        if not stripped:
            continue
        indent = len(ln) - len(ln.lstrip(" \t"))
        if base_indent is None:
            if indent == 0:
                break
            base_indent = indent
        elif indent < base_indent:
            break
        out.append(ln)
    return "\n".join(out)


def _extract_sig_paren(sig: str) -> str:
    m = re.search(r"func\s*\([^)]*\)\s*[A-Za-z_]\w*\s*\(([^)]*)\)", sig)
    if m:
        return m.group(1)
    cleaned = re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", sig)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned)
    m = re.search(r"\(([^)]*)\)", cleaned)
    return m.group(1) if m else ""


def _parse_typed_params(raw_params: str, lang: str) -> dict[str, str]:
    """Extract ``{param_name: stripped_type_name}`` from a parameter list."""
    out: dict[str, str] = {}
    if not raw_params.strip():
        return out
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw_params:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    for part in parts:
        tok = part.strip()
        if not tok:
            continue
        tok = re.sub(r"@[A-Za-z_]\w*(?:\([^)]*\))?\s*", "", tok)
        tok = re.sub(r"\[[^\]]*\]\s*", "", tok)
        tok = tok.split("=", 1)[0].strip()
        if ":" in tok and "::" not in tok:
            # Python / TypeScript / Kotlin / Rust: `name: Type`
            lhs, rhs = tok.split(":", 1)
            pname = lhs.strip().split()[-1].lstrip("*&")
            ptype = _strip_generic(rhs.strip())
            if _IDENT_RE.match(pname) and ptype and pname not in {"self", "cls"}:
                out[pname] = ptype
            continue
        toks = tok.split()
        if len(toks) < 2:
            continue
        if lang == "go" or (
            not lang
            and re.match(r"^[a-z]", toks[0])
            and re.match(r"^\*?[A-Z]", toks[-1])
        ):
            pname, ptype = toks[0], _strip_generic(toks[-1])
        else:
            # Java / C# `Type name`
            pname = toks[-1].lstrip("*&")
            ptype = _strip_generic(toks[-2])
        if _IDENT_RE.match(pname) and ptype and ptype not in {"final", "const", "readonly"}:
            out[pname] = ptype
    return out


__all__ = [
    "AccessPath",
    "DispatchEdge",
    "DispatchResolver",
    "access_paths_match",
    "canonicalize_access_path",
    "extract_closure_hops",
    "extract_field_literals",
    "field_paths_match",
    "join_access_path",
    "parse_access_path",
    "split_access_path",
]
