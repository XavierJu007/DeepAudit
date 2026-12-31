"""Bottom-up Tarjan SCC inter-procedural multi-language taint analysis.

Builds function-level parameter taint summaries in reverse topological SCC order
(callees before callers, with a bounded 2-pass fixed point on recursive SCCs)
using ``taint_flow_multilang`` plus AST-level parameter-forwarding and
per-edge sanitizer tracking across all 8 language families:
python, javascript/typescript, java/kotlin, csharp, go, php, c/cpp, rust.

Separates reachable multi-hop flows into:
- ``chains``: unsanitized (or weak-bypassable-guard-only) source-to-sink chains
- ``sanitized_paths``: paths blocked by a proven strong sanitizer
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tree_sitter import Node

from app.utils.redaction import redact_secrets

from .sanitizer_semantics import assess_sanitizer
from .taint_flow_multilang import (
    _BOUNDS_CHECK_RE,
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_SCANF_FUNCS,
    _C_UNSAFE_SINKS,
    _COMMENT_TYPES,
    _CS_REQUEST_SOURCE_RE,
    _CS_TRYPARSE_RE,
    _CSHARP_SINKS,
    _EARLY_EXIT_TYPES,
    _GO_SINKS,
    _IF_NODE_TYPES,
    _JS_SINKS,
    _JVM_SINKS,
    _NON_CONTAINING_PATH_SAN_LABELS,
    _PHP_INCLUDE_NODE_TYPES,
    _PHP_INT_CAST_TYPES,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SINKS,
    _PHP_SQL_METHODS,
    _PHP_SUPERGLOBALS,
    _PY_REQUEST_ATTRS,
    _PY_SINKS,
    _RUST_ARRAY_ALLOWLIST_RE,
    _RUST_INLINE_FMT_VAR_RE,
    _RUST_SINKS,
    _SANITIZER_CALLS,
    _SANITIZER_METHOD_SUFFIXES,
    _SHELL_BINS,
    _SQL_METHOD_NAMES,
    _WEAK_TRANSFORM_CALL_NAMES,
    _call_target_and_args,
    _extract_params_from_sig,
    _extract_rust_command_chain,
    _extract_rust_sqlx_chain,
    _find_body_node,
    _is_string_literal_node,
    _node_text,
    _normalize_lang,
    _normalize_var_key,
    _parse_fragment,
    _rust_parse_numeric_type,
    _string_literal_value,
    analyze_function_taint,
)

_CALLABLE_KINDS = frozenset({"function", "method", "route"})
_IMPLICIT_SOURCE = -1
_MAX_SCC_PASSES = 2
_MAX_SNIPPET_LEN = 240

_CALL_NODE_TYPES = frozenset(
    {
        "call_expression",
        "call",
        "method_invocation",
        "invocation_expression",
        "function_call_expression",
        "member_call_expression",
        "scoped_call_expression",
        "macro_invocation",
        "object_creation_expression",
        "new_expression",
    }
)
_FUNC_DECL_TYPES = frozenset(
    {
        "function_definition",
        "method_declaration",
        "local_function_statement",
        "function_declaration",
        "function_item",
        "method_definition",
    }
)
_SKIP_PARAM_NAMES = frozenset({"self", "cls", "this", "void"})
_C_TYPES_RE = re.compile(r"\b(?:const|volatile|restrict|struct|enum|union|unsigned|signed)\b")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:/")
_ALLOWLIST_COND_RE = re.compile(
    r"\b(?:ALLOWED|ALLOWLIST|WHITELIST|VALID_)\w*\b",
    re.I,
)
_PATH_CONTAINMENT_COND_RE = re.compile(
    r"(?:os\.path\.commonpath\s*\(|\bcommonpath\s*\(|\.is_relative_to\s*\(|"
    r"\bos\.OpenRoot\b|\bos\.Root\b)"
)

_SEVERITY_BY_SINK: dict[str, str] = {
    "cmd_exec": "critical",
    "code_eval": "critical",
    "ssti": "critical",
    "deser": "critical",
    "jndi": "critical",
    "archive_extract": "high",
    "sql_exec": "high",
    "ssrf": "high",
    "xss": "high",
    "xxe": "high",
    "path_io": "high",
    "unsafe_mem": "high",
    "redirect": "medium",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_EXTRA_JVM_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "Files.readString": ("path_io", (0,)),
    "Files.readAllBytes": ("path_io", (0,)),
    "Files.readAllLines": ("path_io", (0,)),
    "Files.newInputStream": ("path_io", (0,)),
    "Files.newOutputStream": ("path_io", (0,)),
    "Files.newBufferedReader": ("path_io", (0,)),
    "Files.newBufferedWriter": ("path_io", (0,)),
    "Files.copy": ("path_io", (0, 1)),
    "Files.move": ("path_io", (0, 1)),
    "Files.delete": ("path_io", (0,)),
    "Files.deleteIfExists": ("path_io", (0,)),
    "FileInputStream": ("path_io", (0,)),
    "FileReader": ("path_io", (0,)),
    "FileWriter": ("path_io", (0,)),
    "RandomAccessFile": ("path_io", (0,)),
}

_EXTRA_GO_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "http.ServeFile": ("path_io", (2,)),
    "os.RemoveAll": ("path_io", (0,)),
    "http.Head": ("ssrf", (0,)),
    "http.PostForm": ("ssrf", (0,)),
    "Raw": ("sql_exec", (0,)),
    "db.Raw": ("sql_exec", (0,)),
    "gorm.DB.Raw": ("sql_exec", (0,)),
}

_EXTRA_CSHARP_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "File.WriteAllText": ("path_io", (0,)),
    "File.WriteAllTextAsync": ("path_io", (0,)),
    "File.ReadAllBytes": ("path_io", (0,)),
    "File.Delete": ("path_io", (0,)),
}

_ALL_DOMAIN_SANITIZERS = frozenset(
    {
        "int()",
        "float()",
        "bool()",
        "len()",
        "Number()",
        "parseInt()",
        "parseFloat()",
        "Integer.parseInt()",
        "Long.parseLong()",
        "strconv.Atoi()",
        "strconv.ParseInt()",
        "strconv.ParseUint()",
        "intval()",
        "floatval()",
        "(int)",
        "(float)",
        "(bool)",
        "(integer)",
        "(double)",
        "(real)",
        "(boolean)",
        "int.TryParse",
        "Guid.TryParse",
        "allowlist",
        "re.fullmatch_allowlist",
        "regex_strict_anchored_allowlist",
        "regex_anchored_allowlist",
        "zod",
        "validator",
        "isinstance",
    }
)

_SINK_DOMAIN_SANITIZERS: dict[str, frozenset[str]] = {
    "cmd_exec": frozenset(
        {
            "shlex.quote",
            "shlex.split",
            "shell_escape",
            "escapeshellarg",
            "escapeshellcmd",
            "shell=False",
            "constant_argv",
            "shell_safe/shlex_quote/simple_eval",
        }
    ),
    "code_eval": frozenset({"SimpleEvaluationContext", "shell_safe/shlex_quote/simple_eval"}),
    "ssti": frozenset({"SimpleEvaluationContext", "shell_safe/shlex_quote/simple_eval"}),
    "sql_exec": frozenset(
        {
            "parameterized_sql",
            "SqlParameter",
            "FromSqlInterpolated",
            "ExecuteSqlInterpolated",
        }
    ),
    "path_io": frozenset(
        {
            "commonpath/is_relative_to",
            "prefix_check_with_trailing_separator",
            "basename",
            "Path.GetFileName",
            "canonicalize",
            "realpath/commonpath",
        }
    ),
    "archive_extract": frozenset(
        {
            "commonpath/is_relative_to",
            "prefix_check_with_trailing_separator",
            "basename",
            "Path.GetFileName",
            "canonicalize",
            "realpath/commonpath",
        }
    ),
    "xss": frozenset(
        {
            "html_escape",
            "html_escape/dompurify",
            "HtmlEncoder",
            "HttpUtility.HtmlEncode",
            "url_encode",
        }
    ),
    "ssrf": frozenset({"ssrf_ip_or_host_allowlist", "url_encode"}),
    "redirect": frozenset({"url_encode", "ssrf_ip_or_host_allowlist"}),
    "deser": frozenset({"SafeLoader", "SafeConstructor", "ObjectInputFilter", "allowed_classes=false"}),
    "xxe": frozenset({"DtdProcessing.Prohibit", "XmlResolver = null"}),
    "unsafe_mem": frozenset({"bounds_check", "strncpy", "strlcpy", "strlcat", "snprintf", "vsnprintf"}),
}

_NON_KILLING_SAN_LABELS = frozenset(
    {*_NON_CONTAINING_PATH_SAN_LABELS, "constant_time_compare"}
)

_LANG_SINK_TABLES: dict[str, tuple[dict[str, tuple[str, tuple[int, ...] | None]], ...]] = {
    "python": (_PY_SINKS,),
    "javascript": (_JS_SINKS,),
    "typescript": (_JS_SINKS,),
    "java": (_JVM_SINKS, _EXTRA_JVM_SINKS),
    "kotlin": (_JVM_SINKS, _EXTRA_JVM_SINKS),
    "csharp": (_CSHARP_SINKS, _EXTRA_CSHARP_SINKS),
    "go": (_GO_SINKS, _EXTRA_GO_SINKS),
    "php": (_PHP_SINKS,),
    "rust": (_RUST_SINKS,),
}

_COMMON_SINK_LABELS: dict[str, str] = {
    **{k: "sql_exec" for k in _SQL_METHOD_NAMES},
    **{k: "unsafe_mem" for k in ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "memmove", "snprintf", "vsnprintf", *_C_FORMAT_FUNCS, *_C_SCANF_FUNCS)},
    **{k: "cmd_exec" for k in ("system", "popen", "exec", "execl", "execlp", "execle", "execv", "execvp", "execve", "Command::new", "exec.Command", "exec.CommandContext")},
    "echo": "xss",
    "innerHTML": "xss",
    "outerHTML": "xss",
    "dangerouslySetInnerHTML": "xss",
    "include": "path_io",
    "include_once": "path_io",
    "require": "path_io",
    "require_once": "path_io",
    "eval": "code_eval",
    "XmlDocument": "xxe",
    "raw_ptr_deref": "unsafe_mem",
    "transmute": "unsafe_mem",
    "from_raw_parts": "unsafe_mem",
    "from_raw_parts_mut": "unsafe_mem",
}


def _build_lang_sink_kind_map(lang: str) -> dict[str, str]:
    mapping = dict(_COMMON_SINK_LABELS)
    tables = _LANG_SINK_TABLES.get(lang, ())
    # Pass 1: exact qualified/unqualified sink names win unconditionally.
    for tbl in tables:
        for key, (kind, _idxs) in tbl.items():
            mapping[key] = kind
    # Pass 2: bare suffixes fill only unmapped names (never overwriting e.g. `open`).
    for tbl in tables:
        for key, (kind, _idxs) in tbl.items():
            bare = key.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
            mapping.setdefault(bare, kind)
    return mapping


_SINK_KIND_BY_LANG: dict[str, dict[str, str]] = {
    lang: _build_lang_sink_kind_map(lang)
    for lang in ("python", "javascript", "typescript", "java", "kotlin", "csharp", "go", "php", "rust", "c", "cpp")
}


@dataclass(slots=True)
class FunctionTaintSummary:
    """Bottom-up taint summary for a single function or method."""

    symbol_id: str
    file_path: str
    name: str
    param_names: list[str]
    param_to_return: set[int] = field(default_factory=set)
    param_to_sinks: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    param_to_callee_args: list[tuple[int, str, int]] = field(default_factory=list)
    sanitized_params: set[int] = field(default_factory=set)
    strong_guards: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_id": self.symbol_id,
            "file_path": self.file_path,
            "name": self.name,
            "param_names": list(self.param_names),
            "param_to_return": sorted(self.param_to_return),
            "param_to_sinks": {
                idx: [dict(item) for item in self.param_to_sinks[idx]]
                for idx in sorted(self.param_to_sinks)
            },
            "param_to_callee_args": [
                [src_idx, callee_id, dst_idx]
                for src_idx, callee_id, dst_idx in sorted(set(self.param_to_callee_args))
            ],
            "sanitized_params": sorted(self.sanitized_params),
            "strong_guards": list(self.strong_guards),
        }


@dataclass(slots=True)
class InterprocTaintChain:
    """Traced multi-hop inter-procedural taint chain (unsanitized or sanitized)."""

    chain_id: str
    source_symbol_id: str
    sink_symbol_id: str
    sink_kind: str
    severity: str
    file_path: str
    line: int
    hops: list[dict[str, Any]]
    sanitized: bool
    sanitizer_notes: list[str]
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "source_symbol_id": self.source_symbol_id,
            "sink_symbol_id": self.sink_symbol_id,
            "sink_kind": self.sink_kind,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "hops": [dict(h) for h in self.hops],
            "sanitized": self.sanitized,
            "sanitizer_notes": list(self.sanitizer_notes),
            "confidence": self.confidence,
        }


@dataclass(slots=True)
class _FlowValue:
    raw: set[int] = field(default_factory=set)
    san: dict[int, set[str]] = field(default_factory=dict)
    weak: dict[int, set[str]] = field(default_factory=dict)

    def copy(self) -> _FlowValue:
        return _FlowValue(
            raw=set(self.raw),
            san={k: set(v) for k, v in self.san.items()},
            weak={k: set(v) for k, v in self.weak.items()},
        )

    def is_empty(self) -> bool:
        return not self.raw and not self.san

    def merge(self, other: _FlowValue) -> _FlowValue:
        if other.is_empty():
            return self.copy()
        if self.is_empty():
            return other.copy()
        raw = self.raw | other.raw
        weak: dict[int, set[str]] = {}
        for k in raw:
            notes = self.weak.get(k, set()) | other.weak.get(k, set())
            if notes:
                weak[k] = set(notes)
        san: dict[int, set[str]] = {}
        for src in (self.san, other.san):
            for k, notes in src.items():
                if k not in raw and notes:
                    san.setdefault(k, set()).update(notes)
        return _FlowValue(raw=raw, san=san, weak=weak)

    def all_origins(self) -> set[int]:
        return self.raw | set(self.san)

    def with_strong(self, label: str) -> _FlowValue:
        origins = self.all_origins()
        if not origins:
            return _FlowValue()
        san: dict[int, set[str]] = {}
        for p in origins:
            merged = set(self.san.get(p, ()))
            merged.add(label)
            san[p] = merged
        return _FlowValue(raw=set(), san=san, weak={})

    def with_weak(self, note: str) -> _FlowValue:
        origins = self.all_origins()
        if not origins:
            return _FlowValue()
        raw = set(origins)
        weak: dict[int, set[str]] = {}
        for p in raw:
            notes = set(self.weak.get(p, ()))
            notes.add(note)
            weak[p] = notes
        return _FlowValue(raw=raw, san={}, weak=weak)


@dataclass(slots=True)
class _EdgeTarget:
    dst_id: str
    edge_kind: str
    line: int
    confidence: float


@dataclass(slots=True)
class _FuncMeta:
    summary: FunctionTaintSummary
    language: str
    is_entrypoint: bool
    signature: str
    line_start: int
    line_end: int
    source_to_callee_args: list[tuple[str, int]] = field(default_factory=list)
    source_to_sinks: list[dict[str, Any]] = field(default_factory=list)
    edge_sanitizers: dict[tuple[int, str, int], list[str]] = field(default_factory=dict)
    edge_weak_notes: dict[tuple[int, str, int], list[str]] = field(default_factory=dict)
    edge_lines: dict[tuple[int, str, int], int] = field(default_factory=dict)
    edge_kinds: dict[str, str] = field(default_factory=dict)
    edge_confidences: dict[str, float] = field(default_factory=dict)
    san_param_to_return: dict[int, list[str]] = field(default_factory=dict)
    weak_param_to_return: dict[int, list[str]] = field(default_factory=dict)

    def fingerprint(self) -> tuple[Any, ...]:
        s = self.summary
        sink_fp = tuple(
            sorted(
                (p, item["sink_kind"], item["line"], item["sanitized"])
                for p, items in s.param_to_sinks.items()
                for item in items
            )
        )
        return (
            tuple(sorted(s.param_to_return)),
            sink_fp,
            tuple(sorted(set(s.param_to_callee_args))),
            tuple(sorted(s.sanitized_params)),
            tuple(sorted(s.strong_guards)),
            tuple(sorted((k, tuple(sorted(v))) for k, v in self.san_param_to_return.items())),
            tuple(sorted((k, tuple(sorted(v))) for k, v in self.edge_sanitizers.items())),
            tuple(sorted(self.source_to_callee_args)),
            tuple(
                sorted(
                    (item["sink_kind"], item["line"], item["sanitized"])
                    for item in self.source_to_sinks
                )
            ),
        )


def _sanitizer_applies_to_sink(label: str, sink_kind: str) -> bool:
    if not label or label.startswith("weak_bypassable:") or label in _NON_KILLING_SAN_LABELS:
        return False
    if label in _ALL_DOMAIN_SANITIZERS or label.startswith("parse::<"):
        return True
    allowed = _SINK_DOMAIN_SANITIZERS.get(sink_kind)
    return bool(allowed and label in allowed)


def _canonical_sink_kind(label: str, lang: str) -> str | None:
    lang_map = _SINK_KIND_BY_LANG.get(lang, _COMMON_SINK_LABELS)
    if label in lang_map:
        return lang_map[label]
    bare = label.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
    if bare in lang_map:
        return lang_map[bare]
    return None


def _normalize_rel_path(raw: str | None, repo_root: Path) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    root_str = str(repo_root).replace("\\", "/").rstrip("/")
    raw_root_prefix = root_str + "/"
    if text.startswith(raw_root_prefix):
        text = text[len(raw_root_prefix) :]
    elif text.startswith("/") or _WINDOWS_DRIVE_RE.match(text):
        try:
            text = Path(text).resolve(strict=False).relative_to(repo_root).as_posix()
        except ValueError:
            return ""
    norm = posixpath.normpath(text).lstrip("./")
    if norm in {"", "."} or norm == ".." or norm.startswith("../"):
        return ""
    return norm


def _scrub_snippet(text: str, repo_root: Path) -> str:
    cleaned = " ".join(text.strip().split())
    if len(cleaned) > _MAX_SNIPPET_LEN:
        cleaned = cleaned[: _MAX_SNIPPET_LEN - 3] + "..."
    for prefix in {str(repo_root), str(repo_root).replace("\\", "/")}:
        if prefix and prefix in cleaned:
            cleaned = cleaned.replace(prefix, ".")
    return redact_secrets(cleaned)


def _line_snippet(lines: list[str], line_no: int, repo_root: Path) -> str:
    if not lines or line_no < 1:
        return ""
    idx = min(len(lines) - 1, line_no - 1)
    return _scrub_snippet(lines[idx], repo_root)


def _extract_params_from_ast(root: Node, lang: str) -> list[str]:
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop(0)
        if cur.type in _FUNC_DECL_TYPES:
            params_node = cur.child_by_field_name("parameters")
            if params_node is None:
                return []
            params: list[str] = []
            for pnode in params_node.named_children:
                if pnode.type in _COMMENT_TYPES:
                    continue
                if lang == "php":
                    m = re.search(r"\$[A-Za-z_]\w*", _node_text(pnode))
                    if m:
                        params.append(m.group(0))
                    continue
                name_node = (
                    pnode.child_by_field_name("name")
                    or pnode.child_by_field_name("pattern")
                    or pnode.child_by_field_name("declarator")
                )
                if name_node is not None:
                    raw = _normalize_var_key(name_node, lang) or _node_text(name_node)
                else:
                    raw = _node_text(pnode)
                raw = _C_TYPES_RE.sub("", raw).strip()
                if lang == "rust":
                    m_ext = re.match(
                        r"^(?:[A-Za-z_]\w*::)*(?:Query|Path|Json|Form)\s*\((.*)\)\s*$",
                        raw,
                        re.S,
                    )
                    if m_ext:
                        inner = m_ext.group(1).strip().strip("()")
                        for tok in inner.split(","):
                            ident = tok.strip().removeprefix("mut ").strip()
                            if re.match(r"^[A-Za-z_]\w*$", ident):
                                params.append(ident)
                        continue
                    raw = re.split(r"(?<!:):(?!:)", raw, maxsplit=1)[0].strip()
                    raw = raw.removeprefix("mut ").strip()
                tokens = [t.strip("*&") for t in raw.split() if t.strip("*&")]
                cand = tokens[-1] if tokens else ""
                if cand and cand not in _SKIP_PARAM_NAMES and re.match(r"^[A-Za-z_$][\w$]*$", cand):
                    params.append(cand)
            return params
        stack.extend(cur.named_children)
    return []


def _extract_param_names(sym: Any, lang: str, root: Node | None) -> list[str]:
    sig = str(getattr(sym, "signature", "") or "")
    params = _extract_params_from_sig(sig) if sig else []
    if (not params or lang in {"c", "cpp"}) and root is not None:
        ast_params = _extract_params_from_ast(root, lang)
        if ast_params and (not params or lang in {"c", "cpp"}):
            return ast_params
    return params


def _build_callee_signature(sym: Any, meta: _FuncMeta) -> str:
    sig = str(meta.signature or "")
    if sig:
        extracted = _extract_params_from_sig(sig)
        if len(extracted) == len(meta.summary.param_names):
            return sig
    joined = ", ".join(meta.summary.param_names)
    if meta.language == "php":
        return f"function {sym.name}({joined})"
    return f"def {sym.name}({joined})"


def _compute_reverse_topo_sccs(
    node_ids: set[str], out_adj: dict[str, list[str]]
) -> list[list[str]]:
    """Iterative Tarjan SCC over caller -> callee edges (emits callees before callers)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for start in sorted(node_ids):
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, next_idx = call_stack[-1]
            neighbors = out_adj.get(v, ())
            if next_idx < len(neighbors):
                call_stack[-1] = (v, next_idx + 1)
                w = neighbors[next_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(sorted(comp))
    return sccs


class _FunctionFlowWalker:
    """AST def-use tracker producing per-param callee edges, sinks, and sanitizer metadata."""

    def __init__(
        self,
        *,
        sym_id: str,
        lang: str,
        param_names: list[str],
        line_start: int,
        line_offset: int,
        file_lines: list[str],
        repo_root: Path,
        out_targets: list[_EdgeTarget],
        all_metas: dict[str, _FuncMeta],
        symbols: dict[str, Any],
    ):
        self.sym_id = sym_id
        self.lang = lang
        self.param_names = list(param_names)
        self.line_start = max(1, line_start)
        self.line_offset = line_offset
        self.file_lines = file_lines
        self.repo_root = repo_root
        self.out_targets = out_targets
        self.all_metas = all_metas
        self.symbols = symbols

        self.env: dict[str, _FlowValue] = {}
        for idx, pname in enumerate(param_names):
            fv = _FlowValue(raw={idx})
            self.env[pname] = fv
            if lang == "php":
                alt = pname[1:] if pname.startswith("$") else f"${pname}"
                self.env[alt] = fv.copy()

        self.prepared_vars: set[str] = set()
        self.php_bound_stmt_vars: set[str] = set()
        self.php_tainted_stmt_vars: set[str] = set()
        self.php_request_vars: set[str] = set()
        self.safe_context_markers: set[str] = set()
        self.xml_unsafe_resolver_vars: set[str] = set()
        self.binary_formatter_vars: set[str] = set()
        self.http_client_vars: set[str] = set()
        self.rust_cmd_vars: dict[str, tuple[str, bool]] = {}
        self.rust_canonicalized_vars: set[str] = set()
        self.in_unsafe = False

        self.param_to_return: set[int] = set()
        self.san_param_to_return: dict[int, set[str]] = defaultdict(set)
        self.weak_param_to_return: dict[int, set[str]] = defaultdict(set)
        self.param_to_sinks: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.source_to_sinks: list[dict[str, Any]] = []
        self._sink_seen: set[tuple[int, str, int, bool]] = set()
        self.param_to_callee_args: list[tuple[int, str, int]] = []
        self.source_to_callee_args: list[tuple[str, int]] = []
        self.edge_sanitizers: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.edge_weak_notes: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.edge_lines: dict[tuple[int, str, int], int] = {}
        self._callee_edge_seen: set[tuple[int, str, int]] = set()
        self.sanitized_params: set[int] = set()
        self.strong_guards: list[str] = []

        self._targets_by_name: dict[str, list[_EdgeTarget]] = defaultdict(list)
        for t in out_targets:
            sym = symbols.get(t.dst_id)
            if sym is not None:
                self._targets_by_name[sym.name].append(t)

    def _abs_line(self, node: Node) -> int:
        rel = max(1, node.start_point.row + 1 - self.line_offset)
        return self.line_start + rel - 1

    def _add_guard(self, label: str) -> None:
        if label and label not in _NON_KILLING_SAN_LABELS and label not in self.strong_guards:
            self.strong_guards.append(label)

    def _assign(self, key: str | None, val: _FlowValue) -> None:
        if not key:
            return
        if val.is_empty():
            self.env.pop(key, None)
            if self.lang == "php" and key.startswith("$"):
                self.env.pop(key[1:], None)
            return
        self.env[key] = val.copy()
        if self.lang == "php" and key.startswith("$"):
            self.env[key[1:]] = val.copy()

    def _lookup(self, key: str) -> _FlowValue:
        if key in self.env:
            return self.env[key].copy()
        if self.lang == "php":
            if key in _PHP_SUPERGLOBALS:
                return _FlowValue(raw={_IMPLICIT_SOURCE})
            if not key.startswith("$"):
                if f"${key}" in self.env:
                    return self.env[f"${key}"].copy()
                if f"${key}" in _PHP_SUPERGLOBALS:
                    return _FlowValue(raw={_IMPLICIT_SOURCE})
        return _FlowValue()

    def _clone_env(self) -> dict[str, _FlowValue]:
        return {k: v.copy() for k, v in self.env.items()}

    def _record_sink(
        self,
        abs_line: int,
        sink_kind: str,
        sink_label: str,
        val: _FlowValue,
        *,
        forced_sanitizer: str | None = None,
    ) -> None:
        if val.is_empty():
            return
        severity = _SEVERITY_BY_SINK.get(sink_kind, "high")
        snippet = _line_snippet(self.file_lines, abs_line, self.repo_root)

        def emit(origin: int, sanitized: bool, notes: list[str]) -> None:
            dedup = (origin, sink_kind, abs_line, sanitized)
            if dedup in self._sink_seen:
                return
            self._sink_seen.add(dedup)
            entry = {
                "sink_kind": sink_kind,
                "sink_label": sink_label,
                "severity": severity,
                "line": abs_line,
                "snippet": snippet,
                "sanitized": sanitized,
                "sanitizer_notes": sorted(set(notes)),
            }
            if origin == _IMPLICIT_SOURCE:
                self.source_to_sinks.append(entry)
            else:
                self.param_to_sinks[origin].append(entry)
                if sanitized:
                    self.sanitized_params.add(origin)

        if forced_sanitizer is not None:
            self._add_guard(forced_sanitizer)
            for p in sorted(val.all_origins()):
                emit(p, True, [forced_sanitizer])
            return

        for p in sorted(val.raw):
            emit(p, False, list(val.weak.get(p, ())))
        for p, labels in sorted(val.san.items()):
            matching = sorted(lbl for lbl in labels if _sanitizer_applies_to_sink(lbl, sink_kind))
            if matching:
                emit(p, True, matching)
            else:
                emit(p, False, [])

    def _record_return(self, val: _FlowValue) -> None:
        for p in val.raw:
            if p >= 0:
                self.param_to_return.add(p)
                if val.weak.get(p):
                    self.weak_param_to_return[p].update(val.weak[p])
        for p, labels in val.san.items():
            if p >= 0 and labels:
                self.san_param_to_return[p].update(labels)
                self.sanitized_params.add(p)

    def _match_callees(self, callee: str, abs_line: int) -> list[_EdgeTarget]:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        cands = self._targets_by_name.get(bare)
        if not cands:
            return []
        if len(cands) == 1:
            return list(cands)
        near = [t for t in cands if abs(t.line - abs_line) <= 1]
        pool = near or list(cands)
        qual = (
            callee.rsplit(".", 1)[0]
            if "." in callee
            else callee.rsplit("::", 1)[0]
            if "::" in callee
            else callee.rsplit("->", 1)[0]
            if "->" in callee
            else ""
        )
        if qual and len(pool) > 1:
            qual_leaf = qual.rsplit(".", 1)[-1].rsplit("::", 1)[-1].lstrip("$")
            matched_parent = [
                t
                for t in pool
                if (getattr(self.symbols.get(t.dst_id), "parent_name", None) or "").lower()
                == qual_leaf.lower()
            ]
            if matched_parent:
                return matched_parent
        return pool

    def _match_sanitizer(self, callee: str, receiver: Node | None) -> str | None:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if callee in _SANITIZER_CALLS:
            return _SANITIZER_CALLS[callee][1]
        if bare in _SANITIZER_CALLS and bare not in {"escape", "parse"}:
            return _SANITIZER_CALLS[bare][1]
        if self.lang in {"javascript", "typescript"} and bare in _SANITIZER_METHOD_SUFFIXES:
            recv_txt = _node_text(receiver).lower()
            if bare in {"parse", "safeParse"}:
                return "zod" if any(tok in recv_txt for tok in ("z.", "zod", "schema")) else None
            if bare == "normalize":
                return None
            return _SANITIZER_METHOD_SUFFIXES[bare]
        if self.lang in {"java", "kotlin"} and bare == "normalize":
            recv_txt = _node_text(receiver)
            if "path" in recv_txt.lower() or ".resolve(" in recv_txt:
                return "path_normalize"
        if self.lang == "python" and bare in {"quote", "split"} and "shlex" in callee:
            return f"shlex.{bare}"
        if self.lang == "python" and bare == "escape" and ("html" in callee or "markupsafe" in callee):
            return "html_escape"
        if self.lang == "go" and bare == "Clean" and "filepath" in callee:
            return "filepath.Clean"
        if self.lang == "go" and bare == "Atoi" and "strconv" in callee:
            return "strconv.Atoi()"
        if self.lang == "csharp":
            if bare == "GetFileName" and "path" in callee.lower():
                return "Path.GetFileName"
            if bare == "Encode" and receiver is not None and "htmlencoder" in _node_text(receiver).lower():
                return "HtmlEncoder"
            if bare == "HtmlEncode" and "HttpUtility" in callee:
                return "HttpUtility.HtmlEncode"
            if bare == "TryParse" and receiver is not None:
                recv_txt = _node_text(receiver).strip()
                if recv_txt in {"int", "Int32", "System.Int32"}:
                    return "int.TryParse"
                if recv_txt in {"Guid", "System.Guid"}:
                    return "Guid.TryParse"
        return None

    def _iter_identifiers(self, node: Node) -> list[str]:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENT_TYPES:
                continue
            if cur.type == "pair_pattern":
                val = cur.child_by_field_name("value")
                if val is not None:
                    stack.append(val)
                continue
            if cur.type in {
                "identifier",
                "simple_identifier",
                "variable_name",
                "shorthand_property_identifier_pattern",
            }:
                out.append(_node_text(cur).strip())
            else:
                stack.extend(cur.named_children)
        return out

    def _has_early_exit(self, block: Node | None) -> bool:
        if block is None:
            return False
        stack = [block]
        while stack:
            cur = stack.pop()
            if cur.type in _EARLY_EXIT_TYPES:
                return True
            if cur.type == "call_expression":
                if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", _node_text(cur)):
                    return True
            if cur.type not in _IF_NODE_TYPES:
                stack.extend(cur.named_children)
        return False

    def _is_negative_guard(self, cond_text: str) -> bool:
        norm = cond_text.strip()
        while norm.startswith("(") and norm.endswith(")"):
            norm = norm[1:-1].strip()
        return bool(
            re.search(
                r"(?:^\s*(?:not\b|!)|\bnot\s+in\b|!=|>=|>|==\s*(?:NULL|null|None))",
                norm,
            )
        )

    def _check_guard_condition(
        self, cond_text: str, cond_node: Node | None
    ) -> tuple[list[str], list[str], set[str]]:
        strong_labels: list[str] = []
        weak_labels: list[str] = []
        checked_vars: set[str] = set()
        semantic = assess_sanitizer(cond_text, lang=self.lang)
        if semantic.classification == "weak_bypassable":
            weak_labels.append(f"weak_bypassable:{semantic.matched_pattern}")
        else:
            if _PATH_CONTAINMENT_COND_RE.search(cond_text):
                strong_labels.append("commonpath/is_relative_to")
            elif semantic.classification == "strong":
                if semantic.matched_pattern != "constant_time_compare":
                    strong_labels.append(semantic.matched_pattern)
            if _ALLOWLIST_COND_RE.search(cond_text) or (
                self.lang == "python" and re.search(r"\b(?:in|not\s+in)\s*[\(\[\{]", cond_text)
            ):
                strong_labels.append("allowlist")
            if self.lang == "python" and re.search(r"\bisinstance\s*\(", cond_text):
                strong_labels.append("isinstance")
            if self.lang in {"c", "cpp"} and _BOUNDS_CHECK_RE.search(cond_text) and re.search(r"[<>]=?", cond_text):
                strong_labels.append("bounds_check")
            if self.lang == "csharp" and _CS_TRYPARSE_RE.search(cond_text):
                strong_labels.append("Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse")
            if self.lang == "rust":
                if "starts_with(" in cond_text and (
                    ".canonicalize(" in cond_text
                    or (
                        cond_node is not None
                        and any(v in self.rust_canonicalized_vars for v in self._iter_identifiers(cond_node))
                    )
                ):
                    strong_labels.append("canonicalize")
                if _RUST_ARRAY_ALLOWLIST_RE.search(cond_text):
                    strong_labels.append("allowlist")
        if (strong_labels or weak_labels) and cond_node is not None:
            for ident in self._iter_identifiers(cond_node):
                if ident in self.env or (self.lang == "php" and f"${ident}" in self.env):
                    checked_vars.add(ident)
        return list(dict.fromkeys(strong_labels)), list(dict.fromkeys(weak_labels)), checked_vars

    def _apply_guard_to_vars(self, var_names: set[str], strong_labels: list[str], weak_labels: list[str]) -> None:
        for v in var_names:
            cur = self._lookup(v)
            if cur.is_empty():
                continue
            if strong_labels:
                label = strong_labels[0]
                self._add_guard(label)
                nxt = cur.with_strong(label)
                for extra in strong_labels[1:]:
                    self._add_guard(extra)
                    for p in nxt.san:
                        nxt.san[p].add(extra)
                self._assign(v, nxt)
            elif weak_labels:
                nxt = cur
                for wnote in weak_labels:
                    nxt = nxt.with_weak(wnote)
                self._assign(v, nxt)

    def _eval_sql_call(
        self, abs_line: int, callee: str, receiver: Node | None, args: list[Node]
    ) -> _FlowValue:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if self.lang == "go" and bare in {"QueryContext", "ExecContext", "QueryRowContext"}:
            sql_idx = 1
        elif self.lang == "php" and bare == "mysqli_query":
            sql_idx = 1
        else:
            sql_idx = 0
        if sql_idx >= len(args):
            return _FlowValue()
        sql_arg = args[sql_idx]
        sql_val = _string_literal_value(sql_arg, self.lang)
        extra_args = args[sql_idx + 1 :]
        recv_key = _normalize_var_key(receiver, self.lang) if receiver is not None else None
        is_prepared = bare in {"execute", "executeQuery"} and (
            recv_key in self.prepared_vars
            or (self.lang == "php" and recv_key in self.php_bound_stmt_vars)
        )
        if not is_prepared and bare in {"execute", "executeQuery"} and receiver is not None and receiver.type in _CALL_NODE_TYPES:
            rcallee, _, rargs, _ = _call_target_and_args(receiver, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement"} and rargs and self._eval_expr(rargs[0]).is_empty():
                is_prepared = True
        if is_prepared:
            combined = _FlowValue()
            for a in extra_args:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(abs_line, "sql_exec", callee or bare, combined, forced_sanitizer="parameterized_sql")
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()
        has_placeholder = (
            sql_val is not None
            and bool(extra_args)
            and (
                "?" in sql_val
                or "%s" in sql_val
                or bool(re.search(r"\$\d+", sql_val))
                or (self.lang == "php" and bool(_PHP_NAMED_PLACEHOLDER_RE.search(sql_val)))
            )
        )
        if has_placeholder:
            combined = _FlowValue()
            for a in extra_args:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(abs_line, "sql_exec", callee or bare, combined, forced_sanitizer="parameterized_sql")
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()
        sql_flow = self._eval_expr(sql_arg)
        if not sql_flow.is_empty():
            self._record_sink(abs_line, "sql_exec", callee or bare, sql_flow)
        return sql_flow

    def _record_callee_arg(
        self,
        abs_line: int,
        target_id: str,
        dst_idx: int,
        arg_flow: _FlowValue,
    ) -> None:
        for p in sorted(arg_flow.raw):
            if p == _IMPLICIT_SOURCE:
                pair = (target_id, dst_idx)
                if pair not in self.source_to_callee_args:
                    self.source_to_callee_args.append(pair)
            else:
                key = (p, target_id, dst_idx)
                if key not in self._callee_edge_seen:
                    self._callee_edge_seen.add(key)
                    self.param_to_callee_args.append(key)
                self.edge_lines.setdefault(key, abs_line)
                if arg_flow.weak.get(p):
                    self.edge_weak_notes[key].update(arg_flow.weak[p])
        for p, labels in sorted(arg_flow.san.items()):
            if not labels:
                continue
            if p == _IMPLICIT_SOURCE:
                pair = (target_id, dst_idx)
                if pair not in self.source_to_callee_args:
                    self.source_to_callee_args.append(pair)
                self.edge_sanitizers[(_IMPLICIT_SOURCE, target_id, dst_idx)].update(labels)
            else:
                key = (p, target_id, dst_idx)
                if key not in self._callee_edge_seen:
                    self._callee_edge_seen.add(key)
                    self.param_to_callee_args.append(key)
                self.edge_lines.setdefault(key, abs_line)
                self.edge_sanitizers[key].update(labels)
                self.sanitized_params.add(p)

    def _lookup_sink_spec(self, callee: str, bare: str, receiver: Node | None) -> tuple[str, tuple[int, ...] | None] | None:
        spec: tuple[str, tuple[int, ...] | None] | None = None
        if self.lang == "python":
            spec = _PY_SINKS.get(callee) or _PY_SINKS.get(bare)
        elif self.lang in {"javascript", "typescript"}:
            spec = _JS_SINKS.get(callee) or _JS_SINKS.get(bare)
            if spec and bare in {"exec", "execSync"} and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if "re" in recv_low or "regex" in recv_low:
                    spec = None
        elif self.lang in {"java", "kotlin"}:
            spec = _JVM_SINKS.get(callee) or _EXTRA_JVM_SINKS.get(callee) or _JVM_SINKS.get(bare)
            if spec is None and bare == "exec" and "Runtime" in callee:
                spec = ("cmd_exec", (0,))
            elif spec is None and bare == "lookup" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("context", "jndi", "ctx")):
                    spec = ("jndi", (0,))
            elif spec is None and bare == "evaluate" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("groovy", "engine", "velocity", "mvel", "spel", "shell")):
                    spec = ("code_eval", (0,))
            elif spec is None and bare == "eval" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("engine", "mvel", "script")):
                    spec = ("code_eval", (0,))
            elif bare == "load" and receiver is not None and "yaml" in _node_text(receiver).lower():
                if "SafeConstructor" in self.safe_context_markers:
                    self._add_guard("SafeConstructor")
                    return None
                spec = ("deser", (0,))
        elif self.lang == "go":
            spec = _GO_SINKS.get(callee) or _EXTRA_GO_SINKS.get(callee)
        elif self.lang == "php":
            spec = _PHP_SINKS.get(callee) or _PHP_SINKS.get(bare)
        elif self.lang == "csharp":
            spec = _CSHARP_SINKS.get(callee) or _EXTRA_CSHARP_SINKS.get(callee) or _CSHARP_SINKS.get(bare)
            if spec is not None and bare == "GetAsync" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_low = _node_text(receiver).lower()
                if not ((recv_key and recv_key in self.http_client_vars) or "http" in recv_low or "client" in recv_low):
                    spec = None
        elif self.lang == "rust":
            spec = _RUST_SINKS.get(callee)
            if spec is None and bare == "open" and "File::" in callee:
                spec = ("path_io", (0,))
            elif spec is None and bare == "get" and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                recv_low = _node_text(receiver).lower()
                if (recv_key and recv_key in self.http_client_vars) or "reqwest" in recv_low or "http_client" in recv_low or recv_low == "client":
                    spec = ("ssrf", (0,))
        return spec

    def _eval_call(self, node: Node) -> _FlowValue:
        callee, receiver, args, kw_args = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        abs_line = self._abs_line(node)

        # Rust specialized constructs
        if self.lang == "rust":
            if bare in {"execute", "load", "fetch_all", "fetch_one", "fetch_optional", "fetch"} and receiver is not None and receiver.type == "call_expression":
                has_bind, query_node = _extract_rust_sqlx_chain(receiver)
                if query_node is not None:
                    q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                    q_flow = self._eval_expr(q_args[0]) if q_args else _FlowValue()
                    if not q_flow.is_empty():
                        self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", q_flow)
                    elif has_bind:
                        bound = self._eval_rust_bind_args(receiver)
                        if not bound.is_empty():
                            self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", bound, forced_sanitizer="parameterized_sql")
                        else:
                            self._add_guard("parameterized_sql")
                    return _FlowValue()
            has_bind, query_node = _extract_rust_sqlx_chain(node)
            if query_node is not None:
                q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                q_flow = self._eval_expr(q_args[0]) if q_args else _FlowValue()
                if not q_flow.is_empty():
                    self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", q_flow)
                elif has_bind:
                    bound = self._eval_rust_bind_args(node)
                    if not bound.is_empty():
                        self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", bound, forced_sanitizer="parameterized_sql")
                    else:
                        self._add_guard("parameterized_sql")
                return _FlowValue()
            parsed_num = _rust_parse_numeric_type(node)
            if parsed_num is not None:
                label = f"parse::<{parsed_num}>()"
                self._add_guard(label)
                recv_flow = self._eval_expr(receiver) if receiver is not None else _FlowValue()
                return recv_flow.with_strong(label)
            if node.type == "macro_invocation" and callee == "format!":
                combined = _FlowValue()
                for a in args:
                    lit = _string_literal_value(a, "rust")
                    if lit is not None:
                        for vname in _RUST_INLINE_FMT_VAR_RE.findall(lit):
                            combined = combined.merge(self._lookup(vname))
                    else:
                        combined = combined.merge(self._eval_expr(a))
                return combined
            cmd_bin, has_dash_c, cmd_args = _extract_rust_command_chain(node)
            if cmd_bin is not None:
                arg_flow = _FlowValue()
                for a in cmd_args:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS:
                    if not arg_flow.is_empty() and (cmd_bin == "__dynamic__" or has_dash_c):
                        self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow)
                    return arg_flow
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()
            if bare in {"arg", "args"} and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                if recv_key and recv_key in self.rust_cmd_vars:
                    var_bin, var_dash_c = self.rust_cmd_vars[recv_key]
                    arg_flow = _FlowValue()
                    for a in args:
                        items = a.named_children if a.type == "array_expression" else [a]
                        for item in items:
                            if _string_literal_value(item, "rust") in {"-c", "/c", "/C", "-Command"}:
                                var_dash_c = True
                            else:
                                arg_flow = arg_flow.merge(self._eval_expr(item))
                    self.rust_cmd_vars[recv_key] = (var_bin, var_dash_c)
                    if var_bin == "__dynamic__" or var_bin in _SHELL_BINS:
                        if not arg_flow.is_empty() and (var_bin == "__dynamic__" or var_dash_c):
                            self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow)
                        return arg_flow
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow, forced_sanitizer="constant_argv")
                    else:
                        self._add_guard("constant_argv")
                    return _FlowValue()

        # Sanitizer call handling
        san_label = self._match_sanitizer(callee, receiver)
        if san_label is not None:
            call_text = _node_text(node)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if receiver is not None and self.lang in {"javascript", "typescript", "java", "kotlin", "csharp"}:
                if san_label in {"zod", "validator", "path_normalize"}:
                    arg_flow = arg_flow.merge(self._eval_expr(receiver))
            if san_label in _NON_CONTAINING_PATH_SAN_LABELS:
                return arg_flow
            eval_res = assess_sanitizer(call_text, lang=self.lang)
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            self._add_guard(san_label)
            if self.lang == "csharp" and san_label in {"int.TryParse", "Guid.TryParse"} and len(args) >= 2:
                out_name = args[1].child_by_field_name("name") if args[1].type == "declaration_expression" else args[1]
                if out_name is not None:
                    self._assign(_normalize_var_key(out_name, self.lang), arg_flow.with_strong(san_label))
            return arg_flow.with_strong(san_label)
        elif bare in _WEAK_TRANSFORM_CALL_NAMES:
            call_text = _node_text(node)
            eval_res = assess_sanitizer(call_text, lang=self.lang)
            arg_flow = self._eval_expr(receiver) if receiver is not None else _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            return arg_flow

        # Prepared statements
        if bare in {"prepareStatement", "prepare"} and args:
            sql_flow = self._eval_expr(args[0])
            if not sql_flow.is_empty():
                self._record_sink(abs_line, "sql_exec", callee, sql_flow)
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()

        # C / C++ specialized handling
        if self.lang in {"c", "cpp"}:
            if bare in _C_SANITIZING_COPY:
                self._add_guard(bare)
                src_flow = self._eval_expr(args[1]) if len(args) >= 2 else _FlowValue()
                if args:
                    self._assign(_normalize_var_key(args[0], self.lang), src_flow.with_strong(bare))
                return src_flow.with_strong(bare)
            if bare in {"snprintf", "vsnprintf"}:
                self._add_guard(bare)
                if len(args) >= 3 and not _is_string_literal_node(args[2], self.lang):
                    fmt_flow = self._eval_expr(args[2])
                    if not fmt_flow.is_empty():
                        self._record_sink(abs_line, "unsafe_mem", bare, fmt_flow)
                return _FlowValue()
            if bare in _C_FORMAT_FUNCS:
                fmt_idx = _C_FORMAT_FUNCS[bare]
                if fmt_idx < len(args) and not _is_string_literal_node(args[fmt_idx], self.lang):
                    fmt_flow = self._eval_expr(args[fmt_idx])
                    if not fmt_flow.is_empty():
                        self._record_sink(abs_line, "unsafe_mem", bare, fmt_flow)
                return _FlowValue()
            if bare in _C_UNSAFE_SINKS:
                _, arg_idxs, _ = _C_UNSAFE_SINKS[bare]
                sink_kind = "cmd_exec" if bare in {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"} else "unsafe_mem"
                chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
                combined = _FlowValue()
                for a in chosen:
                    combined = combined.merge(self._eval_expr(a))
                if not combined.is_empty():
                    if bare in {"strcpy", "strcat", "memcpy", "memmove", "sprintf", "vsprintf"} and args:
                        self._assign(_normalize_var_key(args[0], self.lang), combined)
                    self._record_sink(abs_line, sink_kind, bare, combined)
                return combined

        # Python subprocess / yaml.load
        if self.lang == "python":
            if callee.startswith("subprocess.") and bare in {"Popen", "run", "call", "check_output", "check_call"}:
                shell_kw = kw_args.get("shell")
                shell_txt = _node_text(shell_kw).strip() if shell_kw is not None else ""
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if shell_txt == "False":
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow, forced_sanitizer="shell=False")
                    else:
                        self._add_guard("shell=False")
                    return _FlowValue()
                if args and (shell_txt == "True" or args[0].type != "list"):
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow)
                    return arg_flow
                return _FlowValue()
            if callee == "yaml.load" and kw_args.get("Loader") and "SafeLoader" in _node_text(kw_args["Loader"]):
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "deser", callee, arg_flow, forced_sanitizer="SafeLoader")
                else:
                    self._add_guard("SafeLoader")
                return _FlowValue()

        # Go exec.Command / exec.CommandContext
        if self.lang == "go" and callee in {"exec.Command", "exec.CommandContext"} and args:
            offset = 1 if callee == "exec.CommandContext" else 0
            if len(args) > offset:
                cmd0 = _string_literal_value(args[offset], "go")
                if cmd0 in _SHELL_BINS and len(args) >= offset + 3 and _string_literal_value(args[offset + 1], "go") == "-c":
                    arg_flow = _FlowValue()
                    for a in args[offset + 2 :]:
                        arg_flow = arg_flow.merge(self._eval_expr(a))
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow)
                    return arg_flow
                if cmd0 is None:
                    cmd_flow = self._eval_expr(args[offset])
                    if not cmd_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, cmd_flow)
                    return cmd_flow
                arg_flow = _FlowValue()
                for a in args[offset + 1 :]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "cmd_exec", callee, arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()

        # Node child_process spawn / execFile
        if self.lang in {"javascript", "typescript"} and bare in {"spawn", "spawnSync", "execFile", "execFileSync"} and args:
            cmd0 = _string_literal_value(args[0], self.lang)
            opts_text = _node_text(args[2]) if len(args) >= 3 else ""
            shell_true = bool(re.search(r"\bshell\s*:\s*true\b", opts_text))
            arg_flow = _FlowValue()
            for a in args[:2]:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if cmd0 is not None and cmd0 not in _SHELL_BINS and not shell_true:
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "cmd_exec", callee or bare, arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()
            if not arg_flow.is_empty():
                self._record_sink(abs_line, "cmd_exec", callee or bare, arg_flow)
            return arg_flow

        # Java / Kotlin safe markers & PreparedStatement set*
        if self.lang in {"java", "kotlin"}:
            call_text = _node_text(node)
            if "SimpleEvaluationContext" in call_text:
                self.safe_context_markers.add("SimpleEvaluationContext")
                if bare in {"parseExpression", "getValue"}:
                    self._add_guard("SimpleEvaluationContext")
                    return _FlowValue()
            if "SafeConstructor" in call_text:
                self.safe_context_markers.add("SafeConstructor")
                self._add_guard("SafeConstructor")
                return _FlowValue()
            if "ObjectInputFilter" in call_text:
                self.safe_context_markers.add("ObjectInputFilter")
                self._add_guard("ObjectInputFilter")
            if bare in {"parseExpression", "getValue"} and "SimpleEvaluationContext" in self.safe_context_markers:
                self._add_guard("SimpleEvaluationContext")
                return _FlowValue()
            if bare in {"setString", "setInt", "setLong", "setObject"}:
                arg_flow = _FlowValue()
                for a in args[1:]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "sql_exec", callee or bare, arg_flow, forced_sanitizer="parameterized_sql")
                else:
                    self._add_guard("parameterized_sql")
                return _FlowValue()

        # PHP specialized handling
        if self.lang == "php":
            if bare in {"bindParam", "bindValue", "bind_param", "mysqli_stmt_bind_param"}:
                stmt_node = args[0] if bare == "mysqli_stmt_bind_param" and args else receiver
                stmt_key = _normalize_var_key(stmt_node, "php") if stmt_node is not None else None
                if stmt_key and stmt_key not in self.php_tainted_stmt_vars:
                    self.php_bound_stmt_vars.add(stmt_key)
                arg_flow = _FlowValue()
                start_idx = 2 if bare == "mysqli_stmt_bind_param" else 1
                for a in args[start_idx:]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if stmt_key in self.php_bound_stmt_vars and not arg_flow.is_empty():
                    self._record_sink(abs_line, "sql_exec", callee or bare, arg_flow, forced_sanitizer="parameterized_sql")
                return _FlowValue()
            if bare == "curl_setopt" and len(args) >= 3 and "CURLOPT_URL" in _node_text(args[1]):
                ch_key = _normalize_var_key(args[0], "php")
                url_flow = self._eval_expr(args[2])
                if ch_key and not url_flow.is_empty():
                    self._assign(ch_key, self._lookup(ch_key).merge(url_flow))
                return url_flow
            if bare == "unserialize" and len(args) >= 2 and re.search(r"allowed_classes['\"]?\s*=>\s*false", _node_text(args[1]), re.I):
                arg_flow = self._eval_expr(args[0])
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "deser", callee or bare, arg_flow, forced_sanitizer="allowed_classes=false")
                else:
                    self._add_guard("allowed_classes=false")
                return _FlowValue()
            if receiver is None and bare == "input":
                return _FlowValue(raw={_IMPLICIT_SOURCE})
            if receiver is not None and bare in _PHP_REQUEST_METHODS:
                recv_key = _normalize_var_key(receiver, "php")
                recv_low = (recv_key or _node_text(receiver)).strip().lower()
                if recv_key in self.php_request_vars or recv_low in {"$request", "$req", "request", "req"}:
                    existing = self._lookup(recv_key) if recv_key else _FlowValue()
                    return existing if not existing.is_empty() else _FlowValue(raw={_IMPLICIT_SOURCE})
            if bare in _PHP_SQL_METHODS and ("DB::" in callee or "Db::" in callee or bare in {"whereRaw", "selectRaw", "orderByRaw", "havingRaw"}):
                return self._eval_sql_call(abs_line, callee or bare, receiver, args)

        # Mutation helpers (StringBuilder.append / String::push_str)
        if (bare in {"append", "push_str", "WriteString"} or (self.lang == "csharp" and bare in {"Append", "AppendLine", "AppendFormat"})) and receiver is not None and args:
            recv_key = _normalize_var_key(receiver, self.lang)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if recv_key and not arg_flow.is_empty():
                merged = self._lookup(recv_key).merge(arg_flow)
                self._assign(recv_key, merged)
                return merged
            return self._eval_expr(receiver).merge(arg_flow)

        # SQL execution calls
        if bare in _SQL_METHOD_NAMES or callee in {"mysqli_query", "mysql_query"}:
            return self._eval_sql_call(abs_line, callee or bare, receiver, args)

        # Direct language sink tables
        sink_spec = self._lookup_sink_spec(callee, bare, receiver)
        if sink_spec is not None:
            sink_kind, arg_idxs = sink_spec
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            combined = _FlowValue()
            for a in chosen:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(abs_line, sink_kind, callee or bare, combined)
            return combined

        # Inter-procedural call edges (matched to supergraph.out_edges)
        pos_flows = [self._eval_expr(a) for a in args]
        kw_flows = {k: self._eval_expr(v) for k, v in kw_args.items()}
        recv_flow = (
            self._eval_expr(receiver)
            if receiver is not None and node.type not in {"object_creation_expression", "new_expression"}
            else _FlowValue()
        )
        targets = self._match_callees(callee, abs_line)
        if targets:
            ret_flow = _FlowValue()
            for target in targets:
                cmeta = self.all_metas.get(target.dst_id)
                cparams = cmeta.summary.param_names if cmeta else []
                for idx, af in enumerate(pos_flows):
                    if not af.is_empty():
                        self._record_callee_arg(abs_line, target.dst_id, idx, af)
                        if cmeta is not None:
                            if idx in cmeta.summary.param_to_return:
                                ret_flow = ret_flow.merge(af)
                            elif idx in cmeta.san_param_to_return:
                                sflow = af.copy()
                                for lbl in cmeta.san_param_to_return[idx]:
                                    sflow = sflow.with_strong(lbl)
                                ret_flow = ret_flow.merge(sflow)
                for k_idx, (kname, kf) in enumerate(kw_flows.items()):
                    if kf.is_empty():
                        continue
                    dst_idx = cparams.index(kname) if kname in cparams else (len(pos_flows) + k_idx)
                    self._record_callee_arg(abs_line, target.dst_id, dst_idx, kf)
                    if cmeta is not None:
                        if dst_idx in cmeta.summary.param_to_return:
                            ret_flow = ret_flow.merge(kf)
                        elif dst_idx in cmeta.san_param_to_return:
                            sflow = kf.copy()
                            for lbl in cmeta.san_param_to_return[dst_idx]:
                                sflow = sflow.with_strong(lbl)
                            ret_flow = ret_flow.merge(sflow)
                if not recv_flow.is_empty() and cmeta is None:
                    ret_flow = ret_flow.merge(recv_flow)
            if not ret_flow.is_empty() or any(t.dst_id in self.all_metas for t in targets):
                return ret_flow

        # Conservative propagation for unsummarized / stdlib helpers
        combined = recv_flow
        for af in pos_flows:
            combined = combined.merge(af)
        for kf in kw_flows.values():
            combined = combined.merge(kf)
        return combined

    def _eval_rust_bind_args(self, node: Node) -> _FlowValue:
        combined = _FlowValue()
        cur: Node | None = node
        while cur is not None and cur.type == "call_expression":
            callee, recv, args, _ = _call_target_and_args(cur, "rust")
            bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
            if bare == "bind":
                for a in args:
                    combined = combined.merge(self._eval_expr(a))
                cur = recv
                continue
            break
        return combined

    def _eval_expr(self, node: Node | None) -> _FlowValue:
        if node is None or node.type in _COMMENT_TYPES:
            return _FlowValue()
        ntype = node.type

        if ntype in _CALL_NODE_TYPES:
            return self._eval_call(node)

        if ntype in {"identifier", "simple_identifier", "variable_name", "interpolated_identifier"}:
            txt = _node_text(node).strip()
            if txt.startswith("$") and ntype == "interpolated_identifier":
                txt = txt[1:]
            return self._lookup(txt)

        if ntype in {
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
        }:
            key = _normalize_var_key(node, self.lang)
            if key and key in self.env:
                return self.env[key].copy()
            if (
                self.lang == "python"
                and key
                and key.startswith("request.")
                and "request" not in self.env
                and key.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
            ):
                return _FlowValue(raw={_IMPLICIT_SOURCE})
            if self.lang == "csharp" and key and _CS_REQUEST_SOURCE_RE.search(key):
                return _FlowValue(raw={_IMPLICIT_SOURCE})
            recv = (
                node.child_by_field_name("object")
                or node.child_by_field_name("value")
                or node.child_by_field_name("operand")
                or node.child_by_field_name("expression")
                or (node.named_children[0] if node.named_children else None)
            )
            if recv is not None and _node_text(recv) not in {"self", "this", "$this"}:
                return self._eval_expr(recv)
            return _FlowValue()

        if self.lang == "php" and ntype == "cast_expression":
            cast_type = _node_text(node.child_by_field_name("type")).strip().lower()
            if cast_type in _PHP_INT_CAST_TYPES:
                label = "(int)" if cast_type in {"int", "integer"} else f"({cast_type})"
                self._add_guard(label)
                inner = node.child_by_field_name("value") or (node.named_children[-1] if node.named_children else None)
                return self._eval_expr(inner).with_strong(label)

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            combined = _FlowValue()
            for child in node.named_children:
                combined = combined.merge(self._eval_expr(child))
            if not combined.is_empty():
                self._record_sink(self._abs_line(node), "path_io", ntype.removesuffix("_expression"), combined)
            return combined

        if _is_string_literal_node(node, self.lang):
            return _FlowValue()

        if ntype in {
            "integer",
            "integer_literal",
            "decimal_integer_literal",
            "number_literal",
            "float",
            "true",
            "false",
            "null",
            "null_literal",
            "none",
            "boolean",
            "string_content",
            "string_fragment",
            "declaration_expression",
        }:
            return _FlowValue()

        combined = _FlowValue()
        for child in node.named_children:
            combined = combined.merge(self._eval_expr(child))
        return combined

    def _walk_assignment(self, node: Node) -> None:
        ntype = node.type
        if ntype in {"assignment", "assignment_expression"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "augmented_assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lkey = _normalize_var_key(lhs, self.lang)
                if lkey:
                    self._assign(lkey, self._lookup(lkey).merge(self._eval_expr(rhs)))
            return
        elif ntype in {"variable_declarator", "init_declarator"}:
            lhs = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            rhs = node.child_by_field_name("value")
            if rhs is None and self.lang == "csharp" and lhs is not None:
                for child in node.named_children:
                    if child.id != lhs.id and child.type not in _COMMENT_TYPES:
                        rhs = child
                        break
        elif ntype == "let_declaration":
            lhs = node.child_by_field_name("pattern")
            rhs = node.child_by_field_name("value")
        elif ntype == "property_declaration":
            lhs = next((c for c in node.named_children if c.type == "variable_declaration"), None)
            if lhs is not None:
                lhs = lhs.named_children[0] if lhs.named_children else lhs
            rhs = node.named_children[-1] if len(node.named_children) >= 2 else None
        elif ntype in {"short_var_declaration", "assignment_statement"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lefts = lhs.named_children if lhs.type == "expression_list" else [lhs]
                rights = rhs.named_children if rhs.type == "expression_list" else [rhs]
                for i, lnode in enumerate(lefts):
                    rnode = rights[i] if i < len(rights) else rights[0] if rights else None
                    self._assign(_normalize_var_key(lnode, self.lang), self._eval_expr(rnode))
            return
        else:
            return

        if lhs is None or rhs is None:
            return

        if self.lang in {"javascript", "typescript"}:
            lhs_txt = _node_text(lhs).strip()
            if lhs_txt.endswith((".innerHTML", ".outerHTML")) or lhs_txt in {"innerHTML", "outerHTML"}:
                rhs_flow = self._eval_expr(rhs)
                if not rhs_flow.is_empty():
                    self._record_sink(self._abs_line(lhs), "xss", lhs_txt.rsplit(".", 1)[-1], rhs_flow)
                return

        if rhs.type in {"call_expression", "method_invocation", "member_call_expression"}:
            rcallee, _, rargs, _ = _call_target_and_args(rhs, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement", "mysqli_prepare"} and rargs:
                sql_idx = 1 if (self.lang == "php" and rbare == "mysqli_prepare" and len(rargs) >= 2) else 0
                lkey_prep = _normalize_var_key(lhs, self.lang)
                if lkey_prep:
                    if self._eval_expr(rargs[sql_idx]).is_empty():
                        self.prepared_vars.add(lkey_prep)
                        self.php_tainted_stmt_vars.discard(lkey_prep)
                    elif self.lang == "php":
                        self.prepared_vars.discard(lkey_prep)
                        self.php_bound_stmt_vars.discard(lkey_prep)
                        self.php_tainted_stmt_vars.add(lkey_prep)

        op_node = node.child_by_field_name("operator")
        is_aug = op_node is not None and _node_text(op_node).strip() in {"+=", ".="}

        if lhs.type in {"object_pattern", "array_pattern", "tuple_pattern", "list_pattern", "pattern_list"}:
            rhs_flow = self._eval_expr(rhs)
            for name in self._iter_identifiers(lhs):
                self._assign(name, rhs_flow)
            return

        lkey = _normalize_var_key(lhs, self.lang)
        if self.lang == "rust" and lkey:
            rhs_txt = _node_text(rhs)
            if "Client::new" in rhs_txt or "Client::builder" in rhs_txt or "reqwest::Client" in rhs_txt:
                self.http_client_vars.add(lkey)
            if ".canonicalize(" in rhs_txt:
                self.rust_canonicalized_vars.add(lkey)
            if rhs.type == "call_expression":
                cmd_bin, var_dash_c, _ = _extract_rust_command_chain(rhs)
                if cmd_bin is not None:
                    self.rust_cmd_vars[lkey] = (cmd_bin, var_dash_c)
            if ntype == "let_declaration":
                decl_type = _node_text(node.child_by_field_name("type")).strip()
                if decl_type and ".parse(" in rhs_txt and decl_type in {
                    "i8", "i16", "i32", "i64", "i128", "isize",
                    "u8", "u16", "u32", "u64", "u128", "usize",
                    "f32", "f64", "bool",
                }:
                    label = f"parse::<{decl_type}>()"
                    self._add_guard(label)
                    recv_node = rhs.child_by_field_name("function")
                    if recv_node is not None:
                        recv_obj = recv_node.child_by_field_name("value") or (recv_node.named_children[0] if recv_node.named_children else None)
                        self._assign(lkey, self._eval_expr(recv_obj).with_strong(label))
                    return

        rhs_flow = self._eval_expr(rhs)
        if is_aug and lkey:
            rhs_flow = self._lookup(lkey).merge(rhs_flow)
        self._assign(lkey, rhs_flow)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES:
            return
        ntype = node.type
        if ntype in {"raise_statement", "throw_statement"}:
            return

        if ntype == "unsafe_block" and self.lang == "rust":
            prev = self.in_unsafe
            self.in_unsafe = True
            for child in node.named_children:
                self._walk_stmt(child)
            self.in_unsafe = prev
            return

        if ntype in _IF_NODE_TYPES:
            cond = node.child_by_field_name("condition")
            conseq = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            cond_txt = _node_text(cond)
            strong_labels, weak_labels, checked_vars = self._check_guard_condition(cond_txt, cond)
            is_neg = self._is_negative_guard(cond_txt)
            if (strong_labels or weak_labels) and checked_vars and self._has_early_exit(conseq):
                if is_neg:
                    self._apply_guard_to_vars(checked_vars, strong_labels, weak_labels)
                return
            if (strong_labels or weak_labels) and checked_vars and not is_neg:
                saved = self._clone_env()
                self._apply_guard_to_vars(checked_vars, strong_labels, weak_labels)
                if conseq is not None:
                    self._walk_stmt(conseq)
                after_conseq = self._clone_env()
                self.env = saved
                if alt is not None:
                    self._walk_stmt(alt)
                    if self._has_early_exit(alt):
                        self.env = after_conseq
                return
            if conseq is not None:
                self._walk_stmt(conseq)
            if alt is not None:
                self._walk_stmt(alt)
            return

        if ntype == "match_expression" and self.lang == "rust":
            val_node = node.child_by_field_name("value")
            body = node.child_by_field_name("body")
            if val_node is not None and val_node.type == "call_expression":
                v_callee, v_recv, _, _ = _call_target_and_args(val_node, "rust")
                if v_recv is not None and v_callee.rsplit(".", 1)[-1] in {"as_str", "as_ref", "to_string", "trim"}:
                    val_node = v_recv
            val_key = _normalize_var_key(val_node, "rust") if val_node else None
            body_txt = _node_text(body)
            if val_key and '"' in body_txt and re.search(r"_\s*=>\s*(?:return|panic!|Err)", body_txt):
                self._apply_guard_to_vars({val_key}, ["allowlist"], [])
            if body is not None:
                for child in body.named_children:
                    self._walk_stmt(child)
            return

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            self._eval_expr(node)
            return

        if ntype == "echo_statement" and self.lang == "php":
            for child in node.named_children:
                flow = self._eval_expr(child)
                if not flow.is_empty():
                    self._record_sink(self._abs_line(node), "xss", "echo", flow)
            return

        if ntype == "return_statement":
            for child in node.named_children:
                self._record_return(self._eval_expr(child))
            return

        if ntype in {
            "assignment",
            "augmented_assignment",
            "assignment_expression",
            "variable_declarator",
            "init_declarator",
            "let_declaration",
            "property_declaration",
            "short_var_declaration",
            "assignment_statement",
        }:
            self._walk_assignment(node)
            return

        if ntype in {
            "lexical_declaration",
            "variable_declaration",
            "local_variable_declaration",
            "declaration",
        }:
            for child in node.named_children:
                if child.type in {"variable_declarator", "init_declarator"}:
                    self._walk_assignment(child)
                else:
                    self._eval_expr(child)
            return

        if ntype == "expression_statement":
            for child in node.named_children:
                self._walk_stmt(child)
            return

        if ntype in _CALL_NODE_TYPES:
            self._eval_call(node)
            return

        for child in node.named_children:
            self._walk_stmt(child)

    def walk(self, body: Node) -> None:
        children = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
        if self.lang == "csharp" and body.type == "arrow_expression_clause":
            for expr in children:
                self._record_return(self._eval_expr(expr))
            return
        for idx, stmt in enumerate(children):
            self._walk_stmt(stmt)
            if (
                self.lang == "rust"
                and idx == len(children) - 1
                and stmt.type
                not in {
                    "expression_statement",
                    "let_declaration",
                    "return_statement",
                    "if_expression",
                    "match_expression",
                    "unsafe_block",
                }
            ):
                self._record_return(self._eval_expr(stmt))


def _summarize_function(
    *,
    sym_id: str,
    sym: Any,
    rel_path: str,
    lang: str,
    file_lines: list[str],
    repo_root: Path,
    out_targets: list[_EdgeTarget],
    all_metas: dict[str, _FuncMeta],
    symbols: dict[str, Any],
) -> _FuncMeta:
    line_start = max(1, int(getattr(sym, "line_start", 1) or 1))
    line_end = min(len(file_lines), max(line_start, int(getattr(sym, "line_end", line_start) or line_start)))
    raw_body = "\n".join(file_lines[line_start - 1 : line_end]) if file_lines else ""

    root: Node | None = None
    body: Node | None = None
    line_offset = 0
    if raw_body.strip():
        root, line_offset, wrapped_fn = _parse_fragment(lang, raw_body)
        body = _find_body_node(root, wrapped_fn)

    param_names = _extract_param_names(sym, lang, root)
    param_index = {p: i for i, p in enumerate(param_names)}

    walker = _FunctionFlowWalker(
        sym_id=sym_id,
        lang=lang,
        param_names=param_names,
        line_start=line_start,
        line_offset=line_offset,
        file_lines=file_lines,
        repo_root=repo_root,
        out_targets=out_targets,
        all_metas=all_metas,
        symbols=symbols,
    )
    if body is not None:
        walker.walk(body)

    # Also invoke taint_flow_multilang with already-computed bottom-up callee summaries.
    callee_map: dict[str, Any] = {}
    for target in out_targets:
        cmeta = all_metas.get(target.dst_id)
        csym = symbols.get(target.dst_id)
        if cmeta is None or csym is None:
            continue
        unsan_sink_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p, entries in cmeta.summary.param_to_sinks.items()
                if p < len(cmeta.summary.param_names)
                and any(not e.get("sanitized") for e in entries)
            }
        )
        unsan_ret_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p in cmeta.summary.param_to_return
                if p < len(cmeta.summary.param_names)
            }
        )
        entry = {
            "tainted_params_to_sink": unsan_sink_params,
            "tainted_params_to_return": unsan_ret_params,
            "signature": _build_callee_signature(csym, cmeta),
        }
        qname = str(getattr(csym, "qualified_name", "") or csym.name)
        callee_map.setdefault(f"{cmeta.summary.file_path}::{qname}", entry)
        callee_map.setdefault(qname, entry)
        callee_map.setdefault(csym.name, entry)

    callee_bare_names = {
        symbols[t.dst_id].name for t in out_targets if t.dst_id in symbols
    }
    if raw_body.strip():
        ml = analyze_function_taint(
            lang,
            raw_body,
            param_names,
            callee_summaries=callee_map or None,
        )
        for pname in ml.tainted_params_to_return:
            pidx = param_index.get(pname)
            if pidx is not None and pidx not in walker.san_param_to_return:
                walker.param_to_return.add(pidx)
        for pname, sink_refs in ml.tainted_params_to_sink.items():
            pidx = param_index.get(pname)
            if pidx is None:
                continue
            for ref in sink_refs:
                if ":" in ref:
                    raw_ln, sink_label = ref.split(":", 1)
                    try:
                        abs_ln = line_start + max(1, int(raw_ln)) - 1
                    except ValueError:
                        abs_ln = line_start
                else:
                    abs_ln = line_start
                    sink_label = ref
                bare_label = sink_label.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
                # Skip callee-summary echoes from taint_flow_multilang; inter-procedural
                # edges are traced hop-by-hop via param_to_callee_args instead.
                if sink_label in callee_map or bare_label in callee_bare_names:
                    continue
                sink_kind = _canonical_sink_kind(sink_label, lang)
                if sink_kind is None:
                    continue
                # Do not override a sink already proven strongly sanitized on this exact line.
                already_san = (pidx, sink_kind, abs_ln, True) in walker._sink_seen
                already_unsan = (pidx, sink_kind, abs_ln, False) in walker._sink_seen
                if not already_san and not already_unsan:
                    walker._record_sink(abs_ln, sink_kind, sink_label, _FlowValue(raw={pidx}))
        for san in ml.sanitizers:
            if san not in _NON_KILLING_SAN_LABELS:
                walker._add_guard(san)

    # Secondary safety check: if a callee is referenced via out_edges and none of the AST
    # calls matched a parameter (e.g., complex wrapper macro), keep text-level forwarding clean.
    if out_targets and not walker.param_to_callee_args and param_names and raw_body:
        for target in out_targets:
            csym = symbols.get(target.dst_id)
            if csym is None:
                continue
            pat = re.compile(rf"\b{re.escape(csym.name)}\s*\(([^)\n]{{1,200}})\)")
            for m in pat.finditer(raw_body):
                args_txt = [a.strip() for a in m.group(1).split(",")]
                line_no = line_start + raw_body[: m.start()].count("\n")
                for dst_idx, arg_expr in enumerate(args_txt):
                    for src_idx, pname in enumerate(param_names):
                        if re.search(rf"(?<![A-Za-z0-9_$]){re.escape(pname)}(?![A-Za-z0-9_$])", arg_expr):
                            key = (src_idx, target.dst_id, dst_idx)
                            if key not in walker._callee_edge_seen:
                                eval_res = assess_sanitizer(arg_expr, lang=lang)
                                flow = _FlowValue(raw={src_idx})
                                if eval_res.classification == "strong" and eval_res.matched_pattern != "constant_time_compare":
                                    flow = flow.with_strong(eval_res.matched_pattern)
                                elif eval_res.classification == "weak_bypassable":
                                    flow = flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
                                walker._record_callee_arg(line_no, target.dst_id, dst_idx, flow)

    summary = FunctionTaintSummary(
        symbol_id=sym_id,
        file_path=rel_path,
        name=str(sym.name),
        param_names=param_names,
        param_to_return=set(walker.param_to_return),
        param_to_sinks={
            p: list(entries) for p, entries in sorted(walker.param_to_sinks.items()) if entries
        },
        param_to_callee_args=sorted(set(walker.param_to_callee_args)),
        sanitized_params=set(walker.sanitized_params),
        strong_guards=list(walker.strong_guards),
    )

    return _FuncMeta(
        summary=summary,
        language=lang,
        is_entrypoint=bool(getattr(sym, "is_entrypoint", False)),
        signature=str(getattr(sym, "signature", "") or ""),
        line_start=line_start,
        line_end=line_end,
        source_to_callee_args=list(walker.source_to_callee_args),
        source_to_sinks=list(walker.source_to_sinks),
        edge_sanitizers={k: sorted(v) for k, v in walker.edge_sanitizers.items()},
        edge_weak_notes={k: sorted(v) for k, v in walker.edge_weak_notes.items()},
        edge_lines=dict(walker.edge_lines),
        edge_kinds={t.dst_id: t.edge_kind for t in out_targets},
        edge_confidences={t.dst_id: max(0.3, min(1.0, float(t.confidence))) for t in out_targets},
        san_param_to_return={k: sorted(v) for k, v in walker.san_param_to_return.items()},
        weak_param_to_return={k: sorted(v) for k, v in walker.weak_param_to_return.items()},
    )


def _select_roots(
    node_ids: set[str],
    sccs: list[list[str]],
    out_adj: dict[str, list[str]],
    in_adj: dict[str, list[str]],
    metas: dict[str, _FuncMeta],
    explicit_entrypoints: set[str],
) -> list[str]:
    roots: set[str] = set()
    for sid in node_ids:
        if sid in explicit_entrypoints or metas[sid].is_entrypoint:
            roots.add(sid)
    for sid in node_ids:
        if not in_adj.get(sid):
            m = metas[sid]
            if m.summary.param_names or m.source_to_callee_args or m.source_to_sinks:
                roots.add(sid)
    # Include deterministic entry node(s) of any source SCC with no external callers.
    scc_index: dict[str, int] = {}
    for idx, comp in enumerate(sccs):
        for sid in comp:
            scc_index[sid] = idx
    for idx, comp in enumerate(sccs):
        has_external_in = any(
            scc_index.get(pred) != idx
            for sid in comp
            for pred in in_adj.get(sid, ())
            if pred in scc_index
        )
        if not has_external_in and not any(sid in roots for sid in comp):
            roots.add(sorted(comp)[0])
    return sorted(roots)


def _make_chain_id(
    source_id: str,
    sink_id: str,
    sink_kind: str,
    line: int,
    hop_ids: list[str],
    sanitized: bool,
) -> str:
    payload = "|".join([source_id, sink_id, sink_kind, str(line), *hop_ids, str(sanitized)])
    return f"ipt-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def _trace_chains(
    roots: list[str],
    metas: dict[str, _FuncMeta],
    file_lines_cache: dict[str, list[str]],
    repo_root: Path,
    *,
    max_hops: int,
    max_chains: int,
) -> tuple[list[InterprocTaintChain], list[InterprocTaintChain]]:
    unsan_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    san_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    hop_limit = max(0, int(max_hops))
    chain_limit = max(0, int(max_chains))

    for root_id in roots:
        rmeta = metas.get(root_id)
        if rmeta is None:
            continue
        start_states: list[tuple[int, str, int, tuple[str, ...], tuple[str, ...], list[dict[str, Any]], float]] = []
        r_lines = file_lines_cache.get(rmeta.summary.file_path, [])
        for p_idx in range(len(rmeta.summary.param_names)):
            p_name = rmeta.summary.param_names[p_idx]
            start_states.append(
                (
                    0,
                    root_id,
                    p_idx,
                    (),
                    (),
                    [
                        {
                            "symbol_id": root_id,
                            "name": rmeta.summary.name,
                            "file_path": rmeta.summary.file_path,
                            "line": rmeta.line_start,
                            "param_index": p_idx,
                            "param_name": p_name,
                            "edge_kind": "entrypoint" if rmeta.is_entrypoint else "root",
                            "snippet": _line_snippet(r_lines, rmeta.line_start, repo_root),
                            "sanitized": False,
                            "sanitizer_notes": [],
                        }
                    ],
                    0.95,
                )
            )
        if rmeta.source_to_callee_args or rmeta.source_to_sinks:
            start_states.append(
                (
                    0,
                    root_id,
                    _IMPLICIT_SOURCE,
                    (),
                    (),
                    [
                        {
                            "symbol_id": root_id,
                            "name": rmeta.summary.name,
                            "file_path": rmeta.summary.file_path,
                            "line": rmeta.line_start,
                            "param_index": None,
                            "param_name": None,
                            "edge_kind": "entrypoint" if rmeta.is_entrypoint else "source",
                            "snippet": _line_snippet(r_lines, rmeta.line_start, repo_root),
                            "sanitized": False,
                            "sanitizer_notes": [],
                        }
                    ],
                    0.95,
                )
            )

        queue = deque(start_states)
        visited: set[tuple[str, int, tuple[str, ...]]] = set()

        while queue:
            depth, cur_id, cur_param, active_san, active_weak, hops, conf = queue.popleft()
            state_key = (cur_id, cur_param, active_san)
            if state_key in visited:
                continue
            visited.add(state_key)

            cur_meta = metas.get(cur_id)
            if cur_meta is None:
                continue

            # Check sinks reached directly in this function.
            sinks = (
                cur_meta.source_to_sinks
                if cur_param == _IMPLICIT_SOURCE
                else cur_meta.summary.param_to_sinks.get(cur_param, ())
            )
            for sink in sinks:
                sink_kind = str(sink["sink_kind"])
                sink_line = int(sink["line"])
                local_san = bool(sink["sanitized"])
                local_notes = list(sink.get("sanitizer_notes") or ())
                matching_path_san = sorted(
                    n for n in active_san if _sanitizer_applies_to_sink(n, sink_kind)
                )
                is_sanitized = bool(matching_path_san) or local_san
                if is_sanitized:
                    notes = sorted(
                        {
                            *matching_path_san,
                            *(local_notes if local_san else ()),
                        }
                    )
                else:
                    notes = sorted(
                        {
                            *active_weak,
                            *(local_notes if not local_san else ()),
                        }
                    )
                sink_hops = [dict(h) for h in hops]
                if sink_hops:
                    sink_hops[-1]["sink_line"] = sink_line
                    sink_hops[-1]["sink_snippet"] = sink.get("snippet", "")
                    if local_san:
                        sink_hops[-1]["sanitized"] = True
                        sink_hops[-1]["sanitizer_notes"] = sorted(
                            {*sink_hops[-1].get("sanitizer_notes", ()), *local_notes}
                        )
                hop_ids = [h["symbol_id"] for h in sink_hops]
                edge_hops = max(0, len(sink_hops) - 1)
                final_conf = round(max(0.1, min(0.99, conf * (0.96 ** max(0, edge_hops - 1)))), 3)
                chain = InterprocTaintChain(
                    chain_id=_make_chain_id(root_id, cur_id, sink_kind, sink_line, hop_ids, is_sanitized),
                    source_symbol_id=root_id,
                    sink_symbol_id=cur_id,
                    sink_kind=sink_kind,
                    severity=str(sink["severity"]),
                    file_path=cur_meta.summary.file_path,
                    line=sink_line,
                    hops=sink_hops,
                    sanitized=is_sanitized,
                    sanitizer_notes=notes,
                    confidence=final_conf,
                )
                key = (root_id, cur_id, sink_kind, sink_line)
                bucket = san_best if is_sanitized else unsan_best
                prev = bucket.get(key)
                if prev is None or (len(chain.hops), -chain.confidence) < (len(prev.hops), -prev.confidence):
                    bucket[key] = chain

            if depth >= hop_limit:
                continue

            # Expand outgoing param_to_callee_args edges.
            if cur_param == _IMPLICIT_SOURCE:
                outgoing = [(_IMPLICIT_SOURCE, dst_id, dst_idx) for dst_id, dst_idx in cur_meta.source_to_callee_args]
            else:
                outgoing = [
                    edge for edge in cur_meta.summary.param_to_callee_args if edge[0] == cur_param
                ]
            for src_idx, dst_id, dst_idx in outgoing:
                dst_meta = metas.get(dst_id)
                if dst_meta is None:
                    continue
                if any(h["symbol_id"] == dst_id for h in hops):
                    continue
                edge_key = (src_idx, dst_id, dst_idx)
                edge_san = cur_meta.edge_sanitizers.get(edge_key, ())
                edge_weak = cur_meta.edge_weak_notes.get(edge_key, ())
                call_line = cur_meta.edge_lines.get(edge_key, cur_meta.line_start)
                edge_kind = cur_meta.edge_kinds.get(dst_id, "direct")
                edge_conf = cur_meta.edge_confidences.get(dst_id, 0.9)
                if edge_kind == "ambiguous_candidate":
                    edge_conf = min(edge_conf, 0.65)
                next_san = tuple(sorted({*active_san, *edge_san}))
                next_weak = tuple(sorted({*active_weak, *edge_weak}))
                dst_lines = file_lines_cache.get(dst_meta.summary.file_path, [])
                cur_lines = file_lines_cache.get(cur_meta.summary.file_path, [])
                next_param_name = (
                    dst_meta.summary.param_names[dst_idx]
                    if 0 <= dst_idx < len(dst_meta.summary.param_names)
                    else None
                )
                updated_hops = [dict(h) for h in hops]
                updated_hops[-1]["call_line"] = call_line
                updated_hops[-1]["call_snippet"] = _line_snippet(cur_lines, call_line, repo_root)
                if edge_san:
                    updated_hops[-1]["sanitized"] = True
                    updated_hops[-1]["sanitizer_notes"] = sorted(
                        {*updated_hops[-1].get("sanitizer_notes", ()), *edge_san}
                    )
                elif edge_weak:
                    updated_hops[-1]["sanitizer_notes"] = sorted(
                        {*updated_hops[-1].get("sanitizer_notes", ()), *edge_weak}
                    )
                updated_hops.append(
                    {
                        "symbol_id": dst_id,
                        "name": dst_meta.summary.name,
                        "file_path": dst_meta.summary.file_path,
                        "line": dst_meta.line_start,
                        "param_index": dst_idx,
                        "param_name": next_param_name,
                        "edge_kind": edge_kind,
                        "snippet": _line_snippet(dst_lines, dst_meta.line_start, repo_root),
                        "sanitized": bool(next_san),
                        "sanitizer_notes": sorted(next_san if next_san else next_weak),
                    }
                )
                queue.append(
                    (
                        depth + 1,
                        dst_id,
                        dst_idx,
                        next_san,
                        next_weak,
                        updated_hops,
                        conf * edge_conf,
                    )
                )

    def _sort_key(c: InterprocTaintChain) -> tuple[int, float, int, str, int, str]:
        return (
            -_SEVERITY_RANK.get(c.severity, 0),
            -c.confidence,
            len(c.hops),
            c.file_path,
            c.line,
            c.chain_id,
        )

    unsan_chains = sorted(unsan_best.values(), key=_sort_key)[:chain_limit]
    san_chains = sorted(san_best.values(), key=_sort_key)[:chain_limit]
    return unsan_chains, san_chains


def build_interprocedural_taint_report(
    repo_root: Path,
    supergraph: Any,
    *,
    max_hops: int = 8,
    max_chains: int = 80,
) -> dict[str, Any]:
    """Build a deterministic bottom-up inter-procedural taint report from ``supergraph``."""
    resolved_root = Path(repo_root).resolve(strict=False)
    raw_symbols: dict[str, Any] = getattr(supergraph, "symbols", None) or {}
    raw_out_edges: dict[str, list[Any]] = getattr(supergraph, "out_edges", None) or {}
    raw_in_edges: dict[str, list[Any]] = getattr(supergraph, "in_edges", None) or {}
    explicit_entrypoints = set(getattr(supergraph, "entrypoints", None) or ())

    node_ids: set[str] = set()
    languages: set[str] = set()
    sym_rel_paths: dict[str, str] = {}
    sym_langs: dict[str, str] = {}
    file_lines_cache: dict[str, list[str]] = {}

    for sid, sym in raw_symbols.items():
        kind = str(getattr(sym, "kind", "") or "")
        is_ep = bool(getattr(sym, "is_entrypoint", False)) or sid in explicit_entrypoints
        if kind not in _CALLABLE_KINDS and not (kind == "module" and (is_ep or raw_out_edges.get(sid))):
            continue
        lang = _normalize_lang(str(getattr(sym, "language", "") or ""))
        if lang is None:
            continue
        rel = _normalize_rel_path(getattr(sym, "file_path", ""), resolved_root)
        if not rel:
            continue
        node_ids.add(sid)
        languages.add(lang)
        sym_rel_paths[sid] = rel
        sym_langs[sid] = lang
        if rel not in file_lines_cache:
            target = (resolved_root / rel).resolve(strict=False)
            lines: list[str] = []
            try:
                if target.is_relative_to(resolved_root) and target.is_file():
                    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            file_lines_cache[rel] = lines

    out_targets: dict[str, list[_EdgeTarget]] = defaultdict(list)
    out_adj: dict[str, list[str]] = defaultdict(list)
    in_adj: dict[str, list[str]] = defaultdict(list)
    self_loops: set[str] = set()

    for sid in sorted(node_ids):
        seen_dst: set[str] = set()
        for edge in raw_out_edges.get(sid, ()):
            dst_id = str(getattr(edge, "dst_id", "") or "")
            if dst_id not in node_ids:
                continue
            if dst_id == sid:
                self_loops.add(sid)
            out_targets[sid].append(
                _EdgeTarget(
                    dst_id=dst_id,
                    edge_kind=str(getattr(edge, "edge_kind", "direct") or "direct"),
                    line=int(getattr(edge, "line", 1) or 1),
                    confidence=float(getattr(edge, "confidence", 0.9) or 0.9),
                )
            )
            if dst_id != sid and dst_id not in seen_dst:
                seen_dst.add(dst_id)
                out_adj[sid].append(dst_id)
        out_adj[sid].sort()

    for sid in sorted(node_ids):
        preds: set[str] = set()
        for edge in raw_in_edges.get(sid, ()):
            src_id = str(getattr(edge, "src_id", "") or "")
            if src_id in node_ids and src_id != sid:
                preds.add(src_id)
        in_adj[sid] = sorted(preds)

    # Ensure in_adj stays consistent even if a caller only populated out_edges.
    for src_id, dsts in out_adj.items():
        for dst_id in dsts:
            if src_id not in in_adj[dst_id]:
                in_adj[dst_id].append(src_id)
    for sid in node_ids:
        in_adj[sid].sort()

    sccs = _compute_reverse_topo_sccs(node_ids, out_adj)
    metas: dict[str, _FuncMeta] = {}

    for comp in sccs:
        is_recursive = len(comp) > 1 or (len(comp) == 1 and comp[0] in self_loops)
        max_passes = _MAX_SCC_PASSES if is_recursive else 1
        prev_fps: dict[str, tuple[Any, ...]] = {}
        for _pass_idx in range(max_passes):
            changed = False
            for sid in comp:
                meta = _summarize_function(
                    sym_id=sid,
                    sym=raw_symbols[sid],
                    rel_path=sym_rel_paths[sid],
                    lang=sym_langs[sid],
                    file_lines=file_lines_cache[sym_rel_paths[sid]],
                    repo_root=resolved_root,
                    out_targets=out_targets.get(sid, ()),
                    all_metas=metas,
                    symbols=raw_symbols,
                )
                fp = meta.fingerprint()
                if prev_fps.get(sid) != fp:
                    changed = True
                    prev_fps[sid] = fp
                metas[sid] = meta
            if not changed:
                break

    roots = _select_roots(node_ids, sccs, out_adj, in_adj, metas, explicit_entrypoints)
    unsan_chains, san_chains = _trace_chains(
        roots,
        metas,
        file_lines_cache,
        resolved_root,
        max_hops=max_hops,
        max_chains=max_chains,
    )

    return {
        "summary": {
            "functions_summarized": len(metas),
            "scc_count": len(sccs),
            "unsanitized_chains": len(unsan_chains),
            "sanitized_paths": len(san_chains),
            "languages": sorted(languages),
        },
        "chains": [c.to_dict() for c in unsan_chains],
        "sanitized_paths": [c.to_dict() for c in san_chains],
    }


__all__ = [
    "FunctionTaintSummary",
    "InterprocTaintChain",
    "build_interprocedural_taint_report",
]
