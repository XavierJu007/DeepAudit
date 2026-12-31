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

from .interproc_dispatch import (
    DispatchResolver,
    canonicalize_access_path,
    extract_closure_hops,
    extract_field_literals,
    field_paths_match,
    join_access_path,
)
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
    **dict.fromkeys(_SQL_METHOD_NAMES, "sql_exec"),
    **dict.fromkeys(("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "memmove", "snprintf", "vsnprintf", *_C_FORMAT_FUNCS, *_C_SCANF_FUNCS), "unsafe_mem"),
    **dict.fromkeys(("system", "popen", "exec", "execl", "execlp", "execle", "execv", "execvp", "execve", "Command::new", "exec.Command", "exec.CommandContext"), "cmd_exec"),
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
    field_param_to_sinks: dict[tuple[int, str], list[dict[str, Any]]] = field(default_factory=dict)
    field_param_to_return: dict[tuple[int, str], set[str]] = field(default_factory=dict)
    closure_captures: list[dict[str, Any]] = field(default_factory=list)
    dispatch_edges: list[dict[str, Any]] = field(default_factory=list)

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
            "field_param_to_sinks": {
                (f"{idx}:{fp}" if fp else str(idx)): [dict(item) for item in entries]
                for (idx, fp), entries in sorted(self.field_param_to_sinks.items())
            },
            "field_param_to_return": {
                (f"{idx}:{fp}" if fp else str(idx)): sorted(ret_fields)
                for (idx, fp), ret_fields in sorted(self.field_param_to_return.items())
            },
            "closure_captures": [dict(c) for c in self.closure_captures],
            "dispatch_edges": [dict(d) for d in self.dispatch_edges],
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
    access_path: str | None = None
    dispatch_hops: list[dict[str, Any]] = field(default_factory=list)
    closure_hops: list[dict[str, Any]] = field(default_factory=list)
    step_locations: list[dict[str, Any]] = field(default_factory=list)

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
            "access_path": self.access_path,
            "dispatch_hops": [dict(d) for d in self.dispatch_hops],
            "closure_hops": [dict(c) for c in self.closure_hops],
            "step_locations": [dict(s) for s in self.step_locations],
        }


@dataclass(slots=True)
class _FlowValue:
    """Field-sensitive taint value keyed by ``(param_index, relative_field_path)``."""

    raw_fields: dict[tuple[int, str], set[str]] = field(default_factory=dict)
    san_fields: dict[tuple[int, str], set[str]] = field(default_factory=dict)
    display_path: str | None = None
    nested_fields: dict[str, _FlowValue] = field(default_factory=dict)

    @classmethod
    def from_origin(cls, param_idx: int, field_path: str = "", display_path: str | None = None) -> _FlowValue:
        return cls(raw_fields={(param_idx, field_path): set()}, display_path=display_path)

    @property
    def raw(self) -> set[int]:
        return {p for p, _ in self.raw_fields}

    @property
    def san(self) -> dict[int, set[str]]:
        out: dict[int, set[str]] = {}
        for (p, _), labels in self.san_fields.items():
            if labels:
                out.setdefault(p, set()).update(labels)
        return out

    @property
    def weak(self) -> dict[int, set[str]]:
        out: dict[int, set[str]] = {}
        for (p, _), notes in self.raw_fields.items():
            if notes:
                out.setdefault(p, set()).update(notes)
        return out

    def copy(self) -> _FlowValue:
        return _FlowValue(
            raw_fields={k: set(v) for k, v in self.raw_fields.items()},
            san_fields={k: set(v) for k, v in self.san_fields.items()},
            display_path=self.display_path,
            nested_fields={fk: fv.copy() for fk, fv in self.nested_fields.items()},
        )

    def is_empty(self) -> bool:
        return not self.raw_fields and not self.san_fields and not self.nested_fields

    def merge(self, other: _FlowValue) -> _FlowValue:
        if other.is_empty():
            return self.copy()
        if self.is_empty():
            return other.copy()
        raw_fields: dict[tuple[int, str], set[str]] = {}
        for src in (self.raw_fields, other.raw_fields):
            for k, notes in src.items():
                raw_fields.setdefault(k, set()).update(notes)
        san_fields: dict[tuple[int, str], set[str]] = {}
        for src in (self.san_fields, other.san_fields):
            for k, labels in src.items():
                if k not in raw_fields and labels:
                    san_fields.setdefault(k, set()).update(labels)
        nested: dict[str, _FlowValue] = {fk: fv.copy() for fk, fv in self.nested_fields.items()}
        for fk, fv in other.nested_fields.items():
            nested[fk] = nested[fk].merge(fv) if fk in nested else fv.copy()
        return _FlowValue(
            raw_fields=raw_fields,
            san_fields=san_fields,
            display_path=self.display_path or other.display_path,
            nested_fields=nested,
        )

    def all_origins(self) -> set[int]:
        return {p for p, _ in self.raw_fields} | {p for p, _ in self.san_fields}

    def all_field_origins(self) -> set[tuple[int, str]]:
        return set(self.raw_fields) | set(self.san_fields)

    def flattened(self) -> _FlowValue:
        """Flatten any nested literal fields into a combined flow value (for whole-object sinks)."""
        if not self.nested_fields:
            return self.copy()
        combined = _FlowValue(
            raw_fields={k: set(v) for k, v in self.raw_fields.items()},
            san_fields={k: set(v) for k, v in self.san_fields.items()},
            display_path=self.display_path,
        )
        for fv in self.nested_fields.values():
            combined = combined.merge(fv.flattened())
        return combined

    def project_field(self, rel_field: str, display_path: str | None = None) -> _FlowValue:
        if not rel_field:
            out = self.copy()
            if display_path:
                out.display_path = display_path
            return out
        raw_fields = {
            (p, join_access_path(fp, rel_field)): set(notes)
            for (p, fp), notes in self.raw_fields.items()
        }
        san_fields = {
            (p, join_access_path(fp, rel_field)): set(labels)
            for (p, fp), labels in self.san_fields.items()
        }
        return _FlowValue(
            raw_fields=raw_fields,
            san_fields=san_fields,
            display_path=display_path or join_access_path(self.display_path or "", rel_field),
        )

    def with_strong(self, label: str) -> _FlowValue:
        base = self.flattened()
        origins = base.all_field_origins()
        if not origins:
            return _FlowValue()
        san_fields: dict[tuple[int, str], set[str]] = {}
        for k in origins:
            merged = set(base.san_fields.get(k, ()))
            merged.add(label)
            san_fields[k] = merged
        return _FlowValue(raw_fields={}, san_fields=san_fields, display_path=self.display_path)

    def with_weak(self, note: str) -> _FlowValue:
        base = self.flattened()
        origins = base.all_field_origins()
        if not origins:
            return _FlowValue()
        raw_fields: dict[tuple[int, str], set[str]] = {}
        for k in origins:
            notes = set(base.raw_fields.get(k, ()))
            notes.add(note)
            raw_fields[k] = notes
        return _FlowValue(raw_fields=raw_fields, san_fields={}, display_path=self.display_path)


@dataclass(slots=True)
class _FieldEdge:
    src_idx: int
    src_field: str
    dst_id: str
    dst_idx: int
    dst_field: str
    display_path: str | None = None
    excluded_fields: frozenset[str] = frozenset()
    closure_hops: tuple[dict[str, Any], ...] = ()


@dataclass(slots=True)
class _EdgeTarget:
    dst_id: str
    edge_kind: str
    line: int
    confidence: float
    dispatch_meta: dict[str, Any] | None = None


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
    field_callee_edges: list[_FieldEdge] = field(default_factory=list)
    edge_sanitizers: dict[tuple[int, str, int], list[str]] = field(default_factory=dict)
    edge_weak_notes: dict[tuple[int, str, int], list[str]] = field(default_factory=dict)
    field_edge_sanitizers: dict[tuple[int, str, str, int, str], list[str]] = field(default_factory=dict)
    field_edge_weak_notes: dict[tuple[int, str, str, int, str], list[str]] = field(default_factory=dict)
    edge_lines: dict[tuple[int, str, int], int] = field(default_factory=dict)
    edge_kinds: dict[str, str] = field(default_factory=dict)
    edge_confidences: dict[str, float] = field(default_factory=dict)
    edge_dispatch_meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    san_param_to_return: dict[int, list[str]] = field(default_factory=dict)
    weak_param_to_return: dict[int, list[str]] = field(default_factory=dict)
    field_san_param_to_return: dict[tuple[int, str], dict[str, list[str]]] = field(default_factory=dict)
    closure_hops: list[dict[str, Any]] = field(default_factory=list)

    def fingerprint(self) -> tuple[Any, ...]:
        s = self.summary
        sink_fp = tuple(
            sorted(
                (p, item["sink_kind"], item["line"], item["sanitized"])
                for p, items in s.param_to_sinks.items()
                for item in items
            )
        )
        fsink_fp = tuple(
            sorted(
                (p, fp, item["sink_kind"], item["line"], item["sanitized"])
                for (p, fp), items in s.field_param_to_sinks.items()
                for item in items
            )
        )
        fedge_fp = tuple(
            sorted(
                (e.src_idx, e.src_field, e.dst_id, e.dst_idx, e.dst_field, tuple(sorted(e.excluded_fields)))
                for e in self.field_callee_edges
            )
        )
        fret_fp = tuple(
            sorted((p, fp, tuple(sorted(vals))) for (p, fp), vals in s.field_param_to_return.items())
        )
        return (
            tuple(sorted(s.param_to_return)),
            sink_fp,
            fsink_fp,
            fret_fp,
            fedge_fp,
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
    """AST def-use tracker producing field-sensitive callee edges, sinks, closures, and sanitizer metadata."""

    def __init__(
        self,
        *,
        sym_id: str,
        sym_name: str,
        rel_path: str,
        lang: str,
        param_names: list[str],
        line_start: int,
        line_offset: int,
        file_lines: list[str],
        repo_root: Path,
        out_targets: list[_EdgeTarget],
        all_metas: dict[str, _FuncMeta],
        symbols: dict[str, Any],
        all_out_targets: dict[str, list[_EdgeTarget]] | None = None,
    ):
        self.sym_id = sym_id
        self.sym_name = sym_name
        self.rel_path = rel_path
        self.lang = lang
        self.param_names = list(param_names)
        self.line_start = max(1, line_start)
        self.line_offset = line_offset
        self.file_lines = file_lines
        self.repo_root = repo_root
        self.out_targets = out_targets
        self.all_metas = all_metas
        self.symbols = symbols
        self.all_out_targets = all_out_targets or {}

        self.env: dict[str, _FlowValue] = {}
        self.clean_fields: set[str] = set()
        for idx, pname in enumerate(param_names):
            fv = _FlowValue.from_origin(idx, "", display_path=pname)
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
        self.field_param_to_return: dict[tuple[int, str], set[str]] = defaultdict(set)
        self.field_san_param_to_return: dict[tuple[int, str], dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self.param_to_sinks: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.field_param_to_sinks: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
        self.source_to_sinks: list[dict[str, Any]] = []
        self._sink_seen: set[tuple[int, str, int, bool]] = set()
        self._field_sink_seen: set[tuple[int, str, str, int, bool]] = set()
        self.param_to_callee_args: list[tuple[int, str, int]] = []
        self.source_to_callee_args: list[tuple[str, int]] = []
        self.field_callee_edges: list[_FieldEdge] = []
        self.edge_sanitizers: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.edge_weak_notes: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.field_edge_sanitizers: dict[tuple[int, str, str, int, str], set[str]] = defaultdict(set)
        self.field_edge_weak_notes: dict[tuple[int, str, str, int, str], set[str]] = defaultdict(set)
        self.edge_lines: dict[tuple[int, str, int], int] = {}
        self._callee_edge_seen: set[tuple[int, str, int]] = set()
        self._field_edge_seen: set[tuple[int, str, str, int, str]] = set()
        self.sanitized_params: set[int] = set()
        self.strong_guards: list[str] = []

        self.local_closures: dict[str, tuple[str, list[str], Node, dict[str, Any]]] = {}
        self._called_closures: set[str] = set()
        self._active_closure_stack: list[dict[str, Any]] = []
        self._visited_closure_nodes: set[int] = set()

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

    def _clear_object_root(self, key: str) -> None:
        prefix = f"{key}."
        self.env.pop(key, None)
        for k in [x for x in self.env if x.startswith(prefix)]:
            self.env.pop(k, None)
        for c in [x for x in self.clean_fields if x == key or x.startswith(prefix)]:
            self.clean_fields.discard(c)

    def _is_field_cleaned(self, key: str) -> bool:
        if key in self.clean_fields:
            return True
        parts = key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if ".".join(parts[:i]) in self.clean_fields:
                return True
        return False

    def _assign(self, key: str | None, val: _FlowValue) -> None:
        if not key:
            return
        prefix = f"{key}."
        if val.nested_fields:
            self._clear_object_root(key)
            for fk, fv in val.nested_fields.items():
                self._assign(f"{key}.{fk}", fv)
            if val.raw_fields or val.san_fields:
                whole = _FlowValue(
                    raw_fields={k: set(v) for k, v in val.raw_fields.items()},
                    san_fields={k: set(v) for k, v in val.san_fields.items()},
                    display_path=val.display_path or key,
                )
                self.env[key] = whole
            return
        if val.is_empty():
            self.env.pop(key, None)
            for k in [x for x in self.env if x.startswith(prefix)]:
                self.env.pop(k, None)
            if "." in key:
                self.clean_fields.add(key)
            if self.lang == "php" and key.startswith("$"):
                bare = key[1:]
                self.env.pop(bare, None)
                if "." in bare:
                    self.clean_fields.add(bare)
            return
        self.env[key] = val.copy()
        self.clean_fields.discard(key)
        for c in [x for x in self.clean_fields if x.startswith(prefix)]:
            self.clean_fields.discard(c)
        if self.lang == "php" and key.startswith("$"):
            bare = key[1:]
            self.env[bare] = val.copy()
            self.clean_fields.discard(bare)

    def _assign_literal_fields(self, base_key: str, rhs: Node) -> bool:
        if rhs.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(rhs, self.lang)
            if pairs or rhs.type in {"dictionary", "object"}:
                self._clear_object_root(base_key)
                for field_name, val_node in pairs:
                    child_key = f"{base_key}.{field_name}"
                    if not self._assign_literal_fields(child_key, val_node):
                        self._assign(child_key, self._eval_expr(val_node))
                return True
        return False

    def _eval_literal_flow(self, node: Node) -> _FlowValue | None:
        if node.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(node, self.lang)
            if pairs:
                nested: dict[str, _FlowValue] = {}
                for field_name, val_node in pairs:
                    sub = self._eval_literal_flow(val_node)
                    if sub is None:
                        sub = self._eval_expr(val_node)
                    if not sub.is_empty():
                        nested[field_name] = sub
                return _FlowValue(nested_fields=nested)
        return None

    def _lookup_field_access(self, canon_key: str) -> _FlowValue | None:
        if canon_key in self.env:
            res = self.env[canon_key].copy()
            if not res.display_path:
                res.display_path = canon_key
            return res
        if self._is_field_cleaned(canon_key):
            return _FlowValue()
        parts = canon_key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            parent = ".".join(parts[:i])
            if parent in self.env:
                rel_suffix = ".".join(parts[i:])
                return self.env[parent].project_field(rel_suffix, display_path=canon_key)
        prefix = f"{parts[0]}."
        if any(k.startswith(prefix) for k in self.env) or any(
            c.startswith(prefix) for c in self.clean_fields
        ):
            return _FlowValue()
        return None

    def _lookup(self, key: str) -> _FlowValue:
        if key in self.env:
            return self.env[key].copy()
        if "." in key:
            field_hit = self._lookup_field_access(key)
            if field_hit is not None:
                return field_hit
        else:
            prefix = f"{key}."
            nested: dict[str, _FlowValue] = {}
            for k, v in self.env.items():
                if k.startswith(prefix):
                    nested[k[len(prefix) :]] = v.copy()
            if nested:
                return _FlowValue(nested_fields=nested, display_path=key)
        if self.lang == "php":
            if key in _PHP_SUPERGLOBALS:
                return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
            if not key.startswith("$"):
                if f"${key}" in self.env:
                    return self.env[f"${key}"].copy()
                if f"${key}" in _PHP_SUPERGLOBALS:
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=f"${key}")
        return _FlowValue()

    def _collect_excluded_fields(self, var_name: str) -> frozenset[str]:
        prefix = f"{var_name}."
        return frozenset(c[len(prefix) :] for c in self.clean_fields if c.startswith(prefix))

    def _eval_arg_entries(self, arg: Node) -> list[tuple[str, _FlowValue, frozenset[str]]]:
        """Return ``[(dst_field, flow_value, excluded_fields)]`` for a call argument."""
        ap = canonicalize_access_path(arg, self.lang)
        if ap and "." not in ap and arg.type in {"identifier", "simple_identifier", "variable_name"}:
            excluded = self._collect_excluded_fields(ap)
            if ap in self.env:
                return [("", self.env[ap].copy(), excluded)]
            prefix = f"{ap}."
            entries: list[tuple[str, _FlowValue, frozenset[str]]] = []
            for k, fv in sorted(self.env.items()):
                if k.startswith(prefix) and not fv.is_empty():
                    rel_field = k[len(prefix) :]
                    fv_copy = fv.copy()
                    if not fv_copy.display_path:
                        fv_copy.display_path = k
                    entries.append((rel_field, fv_copy, excluded))
            return entries
        flow = self._eval_expr(arg)
        if flow.is_empty():
            return []
        if flow.nested_fields:
            entries = []
            for fk, fv in sorted(flow.nested_fields.items()):
                if not fv.is_empty():
                    entries.append((fk, fv, frozenset()))
            if flow.raw_fields or flow.san_fields:
                entries.append(
                    (
                        "",
                        _FlowValue(
                            raw_fields=dict(flow.raw_fields),
                            san_fields=dict(flow.san_fields),
                            display_path=flow.display_path,
                        ),
                        frozenset(),
                    )
                )
            return entries
        return [("", flow, frozenset())]

    def _clone_env(self) -> dict[str, _FlowValue]:
        return {k: v.copy() for k, v in self.env.items()}

    def _make_closure_hop(self, kind: str, node: Node, captured: list[str]) -> dict[str, Any]:
        abs_ln = self._abs_line(node)
        return {
            "kind": kind,
            "file": self.rel_path,
            "line": abs_ln,
            "enclosing_symbol": self.sym_name,
            "captured_vars": sorted(set(captured)),
            "snippet": _line_snippet(self.file_lines, abs_ln, self.repo_root),
        }

    def _extract_closure_spec(self, node: Node) -> tuple[str, list[str], Node] | None:
        ntype = node.type
        if self.lang == "python":
            if ntype == "lambda":
                params_node = node.child_by_field_name("parameters")
                body = node.child_by_field_name("body")
                if body is not None:
                    return "py_lambda", self._iter_closure_params(params_node), body
            if ntype == "function_definition":
                params_node = node.child_by_field_name("parameters")
                body = node.child_by_field_name("body")
                if body is not None:
                    return "py_nested_def", self._iter_closure_params(params_node), body
        elif self.lang in {"javascript", "typescript"}:
            if ntype in {"arrow_function", "function_expression"}:
                params_node = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
                body = node.child_by_field_name("body")
                if body is not None:
                    kind = "js_arrow" if ntype == "arrow_function" else "js_callback"
                    return kind, self._iter_closure_params(params_node), body
        elif self.lang in {"java", "kotlin"} and ntype == "lambda_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "java_lambda", self._iter_closure_params(params_node), body
        elif self.lang == "go" and ntype == "func_literal":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "go_func_literal", self._iter_closure_params(params_node), body
        elif self.lang == "rust" and ntype == "closure_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "rust_closure", self._iter_closure_params(params_node), body
        elif self.lang == "csharp" and ntype == "lambda_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "csharp_lambda", self._iter_closure_params(params_node), body
        elif self.lang == "php" and ntype in {"anonymous_function_creation_expression", "arrow_function"}:
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "php_closure", self._iter_closure_params(params_node), body
        return None

    def _iter_closure_params(self, params_node: Node | None) -> list[str]:
        if params_node is None:
            return []
        if params_node.type in {"identifier", "simple_identifier", "variable_name"}:
            return [_node_text(params_node).strip()]
        out: list[str] = []
        for child in params_node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if self.lang == "php":
                m = re.search(r"\$[A-Za-z_]\w*", _node_text(child))
                if m:
                    out.append(m.group(0))
                continue
            if child.type in {"identifier", "simple_identifier"}:
                out.append(_node_text(child).strip())
                continue
            name_node = child.child_by_field_name("name") or child.child_by_field_name("pattern")
            if name_node is not None:
                txt = _node_text(name_node).strip().removeprefix("mut ").strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", txt):
                    out.append(txt)
        return out

    def _invoke_closure(
        self,
        kind: str,
        node: Node,
        cparams: list[str],
        body: Node,
        arg_flows: list[_FlowValue],
        *,
        hop_override: dict[str, Any] | None = None,
        closure_name: str = "",
    ) -> _FlowValue:
        captured = sorted(
            ident
            for ident in set(self._iter_identifiers(body))
            if ident in self.env and ident not in set(cparams)
        )
        hop = hop_override or self._make_closure_hop(kind, node, captured)
        saved_env = self._clone_env()
        saved_clean = set(self.clean_fields)
        saved_targets_by_name = {k: list(v) for k, v in self._targets_by_name.items()}
        if kind == "py_nested_def":
            nested_name = closure_name
            if not nested_name:
                nested_name_node = node.child_by_field_name("name")
                if (
                    nested_name_node is None
                    and node.parent is not None
                    and node.parent.type == "function_definition"
                ):
                    nested_name_node = node.parent.child_by_field_name("name")
                nested_name = (
                    _node_text(nested_name_node).strip() if nested_name_node is not None else ""
                )
            if nested_name:
                for nt in saved_targets_by_name.get(nested_name, ()):
                    for sub_t in self.all_out_targets.get(nt.dst_id, ()):
                        sub_sym = self.symbols.get(sub_t.dst_id)
                        if sub_sym is not None and sub_t not in self._targets_by_name[sub_sym.name]:
                            self._targets_by_name[sub_sym.name].append(sub_t)
        for idx, pname in enumerate(cparams):
            if idx < len(arg_flows):
                self._assign(pname, arg_flows[idx])
            else:
                self._assign(pname, _FlowValue())
        self._active_closure_stack.append(hop)
        ret = _FlowValue()
        try:
            if body.type in {"block", "statement_block", "compound_statement", "function_body"}:
                self._walk_stmt(body)
            else:
                ret = self._eval_expr(body)
        finally:
            self._active_closure_stack.pop()
            self.env = saved_env
            self.clean_fields = saved_clean
            self._targets_by_name = defaultdict(list, saved_targets_by_name)
        return ret

    def _active_closures(self) -> tuple[dict[str, Any], ...]:
        return tuple(dict(h) for h in self._active_closure_stack)

    def _record_sink(
        self,
        abs_line: int,
        sink_kind: str,
        sink_label: str,
        val: _FlowValue,
        *,
        forced_sanitizer: str | None = None,
    ) -> None:
        base_val = val.flattened()
        if base_val.is_empty():
            return
        severity = _SEVERITY_BY_SINK.get(sink_kind, "high")
        snippet = _line_snippet(self.file_lines, abs_line, self.repo_root)
        active_closures = self._active_closures()

        def emit_field(
            origin: int,
            src_field: str,
            sanitized: bool,
            notes: list[str],
            display_path: str | None,
        ) -> None:
            fdedup = (origin, src_field, sink_kind, abs_line, sanitized)
            if fdedup not in self._field_sink_seen:
                self._field_sink_seen.add(fdedup)
                ap = display_path or (
                    join_access_path(self.param_names[origin], src_field)
                    if 0 <= origin < len(self.param_names) and src_field
                    else None
                )
                fentry = {
                    "sink_kind": sink_kind,
                    "sink_label": sink_label,
                    "severity": severity,
                    "line": abs_line,
                    "snippet": snippet,
                    "sanitized": sanitized,
                    "sanitizer_notes": sorted(set(notes)),
                    "access_path": ap,
                    "field_path": src_field,
                    "closure_hops": [dict(c) for c in active_closures],
                }
                if origin == _IMPLICIT_SOURCE:
                    if not any(
                        e["sink_kind"] == sink_kind
                        and e["line"] == abs_line
                        and e["sanitized"] == sanitized
                        for e in self.source_to_sinks
                    ):
                        self.source_to_sinks.append(fentry)
                else:
                    self.field_param_to_sinks[(origin, src_field)].append(fentry)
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
            if origin != _IMPLICIT_SOURCE:
                self.param_to_sinks[origin].append(entry)
                if sanitized:
                    self.sanitized_params.add(origin)

        if forced_sanitizer is not None:
            self._add_guard(forced_sanitizer)
            for p, sf in sorted(base_val.all_field_origins()):
                emit_field(p, sf, True, [forced_sanitizer], base_val.display_path)
            return

        for (p, sf), wnotes in sorted(base_val.raw_fields.items()):
            emit_field(p, sf, False, list(wnotes), base_val.display_path)
        for (p, sf), labels in sorted(base_val.san_fields.items()):
            matching = sorted(lbl for lbl in labels if _sanitizer_applies_to_sink(lbl, sink_kind))
            if matching:
                emit_field(p, sf, True, matching, base_val.display_path)
            else:
                emit_field(p, sf, False, [], base_val.display_path)

    def _record_return(self, val: _FlowValue, ret_field: str = "") -> None:
        if val.nested_fields:
            for fk, fv in val.nested_fields.items():
                self._record_return(fv, join_access_path(ret_field, fk))
        for p, sf in val.raw_fields:
            if p >= 0:
                self.param_to_return.add(p)
                self.field_param_to_return[(p, sf)].add(ret_field)
                wnotes = val.raw_fields.get((p, sf))
                if wnotes:
                    self.weak_param_to_return[p].update(wnotes)
        for (p, sf), labels in val.san_fields.items():
            if p >= 0 and labels:
                self.san_param_to_return[p].update(labels)
                self.field_san_param_to_return[(p, sf)][ret_field].update(labels)
                self.sanitized_params.add(p)

    def _match_callees(self, callee: str, abs_line: int) -> list[_EdgeTarget]:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        cands = self._targets_by_name.get(bare)
        if not cands:
            return []
        if len(cands) == 1:
            return list(cands)
        near = [t for t in cands if abs(t.line - abs_line) <= 1]
        if near:
            dispatched = [t for t in near if t.dispatch_meta is not None]
            return dispatched or near
        pool = list(cands)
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
        dispatched = [t for t in pool if t.dispatch_meta is not None]
        return dispatched or pool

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
        *,
        dst_field: str = "",
        excluded_fields: frozenset[str] = frozenset(),
    ) -> None:
        active_closures = self._active_closures()

        def _push_field_edge(
            p: int,
            sf: str,
            notes: set[str],
            *,
            is_san: bool,
        ) -> None:
            fkey = (p, sf, target_id, dst_idx, dst_field)
            disp = arg_flow.display_path or (
                join_access_path(self.param_names[p], sf)
                if 0 <= p < len(self.param_names) and sf
                else None
            )
            if fkey not in self._field_edge_seen:
                self._field_edge_seen.add(fkey)
                self.field_callee_edges.append(
                    _FieldEdge(
                        src_idx=p,
                        src_field=sf,
                        dst_id=target_id,
                        dst_idx=dst_idx,
                        dst_field=dst_field,
                        display_path=disp,
                        excluded_fields=excluded_fields,
                        closure_hops=active_closures,
                    )
                )
            if notes:
                if is_san:
                    self.field_edge_sanitizers[fkey].update(notes)
                else:
                    self.field_edge_weak_notes[fkey].update(notes)

            if p == _IMPLICIT_SOURCE:
                pair = (target_id, dst_idx)
                if pair not in self.source_to_callee_args:
                    self.source_to_callee_args.append(pair)
                if is_san and notes:
                    self.edge_sanitizers[(_IMPLICIT_SOURCE, target_id, dst_idx)].update(notes)
            else:
                key = (p, target_id, dst_idx)
                if key not in self._callee_edge_seen:
                    self._callee_edge_seen.add(key)
                    self.param_to_callee_args.append(key)
                self.edge_lines.setdefault(key, abs_line)
                if notes:
                    if is_san:
                        self.edge_sanitizers[key].update(notes)
                        self.sanitized_params.add(p)
                    else:
                        self.edge_weak_notes[key].update(notes)

        base = arg_flow.flattened()
        for (p, sf), wnotes in sorted(base.raw_fields.items()):
            _push_field_edge(p, sf, wnotes, is_san=False)
        for (p, sf), labels in sorted(base.san_fields.items()):
            if not labels:
                continue
            _push_field_edge(p, sf, labels, is_san=True)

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

        # Local closure variable invocation (e.g. f = lambda x: os.system(x); f(cmd))
        # or inline IIFE (e.g. func(c string) { run(c) }(cmd)).
        fn_node = node.child_by_field_name("function")
        if fn_node is not None and fn_node.type in {
            "lambda",
            "arrow_function",
            "function_expression",
            "func_literal",
            "lambda_expression",
            "closure_expression",
            "parenthesized_expression",
        }:
            inner_fn = (
                fn_node.named_children[0]
                if fn_node.type == "parenthesized_expression" and fn_node.named_children
                else fn_node
            )
            cspec = self._extract_closure_spec(inner_fn)
            if cspec is not None and inner_fn.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(inner_fn.id)
                ckind, cparams, cbody = cspec
                arg_flows = [self._eval_expr(a) for a in args]
                return self._invoke_closure(ckind, inner_fn, cparams, cbody, arg_flows)

        if receiver is None and bare in self.local_closures and bare not in self._called_closures:
            self._called_closures.add(bare)
            ckind, cparams, cbody, c_hop = self.local_closures[bare]
            arg_flows = [self._eval_expr(a) for a in args]
            return self._invoke_closure(
                ckind,
                node,
                cparams,
                cbody,
                arg_flows,
                hop_override=c_hop,
                closure_name=bare,
            )

        # Callback/Promise/async combinators: .then(cb), .map(cb), .forEach(cb), .and_then(cb), etc.
        if (
            receiver is not None
            and bare
            in {
                "then",
                "catch",
                "finally",
                "thenApply",
                "thenAccept",
                "thenCompose",
                "map",
                "flatMap",
                "forEach",
                "and_then",
                "map_err",
                "filter",
            }
            and args
        ):
            recv_flow = self._eval_expr(receiver)
            cb_handled = False
            cb_ret = _FlowValue()
            for a in args:
                cspec = self._extract_closure_spec(a)
                if cspec is not None and a.id not in self._visited_closure_nodes:
                    self._visited_closure_nodes.add(a.id)
                    ckind, cparams, cbody = cspec
                    if bare in {"then", "catch", "finally"}:
                        ckind = "promise_then"
                    res = self._invoke_closure(
                        ckind,
                        a,
                        cparams,
                        cbody,
                        [recv_flow] if cparams else [],
                    )
                    cb_ret = cb_ret.merge(res)
                    cb_handled = True
                elif bare in {"then", "thenApply", "thenAccept"} and a.type == "identifier":
                    cname = _node_text(a).strip()
                    if cname in self.local_closures and cname not in self._called_closures:
                        self._called_closures.add(cname)
                        ckind, cparams, cbody, c_hop = self.local_closures[cname]
                        cb_ret = cb_ret.merge(
                            self._invoke_closure(
                                "promise_then",
                                a,
                                cparams,
                                cbody,
                                [recv_flow] if cparams else [],
                                hop_override={**c_hop, "kind": "promise_then"},
                            )
                        )
                        cb_handled = True
                    else:
                        ctargets = self._match_callees(cname, abs_line)
                        if ctargets:
                            for tgt in ctargets:
                                self._record_callee_arg(abs_line, tgt.dst_id, 0, recv_flow)
                            cb_handled = True
            if cb_handled:
                return cb_ret if not cb_ret.is_empty() else recv_flow

        # Inter-procedural call edges (matched to supergraph.out_edges)
        pos_entries = [self._eval_arg_entries(a) for a in args]
        pos_flows = [
            _merge_entry_flows(entries) for entries in pos_entries
        ]
        # Walk any inline closure argument passed to async/thread spawners (e.g. runAsync, spawn, setTimeout).
        for a in args:
            cspec = self._extract_closure_spec(a)
            if cspec is not None and a.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(a.id)
                ckind, cparams, cbody = cspec
                self._invoke_closure(ckind, a, cparams, cbody, [])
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
                for idx, entries in enumerate(pos_entries):
                    for dst_field, af, excluded in entries:
                        if af.is_empty():
                            continue
                        self._record_callee_arg(
                            abs_line,
                            target.dst_id,
                            idx,
                            af,
                            dst_field=dst_field,
                            excluded_fields=excluded,
                        )
                        if cmeta is not None:
                            ret_flow = ret_flow.merge(
                                _map_callee_return(cmeta, idx, dst_field, af, excluded)
                            )
                for k_idx, (kname, kf) in enumerate(kw_flows.items()):
                    if kf.is_empty():
                        continue
                    dst_idx = cparams.index(kname) if kname in cparams else (len(pos_flows) + k_idx)
                    self._record_callee_arg(abs_line, target.dst_id, dst_idx, kf)
                    if cmeta is not None:
                        ret_flow = ret_flow.merge(
                            _map_callee_return(cmeta, dst_idx, "", kf, frozenset())
                        )
                if not recv_flow.is_empty() and cmeta is None:
                    ret_flow = ret_flow.merge(recv_flow)
            if not ret_flow.is_empty() or any(t.dst_id in self.all_metas for t in targets):
                return ret_flow

        # Field-sensitive getter/key lookup (e.g. dto.get("safe"), user.getName()).
        if receiver is not None:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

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

        if ntype in {"await", "await_expression"}:
            kind = "rust_await" if self.lang == "rust" else "await"
            inner = node.named_children[0] if node.named_children else None
            if inner is None:
                return _FlowValue()
            captured = sorted(
                ident for ident in set(self._iter_identifiers(inner)) if ident in self.env
            )
            hop = self._make_closure_hop(kind, node, captured)
            self._active_closure_stack.append(hop)
            try:
                return self._eval_expr(inner)
            finally:
                self._active_closure_stack.pop()

        if ntype in {
            "lambda",
            "arrow_function",
            "function_expression",
            "func_literal",
            "lambda_expression",
            "closure_expression",
            "anonymous_function_creation_expression",
        }:
            cspec = self._extract_closure_spec(node)
            if cspec is not None and node.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(node.id)
                ckind, cparams, cbody = cspec
                return self._invoke_closure(ckind, node, cparams, cbody, [])
            return _FlowValue()

        lit_flow = self._eval_literal_flow(node)
        if lit_flow is not None:
            return lit_flow

        if ntype in {
            "subscript",
            "subscript_expression",
            "index_expression",
            "element_access_expression",
        }:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                root_var = ap.split(".", 1)[0]
                if (
                    self.lang == "python"
                    and root_var == "request"
                    and "request" not in self.env
                    and ap.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                ):
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                if self.lang == "php" and root_var in _PHP_SUPERGLOBALS:
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                if self.lang == "csharp" and _CS_REQUEST_SOURCE_RE.search(ap):
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit
                return _FlowValue()

        if ntype in {
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
        }:
            key = canonicalize_access_path(node, self.lang) or _normalize_var_key(node, self.lang)
            if key:
                if key in self.env:
                    res = self.env[key].copy()
                    if not res.display_path:
                        res.display_path = key
                    return res
                if "." in key:
                    if (
                        self.lang == "python"
                        and key.startswith("request.")
                        and "request" not in self.env
                        and key.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                    ):
                        return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
                    if self.lang == "csharp" and _CS_REQUEST_SOURCE_RE.search(key):
                        return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
                    field_hit = self._lookup_field_access(key)
                    if field_hit is not None:
                        return field_hit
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
                    l_ap = canonicalize_access_path(lnode, self.lang) or _normalize_var_key(
                        lnode, self.lang
                    )
                    if l_ap and rnode is not None:
                        cspec = self._extract_closure_spec(rnode)
                        if cspec is not None:
                            ckind, cparams, cbody = cspec
                            captured = sorted(
                                ident
                                for ident in set(self._iter_identifiers(cbody))
                                if ident in self.env and ident not in set(cparams)
                            )
                            self.local_closures[l_ap] = (
                                ckind,
                                cparams,
                                cbody,
                                self._make_closure_hop(ckind, rnode, captured),
                            )
                            continue
                        if self._assign_literal_fields(l_ap, rnode):
                            continue
                    self._assign(l_ap, self._eval_expr(rnode))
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

        lkey = canonicalize_access_path(lhs, self.lang) or _normalize_var_key(lhs, self.lang)
        if lkey and not is_aug:
            cspec = self._extract_closure_spec(rhs)
            if cspec is not None:
                ckind, cparams, cbody = cspec
                captured = sorted(
                    ident
                    for ident in set(self._iter_identifiers(cbody))
                    if ident in self.env and ident not in set(cparams)
                )
                self.local_closures[lkey] = (
                    ckind,
                    cparams,
                    cbody,
                    self._make_closure_hop(ckind, rhs, captured),
                )
                return
            if self._assign_literal_fields(lkey, rhs):
                return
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

        if ntype == "function_definition" and self.lang == "python":
            name_node = node.child_by_field_name("name")
            body_node = node.child_by_field_name("body")
            params_node = node.child_by_field_name("parameters")
            if name_node is not None and body_node is not None:
                fname = _node_text(name_node).strip()
                cparams = self._iter_closure_params(params_node)
                captured = sorted(
                    ident
                    for ident in set(self._iter_identifiers(body_node))
                    if ident in self.env and ident not in set(cparams)
                )
                self.local_closures[fname] = (
                    "py_nested_def",
                    cparams,
                    body_node,
                    self._make_closure_hop("py_nested_def", node, captured),
                )
                return

        if ntype == "go_statement" and self.lang == "go":
            captured = sorted(
                ident for ident in set(self._iter_identifiers(node)) if ident in self.env
            )
            hop = self._make_closure_hop("go_goroutine", node, captured)
            self._active_closure_stack.append(hop)
            try:
                for child in node.named_children:
                    self._walk_stmt(child)
            finally:
                self._active_closure_stack.pop()
            return

        if ntype in {"await", "await_expression"}:
            self._eval_expr(node)
            return

        if ntype == "return_statement":
            for child in node.named_children:
                if child.type == "identifier":
                    cname = _node_text(child).strip()
                    if cname in self.local_closures and cname not in self._called_closures:
                        self._called_closures.add(cname)
                        ckind, cparams, cbody, c_hop = self.local_closures[cname]
                        self._invoke_closure(ckind, child, cparams, cbody, [], hop_override=c_hop)
                        continue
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
        # Walk any local closure/nested def that captured outer tainted vars but wasn't called directly.
        for cname, (ckind, cparams, cbody, c_hop) in list(self.local_closures.items()):
            if cname in self._called_closures or cbody.id in self._visited_closure_nodes:
                continue
            if c_hop.get("captured_vars"):
                self._visited_closure_nodes.add(cbody.id)
                self._invoke_closure(
                    ckind,
                    cbody,
                    cparams,
                    cbody,
                    [],
                    hop_override=c_hop,
                    closure_name=cname,
                )


def _dedup_dicts(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = (
            item.get("kind"),
            item.get("file"),
            item.get("line"),
            item.get("enclosing_symbol"),
            tuple(item.get("captured_vars") or ()),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(dict(item))
    return out


def _merge_entry_flows(entries: list[tuple[str, _FlowValue, frozenset[str]]]) -> _FlowValue:
    out = _FlowValue()
    for _dst_f, fv, _excl in entries:
        out = out.merge(fv)
    return out


def _map_callee_return(
    cmeta: _FuncMeta,
    param_idx: int,
    arg_field: str,
    arg_flow: _FlowValue,
    excluded: frozenset[str],
) -> _FlowValue:
    """Map an argument's field flow through a callee's field-sensitive return summary."""
    ret = _FlowValue()
    matched_field = False
    for (p, src_f), ret_fields in cmeta.summary.field_param_to_return.items():
        if p != param_idx:
            continue
        if src_f and _field_excluded(src_f, excluded):
            continue
        if not field_paths_match(arg_field, src_f):
            continue
        matched_field = True
        for rf in ret_fields:
            if not rf:
                ret = ret.merge(arg_flow)
            else:
                existing = ret.nested_fields.get(rf)
                ret.nested_fields[rf] = existing.merge(arg_flow) if existing else arg_flow.copy()
    for (p, src_f), rf_labels in cmeta.field_san_param_to_return.items():
        if p != param_idx:
            continue
        if src_f and _field_excluded(src_f, excluded):
            continue
        if not field_paths_match(arg_field, src_f):
            continue
        matched_field = True
        for rf, labels in rf_labels.items():
            sflow = arg_flow.copy()
            for lbl in labels:
                sflow = sflow.with_strong(lbl)
            if not rf:
                ret = ret.merge(sflow)
            else:
                existing = ret.nested_fields.get(rf)
                ret.nested_fields[rf] = existing.merge(sflow) if existing else sflow
    if not matched_field and not arg_field:
        if param_idx in cmeta.summary.param_to_return:
            ret = ret.merge(arg_flow)
        elif param_idx in cmeta.san_param_to_return:
            sflow = arg_flow.copy()
            for lbl in cmeta.san_param_to_return[param_idx]:
                sflow = sflow.with_strong(lbl)
            ret = ret.merge(sflow)
    return ret


def _field_excluded(field_path: str, excluded: frozenset[str]) -> bool:
    if not field_path or not excluded:
        return False
    parts = field_path.split(".")
    for i in range(1, len(parts) + 1):
        if ".".join(parts[:i]) in excluded:
            return True
    return False


def _propagate_field(cur_field: str, edge_src_field: str, edge_dst_field: str) -> str:
    if edge_src_field and cur_field:
        src_parts = edge_src_field.split(".")
        cur_parts = cur_field.split(".")
        if len(cur_parts) > len(src_parts) and cur_parts[: len(src_parts)] == src_parts:
            return join_access_path(edge_dst_field, ".".join(cur_parts[len(src_parts) :]))
        return edge_dst_field
    if edge_dst_field:
        return edge_dst_field
    if not edge_src_field:
        return cur_field
    return ""


def _build_step_locations(
    sink_hops: list[dict[str, Any]],
    sink_line: int,
    access_path: str | None,
    sink_snippet: str,
    local_san: bool,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if not sink_hops:
        return steps
    last_idx = len(sink_hops) - 1
    for i, hop in enumerate(sink_hops):
        ek = str(hop.get("edge_kind") or "")
        dk = ek if ek in {"virtual_dispatch", "di_injection", "direct", "ambiguous_candidate", "closure"} else None
        if i == 0:
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": int(hop.get("line") or 1),
                    "symbol": str(hop.get("name") or ""),
                    "role": "source",
                    "access_path": access_path,
                    "dispatch_kind": None,
                    "snippet": str(hop.get("snippet") or ""),
                }
            )
            if hop.get("sanitizer_notes") and not (last_idx == 0 and local_san):
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": int(hop.get("call_line") or hop.get("line") or 1),
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": access_path,
                        "dispatch_kind": dk,
                        "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                    }
                )
        elif i < last_idx:
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": int(hop.get("line") or 1),
                    "symbol": str(hop.get("name") or ""),
                    "role": "propagator",
                    "access_path": hop.get("access_path") or access_path,
                    "dispatch_kind": dk,
                    "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                }
            )
            if hop.get("sanitizer_notes"):
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": int(hop.get("call_line") or hop.get("line") or 1),
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": hop.get("access_path") or access_path,
                        "dispatch_kind": dk,
                        "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                    }
                )
        else:
            if local_san:
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": sink_line,
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": access_path,
                        "dispatch_kind": dk,
                        "snippet": sink_snippet or str(hop.get("snippet") or ""),
                    }
                )
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": sink_line,
                    "symbol": str(hop.get("name") or ""),
                    "role": "sink",
                    "access_path": access_path,
                    "dispatch_kind": dk,
                    "snippet": sink_snippet or str(hop.get("snippet") or ""),
                }
            )
    return steps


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
    all_out_targets: dict[str, list[_EdgeTarget]] | None = None,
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
        sym_name=str(sym.name),
        rel_path=rel_path,
        lang=lang,
        param_names=param_names,
        line_start=line_start,
        line_offset=line_offset,
        file_lines=file_lines,
        repo_root=repo_root,
        out_targets=out_targets,
        all_metas=all_metas,
        symbols=symbols,
        all_out_targets=all_out_targets,
    )
    if body is not None:
        walker.walk(body)

    closure_captures: list[dict[str, Any]] = []
    if root is not None:
        raw_closures = extract_closure_hops(
            lang,
            root,
            rel_path=rel_path,
            line_start=line_start,
            line_offset=line_offset,
            enclosing_symbol=str(sym.name),
            param_names=param_names,
            file_lines=file_lines,
        )
        for ch in raw_closures:
            sc = dict(ch)
            sc["snippet"] = _scrub_snippet(str(ch.get("snippet") or ""), repo_root)
            closure_captures.append(sc)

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
                # Do not override a sink already proven strongly sanitized or field-tracked on this exact line.
                already_san = (pidx, sink_kind, abs_ln, True) in walker._sink_seen
                already_unsan = (pidx, sink_kind, abs_ln, False) in walker._sink_seen
                already_field_line = any(
                    o == pidx and sk == sink_kind and ln == abs_ln
                    for (o, _sf, sk, ln, _s) in walker._field_sink_seen
                )
                if not already_san and not already_unsan and not already_field_line:
                    walker._record_sink(
                        abs_ln,
                        sink_kind,
                        sink_label,
                        _FlowValue.from_origin(pidx, "", display_path=pname),
                    )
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
                                flow = _FlowValue.from_origin(src_idx, "", display_path=pname)
                                if eval_res.classification == "strong" and eval_res.matched_pattern != "constant_time_compare":
                                    flow = flow.with_strong(eval_res.matched_pattern)
                                elif eval_res.classification == "weak_bypassable":
                                    flow = flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
                                walker._record_callee_arg(line_no, target.dst_id, dst_idx, flow)

    dispatch_dicts = [dict(t.dispatch_meta) for t in out_targets if t.dispatch_meta is not None]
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
        field_param_to_sinks={
            k: list(entries)
            for k, entries in sorted(walker.field_param_to_sinks.items())
            if entries
        },
        field_param_to_return={
            k: set(vals)
            for k, vals in sorted(walker.field_param_to_return.items())
            if vals
        },
        closure_captures=closure_captures,
        dispatch_edges=dispatch_dicts,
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
        field_callee_edges=list(walker.field_callee_edges),
        edge_sanitizers={k: sorted(v) for k, v in walker.edge_sanitizers.items()},
        edge_weak_notes={k: sorted(v) for k, v in walker.edge_weak_notes.items()},
        field_edge_sanitizers={k: sorted(v) for k, v in walker.field_edge_sanitizers.items()},
        field_edge_weak_notes={k: sorted(v) for k, v in walker.field_edge_weak_notes.items()},
        edge_lines=dict(walker.edge_lines),
        edge_kinds={t.dst_id: t.edge_kind for t in out_targets},
        edge_confidences={t.dst_id: max(0.3, min(1.0, float(t.confidence))) for t in out_targets},
        edge_dispatch_meta={
            t.dst_id: dict(t.dispatch_meta) for t in out_targets if t.dispatch_meta is not None
        },
        san_param_to_return={k: sorted(v) for k, v in walker.san_param_to_return.items()},
        weak_param_to_return={k: sorted(v) for k, v in walker.weak_param_to_return.items()},
        field_san_param_to_return={
            k: {rf: sorted(lbls) for rf, lbls in rf_map.items()}
            for k, rf_map in walker.field_san_param_to_return.items()
        },
        closure_hops=closure_captures,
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
        start_states: list[
            tuple[
                int,
                str,
                int,
                str,
                frozenset[str],
                str | None,
                tuple[str, ...],
                tuple[str, ...],
                tuple[dict[str, Any], ...],
                tuple[dict[str, Any], ...],
                list[dict[str, Any]],
                float,
            ]
        ] = []
        r_lines = file_lines_cache.get(rmeta.summary.file_path, [])
        for p_idx in range(len(rmeta.summary.param_names)):
            p_name = rmeta.summary.param_names[p_idx]
            start_states.append(
                (
                    0,
                    root_id,
                    p_idx,
                    "",
                    frozenset(),
                    None,
                    (),
                    (),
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
                    "",
                    frozenset(),
                    None,
                    (),
                    (),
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
        visited: set[tuple[str, int, str, frozenset[str], tuple[str, ...]]] = set()

        while queue:
            (
                depth,
                cur_id,
                cur_param,
                cur_field,
                cur_excluded,
                cur_disp_path,
                active_san,
                active_weak,
                active_dispatch,
                active_closures,
                hops,
                conf,
            ) = queue.popleft()
            state_key = (cur_id, cur_param, cur_field, cur_excluded, active_san)
            if state_key in visited:
                continue
            visited.add(state_key)

            cur_meta = metas.get(cur_id)
            if cur_meta is None:
                continue

            # Check field-sensitive sinks reached directly in this function.
            if cur_param == _IMPLICIT_SOURCE:
                matched_sinks = list(cur_meta.source_to_sinks)
            else:
                matched_sinks = []
                for (sp, sfield), sentries in cur_meta.summary.field_param_to_sinks.items():
                    if sp != cur_param:
                        continue
                    if sfield and _field_excluded(sfield, cur_excluded):
                        continue
                    if not field_paths_match(cur_field, sfield):
                        continue
                    matched_sinks.extend(sentries)
            for sink in matched_sinks:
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
                sink_snippet = str(sink.get("snippet") or "")
                sink_field = str(sink.get("field_path") or "")
                root_param = str(hops[0].get("param_name") or "") if hops else ""
                if cur_disp_path and "." in cur_disp_path:
                    sink_ap: str | None = (
                        join_access_path(cur_disp_path, sink_field)
                        if sink_field and not cur_disp_path.endswith(f".{sink_field}") and sink_field not in cur_disp_path.split(".")
                        else cur_disp_path
                    )
                elif sink_field and root_param:
                    sink_ap = join_access_path(root_param, sink_field)
                else:
                    sink_ap = sink.get("access_path") or cur_disp_path or (
                        join_access_path(root_param, cur_field) if cur_field and root_param else None
                    )
                sink_closures = _dedup_dicts(
                    [*active_closures, *(sink.get("closure_hops") or ())]
                )
                sink_hops = [dict(h) for h in hops]
                if sink_hops:
                    sink_hops[-1]["sink_line"] = sink_line
                    sink_hops[-1]["sink_snippet"] = sink_snippet
                    if local_san:
                        sink_hops[-1]["sanitized"] = True
                        sink_hops[-1]["sanitizer_notes"] = sorted(
                            {*sink_hops[-1].get("sanitizer_notes", ()), *local_notes}
                        )
                hop_ids = [h["symbol_id"] for h in sink_hops]
                edge_hops = max(0, len(sink_hops) - 1)
                final_conf = round(max(0.1, min(0.99, conf * (0.96 ** max(0, edge_hops - 1)))), 3)
                step_locs = _build_step_locations(
                    sink_hops,
                    sink_line,
                    sink_ap,
                    sink_snippet,
                    local_san,
                )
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
                    access_path=sink_ap,
                    dispatch_hops=[dict(d) for d in active_dispatch],
                    closure_hops=sink_closures,
                    step_locations=step_locs,
                )
                key = (root_id, cur_id, sink_kind, sink_line)
                bucket = san_best if is_sanitized else unsan_best
                prev = bucket.get(key)
                if prev is None or (len(chain.hops), -chain.confidence, 0 if chain.access_path else 1) < (
                    len(prev.hops),
                    -prev.confidence,
                    0 if prev.access_path else 1,
                ):
                    bucket[key] = chain

            if depth >= hop_limit:
                continue

            # Expand outgoing field-sensitive callee edges.
            for fedge in cur_meta.field_callee_edges:
                if fedge.src_idx != cur_param:
                    continue
                if cur_param != _IMPLICIT_SOURCE:
                    if fedge.src_field and _field_excluded(fedge.src_field, cur_excluded):
                        continue
                    if not field_paths_match(cur_field, fedge.src_field):
                        continue
                dst_id = fedge.dst_id
                dst_idx = fedge.dst_idx
                dst_meta = metas.get(dst_id)
                if dst_meta is None:
                    continue
                if any(h["symbol_id"] == dst_id for h in hops):
                    continue
                fkey = (fedge.src_idx, fedge.src_field, dst_id, dst_idx, fedge.dst_field)
                ekey = (fedge.src_idx, dst_id, dst_idx)
                edge_san = cur_meta.field_edge_sanitizers.get(fkey, ()) or (
                    cur_meta.edge_sanitizers.get(ekey, ())
                    if not fedge.src_field and not fedge.dst_field
                    else ()
                )
                edge_weak = cur_meta.field_edge_weak_notes.get(fkey, ()) or (
                    cur_meta.edge_weak_notes.get(ekey, ())
                    if not fedge.src_field and not fedge.dst_field
                    else ()
                )
                call_line = cur_meta.edge_lines.get(ekey, cur_meta.line_start)
                edge_kind = cur_meta.edge_kinds.get(dst_id, "direct")
                edge_conf = cur_meta.edge_confidences.get(dst_id, 0.9)
                if edge_kind == "ambiguous_candidate":
                    edge_conf = min(edge_conf, 0.65)
                dmeta = cur_meta.edge_dispatch_meta.get(dst_id)
                next_dispatch = (*active_dispatch, dmeta) if dmeta is not None else active_dispatch
                next_closures = (
                    tuple(_dedup_dicts([*active_closures, *fedge.closure_hops]))
                    if fedge.closure_hops
                    else active_closures
                )
                next_field = _propagate_field(cur_field, fedge.src_field, fedge.dst_field)
                next_excluded = cur_excluded | fedge.excluded_fields
                next_disp_path = cur_disp_path or fedge.display_path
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
                        next_field,
                        next_excluded,
                        next_disp_path,
                        next_san,
                        next_weak,
                        next_dispatch,
                        next_closures,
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

    # Virtual dispatch / DI resolution (inheritance, Go structural interfaces, Spring, FastAPI, NestJS, C#).
    dispatch_resolver = DispatchResolver.build(
        raw_symbols,
        node_ids,
        sym_rel_paths,
        sym_langs,
        file_lines_cache,
        raw_out_edges,
        max_impls=6,
    )
    for sid in sorted(node_ids):
        dedges = dispatch_resolver.edges_by_src.get(sid, ())
        if not dedges:
            continue
        existing_by_dst: dict[str, int] = {t.dst_id: i for i, t in enumerate(out_targets[sid])}
        for dedge in dedges:
            if dedge.dst_id not in node_ids or dedge.dst_id == sid:
                continue
            dmeta = dedge.to_dict()
            prev_idx = existing_by_dst.get(dedge.dst_id)
            if prev_idx is not None:
                prev_t = out_targets[sid][prev_idx]
                if prev_t.edge_kind in {
                    "ambiguous_candidate",
                    "direct",
                    "virtual_dispatch",
                    "di_binding",
                    "polymorphic_impl",
                }:
                    out_targets[sid][prev_idx] = _EdgeTarget(
                        dst_id=dedge.dst_id,
                        edge_kind=dedge.edge_kind,
                        line=dedge.line or prev_t.line,
                        confidence=max(prev_t.confidence, dedge.confidence),
                        dispatch_meta=dmeta,
                    )
                elif prev_t.dispatch_meta is None:
                    prev_t.dispatch_meta = dmeta
            else:
                out_targets[sid].append(
                    _EdgeTarget(
                        dst_id=dedge.dst_id,
                        edge_kind=dedge.edge_kind,
                        line=dedge.line,
                        confidence=dedge.confidence,
                        dispatch_meta=dmeta,
                    )
                )
                existing_by_dst[dedge.dst_id] = len(out_targets[sid]) - 1
            if dedge.dst_id not in out_adj[sid]:
                out_adj[sid].append(dedge.dst_id)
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
                    all_out_targets=out_targets,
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
