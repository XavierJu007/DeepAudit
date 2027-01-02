"""Constants, dataclasses, and pure helpers for inter-procedural taint analysis."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.utils.redaction import redact_secrets

from ..interproc_dispatch import join_access_path
from ..taint_flow_multilang import (
    _C_FORMAT_FUNCS,
    _C_SCANF_FUNCS,
    _CSHARP_SINKS,
    _GO_SINKS,
    _JS_SINKS,
    _JVM_SINKS,
    _NON_CONTAINING_PATH_SAN_LABELS,
    _PHP_SINKS,
    _PY_SINKS,
    _RUST_SINKS,
    _SQL_METHOD_NAMES,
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
    sanitized: bool = False
    sanitizer_notes: tuple[str, ...] = ()
    call_line: int | None = None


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
    field_edge_sanitizers: dict[tuple[Any, ...], list[str]] = field(default_factory=dict)
    field_edge_weak_notes: dict[tuple[Any, ...], list[str]] = field(default_factory=dict)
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
                (
                    e.src_idx,
                    e.src_field,
                    e.dst_id,
                    e.dst_idx,
                    e.dst_field,
                    tuple(sorted(e.excluded_fields)),
                    e.sanitized,
                    e.sanitizer_notes,
                )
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
