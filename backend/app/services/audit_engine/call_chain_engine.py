"""Deterministic multi-hop call supergraph, compositional summaries, and packets.

Augments CodeIndex's SQLite symbol/edge tables (strictly read-only) with:
- 1:N CHA inheritance / interface implementation edges (Python ABC/bases,
  TS/JS extends/implements, Java/Kotlin extends/implements, Go struct method-set matching)
- Field / constructor / DI bindings (self.x / this.x / Depends / @Autowired)
- Middleware edges (FastAPI Depends/Security, Express router.use/route args)
- Literal event bus topic pairing (emit/publish/dispatch <-> on/subscribe/addEventListener)
- Controlled ambiguous-candidate edges (2..4 matching definitions in imported/local modules)
"""

from __future__ import annotations

import ast
import hashlib
import heapq
import posixpath
import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .blackboard.models import FunctionSummary
from .intelligence._detection import TEST_PATH
from .intelligence._resolution import family

EdgeKind = Literal[
    "direct",
    "polymorphic_impl",
    "di_binding",
    "middleware",
    "event_topic",
    "ambiguous_candidate",
]

GENERIC_UTILITY_NAMES = frozenset(
    {
        "log",
        "debug",
        "info",
        "warn",
        "error",
        "format",
        "str",
        "len",
        "toString",
        "print",
        "repr",
        "get",
        "set",
        "keys",
        "values",
        "items",
        "append",
        "push",
        "pop",
        "join",
        "split",
        "strip",
    }
)

_EDGE_COST: dict[str, float] = {
    "direct": 1.0,
    "middleware": 1.0,
    "di_binding": 1.05,
    "polymorphic_impl": 1.1,
    "event_topic": 1.25,
    "ambiguous_candidate": 1.6,
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_DANGEROUS_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cmd_exec",
        re.compile(
            r"\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|"
            r"os\.(?:system|popen|exec\w*)|child_process\.(?:exec|execSync|spawn)|"
            r"Runtime\.getRuntime\(\)\.exec|exec\.Command)\s*\("
        ),
    ),
    ("code_eval", re.compile(r"\b(?:eval|exec|Function)\s*\(")),
    (
        "sql_exec",
        re.compile(r"\b(?:execute|executemany|raw|execQuery|query)\s*\("),
    ),
    (
        "deser",
        re.compile(r"\b(?:pickle\.loads?|yaml\.load|unserialize|ObjectInputStream)\s*\("),
    ),
    (
        "ssrf",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|httpx\.|urllib\.request\.urlopen|fetch)\s*\("
        ),
    ),
    (
        "path_io",
        re.compile(r"\b(?:open|read_text|write_text|send_file|sendFile|os\.remove|unlink)\s*\("),
    ),
)

_AUTH_GUARD_RE = re.compile(
    r"(?:require_auth|require_role|require_admin|verify_token|check_permission|"
    r"has_permission|is_authenticated|authorize|login_required|permission_required|"
    r"current_user|rbac|authz|HTTPException\s*\([^)]*(?:401|403)|"
    r"status_code\s*=\s*(?:401|403)|PermissionError|Unauthorized|Forbidden)",
    re.I,
)

_SANITIZER_RE = re.compile(
    r"(?:shell\s*=\s*False|shlex\.(?:quote|split)|os\.path\.realpath|commonpath|"
    r"html\.escape|markupsafe\.escape|escapeHtml|parameterized|PreparedStatement|"
    r"allowlist|whitelist|isinstance\s*\(|re\.fullmatch|json\.loads)",
    re.I,
)

_DYNAMIC_DISPATCH_RE = re.compile(
    r"(?:\bgetattr\s*\(|\bimportlib\b|\bReflect\.|\bcall_user_func\s*\()"
)

_PY_CLASS_RE = re.compile(r"^\s*class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
_TS_CLASS_RE = re.compile(
    r"\b(?:class|interface)\s+([A-Za-z_$][\w$]*)(?:<[^>]*>)?\s*(?:extends\s+([^{]+?))?(?:\s+implements\s+([^{]+))?\s*(?:\{|$)"
)
_JVM_CLASS_RE = re.compile(
    r"\b(?:class|interface|object)\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*"
    r"(?:(?:extends\s+([^{:]+?))?(?:\s+implements\s+([^{:]+))?|:\s*([^{]+))?\s*(?:\{|$)"
)
_GO_RECV_RE = re.compile(r"\(\s*[A-Za-z_]\w*\s+\*?([A-Za-z_]\w*)\s*\)")
_GO_IFACE_METHOD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*\(")

_PY_SELF_ASSIGN_RE = re.compile(
    r"\bself\.([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.]*))?\s*=\s*(?:([A-Za-z_]\w*)\s*\(|([A-Za-z_]\w*))?"
)
_PY_PARAM_TYPE_RE = re.compile(r"([A-Za-z_]\w*)\s*:\s*['\"]?([A-Za-z_][\w.]*)['\"]?(?:\[[^\]]*\])?")
_PY_DEPENDS_RE = re.compile(r"\b(?:Depends|Security)\s*\(\s*([A-Za-z_][\w.]*)")
_PY_VAR_NEW_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.]*))?\s*=\s*([A-Za-z_]\w*)\s*\("
)

_TS_FIELD_RE = re.compile(
    r"(?:(?:private|protected|public|readonly)\s+)+([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)"
)
_TS_THIS_NEW_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\(")
_TS_VAR_NEW_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\("
)
_TS_USE_MW_RE = re.compile(r"\b(?:app|router|server|api)\d*\.use\s*\(([^)]+)\)")
_TS_ROUTE_ARGS_RE = re.compile(
    r"\b(?:app|router|server|api)\d*\.(?:get|post|put|patch|delete|all)\s*\(\s*['\"][^'\"]+['\"]\s*,([^)]+)\)"
)

_JVM_AUTOWIRED_RE = re.compile(
    r"@(?:Autowired|Inject)\s*(?:\n\s*)*(?:private|protected|public)?\s*(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]*>)?\s+([A-Za-z_]\w*)"
)
_JVM_FIELD_RE = re.compile(
    r"\b(?:private|protected|public)\s+(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\s*[;=]"
)

_EVENT_EMIT_RE = re.compile(r"\b(?:emit|publish|dispatch)\s*\(\s*['\"]([^'\"]{1,120})['\"]")
_EVENT_LISTEN_RE = re.compile(
    r"\b(?:on|subscribe|addEventListener)\s*\(\s*['\"]([^'\"]{1,120})['\"](?:\s*,\s*([A-Za-z_$][\w.$]*))?"
)


def _strip_generics(name: str) -> str:
    cleaned = re.sub(r"<[^>]*>", "", name).strip()
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned).strip()
    cleaned = cleaned.split("(", 1)[0].strip()
    return cleaned.rsplit(".", 1)[-1].strip()


def _normalize_rel(raw: str | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    return posixpath.normpath(text).lstrip("./") if text else ""


def _parse_py_bases(arg_text: str) -> list[str]:
    bases: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in arg_text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            part = "".join(buf).strip()
            buf = []
            if part and "=" not in part:
                name = _strip_generics(part)
                if name and name not in {"object", "ABC", "Protocol", "Generic"}:
                    bases.append(name)
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail and "=" not in tail:
        name = _strip_generics(tail)
        if name and name not in {"object", "ABC", "Protocol", "Generic"}:
            bases.append(name)
    return bases


def _split_type_list(text: str | None) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for part in text.split(","):
        name = _strip_generics(part)
        if (
            name
            and name not in {"Object", "Any", "Serializable"}
            and re.match(r"^[A-Za-z_$]", name)
        ):
            out.append(name)
    return out


@dataclass(slots=True)
class SupergraphEdge:
    src_id: str
    dst_id: str
    edge_kind: EdgeKind
    line: int
    confidence: float = 1.0
    detail: str = ""


@dataclass(slots=True)
class TracedCallChain:
    chain_id: str
    entrypoint_id: str
    entrypoint_label: str
    entrypoint_file: str
    sink_id: str
    sink_label: str
    sink_file: str
    sink_line: int
    hops: list[dict[str, Any]]
    files: list[str]
    edge_kinds: list[str]
    guards_along_chain: list[dict[str, Any]]
    hop_count: int
    cwe_id: str | None = None
    pattern_id: str | None = None
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "entrypoint_id": self.entrypoint_id,
            "entrypoint_label": self.entrypoint_label,
            "entrypoint_file": self.entrypoint_file,
            "sink_id": self.sink_id,
            "sink_label": self.sink_label,
            "sink_file": self.sink_file,
            "sink_line": self.sink_line,
            "hops": list(self.hops),
            "files": list(self.files),
            "edge_kinds": list(self.edge_kinds),
            "guards_along_chain": list(self.guards_along_chain),
            "hop_count": self.hop_count,
            "cwe_id": self.cwe_id,
            "pattern_id": self.pattern_id,
            "severity": self.severity,
        }


@dataclass(slots=True)
class CompositionalSummaryRecord:
    symbol_key: str
    file_path: str
    line_start: int
    line_end: int
    signature: str
    content_sha256: str
    callee_summary_sha256: str
    tainted_params_to_sink: list[str] = field(default_factory=list)
    tainted_params_to_return: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    auth_checks: list[str] = field(default_factory=list)
    sinks_reached: list[str] = field(default_factory=list)
    tier: str = "ast"
    is_ambiguous_bridge: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_key": self.symbol_key,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "signature": self.signature,
            "content_sha256": self.content_sha256,
            "callee_summary_sha256": self.callee_summary_sha256,
            "tainted_params_to_sink": list(self.tainted_params_to_sink),
            "tainted_params_to_return": list(self.tainted_params_to_return),
            "sanitizers": list(self.sanitizers),
            "auth_checks": list(self.auth_checks),
            "sinks_reached": list(self.sinks_reached),
            "tier": self.tier,
            "is_ambiguous_bridge": self.is_ambiguous_bridge,
        }

    def to_blackboard_summary(self, author_agent_id: str = "phase0-callchain") -> FunctionSummary:
        parts: list[str] = []
        if self.tainted_params_to_sink:
            parts.append(f"params->sink: {', '.join(self.tainted_params_to_sink)}")
        if self.tainted_params_to_return:
            parts.append(f"params->return: {', '.join(self.tainted_params_to_return)}")
        if not parts:
            parts.append("no direct param taint detected")
        return FunctionSummary(
            symbol_key=self.symbol_key,
            file_path=self.file_path,
            signature=self.signature or self.symbol_key,
            taint_propagation="; ".join(parts)[:300],
            sanitizes=list(self.sanitizers)[:10],
            sinks_reached=list(self.sinks_reached)[:10],
            auth_checks=list(self.auth_checks)[:10],
            author_agent_id=author_agent_id,
        )


@dataclass(slots=True)
class _SymbolNode:
    symbol_id: str
    file_path: str
    name: str
    qualified_name: str
    kind: str
    parent_name: str | None
    signature: str
    line_start: int
    line_end: int
    decorators: list[str]
    language: str
    family: str
    is_declaration: bool
    is_entrypoint: bool


def _extract_param_names(signature: str, language: str) -> list[str]:
    match = re.search(r"\(([^)]*)\)", signature)
    if not match:
        return []
    params: list[str] = []
    for raw in match.group(1).split(","):
        token = raw.strip()
        if not token or token in {"*", "/"}:
            continue
        if "=" in token:
            token = token.split("=", 1)[0].strip()
        if language == "go":
            parts = token.split()
            name = parts[0] if parts else ""
        else:
            name = token.split(":", 1)[0].strip()
            name = name.lstrip("*&").split()[-1] if name else ""
        if name in {"self", "cls", "this", "request", "req", "res", "resp"}:
            if name in {"self", "cls", "this"}:
                continue
        if re.match(r"^[A-Za-z_$][\w$]*$", name):
            params.append(name)
    return params


def _extract_guards_from_lines(
    file_path: str, symbol: str, lines: list[str], start: int, end: int
) -> list[dict[str, Any]]:
    guards: list[dict[str, Any]] = []
    lo = max(1, start)
    hi = min(len(lines), end)
    for line_no in range(lo, hi + 1):
        text = lines[line_no - 1]
        if _AUTH_GUARD_RE.search(text):
            guards.append(
                {
                    "file_path": file_path,
                    "line": line_no,
                    "symbol": symbol,
                    "kind": "auth_check",
                    "detail": text.strip()[:160],
                }
            )
        elif _SANITIZER_RE.search(text):
            guards.append(
                {
                    "file_path": file_path,
                    "line": line_no,
                    "symbol": symbol,
                    "kind": "sanitizer",
                    "detail": text.strip()[:160],
                }
            )
    return guards


class CallSupergraph:
    """In-memory multi-hop call supergraph built from a read-only CodeIndex snapshot."""

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root
        self.symbols: dict[str, _SymbolNode] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.class_impls: dict[str, list[str]] = defaultdict(list)
        self.imports_by_file: dict[
            str, list[tuple[str | None, str | None, str | None, str | None]]
        ] = defaultdict(list)
        self.out_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self.in_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._file_lines: dict[str, list[str]] = {}
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._route_middleware: dict[str, list[str]] = defaultdict(list)

    def _add_edge(self, edge: SupergraphEdge) -> bool:
        if edge.src_id == edge.dst_id:
            return False
        if edge.src_id not in self.symbols or edge.dst_id not in self.symbols:
            return False
        key = (edge.src_id, edge.dst_id, edge.edge_kind)
        if key in self._edge_keys:
            return False
        self._edge_keys.add(key)
        self.out_edges[edge.src_id].append(edge)
        self.in_edges[edge.dst_id].append(edge)
        return True

    def _read_lines(self, rel_path: str) -> list[str]:
        if rel_path in self._file_lines:
            return self._file_lines[rel_path]
        target = self.repo_root / rel_path
        lines: list[str] = []
        try:
            resolved = target.resolve(strict=False)
            if resolved.is_relative_to(self.repo_root) and resolved.is_file():
                text = resolved.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
        except OSError:
            lines = []
        self._file_lines[rel_path] = lines
        return lines

    def _symbol_source(
        self, node: _SymbolNode, *, max_lines: int | None = None
    ) -> tuple[str, int, int]:
        lines = self._read_lines(node.file_path)
        if not lines:
            return "", node.line_start, node.line_end
        start = max(1, node.line_start)
        end = min(len(lines), max(start, node.line_end))
        if max_lines is not None and end - start + 1 > max_lines:
            end = start + max_lines - 1
        numbered = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))
        return numbered, start, end

    def _enclosing_symbol(self, file_path: str, line: int) -> _SymbolNode | None:
        norm = _normalize_rel(file_path)
        best: _SymbolNode | None = None
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        if best is not None:
            return best
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        return best

    @classmethod
    def from_code_index(
        cls,
        code_index: Any,
        *,
        max_impls_per_interface: int = 8,
        max_files: int = 1500,
    ) -> CallSupergraph:
        import json

        graph = cls(Path(code_index.repo_root).resolve(strict=False))
        db = code_index._db
        own_txn = not db.in_transaction
        if own_txn:
            db.execute("BEGIN")
        try:
            file_rows = db.execute(
                """
                SELECT file_path, language, is_test FROM files
                WHERE language IS NOT NULL
                ORDER BY is_test ASC, risk_score DESC, file_path ASC
                LIMIT ?
                """,
                (max(1, max_files),),
            ).fetchall()
            file_lang: dict[str, str] = {}
            for row in file_rows:
                rel = _normalize_rel(row["file_path"])
                if not rel or row["is_test"] or TEST_PATH.search(rel):
                    continue
                file_lang[rel] = str(row["language"])
            if not file_lang:
                return graph

            # Load symbols for admitted files.
            for row in db.execute(
                """
                SELECT symbol_id, file_path, name, qualified_name, kind, parent_name,
                       signature, line_start, line_end, decorators, family,
                       is_declaration, is_entrypoint
                FROM symbols
                ORDER BY file_path, line_start
                """
            ):
                rel = _normalize_rel(row["file_path"])
                if rel not in file_lang:
                    continue
                try:
                    decorators = json.loads(row["decorators"] or "[]")
                except ValueError:
                    decorators = []
                node = _SymbolNode(
                    symbol_id=str(row["symbol_id"]),
                    file_path=rel,
                    name=str(row["name"]),
                    qualified_name=str(row["qualified_name"]),
                    kind=str(row["kind"]),
                    parent_name=str(row["parent_name"]) if row["parent_name"] else None,
                    signature=str(row["signature"] or ""),
                    line_start=int(row["line_start"] or 1),
                    line_end=int(row["line_end"] or row["line_start"] or 1),
                    decorators=decorators if isinstance(decorators, list) else [],
                    language=file_lang[rel],
                    family=str(row["family"] or family(file_lang[rel])),
                    is_declaration=bool(row["is_declaration"]),
                    is_entrypoint=bool(row["is_entrypoint"]),
                )
                graph.symbols[node.symbol_id] = node
                graph.by_file[rel].append(node.symbol_id)
                graph.by_name[node.name].append(node.symbol_id)
                if node.kind in {"class", "interface", "struct"}:
                    graph.classes_by_name[node.name].append(node.symbol_id)

            # Associate methods with owning classes/interfaces/structs (including Go receivers).
            for _rel, sids in graph.by_file.items():
                local_classes: dict[str, str] = {}
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind in {"class", "interface", "struct"}:
                        local_classes[sym.name] = sid
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind not in {"method", "function"}:
                        continue
                    owner_name = sym.parent_name
                    if not owner_name and sym.language == "go":
                        if m := _GO_RECV_RE.search(sym.signature):
                            owner_name = m.group(1)
                    if owner_name and owner_name in local_classes:
                        graph.methods_by_class[local_classes[owner_name]][sym.name].append(sid)

            # Load imports.
            for row in db.execute(
                """
                SELECT file_path, imported_module, imported_name, alias, resolved_file_path
                FROM imports
                """
            ):
                rel = _normalize_rel(row["file_path"])
                if rel in file_lang:
                    resolved = (
                        _normalize_rel(row["resolved_file_path"])
                        if row["resolved_file_path"]
                        else None
                    )
                    graph.imports_by_file[rel].append(
                        (
                            row["imported_module"],
                            row["imported_name"],
                            row["alias"],
                            resolved,
                        )
                    )

            # Load call edges (direct + unresolved list for DI / ambiguous augmentation).
            unresolved_edges: list[tuple[str, str, str, str | None, int]] = []
            resolved_qualified_edges: list[tuple[str, str, str, str, int]] = []
            for row in db.execute(
                """
                SELECT caller_symbol_id, caller_file, callee_name, callee_qualifier,
                       resolved_callee_id, resolved_callee_file, line, confidence
                FROM call_edges
                """
            ):
                caller_id = str(row["caller_symbol_id"])
                caller_file = _normalize_rel(row["caller_file"])
                if caller_id not in graph.symbols or caller_file not in file_lang:
                    continue
                callee_name = str(row["callee_name"] or "")
                if not callee_name or callee_name in GENERIC_UTILITY_NAMES:
                    continue
                qualifier = str(row["callee_qualifier"]) if row["callee_qualifier"] else None
                line = int(row["line"] or 1)
                resolved_id = str(row["resolved_callee_id"]) if row["resolved_callee_id"] else None
                if resolved_id and resolved_id in graph.symbols:
                    graph._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=resolved_id,
                            edge_kind="direct",
                            line=line,
                            confidence=float(row["confidence"] or 0.9),
                        )
                    )
                    if qualifier and (
                        qualifier.startswith(("self.", "this.")) or "." not in qualifier
                    ):
                        resolved_qualified_edges.append(
                            (caller_id, caller_file, resolved_id, qualifier, line)
                        )
                else:
                    unresolved_edges.append((caller_id, caller_file, callee_name, qualifier, line))
        finally:
            if own_txn:
                db.rollback()

        graph._build_polymorphic_edges(max_impls_per_interface=max_impls_per_interface)
        graph._build_di_middleware_and_events(
            file_lang,
            unresolved_edges,
            max_impls_per_interface=max_impls_per_interface,
            resolved_qualified_edges=resolved_qualified_edges,
        )
        graph._build_ambiguous_edges(
            unresolved_edges, max_impls_per_interface=max_impls_per_interface
        )
        return graph

    def _build_polymorphic_edges(self, *, max_impls_per_interface: int) -> None:
        direct_subclasses: dict[str, set[str]] = defaultdict(set)
        interface_methods: dict[str, set[str]] = {}

        # 1. Explicit inheritance / implements across Python, TS/JS, Java/Kotlin.
        for cid, node in self.symbols.items():
            if node.kind not in {"class", "interface", "struct"}:
                continue
            header = node.signature
            if node.language == "go" and node.kind == "interface":
                lines = self._read_lines(node.file_path)
                req_methods: set[str] = {
                    m for m in self.methods_by_class.get(cid, {}) if m not in GENERIC_UTILITY_NAMES
                }
                for ln in range(node.line_start + 1, min(len(lines), node.line_end) + 1):
                    line_txt = lines[ln - 1].strip()
                    if line_txt.startswith(("}", "//", "/*")):
                        continue
                    if m := _GO_IFACE_METHOD_RE.match(line_txt):
                        mname = m.group(1)
                        if mname not in GENERIC_UTILITY_NAMES:
                            req_methods.add(mname)
                if req_methods:
                    interface_methods[cid] = req_methods
                continue

            base_names: list[str] = []
            if node.language == "python":
                if m := _PY_CLASS_RE.match(header):
                    base_names = _parse_py_bases(m.group(2))
            elif node.language in {"typescript", "javascript"}:
                if m := _TS_CLASS_RE.search(header):
                    base_names.extend(_split_type_list(m.group(2)))
                    base_names.extend(_split_type_list(m.group(3)))
            elif node.language in {"java", "kotlin"}:
                if m := _JVM_CLASS_RE.search(header):
                    base_names.extend(_split_type_list(m.group(2)))
                    base_names.extend(_split_type_list(m.group(3)))
                    base_names.extend(_split_type_list(m.group(4)))

            if not base_names:
                continue
            imported_files = {
                res for _, _, _, res in self.imports_by_file.get(node.file_path, ()) if res
            }
            for base_name in base_names:
                candidates = self.classes_by_name.get(base_name, ())
                preferred = [
                    b
                    for b in candidates
                    if b != cid
                    and (
                        self.symbols[b].file_path == node.file_path
                        or self.symbols[b].file_path in imported_files
                    )
                ]
                chosen = preferred or [
                    b for b in candidates if b != cid and self.symbols[b].family == node.family
                ]
                for base_id in chosen[:max_impls_per_interface]:
                    direct_subclasses[base_id].add(cid)

        # 2. Go structural interface satisfaction (method-set superset).
        if interface_methods:
            go_structs = [
                sid
                for sid, sym in self.symbols.items()
                if sym.language == "go" and sym.kind == "struct"
            ]
            struct_method_sets = {
                sid: {
                    name
                    for name in self.methods_by_class.get(sid, {})
                    if name not in GENERIC_UTILITY_NAMES
                }
                for sid in go_structs
            }
            for iface_id, req in interface_methods.items():
                matched = 0
                for struct_id in go_structs:
                    if struct_id == iface_id:
                        continue
                    if req.issubset(struct_method_sets[struct_id]):
                        direct_subclasses[iface_id].add(struct_id)
                        matched += 1
                        if matched >= max_impls_per_interface:
                            break

        # 3. Transitive closure + base.method -> concrete_impl.method edges.
        for base_id in list(direct_subclasses):
            visited: list[str] = []
            seen = {base_id}
            queue = deque(sorted(direct_subclasses[base_id]))
            while queue and len(visited) < max_impls_per_interface:
                sub_id = queue.popleft()
                if sub_id in seen:
                    continue
                seen.add(sub_id)
                visited.append(sub_id)
                for nested in sorted(direct_subclasses.get(sub_id, ())):
                    if nested not in seen:
                        queue.append(nested)
            self.class_impls[base_id] = visited
            base_node = self.symbols[base_id]
            base_methods = self.methods_by_class.get(base_id, {})
            for mname, base_mids in base_methods.items():
                if mname in GENERIC_UTILITY_NAMES:
                    continue
                for base_mid in base_mids:
                    added = 0
                    for sub_id in visited:
                        if added >= max_impls_per_interface:
                            break
                        sub_node = self.symbols[sub_id]
                        for sub_mid in self.methods_by_class.get(sub_id, {}).get(mname, ()):
                            sub_method = self.symbols[sub_mid]
                            if sub_method.is_declaration:
                                continue
                            if self._add_edge(
                                SupergraphEdge(
                                    src_id=base_mid,
                                    dst_id=sub_mid,
                                    edge_kind="polymorphic_impl",
                                    line=sub_method.line_start,
                                    confidence=0.85,
                                    detail=f"{base_node.name}.{mname} -> {sub_node.name}.{mname}",
                                )
                            ):
                                added += 1
                                if added >= max_impls_per_interface:
                                    break

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        clean = _strip_generics(type_name)
        candidates = self.classes_by_name.get(clean, ())
        if not candidates:
            return []
        imported_files = {res for _, _, _, res in self.imports_by_file.get(file_path, ()) if res}
        preferred = [
            cid
            for cid in candidates
            if self.symbols[cid].file_path == file_path
            or self.symbols[cid].file_path in imported_files
        ]
        if preferred:
            return preferred[:4]
        return [cid for cid in candidates if self.symbols[cid].family == lang_family][:4]

    def _link_member_call(
        self,
        caller_id: str,
        caller_file: str,
        callee_name: str,
        type_names: list[str],
        line: int,
        lang_family: str,
        max_impls_per_interface: int,
    ) -> bool:
        linked = False
        for tname in type_names:
            for cid in self._resolve_type_ids(caller_file, tname, lang_family):
                # Direct method on the declared type (interface/base or concrete).
                mids = self.methods_by_class.get(cid, {}).get(callee_name, ())
                if mids:
                    for mid in mids[:max_impls_per_interface]:
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.88,
                                detail=f"{self.symbols[cid].name}.{callee_name}",
                            )
                        ):
                            linked = True
                    continue
                # Method defined only on a concrete subclass implementing the declared base.
                for sub_id in self.class_impls.get(cid, ())[:max_impls_per_interface]:
                    for sub_mid in self.methods_by_class.get(sub_id, {}).get(callee_name, ()):
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=sub_mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.75,
                                detail=f"{self.symbols[sub_id].name}.{callee_name}",
                            )
                        ):
                            linked = True
        return linked

    def _build_di_middleware_and_events(
        self,
        file_lang: dict[str, str],
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
        resolved_qualified_edges: list[tuple[str, str, str, str, int]] = (),
    ) -> None:
        emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
        listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
        var_types: dict[tuple[str, str], list[str]] = defaultdict(
            list
        )  # (caller_symbol_id, var) -> types
        mw_by_file: dict[str, list[str]] = defaultdict(list)

        def record_field(scope_key: str, field_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if (
                clean
                and clean in self.classes_by_name
                and clean not in self._di_field_types[scope_key, field_name]
            ):
                self._di_field_types[scope_key, field_name].append(clean)

        def record_var(sym_id: str, var_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if clean and clean in self.classes_by_name and clean not in var_types[sym_id, var_name]:
                var_types[sym_id, var_name].append(clean)

        for rel, lang in file_lang.items():
            lines = self._read_lines(rel)
            if not lines:
                continue
            source = "\n".join(lines)
            sids = self.by_file.get(rel, ())
            # Map class name -> class symbol_id for field assignments.
            local_classes = {
                self.symbols[sid].name: sid
                for sid in sids
                if self.symbols[sid].kind in {"class", "interface", "struct"}
            }

            # 1. Per-symbol param annotations, DI bindings, Depends/Security middleware.
            for sid in sids:
                sym = self.symbols[sid]
                if sym.kind in {"function", "method", "route"}:
                    if lang == "python":
                        # Function parameter type hints & Depends/Security.
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                                if (
                                    sym.parent_name
                                    and sym.parent_name in local_classes
                                    and sym.name == "__init__"
                                ):
                                    record_field(local_classes[sym.parent_name], pname, tname)
                            for dep_target in _PY_DEPENDS_RE.findall(sig_params):
                                dep_name = dep_target.rsplit(".", 1)[-1]
                                self._link_middleware_target(sid, rel, dep_name, sym.line_start)
                        # Scan body for self.x = ..., local x = Cls(...), Depends(...) in body.
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        param_type_map: dict[str, str] = {}
                        for pname, tname in _PY_PARAM_TYPE_RE.findall(sym.signature):
                            param_type_map[pname] = _strip_generics(tname)
                        for offset, bline in enumerate(body_lines):
                            lineno = sym.line_start + offset
                            for m in _PY_SELF_ASSIGN_RE.finditer(bline):
                                fname, ann, ctor, rhs_var = m.groups()
                                inferred = (
                                    ann
                                    or ctor
                                    or (param_type_map.get(rhs_var or "") if rhs_var else None)
                                )
                                if inferred and sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, inferred)
                            if m := _PY_VAR_NEW_RE.match(bline):
                                vname, ann, ctor = m.groups()
                                if ann:
                                    record_var(sid, vname, ann)
                                if ctor:
                                    record_var(sid, vname, ctor)
                            for dep_target in _PY_DEPENDS_RE.findall(bline):
                                self._link_middleware_target(
                                    sid, rel, dep_target.rsplit(".", 1)[-1], lineno
                                )
                    elif lang in {"typescript", "javascript"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _TS_FIELD_RE.findall(sig_params):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], pname, tname)
                                record_var(sid, pname, tname)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for fname, ctor in _TS_THIS_NEW_RE.findall(bline):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, ctor)
                            for vname, ann, ctor in _TS_VAR_NEW_RE.findall(bline):
                                if ann:
                                    record_var(sid, vname, ann)
                                record_var(sid, vname, ctor)
                    elif lang in {"java", "kotlin"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            for part in paren.group(1).split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[-1].rstrip(")"), toks[-2])
                                    if (
                                        sym.parent_name in local_classes
                                        and sym.name == sym.parent_name
                                    ):
                                        record_field(
                                            local_classes[sym.parent_name],
                                            toks[-1].rstrip(")"),
                                            toks[-2],
                                        )
                    elif lang == "go":
                        if paren := re.search(
                            r"\(([^)]*)\)\s*\(([^)]*)\)|^[A-Za-z_]+\s*\(([^)]*)\)", sym.signature
                        ):
                            sig_params = paren.group(2) or paren.group(3) or ""
                            for part in sig_params.split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[0], toks[-1].lstrip("*"))

            # 2. Class-level field annotations (TS/JS, Java/Kotlin).
            if lang in {"typescript", "javascript"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for fname, tname in _TS_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                # Express router.use(mw) and route middleware args.
                for m in _TS_USE_MW_RE.finditer(source):
                    for raw_arg in m.group(1).split(","):
                        name = raw_arg.strip().rsplit(".", 1)[-1]
                        if (
                            re.match(r"^[A-Za-z_$][\w$]*$", name)
                            and name not in GENERIC_UTILITY_NAMES
                        ):
                            mw_by_file[rel].append(name)
                for m in _TS_ROUTE_ARGS_RE.finditer(source):
                    lineno = source.count("\n", 0, m.start()) + 1
                    args = [a.strip() for a in m.group(1).split(",") if a.strip()]
                    if len(args) >= 2:
                        route_sym = self._enclosing_symbol(rel, lineno)
                        if route_sym:
                            for mw_arg in args[:-1]:
                                mw_name = mw_arg.rsplit(".", 1)[-1]
                                if re.match(r"^[A-Za-z_$][\w$]*$", mw_name):
                                    self._link_middleware_target(
                                        route_sym.symbol_id, rel, mw_name, lineno
                                    )
            elif lang in {"java", "kotlin"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _JVM_AUTOWIRED_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    for tname, fname in _JVM_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)

            # Link file-level middleware to routes in same file.
            if mw_by_file.get(rel):
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.is_entrypoint or sym.kind == "route":
                        for mw_name in mw_by_file[rel]:
                            self._link_middleware_target(sid, rel, mw_name, sym.line_start)

            # 3. Literal event bus emit/subscribe pairs.
            for lineno, line_text in enumerate(lines, 1):
                for m in _EVENT_EMIT_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    caller = self._enclosing_symbol(rel, lineno)
                    if topic and caller:
                        emitters[topic].append((caller.symbol_id, lineno))
                for m in _EVENT_LISTEN_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    cb = m.group(2)
                    if not topic:
                        continue
                    target_sid = None
                    if cb:
                        cb_name = cb.rsplit(".", 1)[-1]
                        target_sid = self._find_preferred_symbol(rel, cb_name)
                    if target_sid is None:
                        encl = self._enclosing_symbol(rel, lineno)
                        target_sid = encl.symbol_id if encl else None
                    if target_sid:
                        listeners[topic].append((target_sid, lineno))

        # Wire literal event_topic edges.
        for topic, emits in emitters.items():
            subs = listeners.get(topic)
            if not subs:
                continue
            for src_id, lineno in emits:
                for dst_id, _ in subs[:max_impls_per_interface]:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=src_id,
                            dst_id=dst_id,
                            edge_kind="event_topic",
                            line=lineno,
                            confidence=0.8,
                            detail=f"topic:{topic}",
                        )
                    )

        # Wire unresolved calls via field / constructor / var DI types.
        for caller_id, caller_file, callee_name, qualifier, line in unresolved_edges:
            if not qualifier:
                continue
            caller = self.symbols[caller_id]
            clean_qual = qualifier.strip()
            inferred_types: list[str] = []
            # self.foo / this.foo
            if clean_qual.startswith(("self.", "this.")):
                field_name = clean_qual.split(".", 1)[1].split(".", 1)[0]
                if caller.parent_name:
                    for cid in self.classes_by_name.get(caller.parent_name, ()):
                        if self.symbols[cid].file_path == caller_file:
                            inferred_types.extend(self._di_field_types.get((cid, field_name), ()))
            elif "." not in clean_qual:
                inferred_types.extend(var_types.get((caller_id, clean_qual), ()))
                if caller.parent_name:
                    for cid in self.classes_by_name.get(caller.parent_name, ()):
                        if self.symbols[cid].file_path == caller_file:
                            inferred_types.extend(self._di_field_types.get((cid, clean_qual), ()))
            if inferred_types:
                self._link_member_call(
                    caller_id,
                    caller_file,
                    callee_name,
                    inferred_types,
                    line,
                    caller.family,
                    max_impls_per_interface,
                )

        # Upgrade resolved member calls on explicit DI fields (self.x / this.x) to di_binding
        # so multi-hop chain provenance accurately marks injected dispatch.
        for caller_id, caller_file, dst_id, qualifier, line in resolved_qualified_edges:
            if not qualifier.startswith(("self.", "this.")):
                continue
            caller = self.symbols[caller_id]
            field_name = qualifier.split(".", 1)[1].split(".", 1)[0]
            inferred_types: list[str] = []
            if caller.parent_name:
                for cid in self.classes_by_name.get(caller.parent_name, ()):
                    if self.symbols[cid].file_path == caller_file:
                        inferred_types.extend(self._di_field_types.get((cid, field_name), ()))
            if not inferred_types:
                continue
            for edge in self.out_edges.get(caller_id, ()):
                if edge.dst_id == dst_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"
            for edge in self.in_edges.get(dst_id, ()):
                if edge.src_id == caller_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = self.by_name.get(name, ())
        if not cands:
            return None
        imported = {res for _, _, _, res in self.imports_by_file.get(from_file, ()) if res}
        for sid in cands:
            if self.symbols[sid].file_path == from_file:
                return sid
        for sid in cands:
            if self.symbols[sid].file_path in imported:
                return sid
        return cands[0]

    def _link_middleware_target(
        self, caller_id: str, caller_file: str, target_name: str, line: int
    ) -> None:
        if target_name in GENERIC_UTILITY_NAMES:
            return
        dst_id = self._find_preferred_symbol(caller_file, target_name)
        if dst_id and dst_id != caller_id:
            self._add_edge(
                SupergraphEdge(
                    src_id=caller_id,
                    dst_id=dst_id,
                    edge_kind="middleware",
                    line=line,
                    confidence=0.9,
                    detail=target_name,
                )
            )
            self._route_middleware[caller_id].append(dst_id)

    def _build_ambiguous_edges(
        self,
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
    ) -> None:
        for caller_id, caller_file, callee_name, _qualifier, line in unresolved_edges:
            if callee_name in GENERIC_UTILITY_NAMES:
                continue
            # Skip if already augmented by DI/middleware/event on same line for same callee name.
            if any(
                e.line == line and self.symbols[e.dst_id].name == callee_name
                for e in self.out_edges.get(caller_id, ())
            ):
                continue
            caller = self.symbols[caller_id]
            caller_dir = posixpath.dirname(caller_file)
            imported = {res for _, _, _, res in self.imports_by_file.get(caller_file, ()) if res}
            cands = [
                sid
                for sid in self.by_name.get(callee_name, ())
                if sid != caller_id
                and not self.symbols[sid].is_declaration
                and self.symbols[sid].kind in {"function", "method", "route"}
                and self.symbols[sid].family == caller.family
                and (
                    self.symbols[sid].file_path in imported
                    or posixpath.dirname(self.symbols[sid].file_path) == caller_dir
                )
            ]
            if 2 <= len(cands) <= min(4, max_impls_per_interface):
                for dst_id in cands:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=dst_id,
                            edge_kind="ambiguous_candidate",
                            line=line,
                            confidence=0.45,
                            detail=f"ambiguous:{callee_name}",
                        )
                    )

    def _resolve_root_symbols(self, symbol_name: str, file_path: str | None = None) -> list[str]:
        if symbol_name in self.symbols:
            return [symbol_name]
        norm_file = _normalize_rel(file_path) if file_path else None
        matches: list[str] = []
        for sid, sym in self.symbols.items():
            if norm_file and sym.file_path != norm_file:
                continue
            if symbol_name in (sym.name, sym.qualified_name, sym.symbol_id):
                matches.append(sid)
        matches.sort(
            key=lambda s: (
                self.symbols[s].is_declaration,
                self.symbols[s].file_path,
                self.symbols[s].line_start,
            )
        )
        return matches

    def _node_dict(self, sid: str) -> dict[str, Any]:
        s = self.symbols[sid]
        return {
            "symbol_id": s.symbol_id,
            "name": s.name,
            "qualified_name": s.qualified_name,
            "kind": s.kind,
            "file_path": s.file_path,
            "line_start": s.line_start,
            "line_end": s.line_end,
            "is_entrypoint": s.is_entrypoint,
        }

    def trace_symbol(
        self,
        symbol_name: str,
        file_path: str | None = None,
        *,
        direction: Literal["incoming", "outgoing", "both"] = "both",
        max_hops: int = 8,
        include_polymorphic: bool = True,
        max_nodes: int = 80,
    ) -> dict[str, Any]:
        roots = self._resolve_root_symbols(symbol_name, file_path)
        if not roots:
            return {
                "found": False,
                "root": None,
                "nodes": [],
                "edges": [],
                "paths": [],
                "edge_kinds": [],
                "guards": [],
                "truncated": False,
            }
        root_id = roots[0]
        visited_nodes: dict[str, dict[str, Any]] = {root_id: self._node_dict(root_id)}
        collected_edges: list[dict[str, Any]] = []
        edge_kinds_seen: set[str] = set()
        paths: list[list[str]] = []
        truncated = False
        sides = ("incoming", "outgoing") if direction == "both" else (direction,)

        for side in sides:
            seen_side = {root_id}
            queue: deque[tuple[str, int, list[str]]] = deque([(root_id, 0, [root_id])])
            while queue:
                cur, depth, trail = queue.popleft()
                if depth >= max_hops:
                    continue
                edges = (
                    self.in_edges.get(cur, ())
                    if side == "incoming"
                    else self.out_edges.get(cur, ())
                )
                for edge in edges:
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    nxt = edge.src_id if side == "incoming" else edge.dst_id
                    if nxt in trail:
                        continue
                    if nxt not in visited_nodes and len(visited_nodes) >= max_nodes:
                        truncated = True
                        break
                    visited_nodes.setdefault(nxt, self._node_dict(nxt))
                    edge_kinds_seen.add(edge.edge_kind)
                    collected_edges.append(
                        {
                            "src_id": edge.src_id,
                            "dst_id": edge.dst_id,
                            "edge_kind": edge.edge_kind,
                            "line": edge.line,
                            "confidence": edge.confidence,
                            "detail": edge.detail,
                        }
                    )
                    nxt_trail = [*trail, nxt]
                    if nxt not in seen_side:
                        seen_side.add(nxt)
                        if len(paths) < 40:
                            ordered = list(reversed(nxt_trail)) if side == "incoming" else nxt_trail
                            paths.append(
                                [
                                    f"{self.symbols[sid].file_path}:{self.symbols[sid].line_start} {self.symbols[sid].qualified_name}"
                                    for sid in ordered
                                ]
                            )
                        queue.append((nxt, depth + 1, nxt_trail))

        guards: list[dict[str, Any]] = []
        for sid in list(visited_nodes)[:25]:
            node = self.symbols[sid]
            lines = self._read_lines(node.file_path)
            if lines:
                guards.extend(
                    _extract_guards_from_lines(
                        node.file_path, node.qualified_name, lines, node.line_start, node.line_end
                    )[:4]
                )
        return {
            "found": True,
            "root": self._node_dict(root_id),
            "nodes": list(visited_nodes.values()),
            "edges": collected_edges,
            "paths": paths,
            "edge_kinds": sorted(edge_kinds_seen),
            "guards": guards[:30],
            "truncated": truncated,
        }

    def trace_multi_hop_chains(
        self,
        entrypoints: Iterable[dict[str, Any] | str] = (),
        sinks: Iterable[dict[str, Any]] = (),
        *,
        max_hops: int = 8,
        max_chains: int = 60,
        include_polymorphic: bool = True,
    ) -> list[TracedCallChain]:
        ep_ids: set[str] = {sid for sid, sym in self.symbols.items() if sym.is_entrypoint}
        ep_labels: dict[str, str] = {}
        for item in entrypoints:
            if isinstance(item, dict):
                fpath = _normalize_rel(item.get("file_path"))
                line = int(item.get("line") or item.get("line_start") or 0)
                sym_name = str(item.get("symbol") or item.get("name") or "")
                matched = None
                if fpath and line:
                    matched = self._enclosing_symbol(fpath, line)
                if matched is None and sym_name:
                    ids = self._resolve_root_symbols(sym_name, fpath or None)
                    matched = self.symbols[ids[0]] if ids else None
                if matched is not None:
                    ep_ids.add(matched.symbol_id)
                    ep_labels.setdefault(matched.symbol_id, sym_name or matched.qualified_name)
            elif isinstance(item, str) and item in self.symbols:
                ep_ids.add(item)

        best_by_key: dict[tuple[str, str, str], tuple[tuple[Any, ...], TracedCallChain]] = {}
        for sink in sinks:
            sink_file = _normalize_rel(sink.get("file_path"))
            sink_line = int(sink.get("line") or sink.get("line_start") or 1)
            if not sink_file or TEST_PATH.search(sink_file):
                continue
            sink_node = self._enclosing_symbol(sink_file, sink_line)
            if sink_node is None:
                continue
            pattern_id = str(sink.get("pattern_id") or sink.get("rule_id") or "sink")
            cwe_id = sink.get("cwe_id")
            severity = str(sink.get("severity") or "high").lower()
            sink_label = f"{sink_file}:{sink_line} {pattern_id}"

            # Weighted sink-upward search (Dijkstra-style best-first over max_hops edges).
            heap: list[tuple[float, int, str, list[tuple[str, str]]]] = [
                (0.0, 0, sink_node.symbol_id, [(sink_node.symbol_id, "sink")])
            ]
            best_cost: dict[str, float] = {sink_node.symbol_id: 0.0}
            found_for_sink = 0
            while heap and found_for_sink < 6:
                cost, depth, cur, trail = heapq.heappop(heap)
                if cur in ep_ids and (depth > 0 or sink_node.symbol_id in ep_ids):
                    # trail is sink -> ... -> ep; reverse to ep -> ... -> sink
                    ordered = list(reversed(trail))
                    hops: list[dict[str, Any]] = []
                    edge_kinds: list[str] = []
                    files: list[str] = []
                    guards: list[dict[str, Any]] = []
                    for idx, (sid, ekind) in enumerate(ordered):
                        s = self.symbols[sid]
                        hop_kind = "entrypoint" if idx == 0 else ekind
                        if idx > 0:
                            edge_kinds.append(ekind)
                        hops.append(
                            {
                                "symbol_id": sid,
                                "symbol": s.qualified_name,
                                "file_path": s.file_path,
                                "line": sink_line if idx == len(ordered) - 1 else s.line_start,
                                "line_start": s.line_start,
                                "line_end": s.line_end,
                                "edge_kind": hop_kind,
                            }
                        )
                        if s.file_path not in files:
                            files.append(s.file_path)
                        lines = self._read_lines(s.file_path)
                        if lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    s.file_path, s.qualified_name, lines, s.line_start, s.line_end
                                )[:4]
                            )
                    # Include guards from FastAPI Depends / middleware attached to the entrypoint.
                    ep_id = ordered[0][0]
                    for mw_id in self._route_middleware.get(ep_id, ()):
                        mw_sym = self.symbols[mw_id]
                        mw_lines = self._read_lines(mw_sym.file_path)
                        if mw_lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    mw_sym.file_path,
                                    mw_sym.qualified_name,
                                    mw_lines,
                                    mw_sym.line_start,
                                    mw_sym.line_end,
                                )[:3]
                            )

                    ep_sym = self.symbols[ep_id]
                    ep_label = ep_labels.get(ep_id, ep_sym.qualified_name)
                    chain_id = hashlib.sha256(
                        f"{ep_id}->{sink_node.symbol_id}:{sink_line}:{pattern_id}".encode()
                    ).hexdigest()[:12]
                    has_ambig = any(k == "ambiguous_candidate" for k in edge_kinds)
                    is_cross_dir = len({posixpath.dirname(f) for f in files}) >= 2
                    rank_key = (
                        -_SEVERITY_RANK.get(severity, 1),
                        0 if is_cross_dir else 1,
                        1 if has_ambig else 0,
                        len(hops),
                        chain_id,
                    )
                    chain = TracedCallChain(
                        chain_id=chain_id,
                        entrypoint_id=ep_id,
                        entrypoint_label=ep_label,
                        entrypoint_file=ep_sym.file_path,
                        sink_id=sink_node.symbol_id,
                        sink_label=sink_label,
                        sink_file=sink_file,
                        sink_line=sink_line,
                        hops=hops,
                        files=files,
                        edge_kinds=edge_kinds,
                        guards_along_chain=guards[:24],
                        hop_count=len(hops),
                        cwe_id=cwe_id,
                        pattern_id=pattern_id,
                        severity=severity,
                    )
                    dedup_key = (ep_id, sink_node.symbol_id, pattern_id)
                    existing = best_by_key.get(dedup_key)
                    if existing is None or rank_key < existing[0]:
                        best_by_key[dedup_key] = (rank_key, chain)
                    found_for_sink += 1
                    if depth == 0:
                        continue
                if depth >= max_hops:
                    continue
                for edge in self.in_edges.get(cur, ()):
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    prev = edge.src_id
                    if any(s == prev for s, _ in trail):
                        continue
                    new_cost = cost + _EDGE_COST.get(edge.edge_kind, 1.5)
                    # Allow up to slight relaxation so polymorphic/DI bridges aren't shadowed by one dead edge.
                    if prev in best_cost and new_cost > best_cost[prev] + 0.01:
                        continue
                    best_cost[prev] = min(best_cost.get(prev, new_cost), new_cost)
                    # Record edge_kind on the `cur` hop when reversing to ep->...->sink.
                    updated_trail = [*trail[:-1], (cur, edge.edge_kind), (prev, "entrypoint")]
                    heapq.heappush(heap, (new_cost, depth + 1, prev, updated_trail))

        ranked = sorted(best_by_key.values(), key=lambda pair: pair[0])
        return [chain for _, chain in ranked[:max_chains]]

    def _reverse_topo_sccs(self, node_ids: set[str]) -> list[str]:
        """Return sink-reachable subgraph symbols in callee-before-caller order (Tarjan SCC)."""
        adj: dict[str, list[str]] = {
            nid: sorted(
                {
                    e.dst_id
                    for e in self.out_edges.get(nid, ())
                    if e.dst_id in node_ids and e.dst_id != nid
                }
            )
            for nid in sorted(node_ids)
        }
        index_counter = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        order: list[str] = []

        def strongconnect(v: str) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlink[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack.add(v)
            for w in adj.get(v, ()):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                order.extend(sorted(comp))

        for v in sorted(node_ids):
            if v not in indices:
                strongconnect(v)
        # Tarjan emits sinks/callees first when traversing caller -> callee edges!
        return order

    def compute_compositional_summaries(
        self,
        chains: Iterable[TracedCallChain],
        *,
        semantic_cache: Any | None = None,
        project_key: str = "",
        llm_summarizer: Callable[[dict[str, Any], str, list[dict[str, Any]]], dict[str, Any] | None]
        | None = None,
        max_llm_calls: int = 12,
    ) -> dict[str, CompositionalSummaryRecord]:
        chain_list = list(chains)
        if not chain_list:
            return {}
        subgraph_ids: set[str] = set()
        ambiguous_nodes: set[str] = set()
        for chain in chain_list:
            hops = chain.hops
            for idx, hop in enumerate(hops):
                sid = hop.get("symbol_id")
                if sid and sid in self.symbols:
                    subgraph_ids.add(sid)
                    if idx + 1 < len(hops) and hops[idx + 1].get("edge_kind") in {
                        "ambiguous_candidate",
                        "event_topic",
                    }:
                        ambiguous_nodes.add(sid)

        ordered = self._reverse_topo_sccs(subgraph_ids)
        summaries: dict[str, CompositionalSummaryRecord] = {}
        llm_calls = 0

        for sid in ordered:
            sym = self.symbols[sid]
            lines = self._read_lines(sym.file_path)
            raw_body = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
            content_sha = hashlib.sha256(raw_body.encode("utf-8", "replace")).hexdigest()
            callee_ids = sorted(
                {e.dst_id for e in self.out_edges.get(sid, ()) if e.dst_id in summaries}
            )
            callee_payload = "|".join(
                f"{self.symbols[cid].qualified_name}:{summaries[cid].content_sha256}:{summaries[cid].callee_summary_sha256}"
                for cid in callee_ids
            )
            callee_sha = hashlib.sha256(callee_payload.encode("utf-8")).hexdigest()
            sym_key = f"{sym.file_path}::{sym.qualified_name}"
            is_ambiguous = sid in ambiguous_nodes or bool(_DYNAMIC_DISPATCH_RE.search(raw_body))

            cached = None
            if semantic_cache is not None:
                cached = semantic_cache.get_summary(sym_key, content_sha, callee_sha)
            if isinstance(cached, dict) and cached.get("symbol_key"):
                summaries[sid] = CompositionalSummaryRecord(
                    symbol_key=str(cached["symbol_key"]),
                    file_path=str(cached.get("file_path") or sym.file_path),
                    line_start=int(cached.get("line_start") or sym.line_start),
                    line_end=int(cached.get("line_end") or sym.line_end),
                    signature=str(cached.get("signature") or sym.signature),
                    content_sha256=str(cached.get("content_sha256") or content_sha),
                    callee_summary_sha256=str(cached.get("callee_summary_sha256") or callee_sha),
                    tainted_params_to_sink=list(cached.get("tainted_params_to_sink") or ()),
                    tainted_params_to_return=list(cached.get("tainted_params_to_return") or ()),
                    sanitizers=list(cached.get("sanitizers") or ()),
                    auth_checks=list(cached.get("auth_checks") or ()),
                    sinks_reached=list(cached.get("sinks_reached") or ()),
                    tier=str(cached.get("tier") or "ast"),
                    is_ambiguous_bridge=bool(cached.get("is_ambiguous_bridge", is_ambiguous)),
                )
                continue

            rec = self._tier1_ast_summary(
                sym,
                raw_body,
                sym_key,
                content_sha,
                callee_sha,
                [summaries[cid] for cid in callee_ids],
                is_ambiguous,
            )
            if is_ambiguous and llm_summarizer is not None and llm_calls < max_llm_calls:
                llm_calls += 1
                meta = {
                    "symbol_key": sym_key,
                    "file_path": sym.file_path,
                    "line_start": sym.line_start,
                    "line_end": sym.line_end,
                    "signature": sym.signature,
                }
                llm_out = llm_summarizer(
                    meta, raw_body, [summaries[cid].to_dict() for cid in callee_ids]
                )
                if isinstance(llm_out, Mapping):
                    rec = _merge_llm_summary(rec, llm_out)
            if semantic_cache is not None:
                semantic_cache.put_summary(
                    sym_key,
                    content_sha,
                    rec.to_dict(),
                    callee_sha,
                    project_key=project_key,
                    tier=rec.tier,
                )
            summaries[sid] = rec

        return {rec.symbol_key: rec for rec in summaries.values()}

    def _tier1_ast_summary(
        self,
        sym: _SymbolNode,
        raw_body: str,
        sym_key: str,
        content_sha: str,
        callee_sha: str,
        callee_summaries: list[CompositionalSummaryRecord],
        is_ambiguous: bool,
    ) -> CompositionalSummaryRecord:
        params = _extract_param_names(sym.signature, sym.language)
        local_sinks = [name for name, pat in _DANGEROUS_SINK_PATTERNS if pat.search(raw_body)]
        sinks_reached = list(
            dict.fromkeys([*local_sinks, *(s for c in callee_summaries for s in c.sinks_reached)])
        )

        sanitizers: list[str] = []
        auth_checks: list[str] = []
        for line in raw_body.splitlines():
            if _AUTH_GUARD_RE.search(line):
                auth_checks.append(line.strip()[:120])
            if _SANITIZER_RE.search(line):
                sanitizers.append(line.strip()[:120])

        tainted_to_sink: list[str] = []
        tainted_to_return: list[str] = []
        if sym.language == "python" and raw_body.strip():
            py_t_sink, py_t_ret = _analyze_python_param_flow(raw_body, params, sinks_reached)
            tainted_to_sink.extend(py_t_sink)
            tainted_to_return.extend(py_t_ret)
        else:
            for p in params:
                pat = re.compile(rf"\b{re.escape(p)}\b")
                if sinks_reached and pat.search(raw_body):
                    tainted_to_sink.append(p)
                if re.search(rf"\breturn\b[^;\n]*\b{re.escape(p)}\b", raw_body):
                    tainted_to_return.append(p)

        # Propagate sink taint if caller forwards param to a callee that has tainted_params_to_sink.
        if any(c.tainted_params_to_sink for c in callee_summaries):
            for p in params:
                if p not in tainted_to_sink and re.search(rf"\b{re.escape(p)}\b", raw_body):
                    tainted_to_sink.append(p)

        return CompositionalSummaryRecord(
            symbol_key=sym_key,
            file_path=sym.file_path,
            line_start=sym.line_start,
            line_end=sym.line_end,
            signature=sym.signature,
            content_sha256=content_sha,
            callee_summary_sha256=callee_sha,
            tainted_params_to_sink=sorted(set(tainted_to_sink)),
            tainted_params_to_return=sorted(set(tainted_to_return)),
            sanitizers=list(dict.fromkeys(sanitizers))[:8],
            auth_checks=list(dict.fromkeys(auth_checks))[:8],
            sinks_reached=sinks_reached[:12],
            tier="ast",
            is_ambiguous_bridge=is_ambiguous,
        )

    def build_call_chain_packet(
        self,
        chain: TracedCallChain,
        summaries: Mapping[str, CompositionalSummaryRecord] | None = None,
        *,
        max_lines_per_hop: int = 80,
        max_total_chars: int = 16000,
    ) -> dict[str, Any]:
        sum_map = summaries or {}
        hop_packets: list[dict[str, Any]] = []
        used_chars = 0
        truncated = False
        for idx, hop in enumerate(chain.hops):
            sid = hop.get("symbol_id")
            node = self.symbols.get(sid) if sid else None
            if node is not None:
                body, start, end = self._symbol_source(node, max_lines=max_lines_per_hop)
                sym_key = f"{node.file_path}::{node.qualified_name}"
            else:
                body, start, end = (
                    "",
                    int(hop.get("line_start") or hop.get("line") or 1),
                    int(hop.get("line_end") or hop.get("line") or 1),
                )
                sym_key = f"{hop.get('file_path')}::{hop.get('symbol')}"
            remaining = max_total_chars - used_chars
            if remaining <= 200:
                truncated = True
                break
            if len(body) > remaining:
                body = body[: max(0, remaining - 20)].rstrip() + "\n... [truncated]"
                truncated = True
            used_chars += len(body)
            rec = sum_map.get(sym_key)
            entry: dict[str, Any] = {
                "step": idx + 1,
                "edge_kind": hop.get("edge_kind", "direct"),
                "symbol": hop.get("symbol"),
                "file_path": hop.get("file_path"),
                "line_start": start,
                "line_end": end,
                "code": body,
            }
            if rec is not None:
                entry["summary"] = {
                    "tainted_params_to_sink": rec.tainted_params_to_sink,
                    "tainted_params_to_return": rec.tainted_params_to_return,
                    "sanitizers": rec.sanitizers,
                    "auth_checks": rec.auth_checks,
                    "sinks_reached": rec.sinks_reached,
                    "tier": rec.tier,
                }
            hop_packets.append(entry)
        return {
            "chain_id": chain.chain_id,
            "cwe_id": chain.cwe_id,
            "pattern_id": chain.pattern_id,
            "severity": chain.severity,
            "hop_count": chain.hop_count,
            "edge_kinds": list(chain.edge_kinds),
            "files": list(chain.files),
            "guards_along_chain": list(chain.guards_along_chain),
            "hops": hop_packets,
            "truncated": truncated,
        }

    async def disambiguate_with_lsp(
        self, intelligence: Any, symbol_name: str, file_path: str
    ) -> list[dict[str, Any]]:
        if intelligence is None:
            return []
        nav = await intelligence.symbol_nav("goto_definition", symbol_name, file_path=file_path)
        results = list(nav.get("results") or ()) if isinstance(nav, dict) else []
        if not results:
            return []
        src_ids = self._resolve_root_symbols(symbol_name, file_path)
        for item in results[:4]:
            dst_file = _normalize_rel(item.get("file_path"))
            dst_line = int(item.get("line_start") or 0)
            if not dst_file or not dst_line:
                continue
            dst_node = self._enclosing_symbol(dst_file, dst_line)
            if dst_node and src_ids:
                self._add_edge(
                    SupergraphEdge(
                        src_id=src_ids[0],
                        dst_id=dst_node.symbol_id,
                        edge_kind="direct",
                        line=dst_line,
                        confidence=0.98,
                        detail="lsp_disambiguated",
                    )
                )
        return results


def _merge_llm_summary(
    base: CompositionalSummaryRecord, llm_out: Mapping[str, Any]
) -> CompositionalSummaryRecord:
    return CompositionalSummaryRecord(
        symbol_key=base.symbol_key,
        file_path=base.file_path,
        line_start=base.line_start,
        line_end=base.line_end,
        signature=base.signature,
        content_sha256=base.content_sha256,
        callee_summary_sha256=base.callee_summary_sha256,
        tainted_params_to_sink=sorted(
            set(base.tainted_params_to_sink)
            | {str(x) for x in (llm_out.get("tainted_params_to_sink") or ())}
        ),
        tainted_params_to_return=sorted(
            set(base.tainted_params_to_return)
            | {str(x) for x in (llm_out.get("tainted_params_to_return") or ())}
        ),
        sanitizers=list(
            dict.fromkeys([*base.sanitizers, *(str(x) for x in (llm_out.get("sanitizers") or ()))])
        )[:10],
        auth_checks=list(
            dict.fromkeys(
                [*base.auth_checks, *(str(x) for x in (llm_out.get("auth_checks") or ()))]
            )
        )[:10],
        sinks_reached=list(
            dict.fromkeys(
                [*base.sinks_reached, *(str(x) for x in (llm_out.get("sinks_reached") or ()))]
            )
        )[:12],
        tier="llm",
        is_ambiguous_bridge=base.is_ambiguous_bridge,
    )


def _analyze_python_param_flow(
    raw_body: str, params: list[str], sinks_reached: list[str]
) -> tuple[list[str], list[str]]:
    import textwrap

    dedented = textwrap.dedent(raw_body)
    try:
        tree = ast.parse(dedented)
    except SyntaxError:
        t_sink = [
            p for p in params if sinks_reached and re.search(rf"\b{re.escape(p)}\b", raw_body)
        ]
        t_ret = [p for p in params if re.search(rf"\breturn\b[^\n]*\b{re.escape(p)}\b", raw_body)]
        return t_sink, t_ret

    tainted_vars: dict[str, set[str]] = {p: {p} for p in params}
    to_sink: set[str] = set()
    to_ret: set[str] = set()

    def expr_origins(node: ast.AST | None) -> set[str]:
        if node is None:
            return set()
        origins: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in tainted_vars:
                origins.update(tainted_vars[sub.id])
        return origins

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            rhs = expr_origins(node.value)
            if rhs:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tainted_vars.setdefault(tgt.id, set()).update(rhs)
        elif isinstance(node, ast.Return):
            to_ret.update(expr_origins(node.value))
        elif isinstance(node, ast.Call):
            origins = set()
            for arg in node.args:
                origins.update(expr_origins(arg))
            for kw in node.keywords:
                if kw.arg != "shell":
                    origins.update(expr_origins(kw.value))
            if origins and sinks_reached:
                to_sink.update(origins)

    return sorted(to_sink), sorted(to_ret)


__all__ = [
    "GENERIC_UTILITY_NAMES",
    "CallSupergraph",
    "CompositionalSummaryRecord",
    "EdgeKind",
    "SupergraphEdge",
    "TracedCallChain",
]
