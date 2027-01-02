"""Core symbolic IR models, constants, redaction, and numeric-var helpers."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from app.utils.redaction import redact_secrets

from . import _sp_attr

ProofStatus = Literal["sat_bypass_proven", "unsat_guarded", "unknown"]
SolverKind = Literal["z3", "python_fallback"]

_MAX_FIELD_CHARS = 240
_MAX_PATTERN_LEN = 256
_MAX_RE_DEPTH = 12
_MAX_RE_NODES = 256
_MAX_QUANTIFIER = 64
_INT32_MAX = (1 << 31) - 1
_INT32_MIN = -(1 << 31)

_HOST_PATH_RE = re.compile(
    r"(?:/Users/[^\s'\"/:,]+|/home/[^\s'\"/:,]+|/private/var/folders/[^\s'\":,]+|"
    r"/var/folders/[^\s'\":,]+|[A-Za-z]:\\Users\\[^\s'\"\\:,]+)"
)
_Z3_UNICODE_ESC_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")

_SINK_KIND_ALIASES: dict[str, str] = {
    "path": "path_traversal",
    "path_io": "path_traversal",
    "path_traversal": "path_traversal",
    "file": "path_traversal",
    "lfi": "path_traversal",
    "sql": "sql_injection",
    "sqli": "sql_injection",
    "sql_exec": "sql_injection",
    "sql_injection": "sql_injection",
    "xss": "xss",
    "html": "xss",
    "dom_xss": "xss",
    "ssrf": "ssrf",
    "cmd": "command_injection",
    "cmd_exec": "command_injection",
    "command": "command_injection",
    "command_injection": "command_injection",
    "rce": "command_injection",
    "code_eval": "command_injection",
    "el": "command_injection",
    "redirect": "open_redirect",
    "open_redirect": "open_redirect",
    "url_redirect": "open_redirect",
    "regex": "regex_validation",
    "regex_validation": "regex_validation",
    "allowlist": "regex_validation",
    "ssti": "ssti",
    "template": "ssti",
    "numeric": "numeric_logic",
    "numeric_logic": "numeric_logic",
    "business_logic": "business_logic",
    "negative_amount": "negative_amount",
    "integer_overflow": "integer_overflow",
    "overflow": "integer_overflow",
    "amount": "business_logic",
    "price": "business_logic",
}

_NUMERIC_SINKS = frozenset(
    {"numeric_logic", "business_logic", "negative_amount", "integer_overflow"}
)

_STRING_CANDIDATES: dict[str, tuple[str, ...]] = {
    "path_traversal": (
        "....//etc/passwd",
        "....//",
        "..././",
        "../etc/passwd",
        "..\\etc\\passwd",
        "../",
        "..;",
        "a/../etc/passwd",
        "/var/data/../etc/passwd",
        "/var/data_evil/secret",
        "a\x00",
    ),
    "sql_injection": (
        "1'/**/OR/**/1=1--",
        "'/**/OR/**/1=1--",
        "'OR'1'='1",
        "1'OR1=1",
        "1'/*x*/OR/*x*/1=1--",
        "1'UNION/**/SELECT/**/1--",
        "';--",
        "'--",
        "1;DROP/**/TABLE/**/u--",
        "' OR '1'='1",
    ),
    "xss": (
        "<scr<script>ipt>alert(1)</scr</script>ipt>",
        "<script>alert(1)</script>",
        "<svg/onload=alert(1)>",
        "<img/src=x/onerror=alert(1)>",
        '"><script>alert(1)</script>',
        "'onfocus='alert(1)",
        "javascript:alert(1)",
        "<>",
    ),
    "command_injection": (
        "a\nid",
        "abc\n;id",
        "valid\n",
        ";id",
        "&&id",
        "||id",
        "|id",
        "$(id)",
        "`id`",
        "a;id",
        "a\x00",
    ),
    "open_redirect": (
        "//evil.com",
        "\\\\evil.com",
        "/\\evil.com",
        "https://example.com.evil.com/",
        "https://evil.com/",
        "/ok\r\nX-Test:1",
        "javascript:alert(1)",
        "a\n",
    ),
    "ssrf": (
        "http://127.1/",
        "http://2130706433/",
        "http://[::ffff:127.0.0.1]/",
        "http://169.254.169.254/latest/meta-data/",
        "https://example.com.evil.com/",
        "http://127.0.0.1/",
        "http://localhost/",
        "file:///etc/passwd",
        "2130706433",
        "localhost",
    ),
    "ssti": (
        "{{{{7*7}}}}",
        "{{7*7}}",
        "${7*7}",
        "#{7*7}",
        "<%=7*7%>",
        "{%print(7*7)%}",
        "{{%%print(7*7)%}}",
    ),
    "regex_validation": (
        "valid\n",
        "abc\n;id",
        "a\n",
        "valid\r\n",
        "valid;id",
        "a;id",
        "a'OR1=1",
        "../valid",
        "a<b",
        "a\x00",
    ),
}

# Characters whose total exclusion by a strict anchored allowlist guarantees
# no sink exploit predicate can hold.
_SINK_REQUIRED_TRIGGERS: dict[str, tuple[str, ...]] = {
    "path_traversal": (".", "/", "\\", ";", "\x00"),
    "sql_injection": ("'", ";", "-", "/", "*"),
    "xss": ("<", ">", ":", '"', "'", "="),
    "command_injection": (";", "&", "|", "$", "`", "\n", "\r", "\x00"),
    "open_redirect": ("/", "\\", "\r", "\n", ":", "."),
    "ssrf": (".", ":", "/", "0", "l"),
    "ssti": ("{", "}", "$", "#", "<", "%"),
    "regex_validation": ("\n", "\r", ";", "'", "<", ".", "/", "\x00"),
}

_COMPARE_OP_MAP: dict[type[ast.cmpop], str] = {
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
    ast.Eq: "==",
    ast.NotEq: "!=",
}
_NEGATE_CMP: dict[str, str] = {
    "<": ">=",
    "<=": ">",
    ">": "<=",
    ">=": "<",
    "==": "!=",
    "!=": "==",
}
_BIN_OP_MAP: dict[type[ast.operator], str] = {
    ast.Add: "+",
    ast.Sub: "-",
    ast.Mult: "*",
    ast.FloorDiv: "//",
    ast.Mod: "%",
}
_PYTHON_LANGS = frozenset({"python", "py", "python3"})


class _UnsupportedConstraint(Exception):
    """Raised internally when a predicate or regex exceeds bounded symbolic encoding."""


@dataclass(slots=True, frozen=True)
class ConstraintPredicate:
    """Compact symbolic IR predicate or transform node."""

    pred_id: str
    kind: str
    var: str
    value: Any = None
    op: str = ""
    flags: str = ""
    negated: bool = False
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pred_id": self.pred_id,
            "kind": self.kind,
            "var": self.var,
            "value": _json_safe(self.value),
            "op": self.op,
            "flags": self.flags,
            "negated": self.negated,
            "raw": _redact_str(self.raw),
        }


@dataclass(slots=True)
class PathConstraintSet:
    """Extracted path constraints and ordered input transforms for a code snippet."""

    var_name: str
    var_type: Literal["string", "int", "mixed"] = "string"
    language: str = "python"
    predicates: list[ConstraintPredicate] = field(default_factory=list)
    transforms: list[ConstraintPredicate] = field(default_factory=list)
    numeric_vars: list[str] = field(default_factory=list)
    has_unsupported: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "var_name": self.var_name,
            "var_type": self.var_type,
            "language": self.language,
            "predicates": [p.to_dict() for p in self.predicates],
            "transforms": [t.to_dict() for t in self.transforms],
            "numeric_vars": list(self.numeric_vars),
            "has_unsupported": self.has_unsupported,
            "notes": [_redact_str(n) for n in self.notes],
        }


@dataclass(slots=True, frozen=True)
class SymbolicProofResult:
    """Result of solving a PathConstraintSet for a target sink."""

    status: ProofStatus
    solver: SolverKind
    witness_input: str | dict[str, Any] | None
    unsat_core: list[str]
    sink_kind: str
    predicates_count: int
    elapsed_ms: float
    notes: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        safe_witness: Any
        if isinstance(self.witness_input, str):
            safe_witness = _redact_witness(self.witness_input)
        elif isinstance(self.witness_input, dict):
            safe_witness = {str(k): _json_safe(v) for k, v in self.witness_input.items()}
        else:
            safe_witness = None
        return {
            "status": self.status,
            "solver": self.solver,
            "witness_input": safe_witness,
            "unsat_core": [_redact_str(c, 120) for c in self.unsat_core],
            "sink_kind": self.sink_kind,
            "predicates_count": self.predicates_count,
            "elapsed_ms": round(float(self.elapsed_ms), 3),
            "notes": [_redact_str(n) for n in self.notes],
            "reason": _redact_str(self.reason, 400),
        }


def _json_safe(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, (list, tuple)):
        return [_json_safe(item) for item in val]
    if isinstance(val, dict):
        return {str(k): _json_safe(v) for k, v in val.items()}
    return str(val)


def _redact_str(value: str, max_chars: int = _MAX_FIELD_CHARS) -> str:
    text: str = _sp_attr("redact_secrets", redact_secrets)(value or "")
    text = _HOST_PATH_RE.sub("[HOST_PATH]", text)
    if len(text) > max_chars:
        return text[: max_chars - 14] + "...[truncated]"
    return text


def _redact_witness(value: str) -> str:
    text: str = _sp_attr("redact_secrets", redact_secrets)(value)
    text = _HOST_PATH_RE.sub("[HOST_PATH]", text)
    if len(text) > _MAX_FIELD_CHARS:
        return text[: _MAX_FIELD_CHARS - 14] + "...[truncated]"
    return text


def _canonical_sink_kind(sink_kind: str) -> str:
    key = (sink_kind or "").strip().lower()
    aliases: dict[str, str] = _sp_attr("_SINK_KIND_ALIASES", _SINK_KIND_ALIASES)
    return aliases.get(key, key or "regex_validation")


def _unescape_z3_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0 <= code <= 0x10FFFF:
            return chr(code)
        return match.group(0)

    return _Z3_UNICODE_ESC_RE.sub(_repl, raw)


def _collect_expr_vars(expr: dict[str, Any]) -> list[str]:
    out: list[str] = []
    stack: list[dict[str, Any]] = [expr]
    while stack:
        cur = stack.pop()
        tag = cur.get("t")
        if tag == "var":
            out.append(str(cur["v"]))
        elif tag in {"neg", "abs"}:
            stack.append(cur["a"])
        elif tag == "bin":
            stack.append(cur["r"])
            stack.append(cur["l"])
    return out


def _is_numeric_mode(constraints: PathConstraintSet, sink_kind: str) -> bool:
    numeric_sinks = _sp_attr("_NUMERIC_SINKS", _NUMERIC_SINKS)
    if sink_kind in numeric_sinks:
        return True
    if constraints.var_type == "int":
        return True
    return False


def _numeric_target_and_inputs(constraints: PathConstraintSet) -> tuple[str, list[str]]:
    assigns = [t for t in constraints.transforms if t.kind == "int_expr_assign"]
    if assigns:
        target = assigns[-1].var
        all_vars: list[str] = []
        for tr in assigns:
            if isinstance(tr.value, dict):
                for vn in _collect_expr_vars(tr.value):
                    if vn not in all_vars:
                        all_vars.append(vn)
        for p in constraints.predicates:
            if p.kind == "int_cmp":
                if isinstance(p.value, dict):
                    for vn in _collect_expr_vars(p.value["lhs"]) + _collect_expr_vars(
                        p.value["rhs"]
                    ):
                        if vn not in all_vars:
                            all_vars.append(vn)
                elif p.var not in all_vars:
                    all_vars.append(p.var)
        assigned_names = {t.var for t in assigns}
        inputs = [v for v in all_vars if v not in assigned_names]
        return target, inputs
    all_vars = list(constraints.numeric_vars)
    if not all_vars:
        all_vars = [constraints.var_name]
    return all_vars[-1], all_vars
