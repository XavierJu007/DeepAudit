"""Z3 SMT + pure-Python fallback path-constraint and sanitizer-bypass prover.

Encodes source-level guards (length bounds, prefix/suffix/substring/membership,
single-pass vs recursive string replacement, anchored vs unanchored regexes,
and integer bounds/arithmetic) into a compact IR and solves for exploit
witnesses or unsatisfiable cores without ever executing untrusted source code.
"""

from __future__ import annotations

import ast
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from app.utils.redaction import redact_secrets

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
    "xss": ("<", ">", ":", '"', "'"),
    "command_injection": (";", "&", "|", "$", "`", "\n", "\r", "\x00"),
    "open_redirect": ("/", "\\", "\r", "\n", ":"),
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
    text = redact_secrets(value or "")
    text = _HOST_PATH_RE.sub("[HOST_PATH]", text)
    if len(text) > max_chars:
        return text[: max_chars - 14] + "...[truncated]"
    return text


def _redact_witness(value: str) -> str:
    text = redact_secrets(value)
    text = _HOST_PATH_RE.sub("[HOST_PATH]", text)
    if len(text) > _MAX_FIELD_CHARS:
        return text[: _MAX_FIELD_CHARS - 14] + "...[truncated]"
    return text


def _canonical_sink_kind(sink_kind: str) -> str:
    key = (sink_kind or "").strip().lower()
    return _SINK_KIND_ALIASES.get(key, key or "regex_validation")


def _unescape_z3_string(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0 <= code <= 0x10FFFF:
            return chr(code)
        return match.group(0)

    return _Z3_UNICODE_ESC_RE.sub(_repl, raw)


# ---------------------------------------------------------------------------
# Bounded safe regex parser (no stdlib private internals, no ReDoS execution)
# ---------------------------------------------------------------------------

@dataclass(slots=True, frozen=True)
class _ParsedRegex:
    node: tuple[Any, ...]
    start_anchor: str  # "", "^", "A"
    end_anchor: str    # "", "$", "Z", "z"
    multiline: bool
    ignorecase: bool
    dotall: bool
    strict_dollar: bool  # True for JS/Go without multiline, or PHP /D or \z/\Z


def _split_top_level_alt_spans(pat: str, start: int, end: int) -> list[tuple[int, int]] | None:
    """Return ``(start, end)`` slice spans when ``pat[start:end]`` has ungrouped top-level ``|``."""
    splits: list[int] = []
    depth = 0
    in_class = False
    first_in_class = False
    i = start
    while i < end:
        ch = pat[i]
        if ch == "\\":
            i += 2
            first_in_class = False
            continue
        if in_class:
            if ch == "]" and not first_in_class:
                in_class = False
            first_in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            first_in_class = True
            i += 1
            if i < end and pat[i] == "^":
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            splits.append(i)
        i += 1
    if not splits:
        return None
    spans: list[tuple[int, int]] = []
    cur = start
    for idx in splits:
        spans.append((cur, idx))
        cur = idx + 1
    spans.append((cur, end))
    return spans


class _RegexParser:
    def __init__(self, pattern: str, *, multiline: bool, ignorecase: bool, dotall: bool, strict_dollar: bool) -> None:
        if len(pattern) > _MAX_PATTERN_LEN:
            raise _UnsupportedConstraint("regex pattern exceeds max length")
        self.pat = pattern
        self.pos = 0
        self.n = len(pattern)
        self.nodes = 0
        self.multiline = multiline
        self.ignorecase = ignorecase
        self.dotall = dotall
        self.strict_dollar = strict_dollar
        self.start_anchor = ""
        self.end_anchor = ""

    def _bump(self) -> None:
        self.nodes += 1
        if self.nodes > _MAX_RE_NODES:
            raise _UnsupportedConstraint("regex AST exceeds max node budget")

    def _strip_branch_anchors(self, start: int, end: int) -> tuple[str, str, int, int]:
        s_anchor = ""
        if self.pat.startswith("\\A", start) and start + 2 <= end:
            s_anchor = "A"
            start += 2
        elif start < end and self.pat[start] == "^":
            s_anchor = "^"
            start += 1

        e_anchor = ""
        if end - start >= 2 and self.pat.endswith("\\z", start, end) and not self._is_escaped(end - 2):
            e_anchor = "z"
            end -= 2
        elif end - start >= 2 and self.pat.endswith("\\Z", start, end) and not self._is_escaped(end - 2):
            e_anchor = "Z"
            end -= 2
        elif end > start and self.pat[end - 1] == "$" and not self._is_escaped(end - 1):
            e_anchor = "$"
            end -= 1
        return s_anchor, e_anchor, start, end

    def parse(self) -> _ParsedRegex:
        while self.pat[self.pos : self.pos + 2] == "(?" and self.pos + 3 < self.n:
            end = self.pat.find(")", self.pos + 2)
            if end == -1:
                break
            flag_str = self.pat[self.pos + 2 : end]
            if not flag_str or any(ch not in "imsau" for ch in flag_str):
                break
            if "m" in flag_str:
                self.multiline = True
                self.strict_dollar = False
            if "i" in flag_str:
                self.ignorecase = True
            if "s" in flag_str:
                self.dotall = True
            self.pos = end + 1

        alt_spans = _split_top_level_alt_spans(self.pat, self.pos, self.n)
        if alt_spans is not None:
            orig_n = self.n
            branches: list[tuple[Any, ...]] = []
            saw_strict_z = False
            for b_start, b_end in alt_spans:
                s_anc, e_anc, inner_start, inner_end = self._strip_branch_anchors(b_start, b_end)
                if e_anc in {"z", "Z"}:
                    saw_strict_z = True
                self.pos = inner_start
                self.n = inner_end
                b_node = self._parse_seq(depth=0)
                if self.pos != self.n:
                    raise _UnsupportedConstraint("unexpected trailing token in regex")
                self._bump()
                branches.append(("anchored", s_anc, e_anc, b_node))
            self.pos = orig_n
            self.n = orig_n
            self._bump()
            return _ParsedRegex(
                node=("alt", tuple(branches)),
                start_anchor="",
                end_anchor="",
                multiline=self.multiline,
                ignorecase=self.ignorecase,
                dotall=self.dotall,
                strict_dollar=self.strict_dollar or saw_strict_z,
            )

        self.start_anchor, self.end_anchor, self.pos, self.n = self._strip_branch_anchors(
            self.pos, self.n
        )
        node = self._parse_alt(depth=0)
        if self.pos != self.n:
            raise _UnsupportedConstraint("unexpected trailing token in regex")
        return _ParsedRegex(
            node=node,
            start_anchor=self.start_anchor,
            end_anchor=self.end_anchor,
            multiline=self.multiline,
            ignorecase=self.ignorecase,
            dotall=self.dotall,
            strict_dollar=self.strict_dollar or self.end_anchor in {"z", "Z"},
        )

    def _is_escaped(self, idx: int) -> bool:
        backslashes = 0
        j = idx - 1
        while j >= 0 and self.pat[j] == "\\":
            backslashes += 1
            j -= 1
        return (backslashes % 2) == 1

    def _parse_alt(self, depth: int) -> tuple[Any, ...]:
        if depth > _MAX_RE_DEPTH:
            raise _UnsupportedConstraint("regex nesting exceeds max depth")
        branches = [self._parse_seq(depth)]
        while self.pos < self.n and self.pat[self.pos] == "|":
            self.pos += 1
            branches.append(self._parse_seq(depth))
        if len(branches) == 1:
            return branches[0]
        self._bump()
        return ("alt", tuple(branches))

    def _parse_seq(self, depth: int) -> tuple[Any, ...]:
        items: list[tuple[Any, ...]] = []
        while self.pos < self.n and self.pat[self.pos] not in "|)":
            atom = self._parse_atom(depth)
            atom = self._parse_quantifier(atom)
            items.append(atom)
        if not items:
            self._bump()
            return ("empty",)
        if len(items) == 1:
            return items[0]
        self._bump()
        return ("seq", tuple(items))

    def _parse_atom(self, depth: int) -> tuple[Any, ...]:
        ch = self.pat[self.pos]
        if ch in "^$":
            raise _UnsupportedConstraint("internal anchors are not supported")
        if ch == "(":
            if self.pat[self.pos : self.pos + 3] == "(?:":
                self.pos += 3
            elif self.pat[self.pos : self.pos + 2] == "(?":
                raise _UnsupportedConstraint("lookaround or inline regex extension unsupported")
            else:
                self.pos += 1
            inner = self._parse_alt(depth + 1)
            if self.pos >= self.n or self.pat[self.pos] != ")":
                raise _UnsupportedConstraint("unclosed regex group")
            self.pos += 1
            return inner
        if ch == "[":
            return self._parse_class()
        if ch == ".":
            self.pos += 1
            self._bump()
            return ("dot", self.dotall)
        if ch == "\\":
            return self._parse_escape()
        self.pos += 1
        self._bump()
        return ("lit", ch)

    def _parse_escape(self) -> tuple[Any, ...]:
        self.pos += 1
        if self.pos >= self.n:
            raise _UnsupportedConstraint("trailing backslash in regex")
        esc = self.pat[self.pos]
        self.pos += 1
        self._bump()
        if esc == "d":
            return ("class", False, (("0", "9"),))
        if esc == "D":
            return ("class", True, (("0", "9"),))
        if esc == "w":
            return ("class", False, (("a", "z"), ("A", "Z"), ("0", "9"), ("_", "_")))
        if esc == "W":
            return ("class", True, (("a", "z"), ("A", "Z"), ("0", "9"), ("_", "_")))
        if esc == "s":
            return ("class", False, ((" ", " "), ("\t", "\t"), ("\n", "\n"), ("\r", "\r"), ("\f", "\f"), ("\v", "\v")))
        if esc == "S":
            return ("class", True, ((" ", " "), ("\t", "\t"), ("\n", "\n"), ("\r", "\r"), ("\f", "\f"), ("\v", "\v")))
        if esc == "n":
            return ("lit", "\n")
        if esc == "r":
            return ("lit", "\r")
        if esc == "t":
            return ("lit", "\t")
        if esc == "x" and self.pos + 2 <= self.n:
            hex_str = self.pat[self.pos : self.pos + 2]
            try:
                val = int(hex_str, 16)
            except ValueError as exc:
                raise _UnsupportedConstraint("invalid hex escape") from exc
            self.pos += 2
            return ("lit", chr(val))
        if esc in "123456789bBAZz":
            raise _UnsupportedConstraint(f"unsupported regex escape \\{esc}")
        return ("lit", esc)

    def _parse_class(self) -> tuple[Any, ...]:
        self.pos += 1  # consume '['
        negated = False
        if self.pos < self.n and self.pat[self.pos] == "^":
            negated = True
            self.pos += 1
        ranges: list[tuple[str, str]] = []
        first = True
        while self.pos < self.n:
            if self.pat[self.pos] == "]" and not first:
                self.pos += 1
                self._bump()
                if not ranges:
                    raise _UnsupportedConstraint("empty character class")
                return ("class", negated, tuple(ranges))
            first = False
            lo_tok = self._read_class_char()
            if isinstance(lo_tok, list):
                ranges.extend(lo_tok)
                continue
            if (
                self.pos + 1 < self.n
                and self.pat[self.pos] == "-"
                and self.pat[self.pos + 1] != "]"
            ):
                self.pos += 1  # consume '-'
                hi_tok = self._read_class_char()
                if isinstance(hi_tok, list) or ord(lo_tok) > ord(hi_tok):
                    raise _UnsupportedConstraint("invalid character range")
                ranges.append((lo_tok, hi_tok))
            else:
                ranges.append((lo_tok, lo_tok))
        raise _UnsupportedConstraint("unclosed character class")

    def _read_class_char(self) -> str | list[tuple[str, str]]:
        if self.pos >= self.n:
            raise _UnsupportedConstraint("unterminated character class")
        ch = self.pat[self.pos]
        self.pos += 1
        if ch != "\\":
            return ch
        if self.pos >= self.n:
            raise _UnsupportedConstraint("trailing escape in character class")
        esc = self.pat[self.pos]
        self.pos += 1
        if esc == "d":
            return [("0", "9")]
        if esc == "w":
            return [("a", "z"), ("A", "Z"), ("0", "9"), ("_", "_")]
        if esc == "s":
            return [(" ", " "), ("\t", "\t"), ("\n", "\n"), ("\r", "\r")]
        if esc == "n":
            return "\n"
        if esc == "r":
            return "\r"
        if esc == "t":
            return "\t"
        if esc == "x" and self.pos + 2 <= self.n:
            hex_str = self.pat[self.pos : self.pos + 2]
            try:
                val = int(hex_str, 16)
            except ValueError as exc:
                raise _UnsupportedConstraint("invalid hex escape in class") from exc
            self.pos += 2
            return chr(val)
        return esc

    def _parse_quantifier(self, atom: tuple[Any, ...]) -> tuple[Any, ...]:
        if self.pos >= self.n:
            return atom
        ch = self.pat[self.pos]
        lo: int
        hi: int | None
        if ch == "*":
            lo, hi = 0, None
            self.pos += 1
        elif ch == "+":
            lo, hi = 1, None
            self.pos += 1
        elif ch == "?":
            lo, hi = 0, 1
            self.pos += 1
        elif ch == "{":
            m = re.match(r"\{(\d+)(?:,(\d*))?\}", self.pat[self.pos : self.n])
            if not m:
                return atom
            lo = int(m.group(1))
            if m.group(2) is None:
                hi = lo
            elif m.group(2) == "":
                hi = None
            else:
                hi = int(m.group(2))
            if lo > _MAX_QUANTIFIER or (hi is not None and (hi > _MAX_QUANTIFIER or hi < lo)):
                raise _UnsupportedConstraint("regex quantifier bound exceeds limit")
            self.pos += m.end()
        else:
            return atom
        # Non-greedy modifier '?' does not change match language membership.
        if self.pos < self.n and self.pat[self.pos] == "?":
            self.pos += 1
        self._bump()
        return ("rep", atom, lo, hi)


def _parse_regex_predicate(pred: ConstraintPredicate, language: str) -> _ParsedRegex:
    pattern = str(pred.value or "")
    flags = pred.flags or ""
    lang_norm = (language or "").strip().lower()
    multiline = "m" in flags
    ignorecase = "i" in flags
    dotall = "s" in flags
    # In Python, PHP (without /D), and Java regex, '$' matches before a trailing '\n'.
    # In JS and Go RE2 (without multiline), '$' matches strictly at end-of-string.
    strict_dollar = (lang_norm in {"js", "javascript", "ts", "typescript", "go", "golang"} and not multiline) or (
        "D" in flags
    )
    return _RegexParser(
        pattern,
        multiline=multiline,
        ignorecase=ignorecase,
        dotall=dotall,
        strict_dollar=strict_dollar,
    ).parse()


def _node_allows_char(node: tuple[Any, ...], ch: str, ignorecase: bool) -> bool:
    tag = node[0]
    if tag == "empty":
        return False
    if tag == "lit":
        lit = node[1]
        return bool(ch.lower() == lit.lower() if ignorecase else ch == lit)
    if tag == "dot":
        return True if node[1] else ch != "\n"
    if tag == "class":
        negated, ranges = node[1], node[2]
        code = ord(ch)
        hit = False
        for lo, hi in ranges:
            if ord(lo) <= code <= ord(hi):
                hit = True
                break
            if ignorecase and ch.isalpha():
                lc = ord(ch.lower())
                uc = ord(ch.upper())
                if ord(lo) <= lc <= ord(hi) or ord(lo) <= uc <= ord(hi):
                    hit = True
                    break
        return (not hit) if negated else hit
    if tag == "seq":
        return any(_node_allows_char(item, ch, ignorecase) for item in node[1])
    if tag == "alt":
        return any(_node_allows_char(branch, ch, ignorecase) for branch in node[1])
    if tag == "rep":
        return _node_allows_char(node[1], ch, ignorecase)
    if tag == "anchored":
        return _node_allows_char(node[3], ch, ignorecase)
    return True


def _branch_is_strictly_anchored(
    start_anchor: str,
    end_anchor: str,
    parsed: _ParsedRegex,
    pred_kind: str,
) -> bool:
    if pred_kind == "regex_fullmatch":
        return not parsed.multiline
    if parsed.multiline:
        return False
    if start_anchor not in {"^", "A"} and pred_kind == "regex_search":
        return False
    if end_anchor in {"z", "Z"}:
        return end_anchor == "z" or parsed.strict_dollar
    if end_anchor == "$":
        return parsed.strict_dollar
    return False


def _regex_is_strictly_anchored(parsed: _ParsedRegex, pred_kind: str) -> bool:
    if pred_kind == "regex_fullmatch":
        return not parsed.multiline
    if parsed.node[0] == "alt" and parsed.node[1] and all(b[0] == "anchored" for b in parsed.node[1]):
        return all(
            _branch_is_strictly_anchored(b[1], b[2], parsed, pred_kind)
            for b in parsed.node[1]
        )
    return _branch_is_strictly_anchored(parsed.start_anchor, parsed.end_anchor, parsed, pred_kind)


def _matches_node_positions(node: tuple[Any, ...], text: str, pos: int, ignorecase: bool, steps: list[int]) -> set[int]:
    """Bounded NFA-style position matcher avoiding catastrophic regex backtracking."""
    steps[0] += 1
    if steps[0] > 4096:
        raise _UnsupportedConstraint("fallback regex matching step limit exceeded")
    tag = node[0]
    if tag == "empty":
        return {pos}
    if tag == "lit":
        if pos < len(text):
            ch = text[pos]
            lit = node[1]
            if (ch.lower() == lit.lower()) if ignorecase else (ch == lit):
                return {pos + 1}
        return set()
    if tag == "dot":
        if pos < len(text) and (node[1] or text[pos] != "\n"):
            return {pos + 1}
        return set()
    if tag == "class":
        if pos < len(text) and _node_allows_char(node, text[pos], ignorecase):
            return {pos + 1}
        return set()
    if tag == "seq":
        cur = {pos}
        for item in node[1]:
            nxt: set[int] = set()
            for p in cur:
                nxt.update(_matches_node_positions(item, text, p, ignorecase, steps))
            cur = nxt
            if not cur:
                break
        return cur
    if tag == "alt":
        out: set[int] = set()
        for branch in node[1]:
            out.update(_matches_node_positions(branch, text, pos, ignorecase, steps))
        return out
    if tag == "rep":
        atom, lo, hi = node[1], node[2], node[3]
        cur = {pos}
        accepted: set[int] = set()
        if lo == 0:
            accepted.update(cur)
        limit = hi if hi is not None else len(text) - pos + 1
        for count in range(1, limit + 1):
            nxt = set()
            for p in cur:
                nxt.update(_matches_node_positions(atom, text, p, ignorecase, steps))
            nxt -= cur if hi is None and count > lo else set()
            if not nxt:
                break
            cur = nxt
            if count >= lo:
                accepted.update(cur)
        return accepted
    if tag == "anchored":
        return _matches_node_positions(node[3], text, pos, ignorecase, steps)
    return set()


def _eval_branch_regex(
    node: tuple[Any, ...],
    start_anchor: str,
    end_anchor: str,
    parsed: _ParsedRegex,
    pred_kind: str,
    text: str,
    steps: list[int],
) -> bool:
    start_positions: list[int]
    if pred_kind == "regex_match" and not parsed.multiline:
        start_positions = [0]
    elif start_anchor == "A":
        start_positions = [0]
    elif start_anchor == "^":
        if parsed.multiline:
            start_positions = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        else:
            start_positions = [0]
    else:
        start_positions = list(range(len(text) + 1))

    strict_dollar = parsed.strict_dollar or end_anchor in {"z", "Z"}
    for sp in start_positions:
        ends = _matches_node_positions(node, text, sp, parsed.ignorecase, steps)
        for ep in ends:
            if not end_anchor:
                return True
            if end_anchor == "z":
                if ep == len(text):
                    return True
            elif end_anchor == "Z":
                if ep == len(text) or (ep == len(text) - 1 and text[ep] == "\n"):
                    return True
            elif end_anchor == "$":
                if ep == len(text):
                    return True
                if parsed.multiline and text[ep] == "\n":
                    return True
                if not strict_dollar and ep == len(text) - 1 and text[ep] == "\n":
                    return True
    return False


def _eval_parsed_regex(parsed: _ParsedRegex, pred_kind: str, text: str) -> bool:
    steps = [0]
    if pred_kind == "regex_fullmatch":
        return len(text) in _matches_node_positions(parsed.node, text, 0, parsed.ignorecase, steps)

    if parsed.node[0] == "alt" and parsed.node[1] and any(b[0] == "anchored" for b in parsed.node[1]):
        return any(
            _eval_branch_regex(
                b[3] if b[0] == "anchored" else b,
                b[1] if b[0] == "anchored" else "",
                b[2] if b[0] == "anchored" else "",
                parsed,
                pred_kind,
                text,
                steps,
            )
            for b in parsed.node[1]
        )

    return _eval_branch_regex(
        parsed.node,
        parsed.start_anchor,
        parsed.end_anchor,
        parsed,
        pred_kind,
        text,
        steps,
    )


# ---------------------------------------------------------------------------
# Guard & transform extraction (Python AST + bounded multi-lang patterns)
# ---------------------------------------------------------------------------

def _ast_const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _ast_const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _ast_const_int(node.operand)
        if inner is not None:
            return -inner
    return None


def _ast_int_expr(
    node: ast.AST,
    *,
    resolve_var: Callable[[str], str] | None = None,
) -> dict[str, Any] | None:
    const = _ast_const_int(node)
    if const is not None:
        return {"t": "const", "v": const}
    if isinstance(node, ast.Name):
        return {"t": "var", "v": resolve_var(node.id) if resolve_var is not None else node.id}
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"int", "abs"} and len(node.args) == 1:
        inner = _ast_int_expr(node.args[0], resolve_var=resolve_var)
        if inner is not None:
            return inner if node.func.id == "int" else {"t": "abs", "a": inner}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = _ast_int_expr(node.operand, resolve_var=resolve_var)
        if inner is not None:
            return inner if isinstance(node.op, ast.UAdd) else {"t": "neg", "a": inner}
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OP_MAP:
        left = _ast_int_expr(node.left, resolve_var=resolve_var)
        right = _ast_int_expr(node.right, resolve_var=resolve_var)
        if left is not None and right is not None:
            return {"t": "bin", "op": _BIN_OP_MAP[type(node.op)], "l": left, "r": right}
    return None


def _collect_expr_vars(expr: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if expr.get("t") == "var":
        out.append(str(expr["v"]))
    elif expr.get("t") in {"neg", "abs"}:
        out.extend(_collect_expr_vars(expr["a"]))
    elif expr.get("t") == "bin":
        out.extend(_collect_expr_vars(expr["l"]))
        out.extend(_collect_expr_vars(expr["r"]))
    return out


def _extract_re_flags(node: ast.AST | None) -> str:
    if node is None:
        return ""
    text = ast.unparse(node)
    flags = ""
    if re.search(r"\b(?:re\.)?(?:MULTILINE|M)\b", text):
        flags += "m"
    if re.search(r"\b(?:re\.)?(?:IGNORECASE|I)\b", text):
        flags += "i"
    if re.search(r"\b(?:re\.)?(?:DOTALL|S)\b", text):
        flags += "s"
    if re.search(r"\b(?:re\.)?(?:ASCII|A)\b", text):
        flags += "a"
    return flags


def _is_reject_body(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Raise):
        return True
    if isinstance(last, ast.Return):
        if last.value is None:
            return True
        if isinstance(last.value, ast.Constant) and last.value.value in (False, None, ""):
            return True
    return False


def _is_accept_body(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ast.Return) and last.value is not None:
        if isinstance(last.value, ast.Constant) and last.value.value in (False, None, ""):
            return False
        return True
    return False


def _extract_python_constraints(code: str, *, var_name: str | None) -> PathConstraintSet:
    tree = ast.parse(code)
    compiled_res: dict[str, tuple[str, str]] = {}
    predicates: list[ConstraintPredicate] = []
    transforms: list[ConstraintPredicate] = []
    numeric_vars: list[str] = []
    notes: list[str] = []
    has_unsupported = False
    counter = 0

    def _next_id(kind: str) -> str:
        nonlocal counter
        counter += 1
        return f"p{counter}_{kind}"

    def _track_num(name: str) -> None:
        if name and name not in numeric_vars:
            numeric_vars.append(name)

    ssa_ver: dict[str, int] = {}

    def _ssa_read(name: str) -> str:
        ver = ssa_ver.setdefault(name, 0)
        return name if ver == 0 else f"{name}__ssa{ver}"

    def _ssa_write(name: str) -> str:
        if name in ssa_ver:
            ssa_ver[name] += 1
        else:
            ssa_ver[name] = 0
        ver = ssa_ver[name]
        return name if ver == 0 else f"{name}__ssa{ver}"

    def _record_compiled_re(name: str, val: ast.AST) -> bool:
        if (
            isinstance(val, ast.Call)
            and isinstance(val.func, ast.Attribute)
            and isinstance(val.func.value, ast.Name)
            and val.func.value.id == "re"
            and val.func.attr == "compile"
            and val.args
        ):
            pat = _ast_const_str(val.args[0])
            if pat is not None:
                fl = _extract_re_flags(val.args[1] if len(val.args) > 1 else None)
                compiled_res[name] = (pat, fl)
                return True
        return False

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            _record_compiled_re(stmt.targets[0].id, stmt.value)

    target_fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef)), None)
    body_stmts: list[ast.stmt] = target_fn.body if target_fn is not None else tree.body
    if var_name:
        primary_var = var_name
    elif target_fn is not None:
        fn_args = (
            list(target_fn.args.posonlyargs)
            + list(target_fn.args.args)
            + list(target_fn.args.kwonlyargs)
        )
        params = [a.arg for a in fn_args if a.arg not in {"self", "cls"}]
        primary_var = params[0] if params else "x"
        for a in fn_args:
            if a.arg not in {"self", "cls"}:
                ssa_ver.setdefault(a.arg, 0)
                if a.annotation is not None:
                    ann = ast.unparse(a.annotation).strip()
                    if ann in {"int", "float"}:
                        _track_num(a.arg)
    else:
        primary_var = _guess_var_from_ast(tree)

    def _extract_replace_chain(expr: ast.AST, dest_var: str) -> bool:
        if not isinstance(expr, ast.Call):
            return False
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "replace" and len(expr.args) in (2, 3):
            old = _ast_const_str(expr.args[0])
            new = _ast_const_str(expr.args[1])
            if old is None or new is None or not old:
                return False
            count = _ast_const_int(expr.args[2]) if len(expr.args) == 3 else None
            # Recurse into receiver if chained: s.replace("a", "").replace("b", "")
            inner = expr.func.value
            if isinstance(inner, ast.Call):
                _extract_replace_chain(inner, dest_var)
            elif isinstance(inner, ast.Name):
                dest_var = inner.id if dest_var == "__auto__" else dest_var
            kind = "replace_once" if count == 1 else "replace_all"
            if count is not None and count not in (0, 1, -1):
                kind = "replace_all"
                notes.append(f"replace count={count} approximated as non-recursive single-pass replace_all")
            transforms.append(
                ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=dest_var if dest_var != "__auto__" else primary_var,
                    value={"old": old, "new": new, "count": count},
                    raw=f"{dest_var}.replace({old!r}, {new!r})",
                )
            )
            return True
        if (
            isinstance(expr.func, ast.Attribute)
            and isinstance(expr.func.value, ast.Name)
            and expr.func.value.id == "re"
            and expr.func.attr == "sub"
            and len(expr.args) >= 3
        ):
            pat = _ast_const_str(expr.args[0])
            repl = _ast_const_str(expr.args[1])
            if pat is not None and repl is not None:
                # Decode simple literal regex patterns like r"\.\./" -> "../".
                if re.fullmatch(r"(?:\\.|[^\\^$*+?{}\[\]|()])+", pat):
                    literal_old = re.sub(r"\\(.)", r"\1", pat)
                    count_kw = next((kw.value for kw in expr.keywords if kw.arg == "count"), None)
                    count = _ast_const_int(expr.args[3]) if len(expr.args) > 3 else (_ast_const_int(count_kw) if count_kw else None)
                    kind = "replace_once" if count == 1 else "replace_all"
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id(kind),
                            kind=kind,
                            var=primary_var,
                            value={"old": literal_old, "new": repl, "count": count},
                            raw=f"re.sub({pat!r}, {repl!r})",
                        )
                    )
                    return True
        return False

    def _extract_guard_expr(expr: ast.AST, *, negated: bool = False) -> list[ConstraintPredicate]:
        nonlocal has_unsupported
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return _extract_guard_expr(expr.operand, negated=not negated)
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "bool" and len(expr.args) == 1:
            return _extract_guard_expr(expr.args[0], negated=negated)
        if isinstance(expr, ast.BoolOp):
            is_and = isinstance(expr.op, ast.And)
            # De Morgan when negated: not (A and B) == (not A) or (not B)
            effective_and = is_and if not negated else not is_and
            parts: list[ConstraintPredicate] = []
            for val in expr.values:
                sub = _extract_guard_expr(val, negated=negated)
                if effective_and:
                    parts.extend(sub)
                elif sub:
                    parts.append(sub[0] if len(sub) == 1 else ConstraintPredicate(
                        pred_id=_next_id("and_group"),
                        kind="and_group",
                        var=primary_var,
                        value=[p.to_dict() for p in sub],
                        raw="and_group",
                    ))
            if effective_and:
                return parts
            if parts:
                return [
                    ConstraintPredicate(
                        pred_id=_next_id("or_group"),
                        kind="or_group",
                        var=primary_var,
                        value=[p.to_dict() for p in parts],
                        raw="or_group",
                    )
                ]
            return []

        if isinstance(expr, ast.Compare) and len(expr.ops) == len(expr.comparators):
            out: list[ConstraintPredicate] = []
            left = expr.left
            for op_node, right in zip(expr.ops, expr.comparators, strict=False):
                p = _extract_single_compare(left, op_node, right, negated=negated)
                if p is not None:
                    out.append(p)
                else:
                    has_unsupported = True
                    notes.append(f"unsupported comparison: {ast.unparse(expr)[:60]}")
                left = right
            if negated and len(out) > 1:
                return [
                    ConstraintPredicate(
                        pred_id=_next_id("or_group"),
                        kind="or_group",
                        var=primary_var,
                        value=[p.to_dict() for p in out],
                        raw="or_group",
                    )
                ]
            return out

        if isinstance(expr, ast.Call):
            p = _extract_guard_call(expr, negated=negated)
            if p is not None:
                return [p]
            has_unsupported = True
            notes.append(f"unsupported guard call: {ast.unparse(expr)[:60]}")
            return []

        return []

    def _extract_single_compare(left: ast.AST, op_node: ast.cmpop, right: ast.AST, *, negated: bool) -> ConstraintPredicate | None:
        # len(x) <= N (or N >= len(x))
        len_kind_map = {"<=": "len_le", "<": "len_lt", ">=": "len_ge", ">": "len_gt", "==": "len_eq"}
        if type(op_node) in _COMPARE_OP_MAP:
            op_sym = _COMPARE_OP_MAP[type(op_node)]
            if negated:
                op_sym = _NEGATE_CMP[op_sym]
            if (
                isinstance(left, ast.Call)
                and isinstance(left.func, ast.Name)
                and left.func.id == "len"
                and len(left.args) == 1
                and isinstance(left.args[0], ast.Name)
            ):
                bound = _ast_const_int(right)
                if bound is not None and op_sym in len_kind_map:
                    kind = len_kind_map[op_sym]
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=left.args[0].id,
                        value=bound,
                        op=op_sym,
                        raw=f"len({left.args[0].id}) {op_sym} {bound}",
                    )
            if (
                isinstance(right, ast.Call)
                and isinstance(right.func, ast.Name)
                and right.func.id == "len"
                and len(right.args) == 1
                and isinstance(right.args[0], ast.Name)
            ):
                bound = _ast_const_int(left)
                rev_op = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[op_sym]
                if bound is not None and rev_op in len_kind_map:
                    kind = len_kind_map[rev_op]
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=right.args[0].id,
                        value=bound,
                        op=rev_op,
                        raw=f"len({right.args[0].id}) {rev_op} {bound}",
                    )

            # Integer/numeric comparison (e.g. amount > 0, price * qty <= 100)
            lhs_expr = _ast_int_expr(left, resolve_var=_ssa_read)
            rhs_expr = _ast_int_expr(right, resolve_var=_ssa_read)
            if lhs_expr is not None and rhs_expr is not None:
                if lhs_expr["t"] == "var" and rhs_expr["t"] == "const":
                    _track_num(lhs_expr["v"])
                    return ConstraintPredicate(
                        pred_id=_next_id("int_cmp"),
                        kind="int_cmp",
                        var=lhs_expr["v"],
                        value=rhs_expr["v"],
                        op=op_sym,
                        raw=f"{lhs_expr['v']} {op_sym} {rhs_expr['v']}",
                    )
                if lhs_expr["t"] == "const" and rhs_expr["t"] == "var":
                    rev_op = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[op_sym]
                    _track_num(rhs_expr["v"])
                    return ConstraintPredicate(
                        pred_id=_next_id("int_cmp"),
                        kind="int_cmp",
                        var=rhs_expr["v"],
                        value=lhs_expr["v"],
                        op=rev_op,
                        raw=f"{rhs_expr['v']} {rev_op} {lhs_expr['v']}",
                    )
                # General integer expression comparison (e.g., price * qty > 0)
                for vn in _collect_expr_vars(lhs_expr) + _collect_expr_vars(rhs_expr):
                    _track_num(vn)
                return ConstraintPredicate(
                    pred_id=_next_id("int_cmp"),
                    kind="int_cmp",
                    var=primary_var,
                    value={"lhs": lhs_expr, "rhs": rhs_expr},
                    op=op_sym,
                    raw=f"{ast.unparse(left)} {op_sym} {ast.unparse(right)}",
                )

        # Membership / substring: " " not in x, "admin" in x, x in ("a", "b")
        if isinstance(op_node, (ast.In, ast.NotIn)):
            is_not = isinstance(op_node, ast.NotIn)
            if negated:
                is_not = not is_not
            lit_sub = _ast_const_str(left)
            if lit_sub is not None and isinstance(right, ast.Name):
                kind = "not_contains" if is_not else "contains"
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=right.id,
                    value=lit_sub,
                    raw=f"{lit_sub!r} {'not in' if is_not else 'in'} {right.id}",
                )
            if isinstance(left, ast.Name) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                items = [_ast_const_str(elt) for elt in right.elts]
                if all(item is not None for item in items) and items:
                    kind = "not_in_set" if is_not else "in_set"
                    return ConstraintPredicate(
                        pred_id=_next_id(kind),
                        kind=kind,
                        var=left.id,
                        value=list(items),
                        raw=f"{left.id} {'not in' if is_not else 'in'} set({len(items)})",
                    )
        return None

    def _extract_guard_call(call: ast.Call, *, negated: bool) -> ConstraintPredicate | None:
        # x.startswith("...") / x.endswith("...")
        if isinstance(call.func, ast.Attribute) and call.func.attr in {"startswith", "endswith"} and len(call.args) == 1:
            lit = _ast_const_str(call.args[0])
            if lit is not None and isinstance(call.func.value, ast.Name):
                base_kind = "prefix" if call.func.attr == "startswith" else "suffix"
                kind = f"not_{base_kind}" if negated else base_kind
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=call.func.value.id,
                    value=lit,
                    raw=f"{call.func.value.id}.{call.func.attr}({lit!r})",
                )
        # re.match / re.fullmatch / re.search
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "re"
            and call.func.attr in {"match", "fullmatch", "search"}
            and len(call.args) >= 2
        ):
            pat = _ast_const_str(call.args[0])
            target = call.args[1].id if isinstance(call.args[1], ast.Name) else primary_var
            if pat is not None:
                flags_node = call.args[2] if len(call.args) > 2 else next((kw.value for kw in call.keywords if kw.arg == "flags"), None)
                flags = _extract_re_flags(flags_node)
                kind = f"regex_{call.func.attr}"
                return ConstraintPredicate(
                    pred_id=_next_id(kind),
                    kind=kind,
                    var=target,
                    value=pat,
                    flags=flags,
                    negated=negated,
                    raw=f"re.{call.func.attr}({pat!r}, {target})",
                )
        # compiled_re.match(x) / fullmatch(x) / search(x)
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in compiled_res
            and call.func.attr in {"match", "fullmatch", "search"}
            and call.args
        ):
            pat, flags = compiled_res[call.func.value.id]
            target = call.args[0].id if isinstance(call.args[0], ast.Name) else primary_var
            kind = f"regex_{call.func.attr}"
            return ConstraintPredicate(
                pred_id=_next_id(kind),
                kind=kind,
                var=target,
                value=pat,
                flags=flags,
                negated=negated,
                raw=f"{call.func.value.id}.{call.func.attr}({target})",
            )
        return None

    def _visit_stmts(stmts: list[ast.stmt]) -> None:
        nonlocal has_unsupported
        for stmt in stmts:
            if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)):
                continue
            if isinstance(stmt, ast.Expr):
                if isinstance(stmt.value, ast.Constant):
                    continue
                if isinstance(stmt.value, ast.Call):
                    _extract_guard_call(stmt.value, negated=False)
                continue
            if isinstance(stmt, ast.Assert):
                predicates.extend(_extract_guard_expr(stmt.test, negated=False))
                continue
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                dest = stmt.targets[0].id
                if _record_compiled_re(dest, stmt.value):
                    continue
                if _extract_replace_chain(stmt.value, dest):
                    continue
                if (
                    isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "int"
                    and len(stmt.value.args) == 1
                ):
                    raw_src = stmt.value.args[0].id if isinstance(stmt.value.args[0], ast.Name) else primary_var
                    src = _ssa_read(raw_src)
                    dest_ssa = _ssa_write(dest)
                    _track_num(src)
                    _track_num(dest_ssa)
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id("int_cast"),
                            kind="int_cast",
                            var=dest_ssa,
                            value=src,
                            raw=f"{dest_ssa} = int({src})",
                        )
                    )
                    continue
                num_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
                if num_expr is not None and num_expr["t"] != "var":
                    dest_ssa = _ssa_write(dest)
                    _track_num(dest_ssa)
                    for vn in _collect_expr_vars(num_expr):
                        _track_num(vn)
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id("int_expr_assign"),
                            kind="int_expr_assign",
                            var=dest_ssa,
                            value=num_expr,
                            raw=f"{dest_ssa} = {ast.unparse(stmt.value)}",
                        )
                    )
                    continue
                # Alias assignment or unknown transform
                if isinstance(stmt.value, ast.Name):
                    continue
                continue
            if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) and type(stmt.op) in _BIN_OP_MAP:
                rhs_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
                if rhs_expr is not None:
                    lhs_ssa = _ssa_read(stmt.target.id)
                    num_expr = {
                        "t": "bin",
                        "op": _BIN_OP_MAP[type(stmt.op)],
                        "l": {"t": "var", "v": lhs_ssa},
                        "r": rhs_expr,
                    }
                    dest_ssa = _ssa_write(stmt.target.id)
                    _track_num(dest_ssa)
                    for vn in _collect_expr_vars(num_expr):
                        _track_num(vn)
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id("int_expr_assign"),
                            kind="int_expr_assign",
                            var=dest_ssa,
                            value=num_expr,
                            raw=f"{dest_ssa} = {lhs_ssa} {_BIN_OP_MAP[type(stmt.op)]} {ast.unparse(stmt.value)}",
                        )
                    )
                continue
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                dest = stmt.target.id
                if not _extract_replace_chain(stmt.value, dest):
                    num_expr = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
                    if num_expr is not None and num_expr["t"] != "var":
                        dest_ssa = _ssa_write(dest)
                        _track_num(dest_ssa)
                        for vn in _collect_expr_vars(num_expr):
                            _track_num(vn)
                        transforms.append(
                            ConstraintPredicate(
                                pred_id=_next_id("int_expr_assign"),
                                kind="int_expr_assign",
                                var=dest_ssa,
                                value=num_expr,
                                raw=f"{dest_ssa} = {ast.unparse(stmt.value)}",
                            )
                        )
                continue
            if isinstance(stmt, ast.While):
                # Detect recursive fixed-point strip: while "../" in x: x = x.replace("../", "")
                if (
                    isinstance(stmt.test, ast.Compare)
                    and len(stmt.test.ops) == 1
                    and isinstance(stmt.test.ops[0], ast.In)
                    and len(stmt.body) == 1
                    and isinstance(stmt.body[0], ast.Assign)
                    and len(stmt.body[0].targets) == 1
                    and isinstance(stmt.body[0].targets[0], ast.Name)
                    and isinstance(stmt.body[0].value, ast.Call)
                    and isinstance(stmt.body[0].value.func, ast.Attribute)
                    and stmt.body[0].value.func.attr == "replace"
                    and len(stmt.body[0].value.args) == 2
                ):
                    needle = _ast_const_str(stmt.test.left)
                    old = _ast_const_str(stmt.body[0].value.args[0])
                    new = _ast_const_str(stmt.body[0].value.args[1])
                    if needle and old == needle and new == "":
                        dest = stmt.body[0].targets[0].id
                        transforms.append(
                            ConstraintPredicate(
                                pred_id=_next_id("replace_recursive"),
                                kind="replace_recursive",
                                var=dest,
                                value={"old": old, "new": new},
                                raw=f"while {old!r} in {dest}: replace",
                            )
                        )
                        continue
                has_unsupported = True
                notes.append("unsupported loop construct encountered")
                continue
            if isinstance(stmt, ast.If):
                if _is_reject_body(stmt.body):
                    predicates.extend(_extract_guard_expr(stmt.test, negated=True))
                    if stmt.orelse:
                        _visit_stmts(stmt.orelse)
                elif _is_accept_body(stmt.body) and stmt.orelse and _is_reject_body(stmt.orelse):
                    predicates.extend(_extract_guard_expr(stmt.test, negated=False))
                elif _is_accept_body(stmt.body) and not stmt.orelse:
                    predicates.extend(_extract_guard_expr(stmt.test, negated=False))
                else:
                    _visit_stmts(stmt.body)
                    _visit_stmts(stmt.orelse)
                continue
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                if _extract_replace_chain(stmt.value, "__auto__"):
                    continue
                val_num = _ast_int_expr(stmt.value, resolve_var=_ssa_read)
                if val_num is not None and val_num["t"] == "bin":
                    for vn in _collect_expr_vars(val_num):
                        _track_num(vn)
                    transforms.append(
                        ConstraintPredicate(
                            pred_id=_next_id("int_expr_assign"),
                            kind="int_expr_assign",
                            var="__return__",
                            value=val_num,
                            raw=f"return {ast.unparse(stmt.value)}",
                        )
                    )
                    continue
                predicates.extend(_extract_guard_expr(stmt.value, negated=False))
                continue

    _visit_stmts(body_stmts)

    has_str = any(
        p.kind not in {"int_cmp"} for p in predicates
    ) or any(t.kind in {"replace_once", "replace_all", "replace_recursive"} for t in transforms)
    has_int = bool(numeric_vars) or any(p.kind == "int_cmp" for p in predicates) or any(
        t.kind in {"int_expr_assign", "int_cast"} for t in transforms
    )
    var_type: Literal["string", "int", "mixed"]
    if has_str and has_int:
        var_type = "mixed"
    elif has_int:
        var_type = "int"
    else:
        var_type = "string"

    return PathConstraintSet(
        var_name=primary_var,
        var_type=var_type,
        language="python",
        predicates=predicates,
        transforms=transforms,
        numeric_vars=numeric_vars,
        has_unsupported=has_unsupported,
        notes=notes,
    )


def _guess_var_from_ast(tree: ast.AST) -> str:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in {"re", "len", "int", "str", "bool", "html", "shlex", "os", "urllib"}:
                return node.id
    return "x"


# Non-Python regex-based extractor (tree-sitter language grammar bindings are
# optional and not bundled in this venv).
_MULTILANG_LEN_RE = re.compile(
    r"""(?:len\(\s*([A-Za-z_$]\w*)\s*\)|([A-Za-z_$]\w*)\.(?:length(?:\(\))?|len\(\))|strlen\(\s*(\$[A-Za-z_]\w*)\s*\))\s*(<=|>=|<|>|==|===)\s*(-?\d+)"""
)
_MULTILANG_STARTS_RE = re.compile(
    r"""(!?)\s*(?:([A-Za-z_$]\w*)\.(?:startsWith|starts_with)\(\s*["']([^"']+)["']\s*\)|"""
    r"""strings\.HasPrefix\(\s*([A-Za-z_]\w*)\s*,\s*["']([^"']+)["']\s*\)|"""
    r"""str_starts_with\(\s*(\$[A-Za-z_]\w*)\s*,\s*["']([^"']+)["']\s*\))"""
)
_MULTILANG_ENDS_RE = re.compile(
    r"""(!?)\s*(?:([A-Za-z_$]\w*)\.(?:endsWith|ends_with)\(\s*["']([^"']+)["']\s*\)|"""
    r"""strings\.HasSuffix\(\s*([A-Za-z_]\w*)\s*,\s*["']([^"']+)["']\s*\))"""
)
_MULTILANG_INCLUDES_RE = re.compile(
    r"""(!?)\s*(?:([A-Za-z_$]\w*)\.(?:includes|contains)\(\s*["']([^"']+)["']\s*\)|"""
    r"""strings\.Contains\(\s*([A-Za-z_]\w*)\s*,\s*["']([^"']+)["']\s*\))"""
)
_MULTILANG_REPLACE_RE = re.compile(
    r"""(?:([A-Za-z_$]\w*)\.(replace(?:All|_all)?)\(\s*["']([^"']+)["']\s*,\s*["']([^"']*)["']\s*\)|"""
    r"""strings\.(Replace(?:All)?)\(\s*([A-Za-z_]\w*)\s*,\s*["']([^"']+)["']\s*,\s*["']([^"']*)["'](?:\s*,\s*(-?\d+))?\s*\)|"""
    r"""str_replace\(\s*["']([^"']+)["']\s*,\s*["']([^"']*)["']\s*,\s*(\$[A-Za-z_]\w*)\s*\))"""
)
_JS_REGEX_TEST_RE = re.compile(r"""/([^/\n]+)/([a-z]*)\.test\(\s*([A-Za-z_$]\w*)\s*\)""")
_JAVA_PATTERN_MATCHES_RE = re.compile(
    r"""(?:Pattern\.matches\(\s*"([^"]+)"\s*,\s*([A-Za-z_]\w*)\s*\)|"""
    r"""Pattern\.compile\(\s*"([^"]+)"\s*\)\.matcher\(\s*([A-Za-z_]\w*)\s*\)\.(matches|find)\(\s*\))"""
)
_GO_REGEX_MATCH_RE = re.compile(r"""regexp\.MatchString\(\s*[`"']([^`"']+)[`"']\s*,\s*([A-Za-z_]\w*)\s*\)""")
_PHP_PREG_MATCH_RE = re.compile(r"""preg_match\(\s*["']/([^"']+)/([a-zA-Z]*)["']\s*,\s*(\$[A-Za-z_]\w*)""")
_MULTILANG_INT_ASSIGN_RE = re.compile(
    r"""\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*([*+\-%])\s*([A-Za-z_]\w*|\d+)\b"""
)
_MULTILANG_INT_CMP_RE = re.compile(
    r"""\b([A-Za-z_]\w*)\s*(<=|>=|<|>|==)\s*(-?\d+)\b"""
)


def _extract_multilang_constraints(code: str, *, language: str, var_name: str | None) -> PathConstraintSet:
    predicates: list[ConstraintPredicate] = []
    transforms: list[ConstraintPredicate] = []
    numeric_vars: list[str] = []
    counter = 0
    primary = var_name or "x"
    lang_norm = language.strip().lower()

    def _next_id(kind: str) -> str:
        nonlocal counter
        counter += 1
        return f"p{counter}_{kind}"

    def _set_primary(cand: str) -> None:
        nonlocal primary
        if var_name is None and primary == "x" and cand:
            primary = cand

    for m in _MULTILANG_LEN_RE.finditer(code):
        v = m.group(1) or m.group(2) or m.group(3)
        op = "==" if m.group(4) == "===" else m.group(4)
        bound = int(m.group(5))
        kind = {"<=": "len_le", "<": "len_lt", ">=": "len_ge", ">": "len_gt", "==": "len_eq"}[op]
        _set_primary(v)
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, bound, op=op, raw=f"len({v}) {op} {bound}"))

    for m in _MULTILANG_STARTS_RE.finditer(code):
        neg = bool(m.group(1))
        v = m.group(2) or m.group(4) or m.group(6)
        val = m.group(3) or m.group(5) or m.group(7)
        _set_primary(v)
        kind = "not_prefix" if neg else "prefix"
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, val, raw=f"{'!' if neg else ''}{v}.startsWith({val!r})"))

    for m in _MULTILANG_ENDS_RE.finditer(code):
        neg = bool(m.group(1))
        v = m.group(2) or m.group(4)
        val = m.group(3) or m.group(5)
        _set_primary(v)
        kind = "not_suffix" if neg else "suffix"
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, val, raw=f"{'!' if neg else ''}{v}.endsWith({val!r})"))

    for m in _MULTILANG_INCLUDES_RE.finditer(code):
        neg = bool(m.group(1))
        v = m.group(2) or m.group(4)
        val = m.group(3) or m.group(5)
        _set_primary(v)
        kind = "not_contains" if neg else "contains"
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, val, raw=f"{'!' if neg else ''}{v}.includes({val!r})"))

    for m in _MULTILANG_REPLACE_RE.finditer(code):
        if m.group(1):
            v, fn, old, new = m.group(1), m.group(2), m.group(3), m.group(4)
            kind = "replace_once" if (fn == "replace" and lang_norm in {"js", "javascript", "ts", "typescript"}) else "replace_all"
        elif m.group(5):
            fn, v, old, new, cnt = m.group(5), m.group(6), m.group(7), m.group(8), m.group(9)
            kind = "replace_once" if (fn == "Replace" and cnt == "1") else "replace_all"
        else:
            old, new, v = m.group(10), m.group(11), m.group(12)
            kind = "replace_all"
        _set_primary(v)
        transforms.append(ConstraintPredicate(_next_id(kind), kind, v, {"old": old, "new": new}, raw=f"{v}.replace({old!r}, {new!r})"))

    for m in _JS_REGEX_TEST_RE.finditer(code):
        pat, flags, v = m.group(1), m.group(2), m.group(3)
        _set_primary(v)
        has_top_alt = _split_top_level_alt_spans(pat, 0, len(pat)) is not None
        kind = (
            "regex_fullmatch"
            if (pat.startswith("^") and pat.endswith("$") and "m" not in flags and not has_top_alt)
            else "regex_search"
        )
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, pat, flags=flags, raw=f"/{pat}/{flags}.test({v})"))

    for m in _JAVA_PATTERN_MATCHES_RE.finditer(code):
        if m.group(1):
            pat, v, mode = m.group(1), m.group(2), "matches"
        else:
            pat, v, mode = m.group(3), m.group(4), m.group(5)
        _set_primary(v)
        kind = "regex_fullmatch" if mode == "matches" and not pat.endswith("$") else ("regex_match" if mode == "matches" else "regex_search")
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, pat, raw=f"Pattern.{mode}({pat!r}, {v})"))

    for m in _GO_REGEX_MATCH_RE.finditer(code):
        pat, v = m.group(1), m.group(2)
        _set_primary(v)
        has_top_alt = _split_top_level_alt_spans(pat, 0, len(pat)) is not None
        is_strict = (
            pat.startswith(("^", "\\A"))
            and pat.endswith(("$", "\\z"))
            and "(?m)" not in pat
            and not has_top_alt
        )
        kind = "regex_fullmatch" if is_strict else "regex_search"
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, pat, raw=f"regexp.MatchString({pat!r}, {v})"))

    for m in _PHP_PREG_MATCH_RE.finditer(code):
        pat, flags, v = m.group(1), m.group(2), m.group(3)
        _set_primary(v)
        has_top_alt = _split_top_level_alt_spans(pat, 0, len(pat)) is not None
        is_strict = (
            (pat.startswith("\\A") and pat.endswith("\\z"))
            or (pat.startswith("^") and pat.endswith("$") and "D" in flags and "m" not in flags)
        ) and not has_top_alt
        kind = "regex_fullmatch" if is_strict else "regex_search"
        predicates.append(ConstraintPredicate(_next_id(kind), kind, v, pat, flags=flags, raw=f"preg_match('/{pat}/{flags}', {v})"))

    ssa_ver_ml: dict[str, int] = {}

    def _ml_ssa_read(name: str) -> str:
        ver = ssa_ver_ml.setdefault(name, 0)
        return name if ver == 0 else f"{name}__ssa{ver}"

    def _ml_ssa_write(name: str) -> str:
        if name in ssa_ver_ml:
            ssa_ver_ml[name] += 1
        else:
            ssa_ver_ml[name] = 0
        ver = ssa_ver_ml[name]
        return name if ver == 0 else f"{name}__ssa{ver}"

    assign_matches = list(_MULTILANG_INT_ASSIGN_RE.finditer(code))
    cmp_matches = list(_MULTILANG_INT_CMP_RE.finditer(code))
    assigned_raw = {m.group(1) for m in assign_matches}
    combined_num = sorted(
        [*((m.start(), "assign", m) for m in assign_matches), *((m.start(), "cmp", m) for m in cmp_matches)],
        key=lambda item: item[0],
    )
    for _, kind_tag, m in combined_num:
        if kind_tag == "assign":
            dest, lhs, op, rhs = m.group(1), m.group(2), m.group(3), m.group(4)
            lhs_ssa = _ml_ssa_read(lhs)
            rhs_expr: dict[str, Any] = (
                {"t": "const", "v": int(rhs)}
                if rhs.isdigit()
                else {"t": "var", "v": _ml_ssa_read(rhs)}
            )
            dest_ssa = _ml_ssa_write(dest)
            expr = {"t": "bin", "op": op, "l": {"t": "var", "v": lhs_ssa}, "r": rhs_expr}
            for vn in (dest_ssa, lhs_ssa, *([rhs_expr["v"]] if not rhs.isdigit() else [])):
                if vn not in numeric_vars:
                    numeric_vars.append(vn)
            transforms.append(
                ConstraintPredicate(
                    _next_id("int_expr_assign"),
                    "int_expr_assign",
                    dest_ssa,
                    expr,
                    raw=f"{dest_ssa} = {lhs_ssa} {op} {rhs}",
                )
            )
        else:
            v, op, num = m.group(1), m.group(2), int(m.group(3))
            v_ssa = _ml_ssa_read(v)
            if v in assigned_raw or not predicates:
                if v_ssa not in numeric_vars:
                    numeric_vars.append(v_ssa)
                predicates.append(
                    ConstraintPredicate(
                        _next_id("int_cmp"), "int_cmp", v_ssa, num, op=op, raw=f"{v_ssa} {op} {num}"
                    )
                )

    has_str = any(p.kind != "int_cmp" for p in predicates) or any(t.kind.startswith("replace_") for t in transforms)
    has_int = bool(numeric_vars)
    var_type: Literal["string", "int", "mixed"] = "mixed" if (has_str and has_int) else ("int" if has_int else "string")
    notes = ["non-Python extraction used bounded structural patterns"]
    return PathConstraintSet(
        var_name=primary,
        var_type=var_type,
        language=language,
        predicates=predicates,
        transforms=transforms,
        numeric_vars=numeric_vars,
        has_unsupported=False,
        notes=notes,
    )


def extract_path_constraints(
    code: str,
    *,
    language: str = "python",
    var_name: str | None = None,
) -> PathConstraintSet:
    """Extract path constraints and transforms from source code without executing it."""
    snippet = code or ""
    lang_norm = (language or "python").strip().lower()
    if lang_norm in _PYTHON_LANGS:
        try:
            return _extract_python_constraints(snippet, var_name=var_name)
        except SyntaxError:
            cs = _extract_multilang_constraints(snippet, language=language, var_name=var_name)
            cs.notes.append("Python AST parse failed; fell back to structural guard extraction")
            return cs
    return _extract_multilang_constraints(snippet, language=language, var_name=var_name)


# ---------------------------------------------------------------------------
# Concrete IR verification & pure-Python fallback helpers
# ---------------------------------------------------------------------------

def _apply_transforms_py(value: str, transforms: list[ConstraintPredicate]) -> str:
    cur = value
    for tr in transforms:
        if tr.kind == "replace_once" and isinstance(tr.value, dict):
            cur = cur.replace(str(tr.value["old"]), str(tr.value["new"]), 1)
        elif tr.kind == "replace_all" and isinstance(tr.value, dict):
            cur = cur.replace(str(tr.value["old"]), str(tr.value["new"]))
        elif tr.kind == "replace_recursive" and isinstance(tr.value, dict):
            old = str(tr.value["old"])
            new = str(tr.value["new"])
            for _ in range(16):
                nxt = cur.replace(old, new)
                if nxt == cur:
                    break
                cur = nxt
    return cur


def _check_string_pred_py(pred: ConstraintPredicate, value: str, language: str) -> bool | None:
    kind = pred.kind
    res: bool
    if kind == "len_le":
        res = len(value) <= int(pred.value)
    elif kind == "len_lt":
        res = len(value) < int(pred.value)
    elif kind == "len_ge":
        res = len(value) >= int(pred.value)
    elif kind == "len_gt":
        res = len(value) > int(pred.value)
    elif kind == "len_eq":
        res = len(value) == int(pred.value)
    elif kind == "prefix":
        res = value.startswith(str(pred.value))
    elif kind == "not_prefix":
        res = not value.startswith(str(pred.value))
    elif kind == "suffix":
        res = value.endswith(str(pred.value))
    elif kind == "not_suffix":
        res = not value.endswith(str(pred.value))
    elif kind == "contains":
        res = str(pred.value) in value
    elif kind == "not_contains":
        res = str(pred.value) not in value
    elif kind == "in_set":
        res = value in list(pred.value or [])
    elif kind == "not_in_set":
        res = value not in list(pred.value or [])
    elif kind in {"regex_fullmatch", "regex_match", "regex_search"}:
        parsed = _parse_regex_predicate(pred, language)
        res = _eval_parsed_regex(parsed, kind, value)
    elif kind == "or_group":
        sub_results = [_check_string_pred_py(ConstraintPredicate(**d), value, language) for d in (pred.value or [])]
        if any(r is True for r in sub_results):
            res = True
        elif all(r is False for r in sub_results):
            res = False
        else:
            return None
    elif kind == "and_group":
        sub_results = [_check_string_pred_py(ConstraintPredicate(**d), value, language) for d in (pred.value or [])]
        if any(r is False for r in sub_results):
            res = False
        elif all(r is True for r in sub_results):
            res = True
        else:
            return None
    else:
        return None
    return (not res) if pred.negated else res


def _string_triggers_sink_py(output: str, sink_kind: str) -> bool:
    if not output:
        return False
    if sink_kind == "path_traversal":
        return any(tok in output for tok in ("../", "..\\", "..;", "\x00"))
    if sink_kind == "sql_injection":
        if "UNION/**/SELECT" in output or "OR/**/1=1" in output:
            return True
        if "'" in output and any(tok in output for tok in ("--", "/*", ";", "1=1")):
            return True
        return False
    if sink_kind == "xss":
        return ("<" in output and ">" in output) or any(
            tok in output for tok in ("<script", "<svg", "javascript:", "onerror=", "onload=", '"on', "'on")
        )
    if sink_kind == "command_injection":
        return any(tok in output for tok in (";", "&&", "||", "|", "$(", "`", "\n", "\r", "\x00"))
    if sink_kind == "open_redirect":
        return output.startswith(("//", "\\\\", "/\\", "javascript:")) or any(
            tok in output for tok in ("\r", "\n", "evil.com")
        )
    if sink_kind == "ssrf":
        return output.startswith("file://") or any(
            tok in output for tok in ("127.0.0.1", "127.1", "2130706433", "169.254.169.254", "::1", "localhost", "evil.com")
        )
    if sink_kind == "ssti":
        return any(tok in output for tok in ("{{", "{%", "${", "#{", "<%"))
    return any(tok in output for tok in ("\n", "\r", ";", "'", "<", "../", "\x00"))


def _eval_int_expr_py(expr: dict[str, Any], env: dict[str, int]) -> int:
    tag = expr["t"]
    if tag == "const":
        return int(expr["v"])
    if tag == "var":
        return int(env[expr["v"]])
    if tag == "neg":
        return -_eval_int_expr_py(expr["a"], env)
    if tag == "abs":
        return abs(_eval_int_expr_py(expr["a"], env))
    if tag == "bin":
        lv = _eval_int_expr_py(expr["l"], env)
        rv = _eval_int_expr_py(expr["r"], env)
        op = expr["op"]
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op == "//":
            if rv == 0:
                raise ZeroDivisionError("division by zero")
            return lv // rv
        if op == "%":
            if rv == 0:
                raise ZeroDivisionError("modulo by zero")
            return lv % rv
    raise _UnsupportedConstraint(f"unsupported numeric expr tag: {tag}")


def _cmp_int(lv: int, op: str, rv: int) -> bool:
    if op == "<":
        return lv < rv
    if op == "<=":
        return lv <= rv
    if op == ">":
        return lv > rv
    if op == ">=":
        return lv >= rv
    if op == "==":
        return lv == rv
    if op == "!=":
        return lv != rv
    return False


def _is_numeric_mode(constraints: PathConstraintSet, sink_kind: str) -> bool:
    if sink_kind in _NUMERIC_SINKS:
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
                    for vn in _collect_expr_vars(p.value["lhs"]) + _collect_expr_vars(p.value["rhs"]):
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


def _verify_numeric_witness_py(constraints: PathConstraintSet, sink_kind: str, witness: dict[str, int]) -> bool:
    env = dict(witness)
    for tr in constraints.transforms:
        if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
            try:
                env[tr.var] = _eval_int_expr_py(tr.value, env)
            except (KeyError, ZeroDivisionError, _UnsupportedConstraint):
                return False
        elif tr.kind == "int_cast" and isinstance(tr.value, str) and tr.value in env:
            env[tr.var] = int(env[tr.value])
    for p in constraints.predicates:
        if p.kind != "int_cmp":
            continue
        try:
            if isinstance(p.value, dict):
                lv = _eval_int_expr_py(p.value["lhs"], env)
                rv = _eval_int_expr_py(p.value["rhs"], env)
            else:
                lv = int(env[p.var])
                rv = int(p.value)
        except (KeyError, ZeroDivisionError, _UnsupportedConstraint):
            return False
        ok = _cmp_int(lv, p.op, rv)
        if p.negated:
            ok = not ok
        if not ok:
            return False
    target, inputs = _numeric_target_and_inputs(constraints)
    if target not in env:
        return False
    tval = env[target]
    if sink_kind == "integer_overflow":
        return tval > _INT32_MAX or tval < _INT32_MIN
    if sink_kind == "negative_amount":
        return tval < 0
    return tval <= 0 or any(env.get(vn, 0) < 0 for vn in inputs)


# ---------------------------------------------------------------------------
# Z3 SMT backend
# ---------------------------------------------------------------------------

def _z3_replace_all(z3: Any, s: Any, old: str, new: str) -> Any:
    old_v = z3.StringVal(old)
    new_v = z3.StringVal(new)
    if hasattr(z3.z3core, "Z3_mk_seq_replace_all"):
        ctx = s.ctx
        return z3.SeqRef(
            z3.z3core.Z3_mk_seq_replace_all(ctx.ref(), s.as_ast(), old_v.as_ast(), new_v.as_ast()),
            ctx,
        )
    return z3.Replace(s, old_v, new_v)


def _z3_char_set(z3: Any, ranges: tuple[tuple[str, str], ...], ignorecase: bool) -> Any:
    parts: list[Any] = []
    for lo, hi in ranges:
        parts.append(z3.Re(lo) if lo == hi else z3.Range(lo, hi))
        if ignorecase and lo == hi and lo.isalpha():
            alt = lo.upper() if lo.islower() else lo.lower()
            parts.append(z3.Re(alt))
        elif ignorecase and lo.islower() and hi.islower():
            parts.append(z3.Range(lo.upper(), hi.upper()))
        elif ignorecase and lo.isupper() and hi.isupper():
            parts.append(z3.Range(lo.lower(), hi.lower()))
    return parts[0] if len(parts) == 1 else z3.Union(*parts)


def _compile_regex_node_z3(z3: Any, node: tuple[Any, ...], ignorecase: bool) -> Any:
    tag = node[0]
    if tag == "empty":
        return z3.Re("")
    if tag == "lit":
        ch = node[1]
        if ignorecase and ch.isalpha():
            return z3.Union(z3.Re(ch.lower()), z3.Re(ch.upper()))
        return z3.Re(ch)
    if tag == "dot":
        any_ch = z3.Range("\x00", "\xff")
        return any_ch if node[1] else z3.Diff(any_ch, z3.Re("\n"))
    if tag == "class":
        negated, ranges = node[1], node[2]
        inner = _z3_char_set(z3, ranges, ignorecase)
        if not negated:
            return inner
        return z3.Diff(z3.Range("\x00", "\xff"), inner)
    if tag == "seq":
        return z3.Concat(*(_compile_regex_node_z3(z3, item, ignorecase) for item in node[1]))
    if tag == "alt":
        return z3.Union(*(_compile_regex_node_z3(z3, b, ignorecase) for b in node[1]))
    if tag == "rep":
        atom_re = _compile_regex_node_z3(z3, node[1], ignorecase)
        lo, hi = node[2], node[3]
        if hi is None:
            if lo == 0:
                return z3.Star(atom_re)
            if lo == 1:
                return z3.Plus(atom_re)
            return z3.Concat(z3.Loop(atom_re, lo, lo), z3.Star(atom_re))
        if lo == 0 and hi == 1:
            return z3.Option(atom_re)
        return z3.Loop(atom_re, lo, hi)
    if tag == "anchored":
        return _compile_regex_node_z3(z3, node[3], ignorecase)
    raise _UnsupportedConstraint(f"unsupported regex node: {tag}")


def _compile_anchored_branch_z3(
    z3: Any,
    node: tuple[Any, ...],
    start_anchor: str,
    end_anchor: str,
    parsed: _ParsedRegex,
    pred_kind: str,
    full_re: Any,
) -> Any:
    body = _compile_regex_node_z3(z3, node, parsed.ignorecase)
    if pred_kind == "regex_match" and not parsed.multiline:
        prefix = None
    elif start_anchor == "A":
        prefix = None
    elif start_anchor == "^":
        prefix = z3.Union(z3.Re(""), z3.Concat(full_re, z3.Re("\n"))) if parsed.multiline else None
    else:
        prefix = full_re

    strict_dollar = parsed.strict_dollar or end_anchor in {"z", "Z"}
    if not end_anchor:
        suffix = full_re
    elif end_anchor == "z":
        suffix = None
    elif end_anchor == "Z":
        suffix = z3.Option(z3.Re("\n"))
    elif end_anchor == "$":
        if parsed.multiline:
            suffix = z3.Union(z3.Re(""), z3.Concat(z3.Re("\n"), full_re))
        elif not strict_dollar:
            suffix = z3.Option(z3.Re("\n"))
        else:
            suffix = None
    else:
        suffix = None

    parts = [p for p in (prefix, body, suffix) if p is not None]
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def _compile_regex_pred_z3(z3: Any, pred: ConstraintPredicate, language: str) -> Any:
    parsed = _parse_regex_predicate(pred, language)
    full_re = z3.Full(z3.ReSort(z3.StringSort()))
    if pred.kind == "regex_fullmatch":
        return _compile_regex_node_z3(z3, parsed.node, parsed.ignorecase)

    if parsed.node[0] == "alt" and parsed.node[1] and any(b[0] == "anchored" for b in parsed.node[1]):
        compiled = [
            _compile_anchored_branch_z3(
                z3,
                b[3] if b[0] == "anchored" else b,
                b[1] if b[0] == "anchored" else "",
                b[2] if b[0] == "anchored" else "",
                parsed,
                pred.kind,
                full_re,
            )
            for b in parsed.node[1]
        ]
        return compiled[0] if len(compiled) == 1 else z3.Union(*compiled)

    return _compile_anchored_branch_z3(
        z3,
        parsed.node,
        parsed.start_anchor,
        parsed.end_anchor,
        parsed,
        pred.kind,
        full_re,
    )


def _z3_string_pred(z3: Any, pred: ConstraintPredicate, x: Any, language: str) -> Any:
    kind = pred.kind
    if kind == "len_le":
        expr = z3.Length(x) <= int(pred.value)
    elif kind == "len_lt":
        expr = z3.Length(x) < int(pred.value)
    elif kind == "len_ge":
        expr = z3.Length(x) >= int(pred.value)
    elif kind == "len_gt":
        expr = z3.Length(x) > int(pred.value)
    elif kind == "len_eq":
        expr = z3.Length(x) == int(pred.value)
    elif kind == "prefix":
        expr = z3.PrefixOf(z3.StringVal(str(pred.value)), x)
    elif kind == "not_prefix":
        expr = z3.Not(z3.PrefixOf(z3.StringVal(str(pred.value)), x))
    elif kind == "suffix":
        expr = z3.SuffixOf(z3.StringVal(str(pred.value)), x)
    elif kind == "not_suffix":
        expr = z3.Not(z3.SuffixOf(z3.StringVal(str(pred.value)), x))
    elif kind == "contains":
        expr = z3.Contains(x, z3.StringVal(str(pred.value)))
    elif kind == "not_contains":
        expr = z3.Not(z3.Contains(x, z3.StringVal(str(pred.value))))
    elif kind == "in_set":
        expr = z3.Or(*(x == z3.StringVal(str(v)) for v in (pred.value or [])))
    elif kind == "not_in_set":
        expr = z3.And(*(x != z3.StringVal(str(v)) for v in (pred.value or [])))
    elif kind in {"regex_fullmatch", "regex_match", "regex_search"}:
        expr = z3.InRe(x, _compile_regex_pred_z3(z3, pred, language))
    elif kind == "or_group":
        sub = [_z3_string_pred(z3, ConstraintPredicate(**d), x, language) for d in (pred.value or [])]
        expr = z3.Or(*sub)
    elif kind == "and_group":
        sub = [_z3_string_pred(z3, ConstraintPredicate(**d), x, language) for d in (pred.value or [])]
        expr = z3.And(*sub)
    else:
        raise _UnsupportedConstraint(f"unsupported string predicate kind: {kind}")
    return z3.Not(expr) if pred.negated else expr


def _z3_string_exploit_expr(z3: Any, y: Any, sink_kind: str) -> Any:
    if sink_kind == "path_traversal":
        return z3.Or(
            z3.Contains(y, z3.StringVal("../")),
            z3.Contains(y, z3.StringVal("..\\")),
            z3.Contains(y, z3.StringVal("..;")),
            z3.Contains(y, z3.StringVal("\x00")),
        )
    if sink_kind == "sql_injection":
        return z3.Or(
            z3.Contains(y, z3.StringVal("UNION/**/SELECT")),
            z3.Contains(y, z3.StringVal("OR/**/1=1")),
            z3.And(
                z3.Contains(y, z3.StringVal("'")),
                z3.Or(
                    z3.Contains(y, z3.StringVal("--")),
                    z3.Contains(y, z3.StringVal("/*")),
                    z3.Contains(y, z3.StringVal(";")),
                    z3.Contains(y, z3.StringVal("1=1")),
                ),
            ),
        )
    if sink_kind == "xss":
        return z3.Or(
            z3.And(z3.Contains(y, z3.StringVal("<")), z3.Contains(y, z3.StringVal(">"))),
            z3.Contains(y, z3.StringVal("<script")),
            z3.Contains(y, z3.StringVal("<svg")),
            z3.Contains(y, z3.StringVal("javascript:")),
            z3.Contains(y, z3.StringVal("onerror=")),
            z3.Contains(y, z3.StringVal("onload=")),
            z3.Contains(y, z3.StringVal('"on')),
            z3.Contains(y, z3.StringVal("'on")),
        )
    if sink_kind == "command_injection":
        return z3.Or(
            z3.Contains(y, z3.StringVal(";")),
            z3.Contains(y, z3.StringVal("&&")),
            z3.Contains(y, z3.StringVal("||")),
            z3.Contains(y, z3.StringVal("|")),
            z3.Contains(y, z3.StringVal("$(")),
            z3.Contains(y, z3.StringVal("`")),
            z3.Contains(y, z3.StringVal("\n")),
            z3.Contains(y, z3.StringVal("\r")),
            z3.Contains(y, z3.StringVal("\x00")),
        )
    if sink_kind == "open_redirect":
        return z3.Or(
            z3.PrefixOf(z3.StringVal("//"), y),
            z3.PrefixOf(z3.StringVal("\\\\"), y),
            z3.PrefixOf(z3.StringVal("/\\"), y),
            z3.PrefixOf(z3.StringVal("javascript:"), y),
            z3.Contains(y, z3.StringVal("\r")),
            z3.Contains(y, z3.StringVal("\n")),
            z3.Contains(y, z3.StringVal("evil.com")),
        )
    if sink_kind == "ssrf":
        return z3.Or(
            z3.Contains(y, z3.StringVal("127.0.0.1")),
            z3.Contains(y, z3.StringVal("127.1")),
            z3.Contains(y, z3.StringVal("2130706433")),
            z3.Contains(y, z3.StringVal("169.254.169.254")),
            z3.Contains(y, z3.StringVal("::1")),
            z3.Contains(y, z3.StringVal("localhost")),
            z3.Contains(y, z3.StringVal("evil.com")),
            z3.PrefixOf(z3.StringVal("file://"), y),
        )
    if sink_kind == "ssti":
        return z3.Or(
            z3.Contains(y, z3.StringVal("{{")),
            z3.Contains(y, z3.StringVal("{%")),
            z3.Contains(y, z3.StringVal("${")),
            z3.Contains(y, z3.StringVal("#{")),
            z3.Contains(y, z3.StringVal("<%")),
        )
    return z3.Or(
        z3.Contains(y, z3.StringVal("\n")),
        z3.Contains(y, z3.StringVal("\r")),
        z3.Contains(y, z3.StringVal(";")),
        z3.Contains(y, z3.StringVal("'")),
        z3.Contains(y, z3.StringVal("<")),
        z3.Contains(y, z3.StringVal("../")),
        z3.Contains(y, z3.StringVal("\x00")),
    )


def _z3_int_expr(z3: Any, expr: dict[str, Any], zvars: dict[str, Any]) -> Any:
    tag = expr["t"]
    if tag == "const":
        return z3.IntVal(int(expr["v"]))
    if tag == "var":
        name = str(expr["v"])
        if name not in zvars:
            zvars[name] = z3.Int(name)
        return zvars[name]
    if tag == "neg":
        return -_z3_int_expr(z3, expr["a"], zvars)
    if tag == "abs":
        inner = _z3_int_expr(z3, expr["a"], zvars)
        return z3.If(inner >= 0, inner, -inner)
    if tag == "bin":
        lv = _z3_int_expr(z3, expr["l"], zvars)
        rv = _z3_int_expr(z3, expr["r"], zvars)
        op = expr["op"]
        if op == "+":
            return lv + rv
        if op == "-":
            return lv - rv
        if op == "*":
            return lv * rv
        if op == "//":
            return lv / rv
        if op == "%":
            return lv % rv
    raise _UnsupportedConstraint(f"unsupported z3 int expr: {tag}")


def _z3_int_cmp(lv: Any, op: str, rv: Any) -> Any:
    if op == "<":
        return lv < rv
    if op == "<=":
        return lv <= rv
    if op == ">":
        return lv > rv
    if op == ">=":
        return lv >= rv
    if op == "==":
        return lv == rv
    if op == "!=":
        return lv != rv
    raise _UnsupportedConstraint(f"unsupported cmp op: {op}")


def _solve_numeric_with_z3(
    z3: Any,
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
) -> SymbolicProofResult:
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout_ms)))
    zvars: dict[str, Any] = {}
    notes = list(constraints.notes)
    tracked_count = 0

    def _get_var(name: str) -> Any:
        if name not in zvars:
            zvars[name] = z3.Int(name)
        return zvars[name]

    for vn in constraints.numeric_vars:
        _get_var(vn)

    for tr in constraints.transforms:
        if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
            lhs = _get_var(tr.var)
            rhs = _z3_int_expr(z3, tr.value, zvars)
            solver.assert_and_track(lhs == rhs, z3.Bool(tr.pred_id))
            tracked_count += 1
        elif tr.kind == "int_cast" and isinstance(tr.value, str):
            solver.assert_and_track(_get_var(tr.var) == _get_var(tr.value), z3.Bool(tr.pred_id))
            tracked_count += 1

    for pred in constraints.predicates:
        if pred.kind != "int_cmp":
            continue
        if isinstance(pred.value, dict):
            lv = _z3_int_expr(z3, pred.value["lhs"], zvars)
            rv = _z3_int_expr(z3, pred.value["rhs"], zvars)
        else:
            lv = _get_var(pred.var)
            rv = z3.IntVal(int(pred.value))
        cmp_expr = _z3_int_cmp(lv, pred.op, rv)
        if pred.negated:
            cmp_expr = z3.Not(cmp_expr)
        solver.assert_and_track(cmp_expr, z3.Bool(pred.pred_id))
        tracked_count += 1

    target, inputs = _numeric_target_and_inputs(constraints)
    tvar = _get_var(target)
    if sink_kind == "integer_overflow":
        exploit = z3.Or(tvar > _INT32_MAX, tvar < _INT32_MIN)
    elif sink_kind == "negative_amount":
        exploit = tvar < 0
    else:
        terms = [tvar <= 0, *(_get_var(vn) < 0 for vn in inputs if vn in zvars)]
        exploit = terms[0] if len(terms) == 1 else z3.Or(*terms)
    solver.assert_and_track(exploit, z3.Bool("sink_exploit"))

    check = solver.check()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if check == z3.sat:
        model = solver.model()
        witness: dict[str, int] = {}
        has_base_var = any("__ssa" not in name for name in zvars)
        for name, zvar in zvars.items():
            if has_base_var and "__ssa" in name:
                continue
            val = model.eval(zvar, model_completion=True)
            witness[name] = int(val.as_long())
        return SymbolicProofResult(
            status="sat_bypass_proven",
            solver="z3",
            witness_input=witness,
            unsat_core=[],
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 found concrete numeric witness violating {sink_kind} invariant for {target}.",
        )
    if check == z3.unsat:
        core = [str(c) for c in solver.unsat_core()]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="z3",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 proved {sink_kind} invariant unsatisfiable under active numeric guards.",
        )
    notes.append(f"z3 reason_unknown: {solver.reason_unknown()}")
    return SymbolicProofResult(
        status="unknown",
        solver="z3",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=tracked_count,
        elapsed_ms=elapsed_ms,
        notes=notes,
        reason="Z3 returned unknown for numeric path constraints.",
    )


def _solve_string_with_z3(
    z3: Any,
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
) -> SymbolicProofResult:
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout_ms)))
    x = z3.String(constraints.var_name)
    y = x
    notes = list(constraints.notes)
    tracked_count = 0

    has_recursive_replace = False
    for tr in constraints.transforms:
        if tr.kind == "replace_once" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            solver.assert_and_track(
                nxt == z3.Replace(y, z3.StringVal(str(tr.value["old"])), z3.StringVal(str(tr.value["new"]))),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
        elif tr.kind == "replace_all" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            solver.assert_and_track(
                nxt == _z3_replace_all(z3, y, str(tr.value["old"]), str(tr.value["new"])),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
        elif tr.kind == "replace_recursive" and isinstance(tr.value, dict):
            nxt = z3.String(f"{constraints.var_name}_{tr.pred_id}")
            old = str(tr.value["old"])
            # Sound fixed-point under-approximation: only inputs untouched by the
            # loop satisfy this; any witness is concretely valid, while unsat is
            # downgraded to unknown below to avoid missing deletion-recombination.
            solver.assert_and_track(
                z3.And(z3.Not(z3.Contains(y, z3.StringVal(old))), nxt == y),
                z3.Bool(tr.pred_id),
            )
            y = nxt
            tracked_count += 1
            has_recursive_replace = True
            notes.append(f"recursive strip modeled as sound fixed-point for {old!r}")

    for pred in constraints.predicates:
        if pred.kind == "int_cmp":
            continue
        expr = _z3_string_pred(z3, pred, x, constraints.language)
        solver.assert_and_track(expr, z3.Bool(pred.pred_id))
        tracked_count += 1

    exploit_expr = _z3_string_exploit_expr(z3, y, sink_kind)
    solver.assert_and_track(exploit_expr, z3.Bool("sink_exploit"))

    # Prefer realistic canonical PoC candidates when consistent with every tracked Z3 constraint.
    candidates = _STRING_CANDIDATES.get(sink_kind, _STRING_CANDIDATES["regex_validation"])
    for cand in candidates:
        if (time.monotonic() - t0) * 1000.0 >= max(1, timeout_ms) * 0.65:
            break
        solver.push()
        solver.add(x == z3.StringVal(cand))
        if solver.check() == z3.sat:
            solver.pop()
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            return SymbolicProofResult(
                status="sat_bypass_proven",
                solver="z3",
                witness_input=cand,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=tracked_count,
                elapsed_ms=elapsed_ms,
                notes=notes,
                reason=f"Z3 verified concrete {sink_kind} bypass witness satisfying all extracted constraints.",
            )
        solver.pop()

    check = solver.check()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if check == z3.sat:
        model = solver.model()
        raw_val = model.eval(x, model_completion=True).as_string()
        witness = _unescape_z3_string(raw_val)
        return SymbolicProofResult(
            status="sat_bypass_proven",
            solver="z3",
            witness_input=witness,
            unsat_core=[],
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 synthesized concrete {sink_kind} bypass witness satisfying all extracted constraints.",
        )
    if check == z3.unsat:
        if has_recursive_replace:
            notes.append("unsat downgraded to unknown due to recursive replace under-approximation")
            return SymbolicProofResult(
                status="unknown",
                solver="z3",
                witness_input=None,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=tracked_count,
                elapsed_ms=elapsed_ms,
                notes=notes,
                reason="Z3 found no fixed-point bypass for recursive replace; recombination not ruled out.",
            )
        core = [str(c) for c in solver.unsat_core()]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="z3",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=tracked_count,
            elapsed_ms=elapsed_ms,
            notes=notes,
            reason=f"Z3 proved {sink_kind} exploit predicate unsatisfiable under active guards.",
        )
    notes.append(f"z3 reason_unknown: {solver.reason_unknown()}")
    return SymbolicProofResult(
        status="unknown",
        solver="z3",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=tracked_count,
        elapsed_ms=elapsed_ms,
        notes=notes,
        reason="Z3 returned unknown within solver budget.",
    )


# ---------------------------------------------------------------------------
# Pure-Python deterministic fallback backend
# ---------------------------------------------------------------------------

def _generate_fallback_string_candidates(constraints: PathConstraintSet, sink_kind: str) -> list[str]:
    base = list(_STRING_CANDIDATES.get(sink_kind, _STRING_CANDIDATES["regex_validation"]))
    extra: list[str] = []

    # Nested bypasses tailored to each string replace transform.
    for tr in constraints.transforms:
        if tr.kind in {"replace_once", "replace_all"} and isinstance(tr.value, dict):
            old = str(tr.value["old"])
            if len(old) >= 2:
                mid = len(old) // 2
                nested = old[:mid] + old + old[mid:]
                extra.append(nested)
                if sink_kind == "path_traversal":
                    extra.append(nested + "etc/passwd")
                elif sink_kind == "xss":
                    extra.append(nested + ">alert(1)</script>")

    prefixes = [str(p.value) for p in constraints.predicates if p.kind == "prefix" and p.value is not None]
    suffixes = [str(p.value) for p in constraints.predicates if p.kind == "suffix" and p.value is not None]
    for pfx in prefixes:
        for cand in base[:6]:
            extra.append(pfx + cand)
        if sink_kind == "path_traversal":
            extra.append(pfx + "/../etc/passwd")
            extra.append(pfx + "_evil/secret")
        elif sink_kind in {"ssrf", "open_redirect"}:
            extra.append(pfx + ".evil.com/")
    for sfx in suffixes:
        for cand in base[:5]:
            extra.append(cand + sfx)

    # Regex-guided prefix samples (e.g., "a\n", "a;id", "a'/**/OR/**/1=1--").
    for p in constraints.predicates:
        if p.kind in {"regex_match", "regex_search"}:
            for head in ("a", "abc", "valid", "0", "1"):
                extra.extend([f"{head}\n", f"{head}\n;id", f"{head};id", f"{head}'/**/OR/**/1=1--", f"{head}/../etc/passwd"])

    seen: set[str] = set()
    out: list[str] = []
    for cand in (*extra, *base):
        if cand not in seen:
            seen.add(cand)
            out.append(cand)
    return out


def _prove_fallback_string_unsat(constraints: PathConstraintSet, sink_kind: str) -> list[str] | None:
    # Contradictory length bounds.
    min_len = 0
    max_len: int | None = None
    min_id = ""
    max_id = ""
    for p in constraints.predicates:
        if p.kind in {"len_ge", "len_gt", "len_eq"}:
            v = int(p.value) + (1 if p.kind == "len_gt" else 0)
            if v > min_len:
                min_len, min_id = v, p.pred_id
        if p.kind in {"len_le", "len_lt", "len_eq"}:
            v = int(p.value) - (1 if p.kind == "len_lt" else 0)
            if max_len is None or v < max_len:
                max_len, max_id = v, p.pred_id
    if max_len is not None and min_len > max_len:
        return [min_id, max_id]
    if max_len is not None and max_len <= 0:
        return [max_id, "sink_exploit"]

    # Strict anchored allowlist regex excluding every exploit trigger character.
    triggers = _SINK_REQUIRED_TRIGGERS.get(sink_kind, _SINK_REQUIRED_TRIGGERS["regex_validation"])
    for p in constraints.predicates:
        if p.negated or p.kind not in {"regex_fullmatch", "regex_match", "regex_search"}:
            continue
        try:
            parsed = _parse_regex_predicate(p, constraints.language)
        except _UnsupportedConstraint:
            continue
        if not _regex_is_strictly_anchored(parsed, p.kind):
            continue
        if not any(_node_allows_char(parsed.node, ch, parsed.ignorecase) for ch in triggers):
            return [p.pred_id, "sink_exploit"]

    return None


def _solve_string_with_fallback(
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
    notes: list[str],
) -> SymbolicProofResult:
    deadline = t0 + max(1, timeout_ms) / 1000.0
    count = len([p for p in constraints.predicates if p.kind != "int_cmp"]) + len(constraints.transforms)

    for cand in _generate_fallback_string_candidates(constraints, sink_kind):
        if time.monotonic() >= deadline:
            return SymbolicProofResult(
                status="unknown",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=[*notes, "python_fallback reached timeout deadline"],
                reason="Pure-Python fallback solver timed out before concluding.",
            )
        all_ok = True
        for p in constraints.predicates:
            if p.kind == "int_cmp":
                continue
            try:
                res = _check_string_pred_py(p, cand, constraints.language)
            except _UnsupportedConstraint as exc:
                notes.append(str(exc))
                res = None
            if res is not True:
                all_ok = False
                break
        if not all_ok:
            continue
        transformed = _apply_transforms_py(cand, constraints.transforms)
        if _string_triggers_sink_py(transformed, sink_kind):
            return SymbolicProofResult(
                status="sat_bypass_proven",
                solver="python_fallback",
                witness_input=cand,
                unsat_core=[],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python fallback verified concrete {sink_kind} bypass witness.",
            )

    core = _prove_fallback_string_unsat(constraints, sink_kind)
    if core is not None:
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="python_fallback",
            witness_input=None,
            unsat_core=core,
            sink_kind=sink_kind,
            predicates_count=count,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=notes,
            reason=f"Pure-Python fallback proved {sink_kind} exploit tokens excluded by strict guard.",
        )

    return SymbolicProofResult(
        status="unknown",
        solver="python_fallback",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=count,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
        notes=notes,
        reason="Pure-Python fallback could neither synthesize a bypass nor prove unsatisfiability.",
    )


def _solve_numeric_with_fallback(
    constraints: PathConstraintSet,
    sink_kind: str,
    timeout_ms: int,
    t0: float,
    notes: list[str],
) -> SymbolicProofResult:
    deadline = t0 + max(1, timeout_ms) / 1000.0
    target, inputs = _numeric_target_and_inputs(constraints)
    count = len([p for p in constraints.predicates if p.kind == "int_cmp"]) + len(
        [t for t in constraints.transforms if t.kind in {"int_expr_assign", "int_cast"}]
    )

    # Interval propagation for sound unsat proofs on simple bounds/products/sums.
    lows: dict[str, tuple[int, str]] = {}
    highs: dict[str, tuple[int, str]] = {}
    for p in constraints.predicates:
        if p.kind != "int_cmp" or isinstance(p.value, dict) or p.negated:
            continue
        v = int(p.value)
        if p.op in {">", ">=", "=="}:
            lo = v + (1 if p.op == ">" else 0)
            if p.var not in lows or lo > lows[p.var][0]:
                lows[p.var] = (lo, p.pred_id)
        if p.op in {"<", "<=", "=="}:
            hi = v - (1 if p.op == "<" else 0)
            if p.var not in highs or hi < highs[p.var][0]:
                highs[p.var] = (hi, p.pred_id)

    for tr in constraints.transforms:
        if tr.kind == "int_expr_assign" and isinstance(tr.value, dict):
            expr = tr.value
            if expr.get("t") == "bin" and expr["l"]["t"] == "var" and expr["r"]["t"] in {"var", "const"}:
                ln = expr["l"]["v"]
                rn_lo = expr["r"]["v"] if expr["r"]["t"] == "const" else (lows[expr["r"]["v"]][0] if expr["r"]["v"] in lows else None)
                rn_hi = expr["r"]["v"] if expr["r"]["t"] == "const" else (highs[expr["r"]["v"]][0] if expr["r"]["v"] in highs else None)
                ln_lo = lows[ln][0] if ln in lows else None
                ln_hi = highs[ln][0] if ln in highs else None
                if expr["op"] == "*" and ln_lo is not None and rn_lo is not None and ln_lo >= 0 and rn_lo >= 0:
                    prod_lo = ln_lo * rn_lo
                    if tr.var not in lows or prod_lo > lows[tr.var][0]:
                        lows[tr.var] = (prod_lo, tr.pred_id)
                    if ln_hi is not None and rn_hi is not None and ln_hi >= 0 and rn_hi >= 0:
                        prod_hi = ln_hi * rn_hi
                        if tr.var not in highs or prod_hi < highs[tr.var][0]:
                            highs[tr.var] = (prod_hi, tr.pred_id)
                elif expr["op"] == "+" and ln_lo is not None and rn_lo is not None:
                    if tr.var not in lows or ln_lo + rn_lo > lows[tr.var][0]:
                        lows[tr.var] = (ln_lo + rn_lo, tr.pred_id)
                    if ln_hi is not None and rn_hi is not None:
                        if tr.var not in highs or ln_hi + rn_hi < highs[tr.var][0]:
                            highs[tr.var] = (ln_hi + rn_hi, tr.pred_id)
                elif expr["op"] == "-" and ln_lo is not None and rn_hi is not None:
                    if tr.var not in lows or ln_lo - rn_hi > lows[tr.var][0]:
                        lows[tr.var] = (ln_lo - rn_hi, tr.pred_id)

    # Deterministic witness search across boundary constants & sign flips.
    constants = {-100, -1, 0, 1, 2, 10, 100, 1000}
    if sink_kind == "integer_overflow":
        constants.update({_INT32_MAX, _INT32_MAX + 1, _INT32_MIN, _INT32_MIN - 1, 100000})
    for p in constraints.predicates:
        if p.kind == "int_cmp" and not isinstance(p.value, dict):
            c = int(p.value)
            constants.update({c - 1, c, c + 1})
    sample_vals = sorted(constants)

    # Limit combinatorial blowup deterministically (at most 4 input vars grid-searched).
    search_vars = list(dict.fromkeys(inputs or [target]))[:4]
    idx = [0] * len(search_vars)
    # Build per-var compact list respecting known lower/upper bounds where present.
    per_var_vals: list[list[int]] = []
    for vn in search_vars:
        vals = list(sample_vals)
        if vn in lows:
            lo = lows[vn][0]
            vals = [v for v in vals if v >= lo] or [lo, lo + 1]
        if vn in highs:
            hi = highs[vn][0]
            vals = [v for v in vals if v <= hi] or [hi - 1, hi]
        per_var_vals.append(vals[:10])

    # Search bounded cartesian product.
    total_combos = 1
    for vals in per_var_vals:
        total_combos *= max(1, len(vals))
    if total_combos <= 10_000 and all(per_var_vals):
        while True:
            if time.monotonic() >= deadline:
                break
            candidate = {search_vars[i]: per_var_vals[i][idx[i]] for i in range(len(search_vars))}
            if _verify_numeric_witness_py(constraints, sink_kind, candidate):
                return SymbolicProofResult(
                    status="sat_bypass_proven",
                    solver="python_fallback",
                    witness_input=candidate,
                    unsat_core=[],
                    sink_kind=sink_kind,
                    predicates_count=count,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    notes=notes,
                    reason=f"Pure-Python fallback found numeric witness violating {sink_kind} invariant.",
                )
            carry = len(search_vars) - 1
            while carry >= 0:
                idx[carry] += 1
                if idx[carry] < len(per_var_vals[carry]):
                    break
                idx[carry] = 0
                carry -= 1
            if carry < 0:
                break

    # Check interval-based unsat guarantees.
    if sink_kind == "negative_amount" and target in lows and lows[target][0] >= 0:
        core = [lows[v][1] for v in inputs if v in lows] or [lows[target][1]]
        return SymbolicProofResult(
            status="unsat_guarded",
            solver="python_fallback",
            witness_input=None,
            unsat_core=[*dict.fromkeys(core), "sink_exploit"],
            sink_kind=sink_kind,
            predicates_count=count,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=notes,
            reason=f"Pure-Python interval analysis proved {target} >= 0 under active guards.",
        )
    if sink_kind == "integer_overflow" and target in lows and target in highs:
        if lows[target][0] >= _INT32_MIN and highs[target][0] <= _INT32_MAX:
            core = list(dict.fromkeys([lows[target][1], highs[target][1], *(lows[v][1] for v in inputs if v in lows), *(highs[v][1] for v in inputs if v in highs)]))
            return SymbolicProofResult(
                status="unsat_guarded",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[*core, "sink_exploit"],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python interval analysis proved {target} stays within signed 32-bit bounds.",
            )
    if sink_kind in {"numeric_logic", "business_logic"} and target in lows and lows[target][0] > 0:
        if all(v in lows and lows[v][0] >= 0 for v in inputs):
            core = list(dict.fromkeys([lows[target][1], *(lows[v][1] for v in inputs if v in lows)]))
            return SymbolicProofResult(
                status="unsat_guarded",
                solver="python_fallback",
                witness_input=None,
                unsat_core=[*core, "sink_exploit"],
                sink_kind=sink_kind,
                predicates_count=count,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                notes=notes,
                reason=f"Pure-Python interval analysis proved {target} > 0 with non-negative inputs.",
            )

    return SymbolicProofResult(
        status="unknown",
        solver="python_fallback",
        witness_input=None,
        unsat_core=[],
        sink_kind=sink_kind,
        predicates_count=count,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
        notes=notes,
        reason="Pure-Python fallback could neither synthesize a numeric witness nor prove bounds.",
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def solve_path_constraints(
    constraints: PathConstraintSet,
    sink_kind: str,
    *,
    timeout_ms: int = 1500,
    force_fallback: bool = False,
) -> SymbolicProofResult:
    """Solve extracted path constraints for a bypass witness or unsat core."""
    t0 = time.monotonic()
    norm_sink = _canonical_sink_kind(sink_kind)
    total_preds = len(constraints.predicates) + len(constraints.transforms)

    if total_preds == 0:
        return SymbolicProofResult(
            status="unknown",
            solver="python_fallback" if force_fallback else "z3",
            witness_input=None,
            unsat_core=[],
            sink_kind=norm_sink,
            predicates_count=0,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=list(constraints.notes),
            reason="No extractable path constraints or sanitizer transforms.",
        )

    if constraints.has_unsupported and not constraints.predicates and not constraints.transforms:
        return SymbolicProofResult(
            status="unknown",
            solver="python_fallback" if force_fallback else "z3",
            witness_input=None,
            unsat_core=[],
            sink_kind=norm_sink,
            predicates_count=0,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=list(constraints.notes),
            reason="Only unsupported guard constructs were found.",
        )

    numeric_mode = _is_numeric_mode(constraints, norm_sink)
    notes = list(constraints.notes)

    if not force_fallback:
        try:
            import z3  # type: ignore[import-untyped]
        except ImportError:
            notes.append("z3 unavailable; invoked python_fallback")
        else:
            try:
                if numeric_mode:
                    return _solve_numeric_with_z3(z3, constraints, norm_sink, timeout_ms, t0)
                return _solve_string_with_z3(z3, constraints, norm_sink, timeout_ms, t0)
            except (_UnsupportedConstraint, z3.Z3Exception, ValueError, TypeError) as exc:
                notes.append(f"z3 fallback ({type(exc).__name__}): {exc}")

    if numeric_mode:
        return _solve_numeric_with_fallback(constraints, norm_sink, timeout_ms, t0, notes)
    return _solve_string_with_fallback(constraints, norm_sink, timeout_ms, t0, notes)


def prove_code_path_constraints(
    code: str,
    sink_kind: str,
    *,
    language: str = "python",
    var_name: str | None = None,
    timeout_ms: int = 1500,
    force_fallback: bool = False,
) -> SymbolicProofResult:
    """Convenience helper extracting path constraints from code and solving them."""
    constraints = extract_path_constraints(code, language=language, var_name=var_name)
    return solve_path_constraints(
        constraints,
        sink_kind,
        timeout_ms=timeout_ms,
        force_fallback=force_fallback,
    )


__all__ = [
    "ConstraintPredicate",
    "PathConstraintSet",
    "SymbolicProofResult",
    "extract_path_constraints",
    "prove_code_path_constraints",
    "solve_path_constraints",
]
