"""Bounded safe regex parser and NFA-style concrete evaluator (no ReDoS)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .models import (
    _MAX_PATTERN_LEN,
    _MAX_QUANTIFIER,
    _MAX_RE_DEPTH,
    _MAX_RE_NODES,
    ConstraintPredicate,
    _UnsupportedConstraint,
)


@dataclass(slots=True, frozen=True)
class _ParsedRegex:
    node: tuple[Any, ...]
    start_anchor: str  # "", "^", "A"
    end_anchor: str  # "", "$", "Z", "z"
    multiline: bool
    ignorecase: bool
    dotall: bool
    strict_dollar: bool  # True for JS/Go without multiline, or PHP /D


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
    def __init__(
        self, pattern: str, *, multiline: bool, ignorecase: bool, dotall: bool, strict_dollar: bool
    ) -> None:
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
        if (
            end - start >= 2
            and self.pat.endswith("\\z", start, end)
            and not self._is_escaped(end - 2)
        ):
            e_anchor = "z"
            end -= 2
        elif (
            end - start >= 2
            and self.pat.endswith("\\Z", start, end)
            and not self._is_escaped(end - 2)
        ):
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
            for b_start, b_end in alt_spans:
                s_anc, e_anc, inner_start, inner_end = self._strip_branch_anchors(b_start, b_end)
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
                strict_dollar=self.strict_dollar,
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
            strict_dollar=self.strict_dollar,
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
            return (
                "class",
                False,
                ((" ", " "), ("\t", "\t"), ("\n", "\n"), ("\r", "\r"), ("\f", "\f"), ("\v", "\v")),
            )
        if esc == "S":
            return (
                "class",
                True,
                ((" ", " "), ("\t", "\t"), ("\n", "\n"), ("\r", "\r"), ("\f", "\f"), ("\v", "\v")),
            )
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
    strict_dollar = (
        lang_norm in {"js", "javascript", "ts", "typescript", "go", "golang"} and not multiline
    ) or ("D" in flags)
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
        if node[3] == 0:
            return False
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
    if (
        parsed.node[0] == "alt"
        and parsed.node[1]
        and all(b[0] == "anchored" for b in parsed.node[1])
    ):
        return all(
            _branch_is_strictly_anchored(b[1], b[2], parsed, pred_kind) for b in parsed.node[1]
        )
    return _branch_is_strictly_anchored(parsed.start_anchor, parsed.end_anchor, parsed, pred_kind)


def _matches_node_positions(
    node: tuple[Any, ...], text: str, pos: int, ignorecase: bool, steps: list[int]
) -> set[int]:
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
        limit = hi if hi is not None else max(lo, len(text) - pos + 1)
        step_cache: dict[int, set[int]] = {}
        for count in range(1, limit + 1):
            step_nxt: set[int] = set()
            for p in cur:
                cached = step_cache.get(p)
                if cached is None:
                    cached = _matches_node_positions(atom, text, p, ignorecase, steps)
                    step_cache[p] = cached
                step_nxt.update(cached)
            if not step_nxt:
                break
            if step_nxt == cur:
                if count <= lo:
                    accepted.update(cur)
                break
            if hi is None and count > lo:
                step_nxt -= accepted
                if not step_nxt:
                    break
            cur = step_nxt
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

    if (
        parsed.node[0] == "alt"
        and parsed.node[1]
        and any(b[0] == "anchored" for b in parsed.node[1])
    ):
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
