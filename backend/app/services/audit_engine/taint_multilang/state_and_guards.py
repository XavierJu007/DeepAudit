"""Core analyzer state, field-sensitive variable environment, sanitizers, and guard checks."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import canonicalize_access_path, extract_field_literals
from ..sanitizer_semantics import SanitizerAssessment, assess_sanitizer
from . import _tm_attr
from . import ast_helpers as _ah
from . import models as _m
from . import sink_tables as _st


def _fs(words: str) -> frozenset[str]:
    return frozenset(words.split())


_MAX_AST_DEPTH, _MAX_ITER_NODES = 96, 4096
_JS_LANGS, _JVM_LANGS = frozenset({"javascript", "typescript"}), frozenset({"java", "kotlin"})
_CALL_TYPES = _fs(
    "call_expression call method_invocation invocation_expression function_call_expression "
    "member_call_expression scoped_call_expression macro_invocation object_creation_expression new_expression"
)
_PATTERN_TYPES = _fs("object_pattern array_pattern tuple_pattern list_pattern pattern_list")
_SEQ_TYPES = _fs("array list tuple expression_list")
_DICT_TYPES = _fs("dictionary object composite_literal struct_expression array_creation_expression")
_UNWRAP_TYPES = _fs("await await_expression try_expression parenthesized_expression")
_BANG_TYPES = _fs("unary_expression unary_op_expression")
_LIT_ELEMS = _fs(
    "string string_literal interpreted_string_literal raw_string_literal number integer "
    "integer_literal decimal_integer_literal number_literal float true false boolean"
)
_PY_SAFE_TYPES = _fs(
    "int float bool complex Decimal UUID date datetime time IPv4Address IPv6Address"
)
_JVM_SAFE_TYPES = _fs("Integer Long Short Byte Double Float Boolean BigInteger BigDecimal UUID")
_PHP_SAFE_FUNCS = _fs("is_int is_integer is_long is_bool is_float is_double ctype_digit")
_JS_NUM_METHODS = _fs("isInteger isSafeInteger isFinite")
_ALLOW_PATS = _fs("re.fullmatch_allowlist regex_strict_anchored_allowlist regex_anchored_allowlist")
_CS_TRYPARSE_TYPES = _fs("int Int32 System.Int32 Guid System.Guid")
_UNWRAP_METHODS = _fs("as_str as_ref to_string trim strip")
_ID_TYPES = _fs("identifier simple_identifier variable_name shorthand_property_identifier_pattern")
_ALLOWLIST_RE = re.compile(r"\b(?:ALLOWED|ALLOWLIST|WHITELIST|VALID_)\w*\b", re.I)
_DENYLIST_RE = re.compile(r"\b(?:BLOCKED|DENY|BLACKLIST|DISALLOW)\w*\b", re.I)
_NEG_NULL_RE = re.compile(
    r"\bis\s+(?:None|False)\b|(?<![!=])===?\s*(?:None|null|undefined|nil|false|False|-1)\b"
    r"|\.indexOf\([^()]*\)\s*<\s*0\b|\bnot\s+in\b"
)
_POS_NEQ_RE = re.compile(r"!==?\s*(?:None|null|undefined|nil|false|False|-1)\b")
_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_Guards = tuple[list[str], list[tuple[str, str]], list[tuple[str, str]]]
_Snap = tuple[dict[str, set[str]], set[str]]
_LitMap = dict[str, tuple[Node, set[str]]] | None
_SeqVals = list[tuple[Node, set[str]]] | None


def _cf(node: Node, field: str) -> Node | None:
    return node.child_by_field_name(field)


def _kid0(node: Node) -> Node | None:
    return node.named_children[0] if node.named_children else None


def _tx(node: Node | None) -> str:
    return _ah._node_text(node).strip()


def _unwrap_parens(node: Node) -> Node:
    cur = node
    for _ in range(_MAX_AST_DEPTH):
        if not (cur.type == "parenthesized_expression" and cur.named_children):
            return cur
        cur = cur.named_children[0]
    return cur


def _iter_identifiers(node: Node) -> list[str]:
    out, stack, steps = list[str](), [node], 0
    while stack and steps < _MAX_ITER_NODES:
        steps += 1
        cur = stack.pop()
        if cur.type in _m._COMMENT_TYPES:
            continue
        if cur.type == "pair_pattern" and (val := _cf(cur, "value")) is not None:
            stack.append(val)
        elif cur.type in _ID_TYPES:
            out.append(_tx(cur))
        else:
            stack.extend(cur.named_children)
    return out


def _canon_path(node: Node | None, lang: str) -> str | None:
    if node is None or node.end_byte - node.start_byte > 512:
        return None
    return canonicalize_access_path(node, lang)


def _is_neg_guard(text: str) -> bool:
    return bool(_NEG_NULL_RE.search(text) or ("!=" in text and not _POS_NEQ_RE.search(text)))


def _is_safe_py_type(node: Node | None, depth: int = 0) -> bool:
    if node is None or depth >= _MAX_AST_DEPTH:
        return False
    d = depth + 1
    if node.type in {"identifier", "attribute"}:
        return _tx(node).rsplit(".", 1)[-1] in _PY_SAFE_TYPES
    if node.type in {"tuple", "parenthesized_expression"}:
        items = [c for c in node.named_children if c.type not in _m._COMMENT_TYPES]
        return bool(items) and all(_is_safe_py_type(c, d) for c in items)
    if node.type == "binary_operator" and _tx(_cf(node, "operator")) == "|":
        return _is_safe_py_type(_cf(node, "left"), d) and _is_safe_py_type(_cf(node, "right"), d)
    return False


class _TaintAnalyzerBase:
    """Base state and environment/guard primitives for intra-procedural taint analysis."""

    def __init__(
        self,
        lang: str,
        param_names: list[str],
        line_offset: int,
        callee_summaries: dict[str, Any] | None,
    ) -> None:
        self.lang, self.line_offset = lang, line_offset
        self.callee_summaries = callee_summaries or {}
        self.param_lookup: dict[str, str] = {}
        self.env: dict[str, set[str]] = {}
        self.clean_fields: set[str] = set()
        self._dotted_vars: set[str] = set()
        for raw in param_names:
            if p := raw.strip():
                self.param_lookup[p], self.env[p] = p, {p}
                if lang == "php":
                    alt = p[1:] if p.startswith("$") else f"${p}"
                    self.param_lookup[alt], self.env[alt] = p, {p}
        self.prepared_vars: set[str] = set()
        self.php_bound_stmt_vars: set[str] = set()
        self.php_tainted_stmt_vars: set[str] = set()
        self.safe_context_markers: set[str] = set()
        self.xml_unsafe_resolver_vars: set[str] = set()
        self.binary_formatter_vars: set[str] = set()
        self.http_client_vars: set[str] = set()
        self.php_request_vars: set[str] = set()
        self.rust_cmd_vars: dict[str, tuple[str, bool]] = {}
        self.rust_canonicalized_vars: set[str] = set()
        self.channel_taint: dict[str, set[str]] = {}
        self.channel_aliases: dict[str, str] = {}
        self.atoi_err_to_var: dict[str, str] = {}
        self.local_closures: dict[str, tuple[list[Node], Node]] = {}
        self._closure_return_stack: list[set[str]] = []
        self._promise_resolvers: list[tuple[set[str], set[str]]] = []
        self._active_closure_ids: set[int] = set()
        self._eval_depth = self._stmt_depth = 0
        self.in_unsafe = False
        self.to_sink: dict[str, set[str]] = {}
        self.to_return: set[str] = set()
        self.sanitizers: list[str] = []
        self.bypassable_guards: list[dict[str, Any]] = []
        self.unsafe_constructs: list[str] = []
        self.sinks_reached: list[str] = []
        self.auth_checks: list[str] = []

    def _eval_expr(self, node: Node | None) -> set[str]:
        raise NotImplementedError

    def _walk_stmt(self, node: Node) -> None:
        raise NotImplementedError

    def _line(self, node: Node) -> int:
        return max(1, node.start_point.row + 1 - self.line_offset)

    def _add_unique(self, target: list[str], value: str) -> None:
        if value and value not in target:
            target.append(value)

    def _record_bypassable_guard(self, line: int, sem: SanitizerAssessment, text: str) -> None:
        pat = sem.matched_pattern
        if any(g["line"] == line and g["matched_pattern"] == pat for g in self.bypassable_guards):
            return
        row = {"line": line, "matched_pattern": pat, "bypass_reason": sem.bypass_reason}
        row |= {"recommended_fix": sem.recommended_fix, "snippet": text.strip()[:160]}
        self.bypassable_guards.append(row)

    def _record_sink(self, line: int, label: str, origins: set[str]) -> None:
        ref = f"{line}:{label}"
        self._add_unique(self.sinks_reached, ref)
        for origin in origins:
            self.to_sink.setdefault(origin, set()).add(ref)

    def _safe_var_key(self, node: Node | None) -> str | None:
        if node is None or node.end_byte - node.start_byte > 2048:
            return None
        cur = _unwrap_parens(node)
        if cur.end_byte - cur.start_byte > 2048:
            return None
        return _ah._normalize_var_key(cur, self.lang)

    def _assign_single(self, key: str, origins: set[str], clear_root: bool = False) -> None:
        self.atoi_err_to_var.pop(key, None)
        prefix = f"{key}."
        if origins:
            self.env[key] = set(origins)
            if "." in key:
                self._dotted_vars.add(key)
            self.clean_fields.discard(key)
            self.clean_fields -= {c for c in self.clean_fields if c.startswith(prefix)}
            return
        self.env.pop(key, None)
        self._dotted_vars.discard(key)
        for k in [x for x in self._dotted_vars if x.startswith(prefix)]:
            self.env.pop(k, None)
            self._dotted_vars.discard(k)
        if clear_root:
            self.clean_fields.discard(key)
            self.clean_fields -= {c for c in self.clean_fields if c.startswith(prefix)}
        elif "." in key:
            self.clean_fields.add(key)

    def _assign(self, lhs_key: str | None, origins: set[str]) -> None:
        if lhs_key:
            self._assign_single(lhs_key, origins)
            if self.lang == "php" and lhs_key.startswith("$"):
                self._assign_single(lhs_key[1:], origins)

    def _assign_literal_fields(self, base_key: str, rhs: Node, depth: int = 0) -> bool:
        if depth >= _MAX_AST_DEPTH:
            return False
        if rhs.type in _DICT_TYPES:
            items = extract_field_literals(rhs, self.lang)
            if not items and rhs.type not in {"dictionary", "object"}:
                return False
        elif rhs.type in _SEQ_TYPES:
            elems = [c for c in rhs.named_children if c.type not in _m._COMMENT_TYPES]
            items = [(str(i), c) for i, c in enumerate(elems)]
        else:
            return False
        evaluated = [(fn, vn, self._eval_expr(vn)) for fn, vn in items]
        self._assign_single(base_key, set(), clear_root=True)
        for fn, vn, vt in evaluated:
            ck = f"{base_key}.{fn}"
            if not self._assign_literal_fields(ck, vn, depth + 1):
                self._assign(ck, vt)
        return True

    def _lookup_field_access(self, ck: str) -> set[str] | None:
        """Look up a dotted access path strictly, isolating sibling fields."""
        if ck in self.env:
            return set(self.env[ck])
        cf, dv = self.clean_fields, self._dotted_vars
        if ck in cf or any(ck.startswith(f"{c}.") for c in cf):
            return set()
        if h := max((k for k in dv if ck.startswith(f"{k}.")), key=len, default=None):
            return set(self.env[h])
        root = ck.split(".", 1)[0]
        if root in self.env:
            return set(self.env[root])
        p = f"{root}."
        return set() if any(k.startswith(p) for k in dv | cf) else None

    def _lookup_var(self, key: str) -> set[str]:
        if key in self.env:
            return set(self.env[key])
        if "." in key and (hit := self._lookup_field_access(key)) is not None:
            return hit
        if "." not in key and self._dotted_vars:
            p = f"{key}."
            if nested := set().union(*(self.env[k] for k in self._dotted_vars if k.startswith(p))):
                return nested
        if self.lang == "php":
            if key in _st._PHP_SUPERGLOBALS:
                return {key}
            if not key.startswith("$"):
                sk = f"${key}"
                if sk in self.env:
                    return set(self.env[sk])
                return {sk} if sk in _st._PHP_SUPERGLOBALS else set()
        return set()

    def _snapshot_env(self) -> _Snap:
        return ({k: set(v) for k, v in self.env.items()}, set(self.clean_fields))

    def _restore_env(self, snap: _Snap) -> None:
        self.env = {k: set(v) for k, v in snap[0].items()}
        self.clean_fields = set(snap[1])
        self._dotted_vars = {k for k in self.env if "." in k}

    def _merge_envs(self, a: _Snap, b: _Snap) -> None:
        merged = {k: a[0].get(k, set()) | b[0].get(k, set()) for k in a[0].keys() | b[0].keys()}
        self._restore_env(({k: v for k, v in merged.items() if v}, a[1] & b[1]))

    def _go_chan_key(self, ch_node: Node | None) -> str | None:
        if ch_node is None:
            return None
        cur = _canon_path(ch_node, "go") or self._safe_var_key(ch_node)
        seen: set[str] = set()
        while cur and cur in self.channel_aliases and cur not in seen:
            seen.add(cur)
            cur = self.channel_aliases[cur]
        return cur

    def _record_go_channel_send(self, ch_node: Node | None, val_node: Node | None) -> None:
        if val_node is not None and (taint := self._eval_expr(val_node)):
            if ch_key := self._go_chan_key(ch_node):
                self.channel_taint.setdefault(ch_key, set()).update(taint)

    def _eval_go_channel_recv(self, ch_node: Node | None) -> set[str]:
        ck = self._go_chan_key(ch_node)
        return (set(self.channel_taint.get(ck, set())) if ck else set()) | self._eval_expr(ch_node)

    def _unwrap_expr(self, node: Node | None) -> Node | None:
        cur = node
        for _ in range(32):
            if cur is None:
                return None
            if cur.type in _UNWRAP_TYPES:
                cur = _cf(cur, "argument") or _cf(cur, "value") or _kid0(cur)
                continue
            if self.lang in _JS_LANGS and cur.type == "call_expression":
                fn, an = _cf(cur, "function"), _cf(cur, "arguments")
                if not (fn and fn.type == "member_expression" and an):
                    break
                ot, pt = _tx(_cf(fn, "object")), _tx(_cf(fn, "property"))
                args = [c for c in an.named_children if c.type not in _m._COMMENT_TYPES]
                if ot == "Promise" and len(args) == 1:
                    is_all = pt in {"all", "allSettled"} and args[0].type == "array"
                    if pt == "resolve" or is_all:
                        cur = args[0]
                        continue
            break
        return cur

    def _copy_path_to_var(self, dst: str, src: str, skip: frozenset[str] = frozenset()) -> bool:
        prefix, plen = f"{src}.", len(src) + 1
        if not (keys := [k for k in self._dotted_vars | self.clean_fields if k.startswith(prefix)]):
            return False
        self._assign_single(dst, set(), clear_root=True)
        for k in keys:
            if (rel := k[plen:]).split(".", 1)[0] not in skip:
                self._assign(f"{dst}.{rel}", set(self.env[k]) if k in self.env else set())
        if not skip and src in self.env:
            self._assign(dst, set(self.env[src]))
        return True

    def _slot(self, bap: str | None, k: str | int, fb: set[str]) -> tuple[str | None, set[str]]:
        if not bap:
            return None, fb
        ap = f"{bap}.{k}"
        return ap, fb if (h := self._lookup_field_access(ap)) is None else h

    def _leaf(self, p: Node | None, s: Node | str | None, t: set[str], ex: bool, d: int) -> None:
        if p is None:
            return
        if p.type in _PATTERN_TYPES:
            rhs, bav = (s, None) if isinstance(s, Node) else (p, s)
            self._bind_destructure_pattern(p, rhs, t, bav, d + 1)
            return
        if not (tn := self._safe_var_key(p) or _tx(p)):
            return
        if isinstance(s, Node) and not ex and self._assign_literal_fields(tn, s):
            return
        if isinstance(s, str) and not ex and self._copy_path_to_var(tn, s):
            return
        self._assign(tn, t)

    def _parse_obj_item(self, item: Node) -> tuple[str | None, Node | None, set[str]]:
        if item.type == "shorthand_property_identifier_pattern":
            return _tx(item), item, set()
        if item.type == "object_assignment_pattern":
            ln = _cf(item, "left")
            return (_tx(ln) if ln else None), ln, self._eval_expr(_cf(item, "right"))
        if item.type != "pair_pattern":
            return None, None, set()
        kn, key = _cf(item, "key"), None
        if kn:
            ksrc = _kid0(kn) if kn.type == "computed_property_name" and kn.named_children else kn
            if (sv := _ah._string_literal_value(ksrc, self.lang)) is not None:
                key = sv
            elif kn.type != "computed_property_name" and re.match(r"^\w[\w$]*$", t := _tx(kn)):
                key = t
        vp, ex = _cf(item, "value"), set()
        if vp and vp.type == "assignment_pattern":
            ex, vp = self._eval_expr(_cf(vp, "right")), _cf(vp, "left")
        return key, vp, ex

    def _bind_destructure_pattern(
        self, lhs: Node, rhs: Node, t_ov: set[str] | None = None, bap: str | None = None, d: int = 0
    ) -> None:
        eff = None if (bap or d >= _MAX_AST_DEPTH) else self._unwrap_expr(rhs)
        if d >= _MAX_AST_DEPTH or (eff is None and bap is None):
            val = t_ov if t_ov is not None else self._eval_expr(rhs)
            for name in _iter_identifiers(lhs):
                self._assign(name, val)
            return
        is_obj, lit_map, seq_vals = lhs.type == "object_pattern", None, None
        if is_obj and eff and eff.type in {"object", "dictionary"}:
            flds = extract_field_literals(eff, self.lang)
            lit_map = {k: (v, self._eval_expr(v)) for k, v in flds}
        elif not is_obj and eff and eff.type in _SEQ_TYPES:
            kids = [c for c in eff.named_children if c.type not in _m._COMMENT_TYPES]
            seq_vals = [(c, self._eval_expr(c)) for c in kids]
        elif not bap and eff and eff.type not in _CALL_TYPES:
            bap = _canon_path(eff, self.lang)
        col = lit_map is not None or seq_vals is not None
        fb = set() if col else (t_ov if t_ov is not None else self._eval_expr(rhs))
        if is_obj:
            self._obj_pat(lhs, lit_map, bap, fb, d)
        else:
            self._seq_pat(lhs, seq_vals, bap, fb, d)

    def _obj_pat(self, lhs: Node, lm: _LitMap, bap: str | None, fb: set[str], d: int) -> None:
        consumed: set[str] = set()
        for child in lhs.named_children:
            if child.type in _m._COMMENT_TYPES:
                continue
            if child.type == "rest_pattern":
                if rn := next(iter(_iter_identifiers(child)), None):
                    if lm is not None:
                        self._assign_single(rn, set(), clear_root=True)
                        for k, (rvn, rvt) in lm.items():
                            kp = f"{rn}.{k}"
                            if k not in consumed and not self._assign_literal_fields(kp, rvn):
                                self._assign(kp, rvt)
                    elif not (bap and self._copy_path_to_var(rn, bap, frozenset(consumed))):
                        self._assign(rn, fb)
                continue
            key, vp, ex = self._parse_obj_item(child)
            if key is None:
                for name in _iter_identifiers(child):
                    self._assign(name, fb)
                continue
            consumed.add(key)
            vn, vt = (lm[key] if key in lm else (None, set())) if lm else (None, fb)
            fap, vt = self._slot(bap, key, vt)
            self._leaf(vp, vn if vn is not None else fap, vt | ex, bool(ex), d)

    def _seq_rest(self, bap: str, slot: int, fb: set[str]) -> set[str]:
        prefix, plen, tail, seen = f"{bap}.", len(bap) + 1, set[str](), False
        for k in self._dotted_vars | self.clean_fields:
            if (h := k[plen:].split(".", 1)[0] if k.startswith(prefix) else "").isdigit():
                seen = True
                if int(h) >= slot and k in self.env:
                    tail.update(self.env[k])
        return tail if seen else fb

    def _seq_pat(self, lhs: Node, sv: _SeqVals, bap: str | None, fb: set[str], d: int) -> None:
        slot = 0
        for child in lhs.children:
            if child.type == ",":
                slot += 1
            elif not child.is_named or child.type in _m._COMMENT_TYPES:
                continue
            elif child.type in {"rest_pattern", "list_splat_pattern"}:
                if rn := next(iter(_iter_identifiers(child)), None):
                    if sv is not None:
                        val = set().union(*(t for _, t in sv[slot:]))
                    else:
                        val = self._seq_rest(bap, slot, fb) if bap else fb
                    self._assign(rn, val)
            else:
                pat, ex = child, set()
                if pat.type == "assignment_pattern":
                    ex, pat = self._eval_expr(_cf(pat, "right")), (_cf(pat, "left") or pat)
                en, iap, et = None, None, fb
                if sv is not None:
                    en, et = sv[slot] if slot < len(sv) else (None, set())
                else:
                    iap, et = self._slot(bap, slot, fb)
                self._leaf(pat, en if en is not None else iap, et | ex, bool(ex), d)

    def _find_callee_summary(self, callee: str) -> Any | None:
        if not self.callee_summaries or not callee:
            return None
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        for cand in (callee, callee.replace("->", "."), bare):
            if cand in self.callee_summaries:
                return self.callee_summaries[cand]
        sufs = (f"::{bare}", f".{bare}")
        return next((v for k, v in self.callee_summaries.items() if k.endswith(sufs)), None)

    def _match_sanitizer(self, callee: str, receiver: Node | None) -> str | None:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if callee in _m._SANITIZER_CALLS:
            return _m._SANITIZER_CALLS[callee][1]
        if bare in _m._SANITIZER_CALLS and bare not in {"escape", "parse"}:
            return _m._SANITIZER_CALLS[bare][1]
        rtxt, rlow = _tx(receiver), _tx(receiver).lower()
        if self.lang in _JS_LANGS and bare in _m._SANITIZER_METHOD_SUFFIXES:
            if bare in {"parse", "safeParse"}:
                return "zod" if any(t in rlow for t in ("z.", "zod", "schema")) else None
            return None if bare == "normalize" else _m._SANITIZER_METHOD_SUFFIXES[bare]
        if self.lang in _JVM_LANGS and bare == "normalize":
            return "path_normalize" if ("path" in rlow or ".resolve(" in rtxt) else None
        if self.lang == "python":
            if bare in {"quote", "split"} and "shlex" in callee:
                return f"shlex.{bare}"
            if bare == "escape" and ("html" in callee or "markupsafe" in callee):
                return "html_escape"
            return None
        if self.lang == "go":
            if bare == "Clean" and "filepath" in callee:
                return "filepath.Clean"
            if bare in {"Atoi", "ParseInt", "ParseUint"} and "strconv" in callee:
                return f"strconv.{bare}()"
            return None
        if self.lang == "csharp":
            if bare == "GetFileName" and "path" in callee.lower():
                return "Path.GetFileName"
            if bare == "Encode" and "htmlencoder" in rlow:
                return "HtmlEncoder"
            if bare == "HtmlEncode" and "HttpUtility" in callee:
                return "HttpUtility.HtmlEncode"
            if bare == "TryParse" and rtxt in _CS_TRYPARSE_TYPES:
                return "Guid.TryParse" if "Guid" in rtxt else "int.TryParse"
        return None

    def _check_auth_text(self, text: str) -> None:
        if len(text) <= 2048 and _m._AUTH_CHECK_RE.search(text):
            self._add_unique(self.auth_checks, text.strip()[:120])

    def _guard_var_key(self, node: Node | None) -> str | None:
        cur = _unwrap_parens(node) if node is not None else None
        for _ in range(16):
            if cur is None or cur.type in _LIT_ELEMS or _ah._is_string_literal_node(cur, self.lang):
                return None
            if self.lang == "rust" and cur.type == "reference_expression":
                cur = _cf(cur, "value") or _kid0(cur)
            elif cur.type in {"call_expression", "call", "method_invocation"}:
                callee, recv, _, _ = _ah._call_target_and_args(cur, self.lang)
                if recv and callee.rsplit(".", 1)[-1] in _UNWRAP_METHODS:
                    cur = recv
                    continue
                break
            else:
                break
        return _canon_path(cur, self.lang) or self._safe_var_key(cur) if cur else None

    def _is_allowlist_holder(self, node: Node) -> bool:
        if node.type == "new_expression" and _tx(_cf(node, "constructor")) == "Set":
            if (an := _cf(node, "arguments")) and an.named_children:
                node = an.named_children[0]
        if node.type in _SEQ_TYPES | {"set", "array_creation_expression"}:
            seen, ok = False, _ah._is_string_literal_node
            for c in node.named_children:
                if c.type in _m._COMMENT_TYPES:
                    continue
                seen, cn = True, c.named_children
                e = cn[-1] if c.type == "array_element_initializer" and cn else c
                if not (ok(e, self.lang) or e.type in _LIT_ELEMS or _NUM_RE.match(_tx(e))):
                    return False
            return seen
        return bool(_ALLOWLIST_RE.search(txt := _tx(node)) and not _DENYLIST_RE.search(txt))

    def _var_guards(self, label: str, node: Node, neg: bool) -> _Guards:
        vset = {v for v in _iter_identifiers(node) if v in self.env or v in self.param_lookup}
        guards = [(label, v) for v in sorted(vset)]
        return [label], ([] if neg else guards), (guards if neg else [])

    def _guard_res(self, lbl: str, vk: str | None, is_neg: bool) -> _Guards:
        g = [(lbl, vk)] if vk else []
        return ([lbl], [], g) if (is_neg and g) else (([lbl], g, []) if g else ([], [], []))

    def _check_call_guard(self, node: Node) -> _Guards:
        callee, recv, args, _ = _ah._call_target_and_args(node, self.lang)
        if not args:
            return [], [], []
        bare, lbl = callee.rsplit(".", 1)[-1].rsplit("\\", 1)[-1], None
        if self.lang == "python" and callee == "isinstance" and len(args) >= 2:
            lbl = "isinstance" if _is_safe_py_type(args[1]) else None
        elif self.lang in _JS_LANGS:
            if callee.startswith("Number.") and bare in _JS_NUM_METHODS:
                lbl = "Number()"
            elif bare in {"includes", "has"} and recv and self._is_allowlist_holder(recv):
                lbl = "allowlist"
        elif self.lang in _JVM_LANGS and bare == "contains" and recv:
            ok_of = _tx(recv).startswith(("List.of(", "Set.of(", "Arrays.asList("))
            lbl = "allowlist" if ok_of or self._is_allowlist_holder(recv) else None
        elif self.lang == "php":
            if bare in _PHP_SAFE_FUNCS:
                lbl = bare
            elif bare == "in_array" and len(args) >= 3 and _tx(args[2]).lower() == "true":
                lbl = "allowlist" if self._is_allowlist_holder(args[1]) else None
        return self._guard_res(lbl, self._guard_var_key(args[0]), False) if lbl else ([], [], [])

    def _check_bin_guard(self, node: Node) -> _Guards:
        op, ln, rn = _tx(_cf(node, "operator")), _cf(node, "left"), _cf(node, "right")
        if ln and rn and self.lang in _JS_LANGS and op in {"==", "===", "!=", "!=="}:
            for ts, ls in ((ln, rn), (rn, ln)):
                if ts.type == "unary_expression" and _tx(ts.children[0]) == "typeof":
                    if _tx(ls).strip("'\"") in {"number", "boolean", "bigint"}:
                        arg = _cf(ts, "argument") or _kid0(ts)
                        return self._guard_res("typeof", self._guard_var_key(arg), "!" in op)
        if ln and rn and self.lang == "go" and op in {"!=", "=="}:
            for es, ns in ((ln, rn), (rn, ln)):
                if ns.type == "nil" and (ek := self._safe_var_key(es)) in self.atoi_err_to_var:
                    return self._guard_res("strconv.Atoi()", self.atoi_err_to_var[ek], op == "!=")
        return [], [], []

    def _check_lang_atomic_guard(self, node: Node, cond_text: str) -> _Guards:
        ntype, kids = node.type, node.named_children
        if self.lang == "python" and ntype == "comparison_operator" and len(kids) >= 2:
            ops = {_tx(c) for c in node.children if not c.is_named}
            op = "not in" if "not in" in ops else ("in" if "in" in ops else None)
            if op and self._is_allowlist_holder(kids[-1]):
                return self._guard_res("allowlist", self._guard_var_key(kids[0]), op == "not in")
        if ntype == "binary_expression" and (bg := self._check_bin_guard(node))[0]:
            return bg
        if self.lang in _JVM_LANGS and ntype == "instanceof_expression" and len(kids) >= 2:
            if _tx(kids[1]).rsplit(".", 1)[-1] in _JVM_SAFE_TYPES:
                return self._guard_res("instanceof", self._guard_var_key(kids[0]), False)
        if ntype in {"call", "call_expression", "method_invocation", "function_call_expression"}:
            if (cg := self._check_call_guard(node))[0]:
                return cg
        if self.lang in {"c", "cpp"} and _m._BOUNDS_CHECK_RE.search(cond_text):
            if re.search(r"[<>]=?", cond_text):
                return self._var_guards("bounds_check", node, bool(re.search(r">=?", cond_text)))
        if self.lang == "csharp" and _st._CS_TRYPARSE_RE.search(cond_text):
            lbl = "Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse"
            return self._var_guards(lbl, node, False)
        if self.lang == "rust":
            if "starts_with(" in cond_text:
                ids = set(_iter_identifiers(node))
                if ".canonicalize(" in cond_text or (ids & self.rust_canonicalized_vars):
                    return self._var_guards("canonicalize", node, False)
            if _st._RUST_ARRAY_ALLOWLIST_RE.search(cond_text):
                return self._var_guards("allowlist", node, False)
        if _ALLOWLIST_RE.search(cond_text) and not _DENYLIST_RE.search(cond_text):
            ok = self.env.keys() | self.param_lookup.keys()
            if vs := {v for v in _iter_identifiers(node) if v in ok and not _ALLOWLIST_RE.match(v)}:
                neg = _is_neg_guard(cond_text)
                gs = [("allowlist", v) for v in sorted(vs)]
                return ["allowlist"], ([] if neg else gs), (gs if neg else [])
        return [], [], []

    def _analyze_atomic_guard(self, node: Node) -> _Guards:
        if node.end_byte - node.start_byte > 4096:
            return [], [], []
        ct = _ah._node_text(node)
        self._check_auth_text(ct)
        ln_no, assess_fn = self._line(node), _tm_attr("assess_sanitizer", assess_sanitizer)
        sem = assess_fn(ct, lang=self.lang)
        jn = self.lang in _JVM_LANGS and "path_normalize" in self.sanitizers
        jn = jn and ".startsWith(" in ct
        if sem.classification == "weak_bypassable":
            if jn and sem.matched_pattern == "prefix_check_no_trailing_sep":
                return self._var_guards("realpath/commonpath", node, "!=" in ct)
            self._record_bypassable_guard(ln_no, sem, ct)
            return [], [], []
        if _m._PATH_CHECK_RE.search(ct):
            peval = assess_fn(ct, sink_kind="path", lang=self.lang)
            if peval.classification == "weak_bypassable" and not jn:
                self._record_bypassable_guard(ln_no, peval, ct)
                return [], [], []
            return self._var_guards("realpath/commonpath", node, "!=" in ct)
        if sem.classification == "strong":
            pat = sem.matched_pattern
            if pat in {"commonpath/is_relative_to", "basename"}:
                return self._var_guards("realpath/commonpath", node, "!=" in ct)
            if pat in _ALLOW_PATS:
                return self._var_guards("allowlist", node, _is_neg_guard(ct))
            if pat == "constant_time_compare":
                return ["constant_time_compare"], [], []
        return self._check_lang_atomic_guard(node, ct)

    def _analyze_guard_expr(self, node: Node | None, depth: int = 0) -> _Guards:
        if node is None or depth >= _MAX_AST_DEPTH or node.type in _m._COMMENT_TYPES:
            return [], [], []
        nt = node.type
        if nt == "parenthesized_expression" and node.named_children:
            return self._analyze_guard_expr(node.named_children[0], depth + 1)
        bang = nt in _BANG_TYPES and bool(node.children) and _tx(node.children[0]) == "!"
        if nt == "not_operator" or bang:
            if (arg := _cf(node, "argument") or _cf(node, "operand") or _kid0(node)) is not None:
                sans, pos, neg = self._analyze_guard_expr(arg, depth + 1)
                return sans, neg, pos
        if nt in {"boolean_operator", "binary_expression"}:
            if (op := _tx(_cf(node, "operator"))) in {"and", "&&", "or", "||"}:
                if (ln := _cf(node, "left")) is not None and (rn := _cf(node, "right")) is not None:
                    sl, pl, nl = self._analyze_guard_expr(ln, depth + 1)
                    sr, pr, nr = self._analyze_guard_expr(rn, depth + 1)
                    sans = list(dict.fromkeys([*sl, *sr]))
                    if op in {"and", "&&"}:
                        return sans, pl + pr, []
                    same = pl and pr and {v for _, v in pl} == {v for _, v in pr}
                    return sans, (pl + pr if same else []), nl + nr
        return self._analyze_atomic_guard(node)

    def _apply_guards(self, guards: list[tuple[str, str]]) -> None:
        for lbl, vkey in guards:
            self._add_unique(self.sanitizers, lbl)
            self._assign(vkey, set())
