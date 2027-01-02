"""Bounded multi-language structural guard and transform extractor."""

from __future__ import annotations

import re
from typing import Any, Literal

from .models import ConstraintPredicate, PathConstraintSet
from .regex_engine import _split_top_level_alt_spans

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
