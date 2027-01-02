"""URL normalization, match keys, and lightweight intraprocedural dataflow helpers."""

from __future__ import annotations

import re

from .constants import (
    _ASSIGN_LHS_RE,
    _DYNAMIC_SEG_RE,
    _IDENT_RE,
    _JS_CONTROL_KEYWORDS,
    _ORIGIN_PREFIX_RE,
    _SANITIZER_ASSIGN_RE,
    _SANITIZER_RE,
    _SETTER_CALL_RE,
    _STATE_SETTER_ARG_RE,
    _STATIC_ASSET_EXT_RE,
    _THEN_CALLBACK_ASSIGN_RE,
    _USE_STATE_RE,
    _VAR_ASSIGN_LINE_RE,
    _VERSION_SEG_RE,
)
from .source_scanner import _dedupe


def _expr_to_param_name(expr: str) -> str:
    clean = expr.strip()
    m = re.search(r"([A-Za-z_$][\w$]*)\s*$", clean)
    if m and m.group(1) not in {"encodeURIComponent", "String", "Number", "toString"}:
        return m.group(1)
    call_m = re.search(r"([A-Za-z_$][\w$]*)\s*\)\s*$", clean)
    if call_m:
        return call_m.group(1)
    return "param"


def _normalize_url_expr(expr: str) -> tuple[str, str] | None:
    """Parse a JS URL expression into ``(normalized_path, raw_path)``."""
    raw_expr = expr.strip()
    if not raw_expr:
        return None
    # Strip trailing parentheses / casts like `as string`
    raw_expr = re.sub(r"\s+as\s+[A-Za-z0-9_<>,\s\[\]|]+$", "", raw_expr).strip()

    # Tokenize simple concatenation pieces split by top-level `+`
    parts: list[str] = []
    start = 0
    quote: str | None = None
    paren = brace = 0
    i = 0
    while i < len(raw_expr):
        ch = raw_expr[i]
        if quote is not None:
            if ch == "\\" and i + 1 < len(raw_expr):
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "+" and paren == 0 and brace == 0:
            parts.append(raw_expr[start:i].strip())
            start = i + 1
        i += 1
    parts.append(raw_expr[start:].strip())

    rebuilt: list[str] = []
    saw_literal = False
    for idx, part in enumerate(parts):
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {"'", '"'}:
            rebuilt.append(part[1:-1])
            saw_literal = True
        elif len(part) >= 2 and part[0] == "`" and part[-1] == "`":
            inner = part[1:-1]
            # Drop leading `${API_BASE}/...` placeholder
            inner = re.sub(r"^\$\{[^}]+\}(?=/)", "", inner)
            inner = re.sub(
                r"\$\{([^}]+)\}", lambda m: "{" + _expr_to_param_name(m.group(1)) + "}", inner
            )
            rebuilt.append(inner)
            saw_literal = True
        elif idx == 0:
            # Leading base URL variable (e.g. API_BASE + '/admin/users')
            continue
        else:
            rebuilt.append("{" + _expr_to_param_name(part) + "}")

    if not saw_literal:
        return None
    joined = "".join(rebuilt).strip()
    if not joined:
        return None
    raw_display = joined[:180]
    norm = _normalize_api_path(joined)
    if not norm or _STATIC_ASSET_EXT_RE.search(norm):
        return None
    return norm, raw_display


def _normalize_api_path(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    text = _ORIGIN_PREFIX_RE.sub("", text)
    text = text.split("#", 1)[0].split("?", 1)[0].strip()
    if not text:
        return ""
    if not text.startswith("/"):
        # Only accept relative paths containing a slash or simple route word.
        if "/" not in text and not re.match(r"^[A-Za-z0-9_-]+$", text):
            return ""
        text = "/" + text
    text = re.sub(r"/+", "/", text)
    segments: list[str] = []
    for seg in text.split("/"):
        if not seg:
            continue
        if seg.startswith(":") and len(seg) > 1:
            segments.append("{" + seg[1:] + "}")
        elif seg.startswith("[") and seg.endswith("]") and len(seg) > 2:
            segments.append("{" + seg[1:-1].lstrip(".") + "}")
        elif seg.startswith("<") and seg.endswith(">") and len(seg) > 2:
            inner = seg[1:-1].split(":")[-1]
            segments.append("{" + inner + "}")
        else:
            segments.append(seg)
    return "/" + "/".join(segments) if segments else "/"


def _candidate_match_keys(path: str) -> list[tuple[str, ...]]:
    """Return ordered match keys handling ``/api``, ``/api/vN``, and ``{param}``."""
    norm = _normalize_api_path(path)
    if not norm or norm == "/":
        return []
    segs = tuple("{}" if _DYNAMIC_SEG_RE.match(s) else s.lower() for s in norm.split("/") if s)
    if not segs:
        return []
    candidates: list[tuple[str, ...]] = [segs]
    if segs[0] == "api" and len(segs) > 1:
        rest = segs[1:]
        candidates.append(rest)
        if _VERSION_SEG_RE.match(rest[0]) and len(rest) > 1:
            candidates.append(rest[1:])
    elif _VERSION_SEG_RE.match(segs[0]) and len(segs) > 1:
        candidates.append(segs[1:])
    return candidates


def _resource_base_key(path: str) -> tuple[str, ...]:
    """Return non-dynamic prefix segments for pairing GET/POST sibling routes."""
    keys = _candidate_match_keys(path)
    base = keys[-1] if keys else ()
    prefix = [seg for seg in base if seg != "{}"]
    return tuple(prefix)


def _extract_vars_from_expr(expr: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    # Strip string literals so words inside strings are not treated as variables.
    cleaned = re.sub(r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)""", " ", expr)
    for m in _IDENT_RE.finditer(cleaned):
        name = m.group(1)
        if name in _JS_CONTROL_KEYWORDS or name.isupper() or len(name) < 2:
            continue
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _extract_assigned_vars(script_text: str, call_start: int, call_end: int) -> list[str]:
    vars_found: list[str] = []
    prefix = script_text[max(0, call_start - 160) : call_start]
    lhs_match = _ASSIGN_LHS_RE.search(prefix)
    if lhs_match:
        destructured_obj, destructured_arr, simple_var, member_var = lhs_match.groups()
        if destructured_obj:
            for item in destructured_obj.split(","):
                alias = item.split(":")[-1].split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias) and alias not in _JS_CONTROL_KEYWORDS:
                    vars_found.append(alias)
        elif destructured_arr:
            for item in destructured_arr.split(","):
                alias = item.split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias) and alias not in _JS_CONTROL_KEYWORDS:
                    vars_found.append(alias)
        elif simple_var and simple_var not in _JS_CONTROL_KEYWORDS:
            vars_found.append(simple_var)
        elif member_var:
            base = member_var.split(".")[0]
            if base not in _JS_CONTROL_KEYWORDS:
                vars_found.append(base)

    # Check `.then(res => setState(res.data))` or `.then(res => { state.value = res.data })`
    tail = script_text[call_end : call_end + 360]
    for then_m in _THEN_CALLBACK_ASSIGN_RE.finditer(tail):
        body = then_m.group(1) or then_m.group(2) or ""
        for setter_m in _SETTER_CALL_RE.finditer(body):
            setter = setter_m.group(1)
            state_name = setter[3].lower() + setter[4:]
            vars_found.append(state_name)
        for assign_m in _VAR_ASSIGN_LINE_RE.finditer(body):
            lhs = assign_m.group(2) or assign_m.group(3)
            if lhs and lhs not in _JS_CONTROL_KEYWORDS:
                vars_found.append(lhs)

    return _dedupe(vars_found)


def _extract_object_prop_value(obj_body: str, start_idx: int) -> str:
    n = len(obj_body)
    quote: str | None = None
    paren = brace = bracket = 0
    i = start_idx
    while i < n:
        ch = obj_body[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            break
        i += 1
    return obj_body[start_idx:i].strip()


def _collect_var_dataflow(
    script_text: str,
) -> tuple[dict[str, set[str]], dict[str, str], dict[str, str]]:
    """Return (var_aliases, setter_to_state, sanitized_vars) for light intraprocedural flow."""
    var_aliases: dict[str, set[str]] = {}
    setter_to_state: dict[str, str] = {}
    sanitized_vars: dict[str, str] = {}

    for m in _USE_STATE_RE.finditer(script_text):
        state_var, setter_var = m.group(1), m.group(2)
        setter_to_state[setter_var] = state_var

    for m in _SANITIZER_ASSIGN_RE.finditer(script_text):
        lhs, rhs = m.group(1), m.group(2)
        sm = _SANITIZER_RE.search(rhs)
        if sm:
            sanitized_vars[lhs] = sm.group(1)

    for m in _VAR_ASSIGN_LINE_RE.finditer(script_text):
        destructured, simple_var, member_var, rhs = m.groups()
        targets: list[str] = []
        if destructured:
            for item in destructured.split(","):
                alias = item.split(":")[-1].split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias):
                    targets.append(alias)
        elif simple_var:
            targets.append(simple_var)
        elif member_var:
            targets.append(member_var)
        if not targets:
            continue
        rhs_vars = set(_extract_vars_from_expr(rhs))
        if not rhs_vars:
            continue
        for tgt in targets:
            if tgt not in _JS_CONTROL_KEYWORDS:
                var_aliases.setdefault(tgt, set()).update(rhs_vars)

    for m in _STATE_SETTER_ARG_RE.finditer(script_text):
        setter, arg = m.group(1), m.group(2)
        state_var = setter_to_state.get(setter) or (setter[3].lower() + setter[4:])
        rhs_vars = set(_extract_vars_from_expr(arg))
        if rhs_vars:
            var_aliases.setdefault(state_var, set()).update(rhs_vars)
        sm = _SANITIZER_RE.search(arg)
        if sm:
            sanitized_vars[state_var] = sm.group(1)

    return var_aliases, setter_to_state, sanitized_vars


def _is_expr_sanitized(expr: str, sanitized_vars: dict[str, str]) -> str | None:
    sm = _SANITIZER_RE.search(expr)
    if sm:
        return sm.group(1)
    for var in _extract_vars_from_expr(expr):
        if var in sanitized_vars:
            return sanitized_vars[var]
    return None


def _expand_reachable_vars(seed_vars: set[str], var_aliases: dict[str, set[str]]) -> set[str]:
    """Expand API-derived variables up to 3 assignment hops."""
    reached = set(seed_vars)
    frontier = set(seed_vars)
    for _ in range(3):
        next_hop: set[str] = set()
        for lhs, rhs_vars in var_aliases.items():
            if rhs_vars & frontier and lhs not in reached:
                next_hop.add(lhs)
        if not next_hop:
            break
        reached.update(next_hop)
        frontier = next_hop
    return reached
