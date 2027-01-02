"""DispatchEdge model and cross-language type/signature parsing helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .constants import _IDENT_RE, _JAVA_SKIP_BASES


@dataclass(slots=True)
class DispatchEdge:
    """Resolved virtual dispatch or dependency-injection call edge."""

    src_id: str
    dst_id: str
    edge_kind: str  # "virtual_dispatch" | "di_injection"
    line: int
    confidence: float
    interface_name: str
    impl_name: str
    method_name: str
    framework: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_id": self.src_id,
            "dst_id": self.dst_id,
            "edge_kind": self.edge_kind,
            "line": self.line,
            "confidence": self.confidence,
            "interface_name": self.interface_name,
            "impl_name": self.impl_name,
            "method_name": self.method_name,
            "framework": self.framework,
            "detail": self.detail,
        }


_BRACE_SCAN_RE = re.compile(r"[{}]")
_PAREN_SCAN_RE = re.compile(r"[()]")


def _strip_generic(type_name: str) -> str:
    if "<" in type_name and ">" in type_name:
        if "\n" in type_name:
            parts = []
            for ln in type_name.splitlines():
                lt = ln.find("<")
                gt = ln.rfind(">")
                parts.append(ln[:lt] + ln[gt + 1 :] if lt != -1 and gt > lt else ln)
            base = "\n".join(parts).strip()
        else:
            lt = type_name.find("<")
            gt = type_name.rfind(">")
            base = (
                type_name[:lt] + type_name[gt + 1 :] if lt != -1 and gt > lt else type_name
            ).strip()
    else:
        base = type_name.strip()
    return base.rsplit(".", 1)[-1].rsplit("\\", 1)[-1].rsplit("::", 1)[-1].lstrip("*&").strip()


def _split_type_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            tok = _strip_generic("".join(buf))
            if tok and tok not in _JAVA_SKIP_BASES:
                out.append(tok)
            buf = []
            continue
        buf.append(ch)
    tail = _strip_generic("".join(buf))
    if tail and tail not in _JAVA_SKIP_BASES:
        out.append(tail)
    return out


def _extract_brace_block(text: str, open_brace_idx: int) -> str:
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return ""
    depth = 0
    for m in _BRACE_SCAN_RE.finditer(text, open_brace_idx):
        if m.group(0) == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : m.start()]
    return text[open_brace_idx + 1 :]


def _extract_balanced_parens(text: str, open_paren_idx: int) -> str:
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return ""
    depth = 0
    for m in _PAREN_SCAN_RE.finditer(text, open_paren_idx):
        if m.group(0) == "(":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : m.start()]
    return text[open_paren_idx + 1 :]


def _extract_py_block(text: str, after_sig_idx: int) -> str:
    colon = text.find(":", after_sig_idx)
    if colon == -1:
        return ""
    nl = text.find("\n", colon)
    if nl == -1:
        return text[colon + 1 :]
    out: list[str] = []
    base_indent: int | None = None
    pos = nl + 1
    n = len(text)
    while pos < n:
        next_nl = text.find("\n", pos)
        if next_nl == -1:
            ln = text[pos:]
            pos = n
        else:
            ln = text[pos:next_nl]
            pos = next_nl + 1
        stripped = ln.strip()
        if not stripped:
            continue
        indent = len(ln) - len(ln.lstrip(" \t"))
        if base_indent is None:
            if indent == 0:
                break
            base_indent = indent
        elif indent < base_indent:
            break
        out.append(ln)
    return "\n".join(out)


def _extract_sig_paren(sig: str) -> str:
    m = re.search(r"func\s*\([^)]*\)\s*[A-Za-z_]\w*\s*\(([^)]*)\)", sig)
    if m:
        return m.group(1)
    cleaned = re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", sig)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned)
    m = re.search(r"\(([^)]*)\)", cleaned)
    return m.group(1) if m else ""


def _parse_typed_params(raw_params: str, lang: str) -> dict[str, str]:
    """Extract ``{param_name: stripped_type_name}`` from a parameter list."""
    out: dict[str, str] = {}
    if not raw_params.strip():
        return out
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in raw_params:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    for part in parts:
        tok = part.strip()
        if not tok:
            continue
        tok = re.sub(r"@[A-Za-z_]\w*(?:\([^)]*\))?\s*", "", tok)
        tok = re.sub(r"\[[^\]]*\]\s*", "", tok)
        tok = tok.split("=", 1)[0].strip()
        if ":" in tok and "::" not in tok:
            # Python / TypeScript / Kotlin / Rust: `name: Type`
            lhs, rhs = tok.split(":", 1)
            pname = lhs.strip().split()[-1].lstrip("*&")
            ptype = _strip_generic(rhs.strip())
            if _IDENT_RE.match(pname) and ptype and pname not in {"self", "cls"}:
                out[pname] = ptype
            continue
        toks = tok.split()
        if len(toks) < 2:
            continue
        if lang == "go" or (
            not lang and re.match(r"^[a-z]", toks[0]) and re.match(r"^\*?[A-Z]", toks[-1])
        ):
            pname, ptype = toks[0], _strip_generic(toks[-1])
        else:
            # Java / C# `Type name`
            pname = toks[-1].lstrip("*&")
            ptype = _strip_generic(toks[-2])
        if _IDENT_RE.match(pname) and ptype and ptype not in {"final", "const", "readonly"}:
            out[pname] = ptype
    return out
