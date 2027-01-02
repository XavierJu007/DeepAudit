"""AST parameter extraction, callee signature synthesis, and callee return mapping."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from ...interproc_dispatch import field_paths_match
from ...taint_flow_multilang import (
    _COMMENT_TYPES,
    _extract_params_from_sig,
    _node_text,
    _normalize_var_key,
)
from ..models import (
    _C_TYPES_RE,
    _FUNC_DECL_TYPES,
    _SKIP_PARAM_NAMES,
    _field_excluded,
    _FlowValue,
    _FuncMeta,
)
from . import _ex_attr


def _extract_params_from_ast(root: Node, lang: str) -> list[str]:
    """Extract parameter identifiers from the first function declaration in *root*."""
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
    """Extract parameter names from *sym*'s signature, falling back to AST for C/C++ or empty sigs."""
    _extract_ast_fn = _ex_attr("_extract_params_from_ast", _extract_params_from_ast)
    sig = str(getattr(sym, "signature", "") or "")
    params = _extract_params_from_sig(sig) if sig else []
    if (not params or lang in {"c", "cpp"}) and root is not None:
        ast_params = _extract_ast_fn(root, lang)
        if ast_params and (not params or lang in {"c", "cpp"}):
            return ast_params
    return params


def _build_callee_signature(sym: Any, meta: _FuncMeta) -> str:
    """Build a normalized signature string matching *meta*'s extracted parameter list."""
    sig = str(meta.signature or "")
    if sig:
        extracted = _extract_params_from_sig(sig)
        if len(extracted) == len(meta.summary.param_names):
            return sig
    joined = ", ".join(meta.summary.param_names)
    if meta.language == "php":
        return f"function {sym.name}({joined})"
    return f"def {sym.name}({joined})"


def _merge_entry_flows(entries: list[tuple[str, _FlowValue, frozenset[str]]]) -> _FlowValue:
    """Merge field-sensitive argument entry flows into a single summary flow value."""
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
