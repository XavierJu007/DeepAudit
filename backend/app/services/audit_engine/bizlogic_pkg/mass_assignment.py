"""Mass assignment detector (CWE-915) across Java, Python, Go, and Node/TS."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

from .constants import _STATE_CHANGING_METHODS
from .context_extractor import _is_infra_public_route
from .model_inspector import _SENSITIVE_FIELD_RE, _is_dto_or_non_model

_MASS_ASSIGN_ALLOWLIST_RE = re.compile(
    r"\b(?:setAllowedFields|setDisallowedFields|InitBinder|ALLOWED_FIELDS|ALLOWLIST|"
    r"allowed_fields|allowlist|editable_fields|SAFE_FIELDS|updatable_fields)\b"
    r"|\b(?:model_dump|dict)\s*\([^)]*(?:include|exclude)\s*="
    r"|\b(?:whitelist\s*:\s*true)\b"
    r"|\.\s*(?:Select|Omit)\s*\(\s*[\"']"
    r"|\b(?:_|lodash)?\.?\s*(?:pick|omit)\s*\(\s*req\.body\b"
    r"|\b(?:Pick|Omit)\s*<",
)
_JAVA_REQUEST_BODY_RE = re.compile(
    r"@(?:RequestBody|ModelAttribute)\b(?:\s*@\w+(?:\([^)]*\))?)*\s+"
    r"(?:final\s+)?([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_JAVA_BEAN_COPY_RE = re.compile(
    r"BeanUtils\.copyProperties\s*\(\s*([A-Za-z_][\w.]*)\s*,\s*([A-Za-z_][\w.]*)\s*\)"
)
_PY_MODEL_UNPACK_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]*)\s*\(\s*\*\*\s*"
    r"((?:payload|body|data|req|form|request\.(?:json|data|POST|get_json\(\)))(?:\.(?:dict|model_dump)\s*\([^)]*\))?)"
)
_PY_ORM_UNPACK_RE = re.compile(
    r"\.objects\.(?:create|update|update_or_create|get_or_create)\s*\(\s*\*\*\s*"
    r"(?:payload|body|data|req|form|request\.(?:data|POST|json|get_json\(\)))"
)
_PY_SETATTR_LOOP_RE = re.compile(
    r"for\s+([A-Za-z_]\w*)\s*,\s*[A-Za-z_]\w*\s+in\s+"
    r"(?:payload|body|data|req|request\.(?:json|data|POST|get_json\(\)))"
    r"[\s\S]{0,160}?setattr\s*\(\s*[A-Za-z_][\w.]*\s*,\s*\1\b"
)
_PY_FILTER_ALLOWLIST_RE = re.compile(
    r"\bif\s+[A-Za-z_]\w*\s+in\s+[A-Za-z_][\w.]*"
    r"|\bfor\s+[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s+in\s+[^{]*if\s+[A-Za-z_]\w*\s+in\b"
    r"|\bfields\s*=\s*[\[(]"
)
_PY_MODEL_FORM_REF_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*(?:Form|Serializer))\s*\(")
_GO_BIND_RE = re.compile(
    r"(?:(?:c|ctx)\.(?:ShouldBindJSON|ShouldBind|BindJSON|Bind|ShouldBindBodyWith)"
    r"|json\.NewDecoder\s*\(\s*r\.Body\s*\)\.Decode"
    r"|json\.Unmarshal\s*\([^,]+)"
    r"\s*\(\s*&([A-Za-z_][A-Za-z0-9_]*)"
)
_GO_VAR_TYPE_RE = r"(?:var\s+{var}\s+\*?(?:[A-Za-z_]\w*\.)?([A-Za-z_][A-Za-z0-9_]*)|{var}\s*:=\s*&?(?:[A-Za-z_]\w*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\{{)"
_GO_INLINE_STRUCT_RE = r"var\s+{var}\s+struct\s*\{{([^}}]*)\}}"
_NODE_MODEL_BODY_RE = re.compile(
    r"\b(?:([A-Z][A-Za-z0-9_]*)\.(?:create|update|insert|insertMany|updateOne|updateMany|"
    r"findByIdAndUpdate|findOneAndUpdate|upsert|build|save)|"
    r"(?:this\.)?[A-Za-z_]\w*(?:Repo|Repository|Model)\.(?:create|save|update|merge))"
    r"\s*\(\s*(?:[^,\n]+,\s*)?(?:req\.body|\{\s*\.\.\.req\.body\b)"
)
_NODE_OBJ_ASSIGN_RE = re.compile(
    r"Object\.assign\s*\(\s*([A-Za-z_][\w.]*)\s*,\s*(?:req\.body|\{\s*\.\.\.req\.body\b)"
)
_NODE_SPREAD_ASSIGN_RE = re.compile(
    r"\.(?:create|save|update|merge|findOneAndUpdate|updateOne)\s*\(\s*"
    r"\{\s*\.\.\.[A-Za-z_][\w.]*\s*,\s*\.\.\.(?:req\.body|body|dto|payload)\b"
)
_NEST_BODY_RE = re.compile(r"@Body\s*\(\s*\)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^\n,)=]+)")
_PERSIST_CALL_RE = (
    r"\.(?:save|saveAndFlush|Save|update|updateById|Updates|Update|insert|insertSelective|"
    r"Create|upsert|persist|merge|create|modify)\s*\(\s*&?\b{var}\b"
)
_GO_WRITE_CALL_RE = re.compile(r"\.(?:Create|Save|Updates|Update|Insert|Exec)\s*\(")
_NODE_WRITE_CALL_RE = re.compile(
    r"\.(?:save|update|create|merge|insert|upsert|updateOne|findOneAndUpdate)\s*\("
)


def _detect_mass_assignment(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if route["method"] not in _STATE_CHANGING_METHODS and route["method"] != "ANY":
        return None
    if _is_infra_public_route(route):
        return None
    combined = f"{header_text}\n{body_text}"
    if _MASS_ASSIGN_ALLOWLIST_RE.search(combined):
        return None
    rel = route["file_path"]
    suffix = PurePosixPath(rel).suffix.lower()

    def _check_model(
        type_name: str, binding_desc: str, *, require_fields_if_found: bool = True
    ) -> tuple[str, str] | None:
        clean_type = type_name.strip().lstrip("*").split(".")[-1]
        info = model_lookup(clean_type, rel, same_file_lines)
        if info is not None:
            if require_fields_if_found and not info["unprotected"]:
                return None
            fields_label = ", ".join(info["unprotected"][:4])
            detail = (
                f"exposing unprotected sensitive field(s) [{fields_label}]"
                if fields_label
                else "without allowlist/DTO protection"
            )
            return (
                "high",
                f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                f"{binding_desc} {detail}.",
            )
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            f"{binding_desc} without DTO/allowlist or field-level read-only guards.",
        )

    if suffix == ".java":
        for m in _JAVA_REQUEST_BODY_RE.finditer(header_text):
            type_name, var_name = m.group(1), m.group(2)
            if _is_dto_or_non_model(type_name):
                continue
            direct_persist = re.search(_PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text)
            bean_copy = any(
                cm.group(1) == var_name for cm in _JAVA_BEAN_COPY_RE.finditer(body_text)
            )
            if not direct_persist and not bean_copy:
                continue
            res = _check_model(
                type_name, f"@RequestBody {type_name} {var_name} bound directly to persistence"
            )
            if res is not None:
                return res
        return None

    if suffix == ".py":
        for m in _PY_MODEL_UNPACK_RE.finditer(body_text):
            model_name, source = m.group(1), m.group(2)
            if _is_dto_or_non_model(model_name):
                continue
            res = _check_model(
                model_name, f"{model_name}(**{source}) unpacks request payload directly"
            )
            if res is not None:
                return res
        if _PY_ORM_UNPACK_RE.search(body_text):
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "ORM create/update unpacks request payload directly without allowlist.",
            )
        if _PY_SETATTR_LOOP_RE.search(body_text) and not _PY_FILTER_ALLOWLIST_RE.search(body_text):
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "setattr loop applies request keys directly without an allowlist.",
            )
        for m in _PY_MODEL_FORM_REF_RE.finditer(body_text):
            form_name = m.group(1)
            info = model_lookup(form_name, rel, same_file_lines)
            if info and info.get("fields_all") and not info.get("has_explicit_fields"):
                return (
                    "high",
                    f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"{form_name} uses fields='__all__' without explicit allowlist.",
                )
        return None

    if suffix == ".go":
        for m in _GO_BIND_RE.finditer(body_text):
            var_name = m.group(1)
            inline_m = re.search(
                _GO_INLINE_STRUCT_RE.format(var=re.escape(var_name)), body_text, re.S
            )
            if inline_m:
                struct_body = inline_m.group(1)
                exposed = []
                for sline in struct_body.splitlines():
                    fm = re.match(r"^\s*([A-Z][A-Za-z0-9_]*)\s+[^`]+(`[^`]*`)?", sline)
                    if fm and _SENSITIVE_FIELD_RE.fullmatch(fm.group(1)):
                        if not re.search(r'json:"-(?:,[^"]*)?"', fm.group(2) or ""):
                            exposed.append(fm.group(1))
                if not exposed:
                    continue
                return (
                    "high",
                    f"Mass assignment risk on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"inline struct bound via JSON exposes sensitive field(s) [{', '.join(exposed[:4])}].",
                )
            type_m = re.search(_GO_VAR_TYPE_RE.format(var=re.escape(var_name)), body_text)
            type_name = (type_m.group(1) or type_m.group(2)) if type_m else ""
            if type_name and _is_dto_or_non_model(type_name):
                continue
            if not _GO_WRITE_CALL_RE.search(body_text) and not type_name:
                continue
            if type_name:
                res = _check_model(
                    type_name, f"JSON/body bound directly to {type_name} (&{var_name})"
                )
                if res is not None:
                    return res
            elif re.search(_PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text):
                return (
                    "high",
                    f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                    f"request body bound directly to '&{var_name}' and persisted without DTO/allowlist.",
                )
        return None

    # Node / TS (Express / NestJS)
    model_body_m = _NODE_MODEL_BODY_RE.search(body_text)
    if model_body_m:
        model_name = model_body_m.group(1)
        if model_name:
            res = _check_model(model_name, f"{model_name} persists req.body directly")
            if res is not None:
                return res
        else:
            return (
                "high",
                f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
                "repository/model writes req.body directly without DTO/Pick/omit allowlist.",
            )
    if _NODE_OBJ_ASSIGN_RE.search(body_text):
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            "Object.assign merges req.body directly into entity without allowlist.",
        )
    if _NODE_SPREAD_ASSIGN_RE.search(body_text):
        return (
            "high",
            f"Mass assignment candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
            "spread of req.body passed directly to persistence call without allowlist.",
        )
    for m in _NEST_BODY_RE.finditer(header_text):
        var_name, raw_type = m.group(1), m.group(2).strip()
        if re.search(r"\b(?:Pick|Omit)\s*<", raw_type):
            continue
        partial_m = re.match(r"Partial\s*<\s*([A-Za-z_][A-Za-z0-9_]*)\s*>", raw_type)
        type_name = partial_m.group(1) if partial_m else raw_type.split("<", 1)[0].strip()
        if (
            not type_name
            or type_name.lower() in {"any", "object", "unknown", "record"}
            or _is_dto_or_non_model(type_name)
        ):
            continue
        if not _NODE_WRITE_CALL_RE.search(body_text) and not partial_m:
            continue
        if re.search(
            _PERSIST_CALL_RE.format(var=re.escape(var_name)), body_text
        ) or _NODE_WRITE_CALL_RE.search(body_text):
            res = _check_model(type_name, f"@Body() {var_name}: {raw_type} persisted directly")
            if res is not None:
                return res
    return None
