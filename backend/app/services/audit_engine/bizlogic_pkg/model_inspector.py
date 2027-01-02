"""Entity/model/DTO lookup and sensitive-field inspection helpers."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from .constants import _MAX_MODEL_SCAN_FILES, _MODEL_SCAN_SKIP_DIRS, _MODEL_SOURCE_SUFFIXES
from .context_extractor import _read_lines_safe, _safe_rel, _scan_code_braces

_SENSITIVE_FIELD_NAMES = (
    r"roles?|is_admin|isAdmin|is_superuser|isSuperuser|is_staff|isStaff|"
    r"status|balance|price|permissions?|authorities|tenant_id|tenantId|"
    r"org_id|orgId|owner_id|ownerId|verified|is_verified|isVerified|"
    r"credits?|plan|tier|discount|amount"
)
_SENSITIVE_FIELD_RE = re.compile(rf"\b(?:{_SENSITIVE_FIELD_NAMES})\b", re.I)
_DTO_TYPE_RE = re.compile(
    r"(?:DTO|Dto|Request|Req|Input|Command|Cmd|Payload|Param|Params|VO|Vo|Query|Filter|Response|Resp|Res)$"
)
_NON_MODEL_TYPES = frozenset(
    {
        "String",
        "Integer",
        "Long",
        "Double",
        "Float",
        "Boolean",
        "Object",
        "List",
        "Set",
        "Map",
        "HashMap",
        "ArrayList",
        "JsonNode",
        "ObjectNode",
        "UUID",
        "BigDecimal",
        "MultipartFile",
    }
)


def _extract_brace_block(lines: list[str], start_idx: int, max_lines: int = 120) -> list[str]:
    in_block = False
    depth = 0
    started = False
    collected: list[str] = []
    limit = min(len(lines), start_idx + max_lines)
    for idx in range(start_idx, limit):
        line = lines[idx]
        collected.append(line)
        braces, in_block = _scan_code_braces(line, in_block)
        for _col, ch in braces:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return collected
    return collected


def _inspect_model_in_lines(
    model_name: str, lines: list[str], suffix: str
) -> dict[str, Any] | None:
    """Inspect a class/struct/interface definition in ``lines`` for sensitive fields & guards."""
    if not model_name or not lines:
        return None
    escaped = re.escape(model_name)
    if suffix == ".java":
        pat = re.compile(rf"\bclass\s+{escaped}\b")
        for idx, line in enumerate(lines):
            if not pat.search(line):
                continue
            block_lines = _extract_brace_block(lines, idx)
            block_text = "\n".join(block_lines)
            class_ignored: set[str] = set()
            for m in re.finditer(r"@JsonIgnoreProperties\s*\(([^)]*)\)", block_text):
                for name in re.findall(r"""["']([A-Za-z_]\w*)["']""", m.group(1)):
                    class_ignored.add(name.lower())
            unprotected: list[str] = []
            protected: list[str] = []
            for j, bline in enumerate(block_lines[1:], 1):
                field_m = re.match(
                    r"^\s*(?:private|protected|public)\s+(?:final\s+)?[A-Za-z0-9_<>,.\[\]\s?]+\s+([A-Za-z_]\w*)\s*(?:=|;)",
                    bline,
                )
                if not field_m:
                    continue
                fname = field_m.group(1)
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                pre = "\n".join(block_lines[max(0, j - 3) : j])
                is_guarded = (
                    fname.lower() in class_ignored
                    or bool(re.search(r"@JsonIgnore\b", pre))
                    or bool(re.search(r"@JsonProperty\s*\([^)]*READ_ONLY", pre))
                )
                (protected if is_guarded else unprotected).append(fname)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "has_version": "@Version" in block_text,
                "block_text": block_text,
            }
        return None

    if suffix == ".go":
        pat = re.compile(rf"\btype\s+{escaped}\s+struct\s*\{{")
        for idx, line in enumerate(lines):
            if not pat.search(line):
                continue
            block_lines = _extract_brace_block(lines, idx)
            unprotected = []
            protected = []
            for bline in block_lines[1:]:
                fm = re.match(r"^\s*([A-Z][A-Za-z0-9_]*)\s+[^`]+(`[^`]*`)?", bline)
                if not fm:
                    continue
                fname, tag = fm.group(1), fm.group(2) or ""
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                is_guarded = bool(re.search(r'json:"-(?:,[^"]*)?"', tag))
                (protected if is_guarded else unprotected).append(fname)
            block_text = "\n".join(block_lines)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "has_version": False,
                "block_text": block_text,
            }
        return None

    if suffix == ".py":
        pat = re.compile(rf"^(\s*)class\s+{escaped}\b[^:]*:")
        for idx, line in enumerate(lines):
            cls_m = pat.match(line)
            if not cls_m:
                continue
            base_indent = len(cls_m.group(1))
            block_lines = [line]
            for probe in range(idx + 1, min(len(lines), idx + 120)):
                raw = lines[probe]
                stripped = raw.strip()
                if not stripped:
                    block_lines.append(raw)
                    continue
                if len(raw) - len(raw.lstrip(" \t")) <= base_indent:
                    break
                block_lines.append(raw)
            block_text = "\n".join(block_lines)
            fields_all = bool(re.search(r"""\bfields\s*=\s*["']__all__["']""", block_text))
            explicit_fields_m = re.search(r"\bfields\s*=\s*[\[(]([^\])]+)[\])]", block_text)
            explicit_fields = (
                {
                    n.lower()
                    for n in re.findall(r"""["']([A-Za-z_]\w*)["']""", explicit_fields_m.group(1))
                }
                if explicit_fields_m
                else None
            )
            ro_m = re.search(
                r"\b(?:read_only_fields|exclude)\s*=\s*[\[(]([^\])]+)[\])]", block_text
            )
            ro_fields = (
                {n.lower() for n in re.findall(r"""["']([A-Za-z_]\w*)["']""", ro_m.group(1))}
                if ro_m
                else set()
            )
            unprotected = []
            protected = []
            for bline in block_lines[1:]:
                fm = re.match(r"^\s*([a-zA-Z_]\w*)\s*(?::|=)", bline)
                if not fm:
                    continue
                fname = fm.group(1)
                if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                    continue
                low = fname.lower()
                is_guarded = low in ro_fields or (
                    explicit_fields is not None and low not in explicit_fields
                )
                (protected if is_guarded else unprotected).append(fname)
            return {
                "found": True,
                "unprotected": unprotected,
                "protected": protected,
                "fields_all": fields_all,
                "has_explicit_fields": explicit_fields is not None,
                "has_version": False,
                "block_text": block_text,
            }
        return None

    # TS / JS class or interface.
    pat = re.compile(rf"\b(?:class|interface)\s+{escaped}\b")
    for idx, line in enumerate(lines):
        if not pat.search(line):
            continue
        block_lines = _extract_brace_block(lines, idx)
        block_text = "\n".join(block_lines)
        unprotected = []
        protected = []
        for j, bline in enumerate(block_lines[1:], 1):
            fm = re.match(
                r"^\s*(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_]\w*)\s*[?!]?\s*:",
                bline,
            )
            if not fm:
                continue
            fname = fm.group(1)
            if not _SENSITIVE_FIELD_RE.fullmatch(fname):
                continue
            pre = "\n".join(block_lines[max(0, j - 3) : j])
            is_guarded = bool(re.search(r"@Exclude\s*\(", pre))
            (protected if is_guarded else unprotected).append(fname)
        return {
            "found": True,
            "unprotected": unprotected,
            "protected": protected,
            "has_version": False,
            "block_text": block_text,
        }
    return None


def _make_model_lookup(
    root_path: Path,
    root_resolved: Path,
    file_cache: dict[str, list[str] | None],
) -> Callable[[str, str, list[str] | None], dict[str, Any] | None]:
    repo_files_cache: list[str] | None = None
    result_cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    def _list_repo_files() -> list[str]:
        nonlocal repo_files_cache
        if repo_files_cache is not None:
            return repo_files_cache
        collected: list[str] = []
        if root_path.is_dir():
            for dirpath, dirnames, filenames in os.walk(root_path, topdown=True, followlinks=False):
                dirnames[:] = [d for d in sorted(dirnames) if d not in _MODEL_SCAN_SKIP_DIRS]
                cur = Path(dirpath)
                for fname in sorted(filenames):
                    if PurePosixPath(fname).suffix.lower() not in _MODEL_SOURCE_SUFFIXES:
                        continue
                    fpath = cur / fname
                    if fpath.is_symlink():
                        continue
                    rel = _safe_rel(fpath.relative_to(root_path).as_posix(), root_path)
                    if rel:
                        collected.append(rel)
                    if len(collected) >= _MAX_MODEL_SCAN_FILES:
                        repo_files_cache = collected
                        return collected
        repo_files_cache = collected
        return collected

    def _lookup(
        model_name: str, current_rel: str, current_lines: list[str] | None
    ) -> dict[str, Any] | None:
        key = (current_rel, model_name)
        if key in result_cache:
            return result_cache[key]
        cur_suffix = PurePosixPath(current_rel).suffix.lower()
        if current_lines:
            local = _inspect_model_in_lines(model_name, current_lines, cur_suffix)
            if local is not None:
                result_cache[key] = local
                return local
        # Prefer files in matching language suffix whose stem matches model_name first.
        target_low = model_name.lower()
        if cur_suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            compat_suffixes = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs"})
        else:
            compat_suffixes = frozenset({cur_suffix})
        candidates = [
            p for p in _list_repo_files() if PurePosixPath(p).suffix.lower() in compat_suffixes
        ]
        ordered = sorted(
            candidates,
            key=lambda p: (
                PurePosixPath(p).stem.lower() != target_low,
                PurePosixPath(p).suffix.lower() != cur_suffix,
                p,
            ),
        )
        for rel in ordered:
            if rel == current_rel:
                continue
            lines = _read_lines_safe(root_path, root_resolved, rel, file_cache)
            if not lines:
                continue
            info = _inspect_model_in_lines(model_name, lines, PurePosixPath(rel).suffix.lower())
            if info is not None:
                result_cache[key] = info
                return info
        result_cache[key] = None
        return None

    return _lookup


def _is_dto_or_non_model(type_name: str) -> bool:
    clean = type_name.strip().lstrip("*").split(".")[-1]
    if not clean or clean in _NON_MODEL_TYPES:
        return True
    return bool(_DTO_TYPE_RE.search(clean))
