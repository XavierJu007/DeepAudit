"""Spring Boot YAML/properties config parsing and Java session header detection."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from . import _se_attr
from .constants import (
    _DATA_LOCATIONS_KEY_RE,
    _IGNORED_JAVA_HEADERS,
    _JAVA_FILTER_FILE_RE,
    _JAVA_FILTER_MAX_BYTES,
    _JAVA_FILTER_MAX_FILES,
    _JAVA_GET_HEADER_RE,
    _SEED_SKIP_DIRS,
    _SESSION_COOKIE_KEY_RE,
    _SESSION_HDR_KEY_RE,
    _SPRING_CONFIG_MAX_BYTES,
    _SPRING_CONFIG_MAX_FILES,
    _SQL_SESSION_HEADER_NAME_RE,
    _UNSAFE_SPRING_LOC_RE,
    _YAML_KV_RE,
    _YAML_LIST_ITEM_RE,
)


def _strip_yaml_comment_and_quotes(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end = text.find(quote, 1)
        if end != -1:
            return text[1:end].strip()
    comment_idx = -1
    for idx, ch in enumerate(text):
        if ch == "#" and (idx == 0 or text[idx - 1].isspace()):
            comment_idx = idx
            break
    if comment_idx != -1:
        text = text[:comment_idx].strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        text = text[1:-1].strip()
    return text


def _split_data_locations(raw: str) -> list[str]:
    text = raw.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    out: list[str] = []
    strip_yaml = _se_attr("_strip_yaml_comment_and_quotes", _strip_yaml_comment_and_quotes)
    unsafe_re = _se_attr("_UNSAFE_SPRING_LOC_RE", _UNSAFE_SPRING_LOC_RE)
    for part in text.split(","):
        cleaned = strip_yaml(part)
        if cleaned and not unsafe_re.search(cleaned):
            out.append(cleaned)
    return out


def _collect_bounded_spring_configs(root: Path) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    skip_dirs = _se_attr("_SEED_SKIP_DIRS", _SEED_SKIP_DIRS)
    max_bytes = _se_attr("_SPRING_CONFIG_MAX_BYTES", _SPRING_CONFIG_MAX_BYTES)
    max_files = _se_attr("_SPRING_CONFIG_MAX_FILES", _SPRING_CONFIG_MAX_FILES)
    for folder, dirs, files in _se_attr("os", os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))
        if len(Path(folder).relative_to(root).parts) > 5:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if not (
                lower.startswith("application") and lower.endswith((".yml", ".yaml", ".properties"))
            ):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(max_bytes)
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            results.append(
                (resolved.relative_to(root).as_posix(), raw.decode("utf-8", errors="replace"))
            )
            if len(results) >= max_files:
                return results
    return results


def _parse_spring_config_session_and_locations(
    configs: Sequence[tuple[str, str]],
) -> tuple[str | None, str | None, list[str]]:
    header_name: str | None = None
    cookie_name: str | None = None
    data_locations: list[str] = []
    ordered = sorted(
        configs,
        key=lambda item: (
            0
            if Path(item[0]).name.lower()
            in {"application.yml", "application.yaml", "application.properties"}
            else 1,
            item[0],
        ),
    )
    hdr_key_re = _se_attr("_SESSION_HDR_KEY_RE", _SESSION_HDR_KEY_RE)
    cookie_key_re = _se_attr("_SESSION_COOKIE_KEY_RE", _SESSION_COOKIE_KEY_RE)
    data_loc_re = _se_attr("_DATA_LOCATIONS_KEY_RE", _DATA_LOCATIONS_KEY_RE)
    safe_hdr_re = _se_attr("_SQL_SESSION_HEADER_NAME_RE", _SQL_SESSION_HEADER_NAME_RE)
    unsafe_loc_re = _se_attr("_UNSAFE_SPRING_LOC_RE", _UNSAFE_SPRING_LOC_RE)
    split_locs = _se_attr("_split_data_locations", _split_data_locations)
    strip_yaml = _se_attr("_strip_yaml_comment_and_quotes", _strip_yaml_comment_and_quotes)
    yaml_list_re = _se_attr("_YAML_LIST_ITEM_RE", _YAML_LIST_ITEM_RE)
    yaml_kv_re = _se_attr("_YAML_KV_RE", _YAML_KV_RE)
    for rel_path, content in ordered:
        lower_name = Path(rel_path).name.lower()
        if lower_name.endswith(".properties"):
            file_locs: list[str] = []
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", "!")):
                    continue
                sep_eq = line.find("=")
                sep_col = line.find(":")
                if sep_eq == -1 and sep_col == -1:
                    continue
                if sep_eq == -1:
                    sep = sep_col
                elif sep_col == -1:
                    sep = sep_eq
                else:
                    sep = min(sep_eq, sep_col)
                key = line[:sep].strip().lower()
                val = line[sep + 1 :].strip()
                if header_name is None and hdr_key_re.search(key):
                    if safe_hdr_re.match(val):
                        header_name = val
                elif cookie_name is None and cookie_key_re.search(key):
                    if safe_hdr_re.match(val):
                        cookie_name = val
                elif not data_locations and data_loc_re.match(key):
                    file_locs.extend(split_locs(val))
            if not data_locations and file_locs:
                data_locations = file_locs
            continue
        stack: list[tuple[int, str]] = []
        data_loc_parent_indent: int | None = None
        file_locs = []
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if data_loc_parent_indent is not None:
                lm = yaml_list_re.match(raw_line)
                if lm and len(lm.group(1)) >= data_loc_parent_indent:
                    item_val = strip_yaml(lm.group(2))
                    if item_val and not unsafe_loc_re.search(item_val):
                        file_locs.append(item_val)
                    continue
                if indent <= data_loc_parent_indent:
                    data_loc_parent_indent = None
            m = yaml_kv_re.match(raw_line)
            if not m:
                continue
            key = m.group(2).strip().lower()
            raw_val = m.group(3)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            full_key = ".".join([k for _, k in stack] + [key])
            val = strip_yaml(raw_val)
            if not val:
                stack.append((indent, key))
                if not data_locations and data_loc_re.match(full_key):
                    data_loc_parent_indent = indent
                continue
            if header_name is None and hdr_key_re.search(full_key):
                if safe_hdr_re.match(val):
                    header_name = val
            elif cookie_name is None and cookie_key_re.search(full_key):
                if safe_hdr_re.match(val):
                    cookie_name = val
            elif not data_locations and data_loc_re.match(full_key):
                file_locs.extend(split_locs(val))
        if not data_locations and file_locs:
            data_locations = file_locs
    return (header_name, cookie_name, data_locations)


def _scan_java_session_header(project_root: Path | None) -> str | None:
    if project_root is None:
        return None
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return None
    if not root.is_dir():
        return None
    scanned = 0
    skip_dirs = _se_attr("_SEED_SKIP_DIRS", _SEED_SKIP_DIRS)
    filter_file_re = _se_attr("_JAVA_FILTER_FILE_RE", _JAVA_FILTER_FILE_RE)
    max_bytes = _se_attr("_JAVA_FILTER_MAX_BYTES", _JAVA_FILTER_MAX_BYTES)
    max_files = _se_attr("_JAVA_FILTER_MAX_FILES", _JAVA_FILTER_MAX_FILES)
    get_header_re = _se_attr("_JAVA_GET_HEADER_RE", _JAVA_GET_HEADER_RE)
    ignored_hdrs = _se_attr("_IGNORED_JAVA_HEADERS", _IGNORED_JAVA_HEADERS)
    safe_hdr_re = _se_attr("_SQL_SESSION_HEADER_NAME_RE", _SQL_SESSION_HEADER_NAME_RE)
    for folder, dirs, files in _se_attr("os", os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))
        if len(Path(folder).relative_to(root).parts) > 10:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not filter_file_re.search(fname):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(max_bytes)
            except OSError:
                continue
            scanned += 1
            text = raw.decode("utf-8", errors="replace")
            for match in get_header_re.finditer(text):
                hdr: str = match.group(1).strip()
                if hdr.lower() not in ignored_hdrs and safe_hdr_re.match(hdr):
                    return hdr
            if scanned >= max_files:
                return None
    return None


def _detect_session_transport_names(
    project_root: Path | None,
    *,
    spring_configs: Sequence[tuple[str, str]] | None = None,
) -> tuple[str | None, str | None, list[str]]:
    configs = list(spring_configs) if spring_configs is not None else []
    if spring_configs is None and project_root is not None:
        try:
            root = Path(project_root).resolve(strict=True)
            if root.is_dir():
                configs = _se_attr(
                    "_collect_bounded_spring_configs", _collect_bounded_spring_configs
                )(root)
        except OSError:
            configs = []
    header_name, cookie_name, data_locations = _se_attr(
        "_parse_spring_config_session_and_locations",
        _parse_spring_config_session_and_locations,
    )(configs)
    if header_name is None and project_root is not None:
        header_name = _se_attr("_scan_java_session_header", _scan_java_session_header)(project_root)
    return (header_name, cookie_name, data_locations)


__all__ = [
    "_collect_bounded_spring_configs",
    "_detect_session_transport_names",
    "_parse_spring_config_session_and_locations",
    "_scan_java_session_header",
    "_split_data_locations",
    "_strip_yaml_comment_and_quotes",
]
