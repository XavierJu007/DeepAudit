"""OSV/CVE JSON and ZIP bundle validation and payload parsing."""

from __future__ import annotations

import io
import json
import stat
import zipfile
from pathlib import Path
from typing import Any

from . import _store_attr
from .constants import (
    _MIN_RATIO_CHECK_BYTES,
    MAX_BUNDLE_BYTES,
    MAX_ZIP_ENTRIES,
    MAX_ZIP_ENTRY_BYTES,
    MAX_ZIP_RATIO,
    MAX_ZIP_TOTAL_BYTES,
)
from .normalizer import _extract_raw_advisories_from_json, normalize_advisory_entry


def _safe_bundle_filename(filename: str) -> str:
    if not isinstance(filename, str) or "\x00" in filename:
        raise ValueError("Invalid bundle filename")
    name = Path(filename.replace("\\", "/")).name.strip()
    if not name or name in {".", ".."}:
        raise ValueError("Invalid bundle filename")
    return name[:128]


def _validate_zip_member_name(name: str) -> None:
    if not name or "\x00" in name or "\\" in name:
        raise ValueError("Bundle archive contains an invalid entry path")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise ValueError("Bundle archive contains an absolute entry path")
    parts = [part for part in name.split("/") if part]
    if any(part == ".." for part in parts):
        raise ValueError("Bundle archive contains a path traversal entry")


def _parse_bundle_payload(payload: bytes, filename: str) -> tuple[list[dict[str, Any]], int]:
    max_bundle_bytes = _store_attr("MAX_BUNDLE_BYTES", MAX_BUNDLE_BYTES)
    max_zip_entries = _store_attr("MAX_ZIP_ENTRIES", MAX_ZIP_ENTRIES)
    max_zip_entry_bytes = _store_attr("MAX_ZIP_ENTRY_BYTES", MAX_ZIP_ENTRY_BYTES)
    max_zip_total_bytes = _store_attr("MAX_ZIP_TOTAL_BYTES", MAX_ZIP_TOTAL_BYTES)
    max_zip_ratio = _store_attr("MAX_ZIP_RATIO", MAX_ZIP_RATIO)
    min_ratio_check_bytes = _store_attr("_MIN_RATIO_CHECK_BYTES", _MIN_RATIO_CHECK_BYTES)
    validate_member = _store_attr("_validate_zip_member_name", _validate_zip_member_name)
    extract_raw = _store_attr(
        "_extract_raw_advisories_from_json", _extract_raw_advisories_from_json
    )
    normalize_entry = _store_attr("normalize_advisory_entry", normalize_advisory_entry)

    if not payload:
        raise ValueError("Bundle payload is empty")
    if len(payload) > max_bundle_bytes:
        raise ValueError("Bundle payload exceeds maximum allowed size (64MB)")

    suffix = Path(filename).suffix.lower()
    raw_items: list[Any] = []

    if suffix == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile as exc:
            raise ValueError("Bundle archive is not a valid ZIP file") from exc

        with zf:
            infos = zf.infolist()
            if len(infos) > max_zip_entries:
                raise ValueError("Bundle archive exceeds maximum entry count")
            total_uncompressed = 0
            json_files_seen = 0
            for info in infos:
                validate_member(info.filename)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError("Bundle archive must not contain symbolic links")
                if info.is_dir():
                    continue
                if info.filename.startswith("__MACOSX/"):
                    continue
                if info.file_size > max_zip_entry_bytes:
                    raise ValueError("Bundle archive entry exceeds maximum file size")
                if (
                    info.file_size >= min_ratio_check_bytes
                    and info.compress_size > 0
                    and (info.file_size / info.compress_size) > max_zip_ratio
                ):
                    raise ValueError("Bundle archive compression ratio exceeds safety limit")
                if not info.filename.lower().endswith(".json"):
                    continue
                json_files_seen += 1
                with zf.open(info, "r") as member:
                    data = member.read(max_zip_entry_bytes + 1)
                if len(data) > max_zip_entry_bytes:
                    raise ValueError("Bundle archive entry exceeds maximum decompressed size")
                total_uncompressed += len(data)
                if total_uncompressed > max_zip_total_bytes:
                    raise ValueError("Bundle archive total decompressed size exceeds safety limit")
                try:
                    parsed = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError("Bundle archive contains malformed JSON") from exc
                raw_items.extend(extract_raw(parsed))
            if json_files_seen == 0:
                raise ValueError("Bundle archive contains no JSON advisory files")
    elif suffix == ".json":
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Bundle file is not valid UTF-8 JSON") from exc
        raw_items = extract_raw(parsed)
    else:
        raise ValueError("Unsupported bundle format; expected .json or .zip")

    deduped: dict[tuple[str, str, str], dict[str, Any]] = {}
    skipped = 0
    for item in raw_items:
        normalized_list, item_skipped = normalize_entry(item, source="imported")
        skipped += item_skipped
        for record in normalized_list:
            key = (record["id"].upper(), record["ecosystem"].lower(), record["package"].lower())
            deduped[key] = record

    if not deduped:
        raise ValueError("No valid OSV/CVE advisories found in bundle")
    return list(deduped.values()), skipped
