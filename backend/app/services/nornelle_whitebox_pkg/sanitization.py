"""Path normalization, secret scrubbing, and additive VerifyPack/interproc sanitization."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from . import _wb_attr
from .models_and_cache import _MAX_GUARDS, _MAX_SLICE_NODES, _MAX_SNIPPET_CHARS

_TMP_DEEPAUDIT_RE = re.compile(r"/tmp/deepaudit/[^/\s\"']+/")
_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _root_variants(roots: tuple[str, ...] | list[Path]) -> list[str]:
    variants: set[str] = set()
    for root in roots:
        raw = str(root).replace("\\", "/").rstrip("/")
        if len(raw) > 1:
            variants.add(raw)
        if isinstance(root, Path):
            res = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
            if len(res) > 1:
                variants.add(res)
    return sorted(variants, key=len, reverse=True)


def _strip_host_paths(text: str, roots: tuple[str, ...] = ()) -> str:
    cleaned = text
    for variant in _root_variants(roots):
        if variant in cleaned:
            cleaned = cleaned.replace(variant + "/", "").replace(variant + "\\", "")
            cleaned = cleaned.replace(variant, "[WORKSPACE]")
    if "/workspace/" in cleaned:
        cleaned = cleaned.replace("/workspace/", "")
    if "/tmp/deepaudit/" in cleaned:
        cleaned = _TMP_DEEPAUDIT_RE.sub("", cleaned)
    return cleaned


def _to_repo_rel_posix(raw: str | None, roots: tuple[str, ...] = ()) -> str:
    if not raw:
        return ""
    text = _strip_host_paths(str(raw).replace("\\", "/").strip(), roots)
    if text.startswith("[WORKSPACE]/"):
        text = text.removeprefix("[WORKSPACE]/")
    elif text == "[WORKSPACE]":
        return ""
    if "\x00" in text or text.startswith("/") or _WINDOWS_ABS_RE.match(text):
        return ""
    text = posixpath.normpath(text).lstrip("./")
    if not text or text in {".", ".."} or text.startswith("../"):
        return ""
    if ".." in PurePosixPath(text).parts:
        return ""
    return text


def _scrub_text(
    text: str,
    *,
    roots: tuple[str, ...] = (),
    max_chars: int = _MAX_SNIPPET_CHARS,
) -> str:
    if not text:
        return ""
    redact_fn = _wb_attr("redact_secrets", redact_secrets)
    cleaned: str = redact_fn(_strip_host_paths(text, roots))
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[:max_chars]
    return cleaned


def _snippet_from_lines(
    file_lines: dict[str, list[str]],
    rel_path: str,
    line_start: int,
    line_end: int,
    *,
    roots: tuple[str, ...] = (),
    max_lines: int = 36,
    max_chars: int = _MAX_SNIPPET_CHARS,
) -> str:
    lines = file_lines.get(rel_path)
    if not lines:
        return ""
    lo = max(1, int(line_start or 1))
    hi = min(len(lines), max(lo, int(line_end or lo)))
    if hi - lo + 1 > max_lines:
        hi = lo + max_lines - 1
    raw = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
    return _scrub_text(raw, roots=roots, max_chars=max_chars)


def _dedupe_scrubbed(
    items: list[str],
    *,
    roots: tuple[str, ...] = (),
    limit: int = _MAX_GUARDS,
    max_chars: int = 256,
) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        clean = _scrub_text(str(raw).strip(), roots=roots, max_chars=max_chars)
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= limit:
                break
    return out


def _normalize_http_path(raw: str) -> str:
    text = (raw or "/").strip()
    for sep in ("?", "#"):
        idx = text.find(sep)
        if idx >= 0:
            text = text[:idx]
    text = text.replace("\\", "/")
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/{2,}", "/", text)
    if len(text) > 1:
        text = text.rstrip("/")
    return text or "/"


def _scrub_value(
    value: Any,
    roots: tuple[str, ...] = (),
    *,
    max_chars: int = _MAX_SNIPPET_CHARS,
) -> Any:
    if isinstance(value, str):
        return _scrub_text(value, roots=roots, max_chars=max_chars)
    if isinstance(value, Mapping):
        return {
            _scrub_text(str(k), roots=roots, max_chars=128): _scrub_value(
                v, roots=roots, max_chars=max_chars
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_scrub_value(v, roots=roots, max_chars=max_chars) for v in value[:64]]
    return value


def _extract_v31_field(source: Any, key: str) -> Any:
    if isinstance(source, Mapping):
        val = source.get(key)
        if val is not None:
            return val
        for container_key in ("verification_artifact", "finding_metadata"):
            container = source.get(container_key)
            if isinstance(container, Mapping) and container.get(key) is not None:
                return container.get(key)
        return None
    val = getattr(source, key, None)
    if val is not None:
        return val
    for container_key in ("verification_artifact", "finding_metadata"):
        container = getattr(source, container_key, None)
        if isinstance(container, Mapping) and container.get(key) is not None:
            return container.get(key)
    return None


def _sanitize_step_locations(
    raw_steps: Any, roots: tuple[str, ...] = ()
) -> list[dict[str, Any]]:
    if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, str | bytes):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_steps[:_MAX_SLICE_NODES]:
        if not isinstance(entry, Mapping):
            continue
        rel = _to_repo_rel_posix(str(entry.get("file") or entry.get("file_path") or ""), roots)
        raw_line = entry.get("line") or entry.get("line_start")
        line = (
            int(raw_line)
            if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 1
            else None
        )
        step: dict[str, Any] = {
            "file": rel,
            "line": line,
            "symbol": _scrub_text(str(entry.get("symbol") or ""), roots=roots, max_chars=256),
            "role": _scrub_text(str(entry.get("role") or ""), roots=roots, max_chars=64),
            "access_path": (
                _scrub_text(str(entry.get("access_path")), roots=roots, max_chars=256)
                if entry.get("access_path")
                else None
            ),
            "dispatch_kind": (
                _scrub_text(str(entry.get("dispatch_kind")), roots=roots, max_chars=64)
                if entry.get("dispatch_kind")
                else None
            ),
            "snippet": _scrub_text(str(entry.get("snippet") or ""), roots=roots, max_chars=512),
        }
        if step["file"] or step["symbol"] or step["role"]:
            out.append(step)
    return out


def _sanitize_dispatch_hops(
    raw_hops: Any, roots: tuple[str, ...] = ()
) -> list[dict[str, Any]]:
    if not isinstance(raw_hops, Sequence) or isinstance(raw_hops, str | bytes):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_hops[:32]:
        if isinstance(entry, Mapping):
            out.append(_scrub_value(entry, roots=roots, max_chars=256))
    return out


def _normalize_interproc_chain_hint(
    raw_chain: Mapping[str, Any],
    roots: tuple[str, ...],
) -> dict[str, Any]:
    raw_hops = raw_chain.get("hops")
    hops: Sequence[Any] = (
        raw_hops if isinstance(raw_hops, Sequence) and not isinstance(raw_hops, str | bytes) else ()
    )
    raw_files = raw_chain.get("files")
    raw_files_seq: Sequence[Any] = (
        raw_files
        if isinstance(raw_files, Sequence) and not isinstance(raw_files, str | bytes)
        else ()
    )
    hop_symbols: list[str] = []
    files: list[str] = []
    for raw_f in (
        *raw_files_seq,
        raw_chain.get("source_file"),
        raw_chain.get("entrypoint_file"),
        raw_chain.get("sink_file"),
        *(h.get("file_path") for h in hops if isinstance(h, Mapping)),
    ):
        rel = _to_repo_rel_posix(str(raw_f) if raw_f else "", roots)
        if rel and rel not in files:
            files.append(rel)
    for raw_s in (
        raw_chain.get("entrypoint_id"),
        raw_chain.get("source_symbol"),
        raw_chain.get("entrypoint_label"),
        *(h.get("symbol_id") or h.get("symbol") for h in hops if isinstance(h, Mapping)),
    ):
        if raw_s:
            sym = _scrub_text(str(raw_s).strip(), roots=roots, max_chars=256)
            if sym and sym not in hop_symbols:
                hop_symbols.append(sym)
    sink_file = _to_repo_rel_posix(
        str(raw_chain.get("sink_file") or (files[-1] if files else "")),
        roots,
    )
    sink_line = int(raw_chain.get("sink_line") or 0)
    sink_kind = _scrub_text(
        str(
            raw_chain.get("sink_kind")
            or raw_chain.get("cwe_id")
            or raw_chain.get("pattern_id")
            or "taint"
        ),
        roots=roots,
        max_chars=64,
    )
    severity = _scrub_text(
        str(raw_chain.get("severity") or "high").lower(), roots=roots, max_chars=32
    )
    hint: dict[str, Any] = {
        "source_file": _to_repo_rel_posix(
            str(
                raw_chain.get("source_file")
                or raw_chain.get("entrypoint_file")
                or (files[0] if files else "")
            ),
            roots,
        ),
        "sink_file": sink_file,
        "sink_line": sink_line,
        "sink_kind": sink_kind,
        "severity": severity,
        "files": files[:16],
        "symbols": hop_symbols[:16],
    }
    access_path = raw_chain.get("access_path")
    if isinstance(access_path, str) and access_path.strip():
        hint["access_path"] = _scrub_text(access_path.strip(), roots=roots, max_chars=256)
    dispatch_hops = _sanitize_dispatch_hops(raw_chain.get("dispatch_hops"), roots)
    if dispatch_hops:
        hint["dispatch_hops"] = dispatch_hops
    step_locations = _sanitize_step_locations(raw_chain.get("step_locations"), roots)
    if step_locations:
        hint["step_locations"] = step_locations
    return hint


def enrich_verifypack_payload(
    finding: Any,
    base_payload: Mapping[str, Any] | None = None,
    *,
    roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Additively attach redacted v31 proof fields without altering v29 keys or statuses."""
    payload: dict[str, Any] = dict(base_payload) if isinstance(base_payload, Mapping) else {}

    for proof_key in (
        "oast_proof",
        "symbolic_proof",
        "native_crash_proof",
        "redos_proof",
        "fuzz_proof",
        "topology_proof",
        "artifact_audit",
    ):
        if proof_key in payload and payload[proof_key] is not None:
            continue
        raw_proof = _extract_v31_field(finding, proof_key)
        if isinstance(raw_proof, Mapping):
            payload[proof_key] = _scrub_value(raw_proof, roots=roots)

    if "step_locations" not in payload or not payload["step_locations"]:
        steps = _sanitize_step_locations(_extract_v31_field(finding, "step_locations"), roots)
        if steps:
            payload["step_locations"] = steps

    if "access_path" not in payload or not payload["access_path"]:
        raw_ap = _extract_v31_field(finding, "access_path")
        if isinstance(raw_ap, str) and raw_ap.strip():
            payload["access_path"] = _scrub_text(raw_ap.strip(), roots=roots, max_chars=256)

    if "dispatch_hops" not in payload or not payload["dispatch_hops"]:
        hops = _sanitize_dispatch_hops(_extract_v31_field(finding, "dispatch_hops"), roots)
        if hops:
            payload["dispatch_hops"] = hops

    return payload
