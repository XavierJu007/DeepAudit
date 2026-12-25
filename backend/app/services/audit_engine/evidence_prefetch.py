"""Read-only tool result memoization and Turn-1 multi-hop evidence prefetching."""

from __future__ import annotations

import json
import os
import posixpath
import re
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .call_chain_engine import CallSupergraph, CompositionalSummaryRecord, TracedCallChain


def _redact_text(value: str) -> str:
    # Lazy import avoids cycle: evidence_prefetch -> vuln_db -> extensions -> pipeline -> runtime.loop.
    from .vuln_db.iac_secrets import redact_secret_text

    return redact_secret_text(value)


if TYPE_CHECKING:
    from .runtime.tool_protocol import ToolExecutionResult

READ_ONLY_MEMO_TOOLS = frozenset(
    {"read_code", "symbol_nav", "code_search", "repo_map", "trace_call_chain"}
)


def _canonical_key(tool_name: str, raw_args: dict[str, Any] | str) -> str:
    if isinstance(raw_args, str):
        try:
            parsed: Any = json.loads(raw_args)
        except ValueError:
            parsed = raw_args
    else:
        parsed = raw_args
    encoded = json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return f"{tool_name}:{encoded}"


class ToolResultMemo:
    """Thread-safe memoizer for successful read-only audit tool calls."""

    def __init__(self, *, max_entries: int = 512):
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, ToolExecutionResult] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, tool_name: str, raw_args: dict[str, Any] | str) -> ToolExecutionResult | None:
        if tool_name not in READ_ONLY_MEMO_TOOLS:
            return None
        key = _canonical_key(tool_name, raw_args)
        with self._lock:
            cached = self._entries.get(key)
            if cached is None:
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return cached.model_copy(deep=True)

    def set(
        self, tool_name: str, raw_args: dict[str, Any] | str, result: ToolExecutionResult
    ) -> None:
        if tool_name not in READ_ONLY_MEMO_TOOLS or result.is_error or result.outcome_unknown:
            return
        key = _canonical_key(tool_name, raw_args)
        with self._lock:
            self._entries[key] = result.model_copy(deep=True)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "entries": len(self._entries),
            }


_STRIP_SUMMARY_KEYS = frozenset(
    {"content_sha256", "callee_summary_sha256", "schema_version", "tier"}
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:/")
_SKIP_WALK_DIRS = frozenset(
    {".git", "node_modules", "target", "build", "dist", ".venv", "venv", "__pycache__"}
)
_MAX_SNIPPET_SOURCE_BYTES = 512 * 1024
_MAX_XML_SCAN_FILES = 400
_JAVA_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][\w.]*)\s*;", re.MULTILINE)
_JAVA_INTERFACE_RE = re.compile(r"\binterface\s+([A-Za-z_]\w*)\b")
_JAVA_METHOD_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*;")
_JAVA_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "return", "super", "this"})
_MYBATIS_NAMESPACE_RE = re.compile(r"""<mapper\b[^>]*\bnamespace\s*=\s*["']([^"']+)["']""", re.I)
_MYBATIS_STMT_OPEN_RE = re.compile(
    r"""<(select|update|delete|insert)\b[^>]*\bid\s*=\s*["']([^"']+)["'][^>]*>""",
    re.IGNORECASE,
)


def _norm_rel_path(raw: Any) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if "\x00" in text:
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if not text or text.startswith("/") or _WINDOWS_DRIVE_RE.match(text):
        return ""
    norm = posixpath.normpath(text)
    if norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm in {".", ".."} or norm.startswith("../") or "/../" in f"/{norm}/":
        return ""
    return norm


def _safe_resolve_under(root_resolved: Path, raw_rel: Any) -> tuple[str, Path] | None:
    rel = _norm_rel_path(raw_rel)
    if not rel:
        return None
    try:
        candidate = (root_resolved / rel).resolve()
        if not candidate.is_relative_to(root_resolved) or not candidate.is_file():
            return None
        if candidate.stat().st_size > _MAX_SNIPPET_SOURCE_BYTES:
            return None
    except OSError:
        return None
    return rel, candidate


def _item_to_mapping(item: Any) -> Mapping[str, Any] | None:
    if isinstance(item, Mapping):
        return item
    to_pub = getattr(item, "to_public_dict", None)
    if callable(to_pub):
        data = to_pub()
        return data if isinstance(data, Mapping) else None
    return None


def _mask_config_value(raw_masked: Any, is_secret: bool) -> str:
    text = str(raw_masked if raw_masked is not None else "")
    if is_secret:
        if text and ("*" in text or "<redacted" in text.lower() or text.startswith("[REDACTED")):
            return text[:80]
        return "****"
    return _redact_text(text)[:120]


def _extract_truth_sections(
    framework_truth: Any,
    norm_targets: set[str],
    *,
    max_items: int = 12,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if framework_truth is None:
        return [], []
    data = _item_to_mapping(framework_truth)
    if data is not None:
        raw_facts = data.get("config_facts") or ()
        raw_rules = data.get("filter_rules") or ()
    else:
        raw_facts = getattr(framework_truth, "config_facts", ()) or ()
        raw_rules = getattr(framework_truth, "filter_rules", ()) or ()

    fact_rows: list[tuple[int, dict[str, Any]]] = []
    for item in raw_facts:
        m = _item_to_mapping(item)
        if m is not None:
            key = m.get("key")
            is_secret = bool(m.get("is_secret"))
            val_raw = m.get("value_masked")
            file_path = m.get("file_path")
            line_start = m.get("line_start")
            framework = m.get("framework")
            raw_bool = m.get("raw_bool")
        else:
            key = getattr(item, "key", None)
            is_secret = bool(getattr(item, "is_secret", False))
            val_raw = getattr(item, "value_masked", None)
            file_path = getattr(item, "file_path", None)
            line_start = getattr(item, "line_start", None)
            framework = getattr(item, "framework", None)
            raw_bool = getattr(item, "raw_bool", None)
        if not key:
            continue
        rel = _norm_rel_path(file_path)
        entry: dict[str, Any] = {
            "key": str(key),
            "value_masked": _mask_config_value(val_raw, is_secret),
            "is_secret": is_secret,
            "file_path": rel or str(file_path or ""),
            "line_start": line_start,
            "framework": str(framework or ""),
        }
        if raw_bool is not None:
            entry["raw_bool"] = bool(raw_bool)
        priority = 0 if rel in norm_targets else (1 if is_secret or raw_bool is False else 2)
        fact_rows.append((priority, entry))
    fact_rows.sort(key=lambda pair: (pair[0], pair[1]["file_path"], str(pair[1]["key"])))

    guard_rows: list[tuple[int, dict[str, Any]]] = []
    for item in raw_rules:
        m = _item_to_mapping(item)
        if m is not None:
            pattern = m.get("pattern")
            expression = m.get("expression")
            auth_required = bool(m.get("auth_required"))
            file_path = m.get("file_path")
            line_start = m.get("line_start")
            framework = m.get("framework")
        else:
            pattern = getattr(item, "pattern", None)
            expression = getattr(item, "expression", None)
            auth_required = bool(getattr(item, "auth_required", False))
            file_path = getattr(item, "file_path", None)
            line_start = getattr(item, "line_start", None)
            framework = getattr(item, "framework", None)
        if not pattern and not expression:
            continue
        rel = _norm_rel_path(file_path)
        pat_str = str(pattern or "")
        entry = {
            "pattern": pat_str,
            "expression": _redact_text(str(expression or ""))[:160],
            "auth_required": auth_required,
            "file_path": rel or str(file_path or ""),
            "line_start": line_start,
            "framework": str(framework or ""),
        }
        is_catch_all = "/**" in pat_str or pat_str in {"/*", "*"}
        priority = 0 if rel in norm_targets else (1 if is_catch_all or auth_required else 2)
        guard_rows.append((priority, entry))
    guard_rows.sort(key=lambda pair: (pair[0], pair[1]["file_path"], pair[1]["pattern"]))

    return (
        [row for _, row in fact_rows[:max_items]],
        [row for _, row in guard_rows[:max_items]],
    )


def _extract_route_authz_rows(
    route_matrix: Any,
    norm_targets: set[str],
    *,
    max_rows: int = 12,
) -> list[dict[str, Any]]:
    if not route_matrix:
        return []
    if isinstance(route_matrix, Mapping):
        raw_routes = route_matrix.get("routes") or ()
    elif isinstance(route_matrix, Sequence) and not isinstance(route_matrix, (str, bytes)):
        raw_routes = route_matrix
    else:
        return []

    rows: list[dict[str, Any]] = []
    for item in raw_routes:
        if not isinstance(item, Mapping):
            continue
        rel = _norm_rel_path(item.get("file_path"))
        if not rel or rel not in norm_targets:
            continue
        raw_guards = item.get("guards")
        if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes)):
            guards = [str(g) for g in raw_guards if g][:6]
        elif item.get("guard"):
            guards = [str(item["guard"])]
        else:
            guards = []
        rows.append(
            {
                "method": str(item.get("method") or "").upper(),
                "path": str(item.get("path") or ""),
                "file_path": rel,
                "line": int(item.get("line") or item.get("line_start") or 0),
                "auth_status": str(
                    item.get("auth_status") or item.get("guard_status") or "unknown"
                ),
                "guards": guards,
            }
        )
        if len(rows) >= max_rows:
            break
    return rows


def _collect_java_mappers(
    root_resolved: Path,
    norm_targets: set[str],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Return (fqcn -> methods, simple_name -> methods) for target Java mapper files."""
    by_fqcn: dict[str, set[str]] = {}
    by_simple: dict[str, set[str]] = {}
    for rel in sorted(norm_targets):
        if not rel.endswith(".java"):
            continue
        resolved = _safe_resolve_under(root_resolved, rel)
        if resolved is None:
            continue
        _, path = resolved
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        pkg_match = _JAVA_PACKAGE_RE.search(text)
        iface_match = _JAVA_INTERFACE_RE.search(text)
        simple = iface_match.group(1) if iface_match else path.stem
        if not simple:
            continue
        if not (iface_match or simple.endswith(("Mapper", "Dao"))):
            continue
        methods = {
            m.group(1) for m in _JAVA_METHOD_RE.finditer(text) if m.group(1) not in _JAVA_KEYWORDS
        }
        by_simple.setdefault(simple, set()).update(methods)
        if pkg_match:
            fqcn = f"{pkg_match.group(1)}.{simple}"
            by_fqcn.setdefault(fqcn, set()).update(methods)
    return by_fqcn, by_simple


def _extract_mybatis_snippets(
    root_resolved: Path,
    norm_targets: set[str],
) -> list[tuple[tuple[int, int, str, int], dict[str, Any]]]:
    by_fqcn, by_simple = _collect_java_mappers(root_resolved, norm_targets)
    if not by_simple:
        return []

    candidates: list[tuple[tuple[int, int, str, int], dict[str, Any]]] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_WALK_DIRS)
        for fname in sorted(filenames):
            if not fname.lower().endswith(".xml"):
                continue
            scanned += 1
            if scanned > _MAX_XML_SCAN_FILES:
                return candidates
            full_path = Path(dirpath) / fname
            try:
                rel = full_path.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            resolved = _safe_resolve_under(root_resolved, rel)
            if resolved is None:
                continue
            rel_norm, safe_path = resolved
            try:
                text = safe_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            ns_match = _MYBATIS_NAMESPACE_RE.search(text)
            if not ns_match:
                continue
            namespace = ns_match.group(1).strip()
            ns_short = namespace.rsplit(".", 1)[-1]
            if namespace in by_fqcn:
                wanted_methods = by_fqcn[namespace]
                ns_rank = 0
            elif ns_short in by_simple:
                wanted_methods = by_simple[ns_short]
                ns_rank = 1
            else:
                continue
            for stmt_match in _MYBATIS_STMT_OPEN_RE.finditer(text):
                tag = stmt_match.group(1).lower()
                stmt_id = stmt_match.group(2)
                close_token = f"</{tag}>"
                close_idx = text.lower().find(close_token, stmt_match.end())
                block_end = close_idx + len(close_token) if close_idx != -1 else stmt_match.end()
                block = text[stmt_match.start() : block_end]
                line_start = text.count("\n", 0, stmt_match.start()) + 1
                line_end = text.count("\n", 0, block_end) + 1
                has_interp = "${" in block
                id_match = stmt_id in wanted_methods
                priority = (0 if has_interp else 1, 0 if id_match else 1, rel_norm, line_start)
                if ns_rank > 0 and not id_match and not has_interp:
                    continue
                candidates.append(
                    (
                        priority,
                        {
                            "kind": "mybatis_xml",
                            "file_path": rel_norm,
                            "line_start": line_start,
                            "line_end": line_end,
                            "symbol": f"{ns_short}.{stmt_id}" if ns_short else stmt_id,
                            "tag": tag,
                            "snippet": _redact_text(block.strip()),
                        },
                    )
                )
    return candidates


def _extract_direct_callee_snippets(
    repo_root: Path | None,
    norm_targets: set[str],
    chain_packets: Sequence[dict[str, Any]],
    matched_chains: Sequence[tuple[Any, TracedCallChain]],
    *,
    max_snippet_chars: int = 2200,
) -> list[dict[str, Any]]:
    if repo_root is None or max_snippet_chars <= 0:
        return []
    try:
        root_resolved = repo_root.resolve()
        if not root_resolved.is_dir():
            return []
    except OSError:
        return []

    raw_items: list[dict[str, Any]] = []
    mybatis_candidates = _extract_mybatis_snippets(root_resolved, norm_targets)
    mybatis_candidates.sort(key=lambda pair: pair[0])
    raw_items.extend(entry for _, entry in mybatis_candidates)

    hop_sources: list[Mapping[str, Any]] = []
    for pkt in chain_packets:
        for hop in pkt.get("hops") or ():
            if isinstance(hop, Mapping):
                hop_sources.append(hop)
    for _, ch in matched_chains:
        for hop in ch.hops or ():
            if isinstance(hop, Mapping):
                hop_sources.append(hop)

    seen_keys: set[tuple[str, str, int, str]] = set()
    for hop in hop_sources:
        resolved = _safe_resolve_under(root_resolved, hop.get("file_path"))
        if resolved is None:
            continue
        rel_norm, safe_path = resolved
        if rel_norm in norm_targets:
            continue
        line_start = max(1, int(hop.get("line_start") or hop.get("line") or 1))
        line_end = max(line_start, int(hop.get("line_end") or (line_start + 12)))
        line_end = min(line_end, line_start + 19)
        symbol = str(hop.get("symbol") or "")
        key = ("direct_callee", rel_norm, line_start, symbol)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        try:
            lines = safe_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        excerpt_lines = lines[line_start - 1 : line_end]
        if not excerpt_lines:
            continue
        raw_items.append(
            {
                "kind": "direct_callee",
                "file_path": rel_norm,
                "line_start": line_start,
                "line_end": min(line_end, len(lines)),
                "symbol": symbol,
                "snippet": _redact_text("\n".join(excerpt_lines).strip()),
            }
        )

    out: list[dict[str, Any]] = []
    emitted_keys: set[tuple[str, str, int, str]] = set()
    used_json_chars = 2  # []
    for item in raw_items:
        dedupe_key = (item["kind"], item["file_path"], int(item["line_start"]), item["symbol"])
        if dedupe_key in emitted_keys:
            continue
        snippet = item["snippet"]
        if not snippet:
            continue
        if len(snippet) > 650:
            snippet = snippet[:635].rstrip() + "\n... [truncated]"
        candidate = {**item, "snippet": snippet}
        sep = 2 if out else 0
        entry_len = len(json.dumps(candidate, ensure_ascii=False))
        if used_json_chars + sep + entry_len > max_snippet_chars:
            remaining = max_snippet_chars - used_json_chars - sep - (entry_len - len(snippet)) - 20
            if remaining < 80:
                break
            candidate["snippet"] = snippet[:remaining].rstrip() + "\n... [truncated]"
            entry_len = len(json.dumps(candidate, ensure_ascii=False))
            if used_json_chars + sep + entry_len > max_snippet_chars:
                break
        emitted_keys.add(dedupe_key)
        out.append(candidate)
        used_json_chars += sep + entry_len
    return out


def _compact_summary_dict(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        k: v
        for k, v in raw.items()
        if k not in _STRIP_SUMMARY_KEYS and not (isinstance(v, list) and not v)
    }


def build_slice_prefetch_packet(
    slice_: Any,
    call_supergraph: CallSupergraph | None,
    chains: Iterable[TracedCallChain] = (),
    summaries: Mapping[str, CompositionalSummaryRecord] | None = None,
    signals: Sequence[dict[str, Any]] = (),
    recon_model: dict[str, Any] | None = None,
    *,
    max_chains: int = 3,
    max_chars: int = 7000,
    max_summary_chars: int = 2500,
    max_summaries: int = 12,
    framework_truth: Any = None,
    route_matrix: Any = None,
    repo_root: Path | None = None,
    max_snippet_chars: int = 2200,
) -> dict[str, Any]:
    """Assemble a compact Turn-1 packet of call-chain slices, summaries, and signal hints."""
    raw_targets = tuple(getattr(slice_, "target_files", ()) or ())
    target_files = set(raw_targets)
    if not target_files:
        return {}
    norm_targets = {norm for f in target_files if (norm := _norm_rel_path(f))}
    sum_map = summaries or {}

    matched_chains: list[tuple[tuple[int, int, int], TracedCallChain]] = []
    for chain in chains:
        overlap = sum(1 for f in chain.files if f in target_files)
        if overlap == 0:
            continue
        direct_anchor = (
            1 if (chain.entrypoint_file in target_files or chain.sink_file in target_files) else 0
        )
        matched_chains.append(((direct_anchor, overlap, chain.hop_count), chain))
    matched_chains.sort(key=lambda item: item[0], reverse=True)

    chain_packets: list[dict[str, Any]] = []
    used_chars = 0
    if call_supergraph is not None and matched_chains:
        per_chain_budget = max(2000, max_chars // max(1, min(len(matched_chains), max_chains)))
        for _, chain in matched_chains[:max_chains]:
            remaining = max_chars - used_chars
            if remaining <= 400:
                break
            pkt = call_supergraph.build_call_chain_packet(
                chain,
                sum_map,
                max_total_chars=min(per_chain_budget, remaining),
            )
            pkt_size = len(json.dumps(pkt, ensure_ascii=False))
            chain_packets.append(pkt)
            used_chars += pkt_size

    hop_files = {
        hop.get("file_path")
        for _, ch in matched_chains[:max_chains]
        for hop in ch.hops
        if hop.get("file_path")
    }
    ordered_keys = [
        *[key for key, rec in sum_map.items() if rec.file_path in hop_files],
        *[
            key
            for key, rec in sum_map.items()
            if rec.file_path in target_files and rec.file_path not in hop_files
        ],
    ]
    relevant_summaries: dict[str, dict[str, Any]] = {}
    summary_chars = 0
    for key in ordered_keys:
        if len(relevant_summaries) >= max_summaries:
            break
        compact = _compact_summary_dict(sum_map[key].to_dict())
        entry_size = len(json.dumps({key: compact}, ensure_ascii=False))
        if relevant_summaries and summary_chars + entry_size > max_summary_chars:
            break
        relevant_summaries[key] = compact
        summary_chars += entry_size

    signal_hints = [
        {
            "signal_id": sig.get("signal_id"),
            "tool_name": sig.get("tool_name"),
            "rule_id": sig.get("rule_id"),
            "cwe_id": sig.get("cwe_id"),
            "severity": sig.get("severity"),
            "file_path": sig.get("file_path"),
            "line_start": sig.get("line_start"),
            "message": str(sig.get("message") or "")[:160],
        }
        for sig in signals[:12]
    ]

    if recon_model and not signal_hints:
        for hit in recon_model.get("offline_hits") or ():
            if hit.get("file_path") in target_files:
                signal_hints.append(
                    {
                        "tool_name": "offline_vuln_db",
                        "rule_id": hit.get("pattern_id"),
                        "cwe_id": hit.get("cwe_id"),
                        "severity": hit.get("severity"),
                        "file_path": hit.get("file_path"),
                        "line_start": hit.get("line"),
                        "message": str(hit.get("title") or "")[:160],
                    }
                )
            if len(signal_hints) >= 12:
                break

    relevant_config_facts, active_guards = _extract_truth_sections(framework_truth, norm_targets)
    route_authz_rows = _extract_route_authz_rows(route_matrix, norm_targets)
    direct_callee_snippets = _extract_direct_callee_snippets(
        repo_root,
        norm_targets,
        chain_packets,
        matched_chains[:max_chains],
        max_snippet_chars=max_snippet_chars,
    )

    if (
        not chain_packets
        and not relevant_summaries
        and not signal_hints
        and not relevant_config_facts
        and not active_guards
        and not route_authz_rows
        and not direct_callee_snippets
    ):
        return {}
    packet: dict[str, Any] = {
        "call_chain_packets": chain_packets,
        "compositional_summaries": relevant_summaries,
        "signal_hints": signal_hints,
    }
    if relevant_config_facts:
        packet["relevant_config_facts"] = relevant_config_facts
    if active_guards:
        packet["active_guards"] = active_guards
    if route_authz_rows:
        packet["route_authz_rows"] = route_authz_rows
    if direct_callee_snippets:
        packet["direct_callee_snippets"] = direct_callee_snippets
    return packet


__all__ = [
    "READ_ONLY_MEMO_TOOLS",
    "ToolResultMemo",
    "build_slice_prefetch_packet",
]
