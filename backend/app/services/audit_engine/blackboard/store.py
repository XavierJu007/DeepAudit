import asyncio
import hashlib
import json
import os
import posixpath
import re
import tempfile
from collections.abc import Collection, Iterable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from .artifacts import ArtifactStore
from .models import (
    AuditSlice,
    CandidateFinding,
    CustomTaintSpec,
    DefensePrimitive,
    FunctionSummary,
    SastSignal,
)


class _Snapshot(BaseModel):
    version: Literal[1] = 1
    task_id: str
    defense_primitives: dict[str, DefensePrimitive] = Field(default_factory=dict)
    taint_spec: CustomTaintSpec = Field(default_factory=CustomTaintSpec)
    entry_points: list[str] = Field(default_factory=list)
    function_summaries: dict[str, FunctionSummary] = Field(default_factory=dict)
    slices: dict[str, AuditSlice] = Field(default_factory=dict)
    signals: dict[str, SastSignal] = Field(default_factory=dict)
    findings: dict[str, CandidateFinding] = Field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = Field(default_factory=list)


_RECORD_MAPS = {"defense_primitives", "function_summaries", "signals", "slices", "findings"}


def blackboard_delta(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Agent writes can add or replace records. The planner replaces slices at a full checkpoint."""
    delta: dict[str, Any] = {}
    for key, value in current.items():
        if key in _RECORD_MAPS:
            prior = previous[key]
            changed: dict[str, Any] = {}
            for record_id, record in value.items():
                old = prior.get(record_id)
                if old is None:
                    changed[record_id] = record
                elif record != old:
                    changed[record_id] = {
                        field: v for field, v in record.items() if v != old.get(field)
                    }
            if changed:
                delta[key] = changed
        elif value != previous.get(key):
            delta[key] = value
    return delta


def apply_blackboard_delta(board: dict[str, Any], delta: dict[str, Any]) -> None:
    for key, value in delta.items():
        if key in _RECORD_MAPS:
            records = board.setdefault(key, {})
            for record_id, fields in value.items():
                records.setdefault(record_id, {}).update(fields)
        else:
            board[key] = value


def _normalized_file(path: str | None) -> str:
    return posixpath.normpath((path or "").strip().replace("\\", "/")).removeprefix("/workspace/")


_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_VULN_ALIASES = {
    "sqli": "sql_injection",
    "second_order_sqli": "sql_injection",
    "second_order_sql_injection": "sql_injection",
    "2nd_order_sqli": "sql_injection",
    "2nd_order_sql_injection": "sql_injection",
    "cross_site_scripting": "xss",
    "stored_xss": "xss",
    "dom_xss": "xss",
    "dom_based_xss": "xss",
    "dom_cross_site_scripting": "xss",
    "reflected_xss": "xss",
    "reflected_cross_site_scripting": "xss",
    "stored_cross_site_scripting": "xss",
    "xss_stored": "xss",
    "directory_traversal": "path_traversal",
    "server_side_request_forgery": "ssrf",
    "insecure_direct_object_reference": "idor",
    "idor_insecure_direct_object_reference": "idor",
    "missing_authorization": "cwe_862",
    "broken_access_control": "cwe_862",
    "authz_bypass": "cwe_862",
    "missing_authz": "cwe_862",
    "rce": "code_injection",
    "code_injection": "code_injection",
    "expression_injection": "code_injection",
    "reflection_injection": "code_injection",
    "command_injection": "os_command_injection",
    "os_command_injection": "os_command_injection",
    "insecure_deserialization": "deserialization",
    "deserialization": "deserialization",
    "weak_crypto": "weak_hash",
    "weak_hash": "weak_hash",
    "weak_password_hash": "weak_hash",
    "insufficient_entropy": "weak_entropy",
    "default_credentials": "hardcoded_credentials",
    "hardcoded_credentials": "hardcoded_credentials",
    "improper_cert_validation": "tls_verification",
    "ssl_verification_disabled": "tls_verification",
    "tls_verification_disabled": "tls_verification",
    "insecure_tls": "tls_verification",
    "permissive_cors": "cors_misconfiguration",
    "cors_misconfiguration": "cors_misconfiguration",
    "wildcard_cors": "cors_misconfiguration",
}
_SLUG_VULN_TYPE_RE = re.compile(r"^[a-z0-9_]+$")
_DISTINCT_CANONICAL_KINDS: frozenset[str] = frozenset(_VULN_ALIASES.values()) | {
    "authz",
    "authn",
    "csrf",
    "xxe",
    "deserialization",
    "ssti",
    "redos",
    "toctou",
}


def _is_slug_vuln_type(raw: str | None) -> bool:
    return bool(_SLUG_VULN_TYPE_RE.match((raw or "").strip()))


_PAREN_QUALIFIER_RE = re.compile(r"\([^)]*\)|（[^）]*）")
_GENERIC_BARE_KINDS = frozenset(
    {
        "injection",
        "bypass",
        "disclosure",
        "overflow",
        "misconfiguration",
        "error",
        "exposure",
        "leak",
        "traversal",
        "vulnerability",
    }
)
_VERIFICATION_ARTIFACT_ATTRS = (
    "poc_script",
    "poc_output",
    "reproduction_steps",
    "expected_observation",
    "verification_artifact",
    "blind_repro",
)
_VERIFICATION_TIER_RANK = {
    "unverified": 0,
    "unreproducible": 1,
    "tier_c_static": 2,
    "tier_b_script": 3,
    "legacy_verified": 4,
    "tier_a_poc": 5,
    "tier_a_live_verified": 6,
}
_PRESERVED_VERIFICATION_STATUSES = frozenset({"live_confirmed", "confirmed"})


def canonical_cwe(cwe_id: str | None, title: str | None = None) -> str | None:
    """Return normalized uppercase ``CWE-<num>`` from ``cwe_id`` or fallback ``title``."""
    for raw in (cwe_id, title):
        if not raw:
            continue
        match = _CWE_RE.search(str(raw))
        if match:
            return f"CWE-{match.group(1)}"
    return None


def _canonical_symbol(symbol: str | None) -> str:
    cleaned = (symbol or "").strip()
    if not cleaned:
        return ""
    cleaned = cleaned.split("(", 1)[0].strip()
    cleaned = cleaned.replace("#", ".").replace("::", ".")
    parts = [part.strip().casefold() for part in cleaned.split(".") if part.strip()]
    if not parts:
        return ""
    return ".".join(parts[-2:])


def _normalized_kind(finding: CandidateFinding) -> str:
    raw = _PAREN_QUALIFIER_RE.sub(" ", finding.vulnerability_type or "")
    kind = re.sub(r"[\W_]+", "_", raw.casefold()).strip("_")
    kind = _VULN_ALIASES.get(kind, kind)
    if kind in {"", "other", "unknown"} or kind in _GENERIC_BARE_KINDS:
        cwe = canonical_cwe(finding.cwe_id, finding.title)
        if cwe:
            kind = cwe.casefold()
    return kind


def _is_empty_artifact_value(val: Any) -> bool:
    if isinstance(val, str):
        return not val.strip()
    return not val


def _preserve_verified_state(target: CandidateFinding, existing: CandidateFinding) -> None:
    """Prevent a colliding replacement chain from downgrading an already verified tier/status."""
    existing_rank = _VERIFICATION_TIER_RANK.get(existing.verification_tier, 0)
    target_rank = _VERIFICATION_TIER_RANK.get(target.verification_tier, 0)
    if existing_rank > target_rank:
        target.verification_tier = existing.verification_tier
        target.verification_status = existing.verification_status
        for attr in _VERIFICATION_ARTIFACT_ATTRS:
            val = getattr(existing, attr)
            if val is not None and (attr != "reproduction_steps" or bool(val)):
                setattr(target, attr, val)
    else:
        if (
            existing.verification_status in _PRESERVED_VERIFICATION_STATUSES
            and target.verification_status not in _PRESERVED_VERIFICATION_STATUSES
        ):
            target.verification_status = existing.verification_status
        if existing_rank == target_rank:
            for attr in _VERIFICATION_ARTIFACT_ATTRS:
                val = getattr(existing, attr)
                if not _is_empty_artifact_value(val) and _is_empty_artifact_value(
                    getattr(target, attr)
                ):
                    setattr(target, attr, val)
    if existing.ensemble_meta is not None and target.ensemble_meta is None:
        target.ensemble_meta = dict(existing.ensemble_meta)


def _snapshot_priority(
    finding: CandidateFinding,
) -> tuple[int, bool, bool, tuple[int, bool, int, int]]:
    return (
        _VERIFICATION_TIER_RANK.get(finding.verification_tier, 0),
        finding.verification_status in _PRESERVED_VERIFICATION_STATUSES,
        finding.critic_verdict != "rejected_fp",
        _evidence_rank(finding),
    )


def _terminal_sink(finding: CandidateFinding) -> tuple[str, int]:
    chain = finding.evidence_chain
    if chain:
        last = chain[-1]
        return _normalized_file(last.file_path), int(last.line_start or 0)
    return _normalized_file(finding.file_path), int(finding.line_start or 0)


def _fingerprint(finding: CandidateFinding) -> str:
    kind = _normalized_kind(finding)
    symbol = _canonical_symbol(finding.symbol_name)
    # Explicit tags distinguish a numeric symbol from the ten-line fallback bucket.
    anchor = (
        ("symbol", symbol) if symbol else ("lines", (max(finding.line_start or 1, 1) - 1) // 10)
    )
    key = json.dumps((kind, _normalized_file(finding.file_path), anchor), ensure_ascii=False)
    return hashlib.sha256(key.encode()).hexdigest()


def _evidence_rank(finding: CandidateFinding) -> tuple[int, bool, int, int]:
    chain = finding.evidence_chain
    locations = {(s.role, _normalized_file(s.file_path), s.line_start, s.line_end) for s in chain}
    return (
        len(locations),
        finding.hard_gate_passed,
        sum(bool(s.symbol) for s in chain),
        sum(len(s.code_snippet.strip()) + len(s.explanation.strip()) for s in chain),
    )


def _write_snapshot(path: Path, snapshot: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(snapshot, file, ensure_ascii=False)
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


class AuditBlackboard:
    def __init__(self, task_id: str, task_dir: Path):
        self._state = _Snapshot(task_id=task_id)
        self._fingerprints: dict[str, str] = {}
        self._lock = asyncio.Lock()
        self.artifacts = ArtifactStore(task_dir)

    async def add_defense_primitive(self, primitive: DefensePrimitive) -> None:
        async with self._lock:
            self._state.defense_primitives[primitive.id] = primitive.model_copy(deep=True)

    async def set_taint_spec(self, spec: CustomTaintSpec) -> None:
        async with self._lock:
            self._state.taint_spec = spec.model_copy(deep=True)

    async def add_entry_point(self, entry: str) -> None:
        async with self._lock:
            if entry not in self._state.entry_points:
                self._state.entry_points.append(entry)

    async def put_function_summary(self, summary: FunctionSummary) -> None:
        async with self._lock:
            self._state.function_summaries[summary.symbol_key] = summary.model_copy(deep=True)

    async def get_function_summary(self, symbol_key: str) -> FunctionSummary | None:
        async with self._lock:
            summary = self._state.function_summaries.get(symbol_key)
            return summary.model_copy(deep=True) if summary else None

    async def add_slice(self, slice_: AuditSlice) -> None:
        async with self._lock:
            self._state.slices[slice_.slice_id] = slice_.model_copy(deep=True)

    async def add_signal(self, signal: SastSignal) -> None:
        async with self._lock:
            self._state.signals[signal.signal_id] = signal.model_copy(deep=True)

    async def add_finding(self, finding: CandidateFinding) -> CandidateFinding:
        """Return the stable finding ID and the richest intact chain for this root cause."""
        async with self._lock:
            cand_fp = _fingerprint(finding)
            fingerprint = cand_fp
            findings = self._state.findings
            if (
                finding.finding_id in findings
                and findings[finding.finding_id].fingerprint != cand_fp
                and self._fingerprints.get(cand_fp) != finding.finding_id
            ):
                raise ValueError("Finding ID already belongs to another root cause")
            stable_id = self._fingerprints.get(cand_fp, finding.finding_id)
            existing = findings.get(stable_id)
            fuzzy_matched = False
            if existing is None:
                # Merge duplicate findings on the same file/line-window/CWE even when
                # free-text vulnerability_type labels differ across hunters.
                cand_cwe = canonical_cwe(finding.cwe_id, finding.title)
                cand_kind = _normalized_kind(finding)
                cand_file = _normalized_file(finding.file_path) if finding.file_path else ""
                cand_line = int(finding.line_start or 0)
                cand_sym = _canonical_symbol(finding.symbol_name)
                if cand_cwe and cand_file and cand_line > 0:
                    cand_end = max(cand_line, int(finding.line_end or cand_line))
                    for other_id, other in findings.items():
                        if other.critic_verdict == "rejected_fp":
                            continue
                        other_kind = _normalized_kind(other)
                        if cand_kind != other_kind and (
                            (
                                _is_slug_vuln_type(finding.vulnerability_type)
                                and _is_slug_vuln_type(other.vulnerability_type)
                            )
                            or (
                                cand_kind in _DISTINCT_CANONICAL_KINDS
                                and other_kind in _DISTINCT_CANONICAL_KINDS
                            )
                        ):
                            continue
                        other_start = int(other.line_start or 0)
                        other_end = max(other_start, int(other.line_end or other_start))
                        other_sym = _canonical_symbol(other.symbol_name)
                        same_sym = bool(cand_sym) and other_sym == cand_sym
                        overlapping_empty_sym = (
                            not cand_sym
                            and not other_sym
                            and max(other_start, cand_line) <= min(other_end, cand_end)
                        )
                        if (
                            canonical_cwe(other.cwe_id, other.title) == cand_cwe
                            and _normalized_file(other.file_path) == cand_file
                            and other_start > 0
                            and abs(other_start - cand_line) <= 3
                            and (same_sym or overlapping_empty_sym)
                        ):
                            stable_id = other_id
                            existing = other
                            fuzzy_matched = True
                            break
            if fuzzy_matched:
                self._fingerprints[cand_fp] = stable_id
            updating_verdict = (
                existing is not None
                and finding.finding_id == stable_id
                and finding.evidence_chain == existing.evidence_chain
            )
            if (
                existing is None
                or updating_verdict
                or _evidence_rank(finding) > _evidence_rank(existing)
            ):
                # A chain and its gate/critic results travel together. Concatenating
                # independent paths could manufacture a data-flow edge.
                prior = existing
                existing = finding.model_copy(deep=True)
                if prior is not None and not updating_verdict:
                    _preserve_verified_state(existing, prior)
                existing.finding_id, existing.fingerprint = stable_id, fingerprint
                findings[stable_id] = existing
                self._fingerprints[fingerprint] = stable_id
            return existing.model_copy(deep=True)

    async def add_custom_rule(self, note: dict[str, Any]) -> None:
        async with self._lock:
            self._state.custom_rules.append(dict(note))

    async def get_finding(self, finding_id: str) -> CandidateFinding | None:
        async with self._lock:
            finding = self._state.findings.get(finding_id)
            return finding.model_copy(deep=True) if finding else None

    async def possible_duplicate_of(self, finding: CandidateFinding) -> str | None:
        cwe = canonical_cwe(finding.cwe_id, finding.title)
        norm_kind = _normalized_kind(finding)
        if not cwe and norm_kind in {"", "other", "unknown"}:
            return None
        path = _normalized_file(finding.file_path) if finding.file_path else ""
        sink_path, sink_line = _terminal_sink(finding)
        async with self._lock:
            for other in self._state.findings.values():
                if other.finding_id == finding.finding_id or other.critic_verdict == "rejected_fp":
                    continue
                other_cwe = canonical_cwe(other.cwe_id, other.title)
                if cwe:
                    if other_cwe != cwe:
                        continue
                elif _normalized_kind(other) != norm_kind:
                    continue
                other_path = _normalized_file(other.file_path) if other.file_path else ""
                same_primary = (
                    bool(path)
                    and other_path == path
                    and abs((other.line_start or 0) - (finding.line_start or 0)) <= 40
                )
                other_sink_path, other_sink_line = _terminal_sink(other)
                same_sink = (
                    other_path != path
                    and bool(sink_path)
                    and other_sink_path == sink_path
                    and abs(other_sink_line - sink_line) <= 40
                )
                if same_primary or same_sink:
                    return other.finding_id
        return None

    async def to_snapshot(self, path: Path | None = None) -> dict[str, Any]:
        async with self._lock:
            snapshot = self._state.model_dump(mode="json")
            if path is not None:
                # Serialize same-board writers through the atomic replacement, even on cancellation.
                job = asyncio.create_task(asyncio.to_thread(_write_snapshot, Path(path), snapshot))
                try:
                    await asyncio.shield(job)
                finally:
                    await job
            return snapshot

    @classmethod
    async def from_snapshot(
        cls, snapshot: dict[str, Any] | str | Path, task_dir: Path
    ) -> "AuditBlackboard":
        if isinstance(snapshot, (str, Path)):
            data = await asyncio.to_thread(Path(snapshot).read_bytes)
            state = _Snapshot.model_validate_json(data)
        else:
            state = _Snapshot.model_validate(snapshot).model_copy(deep=True)
        board = cls(state.task_id, task_dir)
        for key, finding in state.findings.items():
            if key != finding.finding_id:
                raise ValueError("Snapshot contains inconsistent finding IDs")
            fingerprint = _fingerprint(finding)
            finding.fingerprint = fingerprint
            prior_key = board._fingerprints.get(fingerprint)
            if prior_key is None or _snapshot_priority(finding) > _snapshot_priority(
                state.findings[prior_key]
            ):
                board._fingerprints[fingerprint] = key
        board._state = state
        return board

    async def render_prompt_digest(
        self,
        max_chars: int = 4000,
        *,
        relevant_files: Collection[str] | None = None,
    ) -> str:
        if max_chars < 0:
            raise ValueError("Expected a nonnegative character budget")
        files = (
            None if relevant_files is None else {_normalized_file(path) for path in relevant_files}
        )
        async with self._lock:
            state = self._state
            defenses = (
                f"{d.name} [{d.category}] {d.file_path}:{d.line_start} ({d.scope}) {d.description}"
                for d in state.defense_primitives.values()
            )
            taint = (
                f"{name} {json.dumps(value, ensure_ascii=False)}"
                for name, value in state.taint_spec
                if value
            )
            summaries = (
                f"{s.symbol_key} {s.signature} ({s.file_path}) {s.taint_propagation}, "
                f"sanitizes={s.sanitizes}, sinks={s.sinks_reached}, auth={s.auth_checks}"
                for s in state.function_summaries.values()
                if files is None or _normalized_file(s.file_path) in files
            )
            sections = [
                ("Defenses", defenses),
                ("Custom taint spec", taint),
                ("Entry points", state.entry_points),
                ("Function summaries", summaries),
            ]
            candidates = sorted(
                (f for f in state.findings.values() if f.critic_verdict != "rejected_fp"),
                key=lambda f: (
                    files is not None and _normalized_file(f.file_path) not in files,
                    f.finding_id,
                ),
            )
            if candidates:
                sections.append(
                    (
                        "Submitted candidates",
                        (
                            f"{f.finding_id} [{f.severity}] {f.cwe_id or f.vulnerability_type} "
                            f"{f.file_path}:{f.line_start} {f.title[:90]}"
                            for f in candidates
                        ),
                    )
                )
            result = ""
            for i, (title, entries) in enumerate(sections):
                # Reserve space for each remaining section, even after a very large first entry.
                budget = (max_chars - len(result)) // (len(sections) - i)
                result += _digest_section(title, entries, budget)
            return result.rstrip()


def _digest_section(title: str, entries: Iterable[str], budget: int) -> str:
    text = f"{title}\n"
    for entry in entries:
        if len(text) >= budget:
            break
        text += f"  {entry[:budget]}\n"
    if len(text) > budget:
        return (text[: max(0, budget - 2)] + "…\n")[:budget]
    return text
