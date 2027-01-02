"""OAST blind-callback and native (C/C++/Rust/Go/ReDoS) live verifiers."""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
import urllib.parse
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from ....blackboard import CandidateFinding
from . import _lv_attr
from .helpers_and_transports import (
    _C_CPP_SUFFIXES,
    _HTTP_ROUTE_HINT_RE,
    _await_coroutine,
    _finding_file_path,
    _finding_text_blob,
    _read_bounded_repo_file,
    _record_live_proof_artifact,
)

logger = logging.getLogger("app.services.audit_engine.agents.orchestrator")

_REDOS_HINT_RE = re.compile(
    r"(?:redos|catastrophic\s+backtrack|exponential\s+backtrack|evil\s+regex|cwe-1333)",
    re.IGNORECASE,
)
_GO_RACE_HINT_RE = re.compile(r"(?:data\s*race|race\s+condition|concurrent\s+map|cwe-362)", re.I)
_RUST_SAFETY_HINT_RE = re.compile(
    r"(?:panic|overflow|unsafe|out[- ]of[- ]bounds|use[- ]after[- ]free|unwrap|cwe-(?:119|120|125|190|416|787))",
    re.IGNORECASE,
)
_CCPP_MEM_HINT_RE = re.compile(
    r"(?:buffer\s+overflow|heap|stack|use[- ]after[- ]free|\buaf\b|double[- ]free|"
    r"out[- ]of[- ]bounds|\boob\b|null\s+deref|asan|ubsan|"
    r"cwe-(?:119|120|121|122|125|190|415|416|476|787))",
    re.IGNORECASE,
)
_REGEX_LITERAL_RE = re.compile(
    r"""(?:re\.compile|re\.match|re\.search|re\.fullmatch|new\s+RegExp)\(\s*r?(['"])(.+?)\1""",
    re.DOTALL,
)


def _classify_blind_oast_vuln_kind(finding: Any) -> str | None:
    """Classify a finding into a supported OAST blind vulnerability kind, or None."""
    blob = _finding_text_blob(finding)
    if not blob:
        return None
    is_blind = any(tok in blob for tok in ("blind", "oob", "out-of-band", "out of band"))
    if "jndi" in blob or "log4j" in blob or "log4shell" in blob:
        return "blind_jndi"
    if "rmi" in blob and (is_blind or "jndi" in blob or "deserial" in blob):
        return "blind_rmi"
    if "ldap" in blob and (is_blind or "jndi" in blob or "cwe-90" in blob):
        return "blind_ldap"
    if "smtp" in blob and is_blind:
        return "blind_smtp"
    if ("xxe" in blob or "cwe-611" in blob) and (
        is_blind or "dtd" in blob or "external entity" in blob
    ):
        return "blind_xxe"
    if "ssrf" in blob or "cwe-918" in blob:
        return "blind_ssrf"
    if is_blind and ("rce" in blob or "command" in blob or "cmdi" in blob or "cwe-78" in blob):
        return "blind_rce"
    return None


def _classify_native_verifier_kind(finding: Any) -> str | None:
    """Classify a finding for ReDoS, Go -race, Rust panic/overflow, or C/C++ ASan/UBSan."""
    blob = _finding_text_blob(finding)
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if _REDOS_HINT_RE.search(blob):
        return "redos"
    if suffix == ".go" and _GO_RACE_HINT_RE.search(blob):
        return "go_race"
    if suffix == ".rs" and _RUST_SAFETY_HINT_RE.search(blob):
        return "rust_safety"
    if suffix in _C_CPP_SUFFIXES and _CCPP_MEM_HINT_RE.search(blob):
        return "c_cpp_asan"
    return None


def _extract_redos_pattern(finding: Any) -> str | None:
    for container_name in ("verification_artifact", "finding_metadata"):
        container = (
            finding.get(container_name)
            if isinstance(finding, Mapping)
            else getattr(finding, container_name, None)
        )
        if isinstance(container, Mapping):
            raw = container.get("redos_pattern") or container.get("regex_pattern")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
    sources: list[str] = []
    for attr in ("code_context", "poc_script", "summary"):
        val = finding.get(attr) if isinstance(finding, Mapping) else getattr(finding, attr, None)
        if isinstance(val, str) and val.strip():
            sources.append(val)
    chain = (
        finding.get("evidence_chain")
        if isinstance(finding, Mapping)
        else getattr(finding, "evidence_chain", None)
    )
    for step in chain or ():
        if isinstance(step, Mapping) and step.get("code_snippet"):
            sources.append(str(step["code_snippet"]))
        elif getattr(step, "code_snippet", None):
            sources.append(str(step.code_snippet))
    for text in sources:
        match = _REGEX_LITERAL_RE.search(text)
        if match is not None and match.group(2).strip():
            return match.group(2).strip()
    return None


def _extract_native_source_harness(finding: Any, project_root: Path | None) -> str | None:
    art = (
        finding.get("verification_artifact")
        if isinstance(finding, Mapping)
        else getattr(finding, "verification_artifact", None)
    )
    if isinstance(art, Mapping):
        harness = art.get("native_harness") or art.get("go_test_source")
        if isinstance(harness, str) and harness.strip():
            return harness
    poc_script = (
        finding.get("poc_script")
        if isinstance(finding, Mapping)
        else getattr(finding, "poc_script", None)
    )
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if isinstance(poc_script, str) and poc_script.strip():
        if suffix in _C_CPP_SUFFIXES and ("#include" in poc_script or "int main" in poc_script):
            return poc_script
        if suffix == ".rs" and "fn main" in poc_script:
            return poc_script
        if suffix == ".go" and "package " in poc_script and "func Test" in poc_script:
            return poc_script
    return _read_bounded_repo_file(_finding_file_path(finding), project_root)


async def run_oast_live_verification_for_finding(
    finding: CandidateFinding,
    *,
    trigger_fn: Any = None,
    session: Any = None,
    timeout_s: float = 5.0,
    docker_client_factory: Any = None,
    project_root: Path | None = None,
) -> dict[str, Any] | None:
    """Verify a blind finding via OAST canary callbacks and promote verified hits to Tier A."""
    vuln_kind = _lv_attr("_classify_blind_oast_vuln_kind", _classify_blind_oast_vuln_kind)(finding)
    if vuln_kind is None or not callable(trigger_fn):
        return None
    try:
        from ....oast_canary_server import verify_blind_finding_with_oast
    except ImportError:
        return None
    try:
        proof = await asyncio.to_thread(
            verify_blind_finding_with_oast,
            vuln_kind,
            trigger_fn,
            session=session,
            timeout_s=timeout_s,
            docker_client_factory=docker_client_factory,
        )
    except Exception as exc:
        logger.debug(
            "OAST live verification failed for %s: %s",
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None
    return _record_live_proof_artifact(
        finding, proof_key="oast_proof", proof=proof, project_root=project_root
    )


async def run_native_live_verification_for_finding(
    finding: CandidateFinding,
    *,
    project_root: Path | None = None,
    use_docker: bool = True,
    timeout_s: float = 20.0,
    docker_client_factory: Any = None,
) -> tuple[str, dict[str, Any]] | None:
    """Run C/C++ ASan, Rust panic, Go -race, or ReDoS live verifier when harness/pattern exists."""
    kind = _lv_attr("_classify_native_verifier_kind", _classify_native_verifier_kind)(finding)
    if kind is None:
        return None
    try:
        from ....native_live_verifier import (
            verify_c_cpp_memory_safety,
            verify_go_data_race,
            verify_redos_backtracking,
            verify_rust_safety,
        )
    except ImportError:
        return None

    proof_key = "native_crash_proof"
    proof: Any
    try:
        if kind == "redos":
            pattern = _extract_redos_pattern(finding)
            if not pattern:
                return None
            proof_key = "redos_proof"
            proof = await asyncio.to_thread(
                verify_redos_backtracking,
                pattern,
                total_timeout_s=min(float(timeout_s), 12.0),
                use_docker=use_docker,
                docker_client_factory=docker_client_factory,
            )
        else:
            if not use_docker:
                return None
            source = _extract_native_source_harness(finding, project_root)
            if not source:
                return None
            if kind == "c_cpp_asan":
                suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
                lang = "cpp" if suffix in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
                proof = await asyncio.to_thread(
                    verify_c_cpp_memory_safety,
                    source,
                    language=lang,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            elif kind == "rust_safety":
                proof = await asyncio.to_thread(
                    verify_rust_safety,
                    source,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            elif kind == "go_race":
                proof = await asyncio.to_thread(
                    verify_go_data_race,
                    source,
                    timeout_s=timeout_s,
                    docker_client_factory=docker_client_factory,
                )
            else:
                return None
    except Exception as exc:
        logger.debug(
            "Native live verification (%s) failed for %s: %s",
            kind,
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    safe_proof = _record_live_proof_artifact(
        finding, proof_key=proof_key, proof=proof, project_root=project_root
    )
    return proof_key, safe_proof


def _build_oast_http_trigger(
    cand: CandidateFinding,
    transport: Any,
    *,
    loop: asyncio.AbstractEventLoop | None = None,
) -> Any | None:
    """Build an HTTP OAST trigger callable only when a finding cites an explicit callback route."""
    text = "\n".join(str(getattr(cand, attr, "") or "") for attr in ("poc_script", "summary"))
    route_match = _HTTP_ROUTE_HINT_RE.search(text)
    if route_match is None or not callable(getattr(transport, "probe_http", None)):
        return None
    parts = route_match.group(0).split(None, 1)
    if len(parts) != 2:
        return None
    method, path = parts[0].upper(), parts[1]
    if not any(marker in path.lower() for marker in ("oast", "url=", "callback=", "webhook=", "target=")):
        return None

    def _trigger(urls: dict[str, Any]) -> None:
        callback_url = str(urls.get("http") or urls.get("dns") or "")
        if not callback_url:
            return
        if "{{OAST_URL}}" in path:
            target = path.replace("{{OAST_URL}}", urllib.parse.quote(callback_url, safe=""))
        elif "{oast_url}" in path:
            target = path.replace("{oast_url}", urllib.parse.quote(callback_url, safe=""))
        else:
            sep = "&" if "?" in path else "?"
            target = f"{path}{sep}url={urllib.parse.quote(callback_url, safe='')}"
        res = transport.probe_http(method=method, path=target, timeout=5.0)
        if inspect.isawaitable(res):
            coro = res if inspect.iscoroutine(res) else _await_coroutine(res)
            if loop is not None:
                asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=8.0)
            else:
                asyncio.run(coro)

    return _trigger
