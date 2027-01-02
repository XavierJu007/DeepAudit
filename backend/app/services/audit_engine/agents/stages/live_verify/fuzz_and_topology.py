"""Coverage-guided fuzzing and microservice topology live verifiers."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from ....blackboard import CandidateFinding
from .helpers_and_transports import (
    _C_CPP_SUFFIXES,
    _finding_file_path,
    _finding_text_blob,
    _read_bounded_repo_file,
    _record_live_proof_artifact,
)
from .native_and_oast import _extract_native_source_harness

logger = logging.getLogger("app.services.audit_engine.agents.orchestrator")

_TOPOLOGY_SCENARIO_ALIASES: dict[str, str] = {
    "concurrent_toctou_race": "concurrent_toctou_race",
    "toctou": "concurrent_toctou_race",
    "race": "concurrent_toctou_race",
    "cross_service_ssrf": "cross_service_ssrf",
    "ssrf": "cross_service_ssrf",
    "second_order_db_worker": "second_order_db_worker",
    "second_order": "second_order_db_worker",
}


def _infer_fuzz_sink_kind(finding: Any) -> str:
    blob = _finding_text_blob(finding)
    if "sql" in blob or "cwe-89" in blob:
        return "sqli"
    if "command" in blob or "cmdi" in blob or "cwe-78" in blob:
        return "cmdi"
    if "path" in blob or "traversal" in blob or "cwe-22" in blob:
        return "path"
    if "xss" in blob or "cwe-79" in blob:
        return "xss"
    if "regex" in blob or "redos" in blob or "cwe-1333" in blob:
        return "regex"
    if "json" in blob:
        return "json"
    return "generic"


def _extract_python_fuzz_source(
    finding: Any,
    project_root: Path | None,
) -> tuple[str | None, str | None]:
    art = (
        finding.get("verification_artifact")
        if isinstance(finding, Mapping)
        else getattr(finding, "verification_artifact", None)
    )
    func_name: str | None = None
    if isinstance(art, Mapping):
        raw_fn = art.get("fuzz_target_func")
        if isinstance(raw_fn, str) and raw_fn.strip():
            func_name = raw_fn.strip()
        raw_src = art.get("fuzz_python_source")
        if isinstance(raw_src, str) and raw_src.strip():
            return raw_src, func_name
    poc_script = (
        finding.get("poc_script")
        if isinstance(finding, Mapping)
        else getattr(finding, "poc_script", None)
    )
    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    if (
        isinstance(poc_script, str)
        and poc_script.strip()
        and suffix == ".py"
        and "def " in poc_script
    ):
        return poc_script, func_name
    if suffix == ".py":
        return _read_bounded_repo_file(_finding_file_path(finding), project_root), func_name
    return None, func_name


async def run_coverage_fuzz_verification_for_finding(
    finding: CandidateFinding,
    *,
    project_root: Path | None = None,
    use_docker: bool = True,
    sink_kind: str | None = None,
    target_func: str | None = None,
    seed_corpus: Sequence[str | bytes] | None = None,
    max_time_s: int | float = 6,
    max_runs: int = 50_000,
    max_iters: int = 300,
    timeout_s: float = 20.0,
    docker_client_factory: Any = None,
) -> dict[str, Any] | None:
    """Run libFuzzer (C/C++) or isolated Python grammar fuzzer and promote verified hits."""
    try:
        from ....coverage_fuzzer import (
            run_libfuzzer_c_cpp,
            run_python_grammar_fuzzer,
            synthesize_c_libfuzzer_harness,
        )
    except ImportError:
        return None

    suffix = PurePosixPath(_finding_file_path(finding)).suffix.lower()
    art = (
        finding.verification_artifact
        if isinstance(finding.verification_artifact, Mapping)
        else {}
    )
    proof: Any
    try:
        if suffix in _C_CPP_SUFFIXES or isinstance(art.get("libfuzzer_harness"), str):
            if not use_docker and docker_client_factory is None:
                return None
            raw_harness = art.get("libfuzzer_harness")
            source = (
                raw_harness
                if isinstance(raw_harness, str) and raw_harness.strip()
                else _extract_native_source_harness(finding, project_root)
            )
            if not source:
                return None
            if "LLVMFuzzerTestOneInput" not in source:
                try:
                    source = synthesize_c_libfuzzer_harness(source, target_func=target_func)
                except ValueError:
                    return None
            lang = "cpp" if suffix in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
            proof = await asyncio.to_thread(
                run_libfuzzer_c_cpp,
                source,
                language=lang,
                seed_corpus=seed_corpus,
                max_time_s=max_time_s,
                max_runs=max_runs,
                timeout_s=timeout_s,
                docker_client_factory=docker_client_factory,
            )
        elif suffix == ".py" or isinstance(art.get("fuzz_python_source"), str):
            if not use_docker and docker_client_factory is None:
                return None
            py_source, inferred_func = _extract_python_fuzz_source(finding, project_root)
            if not py_source:
                return None
            resolved_sink = (
                sink_kind
                or str(art.get("fuzz_sink_kind") or "")
                or _infer_fuzz_sink_kind(finding)
            )
            proof = await asyncio.to_thread(
                run_python_grammar_fuzzer,
                py_source,
                func_name=target_func or inferred_func,
                sink_kind=resolved_sink,
                max_iters=max_iters,
                timeout_s=min(float(timeout_s), 15.0),
                docker_client_factory=docker_client_factory,
            )
        else:
            return None
    except Exception as exc:
        logger.debug(
            "Coverage fuzz verification failed for %s: %s",
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    return _record_live_proof_artifact(
        finding, proof_key="fuzz_proof", proof=proof, project_root=project_root
    )


async def run_topology_verification_for_finding(
    finding: CandidateFinding,
    *,
    topology: Any = None,
    nodes: Sequence[Any] | None = None,
    scenario: str | None = None,
    scenario_kwargs: Mapping[str, Any] | None = None,
    project_root: Path | None = None,
    docker_client_factory: Any = None,
) -> dict[str, Any] | None:
    """Run an isolated microservice topology proof scenario and promote verified hits."""
    try:
        from ....sandbox.microservice_topology import (
            ManagedMicroserviceTopology,
            verify_concurrent_toctou_race,
            verify_cross_service_ssrf,
            verify_second_order_db_worker_chain,
        )
    except ImportError:
        return None

    art = (
        finding.verification_artifact
        if isinstance(finding.verification_artifact, Mapping)
        else {}
    )
    raw_spec = art.get("topology_spec")
    spec: Mapping[str, Any] = raw_spec if isinstance(raw_spec, Mapping) else {}
    raw_scenario = str(scenario or spec.get("scenario") or "").strip().lower()
    norm_scenario = _TOPOLOGY_SCENARIO_ALIASES.get(raw_scenario)
    if norm_scenario is None:
        return None
    spec_kwargs = spec.get("kwargs")
    raw_kwargs = (
        dict(scenario_kwargs)
        if scenario_kwargs is not None
        else dict(spec_kwargs)
        if isinstance(spec_kwargs, Mapping)
        else {}
    )
    active_nodes = nodes if nodes is not None else spec.get("nodes")
    if topology is None and not active_nodes:
        return None

    verifier_map: dict[str, Callable[..., Any]] = {
        "concurrent_toctou_race": verify_concurrent_toctou_race,
        "cross_service_ssrf": verify_cross_service_ssrf,
        "second_order_db_worker": verify_second_order_db_worker_chain,
    }
    verifier_fn = verifier_map[norm_scenario]

    def _run_sync() -> Any:
        if topology is not None:
            return verifier_fn(topology, **raw_kwargs)
        with ManagedMicroserviceTopology(
            list(active_nodes or ()),
            docker_client_factory=docker_client_factory,
        ) as managed_topo:
            return verifier_fn(managed_topo, **raw_kwargs)

    try:
        proof = await asyncio.to_thread(_run_sync)
    except Exception as exc:
        logger.debug(
            "Topology verification (%s) failed for %s: %s",
            norm_scenario,
            finding.finding_id,
            redact_secrets(str(exc))[:200],
        )
        return None

    return _record_live_proof_artifact(
        finding, proof_key="topology_proof", proof=proof, project_root=project_root
    )
