"""Wave 3 & 4 facade LOC, subpackage module LOC, and mypy gates for ShadowLens v33.0."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
_APP = _BACKEND_ROOT / "app"
_SERVICES = _APP / "services"
_AUDIT = _SERVICES / "audit_engine"

_V33_W3_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "symbolic_constraint_prover.py", _AUDIT / "symbolic_prover"),
    (_APP / "mcp" / "tools.py", _APP / "mcp" / "tool_handlers"),
    (_AUDIT / "benchmark_lab.py", _AUDIT / "benchmark_lab_pkg"),
    (_AUDIT / "taint_flow_multilang.py", _AUDIT / "taint_multilang"),
    (
        _AUDIT / "agents" / "stages" / "live_verify_stage.py",
        _AUDIT / "agents" / "stages" / "live_verify",
    ),
    (_AUDIT / "ast_context.py", _AUDIT / "ast_context_pkg"),
    (_AUDIT / "framework_truth.py", _AUDIT / "framework_truth_pkg"),
    (_AUDIT / "route_matrix.py", _AUDIT / "route_matrix_pkg"),
    (_AUDIT / "reachable_sca.py", _AUDIT / "reachable_sca_pkg"),
    (_AUDIT / "performance_analyzer.py", _AUDIT / "performance_pkg"),
)

_V33_W4_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "agents" / "stages" / "hunter_stage.py", _AUDIT / "agents" / "stages" / "hunter"),
    (_SERVICES / "patch_verification_service.py", _SERVICES / "patch_verify_service_pkg"),
    (_SERVICES / "nornelle_whitebox.py", _SERVICES / "nornelle_whitebox_pkg"),
    (_APP / "cli" / "shadowlens_cli.py", _APP / "cli" / "commands"),
    (_AUDIT / "quality_analyzer.py", _AUDIT / "quality_pkg"),
    (
        _AUDIT / "call_chain_bridges" / "cross_service_bridges.py",
        _AUDIT / "call_chain_bridges" / "cross_service_pkg",
    ),
    (_AUDIT / "interproc" / "ast_extractors.py", _AUDIT / "interproc" / "extractors"),
    (_AUDIT / "business_logic_analyzer.py", _AUDIT / "bizlogic_pkg"),
    (_AUDIT / "grounding.py", _AUDIT / "grounding_pkg"),
    (_AUDIT / "fullstack_analyzer.py", _AUDIT / "fullstack_pkg"),
)

_V33_W9_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "live_authz" / "seed_extraction.py", _AUDIT / "live_authz" / "seed_pkg"),
    (_SERVICES / "scanner.py", _SERVICES / "scanner_pkg"),
    (_AUDIT / "recon_model.py", _AUDIT / "recon_pkg"),
    (
        _AUDIT / "call_chain_bridges" / "node_php_bridges.py",
        _AUDIT / "call_chain_bridges" / "node_php_pkg",
    ),
    (_AUDIT / "sanitizer_bypass_prover.py", _AUDIT / "sanitizer_prover_pkg"),
    (_AUDIT / "agents" / "stages" / "critic_stage.py", _AUDIT / "agents" / "stages" / "critic"),
    (_SERVICES / "html_report" / "styles_and_scripts.py", _SERVICES / "html_report" / "assets_pkg"),
    (_AUDIT / "agents" / "stages" / "phase0_recon.py", _AUDIT / "agents" / "stages" / "phase0"),
    (_SERVICES / "llm" / "service.py", _SERVICES / "llm" / "service_pkg"),
    (_AUDIT / "protocol_modeling.py", _AUDIT / "protocol_modeling_pkg"),
    (_AUDIT / "call_chain" / "bridge_resolver.py", _AUDIT / "call_chain" / "bridge_resolver_pkg"),
    (_SERVICES / "report_generator.py", _SERVICES / "report_generator_pkg"),
)

_V34_W19A_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "vuln_db" / "ast_rules.py", _AUDIT / "vuln_db" / "ast_rules_pkg"),
    (_AUDIT / "vuln_db" / "iac_secrets.py", _AUDIT / "vuln_db" / "iac_secrets_pkg"),
    (_AUDIT / "artifact_auditor.py", _AUDIT / "artifact_auditor_pkg"),
    (_AUDIT / "attack_chain_composer.py", _AUDIT / "attack_chain_pkg"),
    (_AUDIT / "interproc_dispatch.py", _AUDIT / "interproc_dispatch_pkg"),
    (_AUDIT / "agents" / "slicer.py", _AUDIT / "agents" / "slicer_pkg"),
    (
        _APP / "api" / "v1" / "endpoints" / "projects.py",
        _APP / "api" / "v1" / "endpoints" / "projects_pkg",
    ),
    (_SERVICES / "reachable_sca.py", _SERVICES / "reachable_sca_service_pkg"),
    (
        _APP / "api" / "v1" / "endpoints" / "automation.py",
        _APP / "api" / "v1" / "endpoints" / "automation_pkg",
    ),
    (_AUDIT / "project_security_memory.py", _AUDIT / "project_memory_pkg"),
    (_AUDIT / "protocol_probes.py", _AUDIT / "protocol_probes_pkg"),
    (
        _APP / "api" / "v1" / "endpoints" / "database.py",
        _APP / "api" / "v1" / "endpoints" / "database_pkg",
    ),
)

_V34_W20C_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "copilot_service.py", _AUDIT / "copilot_pkg"),
    (_AUDIT / "vuln_db" / "store.py", _AUDIT / "vuln_db" / "store_pkg"),
    (_SERVICES / "nornelle_stream_hub.py", _SERVICES / "nornelle_stream_pkg"),
    (
        _AUDIT / "agents" / "stages" / "memory_checkpoint.py",
        _AUDIT / "agents" / "stages" / "memory_checkpoint_pkg",
    ),
    (_AUDIT / "coverage_fuzzer.py", _AUDIT / "coverage_fuzzer_pkg"),
    (
        _APP / "api" / "v1" / "endpoints" / "config.py",
        _APP / "api" / "v1" / "endpoints" / "config_pkg",
    ),
    (
        _APP / "api" / "v1" / "endpoints" / "research_workbench.py",
        _APP / "api" / "v1" / "endpoints" / "research_workbench_pkg",
    ),
    (_SERVICES / "outbound_notify.py", _SERVICES / "outbound_notify_pkg"),
    (_AUDIT / "vuln_db" / "scanner.py", _AUDIT / "vuln_db" / "scanner_pkg"),
    (_AUDIT / "auth_poc_harness.py", _AUDIT / "auth_poc_pkg"),
    (_AUDIT / "verifier_live_session.py", _AUDIT / "verifier_live_pkg"),
    (_AUDIT / "poc_template_synthesizer.py", _AUDIT / "poc_template_pkg"),
)

_ALL_DECOMPOSITIONS = (
    *_V33_W3_DECOMPOSITIONS,
    *_V33_W4_DECOMPOSITIONS,
    *_V33_W9_DECOMPOSITIONS,
    *_V34_W19A_DECOMPOSITIONS,
    *_V34_W20C_DECOMPOSITIONS,
)


def test_v33_wave3_and_wave4_facades_and_subpackages_stay_within_loc_budgets() -> None:
    assert len(_V33_W3_DECOMPOSITIONS) == 10
    assert len(_V33_W4_DECOMPOSITIONS) == 10
    assert len(_V33_W9_DECOMPOSITIONS) == 12
    assert len(_V34_W19A_DECOMPOSITIONS) == 12
    assert len(_V34_W20C_DECOMPOSITIONS) == 12
    for facade_path, subpkg_dir in _ALL_DECOMPOSITIONS:
        assert facade_path.is_file(), f"Missing facade: {facade_path}"
        assert subpkg_dir.is_dir(), f"Missing subpackage: {subpkg_dir}"
        facade_loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert facade_loc <= 450, f"{facade_path.name} exceeded 450 LOC: {facade_loc}"
        py_files = sorted(subpkg_dir.rglob("*.py"))
        assert py_files, f"Empty subpackage: {subpkg_dir}"
        for mod_path in py_files:
            mod_loc = len(mod_path.read_text(encoding="utf-8").splitlines())
            assert mod_loc <= 700, f"{mod_path.relative_to(_APP)} exceeded 700 LOC: {mod_loc}"


def test_v33_wave3_and_wave4_facades_and_subpackages_pass_mypy() -> None:
    mypy_candidate = Path(sys.executable).with_name("mypy")
    mypy_bin = str(mypy_candidate) if mypy_candidate.is_file() else shutil.which("mypy")
    assert mypy_bin, "mypy executable not found in active Python environment"

    proc = subprocess.run(
        [mypy_bin, "--follow-imports=silent", "app"],
        cwd=str(_BACKEND_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"full-repo mypy failed on backend/app (exit {proc.returncode}):\n"
        f"{proc.stdout}\n{proc.stderr}"
    )


def test_v34_zero_type_ignore_in_backend_app() -> None:
    pattern = re.compile(r"#\s*type:\s*ignore")
    hits: list[str] = []
    for py_path in sorted(_APP.rglob("*.py")):
        for lineno, line in enumerate(py_path.read_text(encoding="utf-8").splitlines(), start=1):
            if pattern.search(line):
                hits.append(f"{py_path.relative_to(_BACKEND_ROOT)}:{lineno}: {line.strip()}")
    assert not hits, "Found disallowed '# type: ignore' comments in backend/app:\n" + "\n".join(
        hits
    )
