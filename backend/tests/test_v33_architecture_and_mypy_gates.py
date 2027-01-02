"""Wave 3+ facade LOC, subpackage module LOC, and mypy gates for ShadowLens v33.0."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
_APP = _BACKEND_ROOT / "app"
_AUDIT = _APP / "services" / "audit_engine"

_V33_W3_DECOMPOSITIONS: tuple[tuple[Path, Path], ...] = (
    (_AUDIT / "symbolic_constraint_prover.py", _AUDIT / "symbolic_prover"),
    (_APP / "mcp" / "tools.py", _APP / "mcp" / "tool_handlers"),
    (_AUDIT / "benchmark_lab.py", _AUDIT / "benchmark_lab_pkg"),
    (_AUDIT / "taint_flow_multilang.py", _AUDIT / "taint_multilang"),
    (_AUDIT / "agents" / "stages" / "live_verify_stage.py", _AUDIT / "agents" / "stages" / "live_verify"),
    (_AUDIT / "ast_context.py", _AUDIT / "ast_context_pkg"),
    (_AUDIT / "framework_truth.py", _AUDIT / "framework_truth_pkg"),
    (_AUDIT / "route_matrix.py", _AUDIT / "route_matrix_pkg"),
    (_AUDIT / "reachable_sca.py", _AUDIT / "reachable_sca_pkg"),
    (_AUDIT / "performance_analyzer.py", _AUDIT / "performance_pkg"),
)


def test_v33_wave3_facades_and_subpackages_stay_within_loc_budgets() -> None:
    assert len(_V33_W3_DECOMPOSITIONS) == 10
    for facade_path, subpkg_dir in _V33_W3_DECOMPOSITIONS:
        assert facade_path.is_file(), f"Missing facade: {facade_path}"
        assert subpkg_dir.is_dir(), f"Missing subpackage: {subpkg_dir}"
        facade_loc = len(facade_path.read_text(encoding="utf-8").splitlines())
        assert facade_loc <= 450, f"{facade_path.name} exceeded 450 LOC: {facade_loc}"
        py_files = sorted(subpkg_dir.rglob("*.py"))
        assert py_files, f"Empty subpackage: {subpkg_dir}"
        for mod_path in py_files:
            mod_loc = len(mod_path.read_text(encoding="utf-8").splitlines())
            assert mod_loc <= 700, f"{mod_path.relative_to(_APP)} exceeded 700 LOC: {mod_loc}"


def test_v33_wave3_facades_and_subpackages_pass_mypy() -> None:
    mypy_candidate = Path(sys.executable).with_name("mypy")
    mypy_bin = str(mypy_candidate) if mypy_candidate.is_file() else shutil.which("mypy")
    assert mypy_bin, "mypy executable not found in active Python environment"

    targets: list[str] = []
    for facade_path, subpkg_dir in _V33_W3_DECOMPOSITIONS:
        targets.append(str(facade_path.relative_to(_BACKEND_ROOT)))
        targets.append(str(subpkg_dir.relative_to(_BACKEND_ROOT)))

    proc = subprocess.run(
        [mypy_bin, "--follow-imports=silent", *targets],
        cwd=str(_BACKEND_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"mypy failed on v33 Wave 3 modules (exit {proc.returncode}):\n"
        f"{proc.stdout}\n{proc.stderr}"
    )
