"""End-to-end tests for ShadowLens v30.0 multi-language golden benchmark suite."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from app.services.audit_engine.benchmark_lab import (
    materialize_v30_golden_fixture,
    run_v30_golden_benchmark,
)
from tests.test_v30_architecture_cycles import (
    test_audit_engine_has_zero_non_trivial_import_cycles,
)


def test_materialize_v30_golden_fixture_safe_and_complete(tmp_path: Path) -> None:
    expected_ids = (
        "python_fastapi",
        "java_spring_mybatis",
        "go_gin_gorm",
        "ts_express_dom",
        "php_laravel",
        "rust_axum",
    )
    for fid in expected_ids:
        out = materialize_v30_golden_fixture(fid, tmp_path / fid)
        assert out.is_dir()
        assert any(p.is_file() for p in out.rglob("*"))

    with pytest.raises(ValueError, match="Unknown v30 golden fixture"):
        materialize_v30_golden_fixture("unknown_stack", tmp_path / "bad")


def test_v30_golden_benchmark_end_to_end() -> None:
    scorecard = run_v30_golden_benchmark()
    assert scorecard["version"] == "v30.0"

    fixtures = scorecard["fixtures"]
    assert len(fixtures) == 6
    assert {f["language"] for f in fixtures} == {
        "python",
        "java",
        "go",
        "typescript",
        "php",
        "rust",
    }

    metrics = scorecard["metrics"]
    expected_keys = {
        "recall",
        "precision",
        "false_positive_rate",
        "interproc_chain_recall",
        "sanitizer_bypass_accuracy",
        "phase0_wall_ms",
        "phase0_serial_sum_ms",
        "parallel_vs_serial_speedup",
        "true_positives",
        "false_positives",
        "false_negatives",
        "negative_controls_passed",
        "negative_controls_total",
    }
    assert set(metrics.keys()) == expected_keys

    # Compact scorecard printout for CI/review logs.
    print("\n=== ShadowLens v30.0 Golden Benchmark Scorecard ===")
    print(json.dumps(metrics, indent=2))
    for fx in fixtures:
        print(
            f"  [{fx['id']}] TP={fx['true_positives']}/{fx['expected_true_positives']} "
            f"NC={fx['negative_controls_passed']}/{fx['negative_controls_total']} "
            f"SAN={fx['sanitizer_passed']}/{fx['sanitizer_total']} "
            f"wall={fx['phase0_wall_ms']}ms serial={fx['phase0_serial_sum_ms']}ms "
            f"speedup={fx['parallel_vs_serial_speedup']}x"
        )
        if fx["missed_true_positives"]:
            print(f"    missed_tp={fx['missed_true_positives']}")
        if fx["negative_control_failures"]:
            print(f"    nc_failures={fx['negative_control_failures']}")
        if fx["sanitizer_failures"]:
            print(f"    san_failures={fx['sanitizer_failures']}")
        if fx["phase0_errors"]:
            print(f"    phase0_errors={fx['phase0_errors']}")

    raw = json.dumps(scorecard)
    assert "/Users/" not in raw
    assert "/home/" not in raw
    assert "/var/folders/" not in raw

    assert metrics["recall"] >= 0.90, f"recall below threshold: {scorecard}"
    assert metrics["false_positive_rate"] == 0.0, f"unexpected false positives: {scorecard}"
    assert metrics["sanitizer_bypass_accuracy"] >= 0.90, (
        f"sanitizer_bypass_accuracy below threshold: {scorecard}"
    )
    assert metrics["interproc_chain_recall"] >= 0.90, (
        f"interproc_chain_recall below threshold: {scorecard}"
    )
    assert metrics["parallel_vs_serial_speedup"] >= 1.0, (
        f"parallel_vs_serial_speedup below 1.0: {scorecard}"
    )


def test_benchmark_lab_has_no_agents_imports_and_is_acyclic() -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "audit_engine"
        / "benchmark_lab.py"
    )
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "agents" not in node.module.split(".")
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "agents" not in alias.name.split(".")
    test_audit_engine_has_zero_non_trivial_import_cycles()
