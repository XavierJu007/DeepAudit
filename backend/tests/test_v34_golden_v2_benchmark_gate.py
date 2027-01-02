"""Live F1 and zero-FP gate for the 33-case ShadowLens v34.0 Golden v2 benchmark."""

from __future__ import annotations

import json

from eval.golden_v2_manifest_schema import (
    assemble_golden_v2_manifest,
    load_golden_v2_manifest,
)
from eval.golden_v2_runner import DEFAULT_GOLDEN_V2_DIR, run_golden_v2_benchmark


def test_v34_golden_v2_manifest_parity() -> None:
    manifest_path = DEFAULT_GOLDEN_V2_DIR / "manifest.json"
    loaded = load_golden_v2_manifest(manifest_path)
    assembled = assemble_golden_v2_manifest(DEFAULT_GOLDEN_V2_DIR)
    assert loaded.model_dump() == assembled.model_dump()
    assert len(loaded.cases) == 33
    assert sum(1 for c in loaded.cases if c.kind == "true_positive") == 23
    assert sum(1 for c in loaded.cases if c.kind == "negative_control") == 10


def test_v34_golden_v2_live_benchmark_gate() -> None:
    scorecard = run_golden_v2_benchmark(DEFAULT_GOLDEN_V2_DIR)
    assert scorecard["version"] == "v34.0-golden-v2"

    metrics = scorecard["metrics"]
    assert metrics["total_cases"] == 33
    assert metrics["true_positive_cases"] == 23
    assert metrics["negative_control_cases"] == 10
    assert metrics["recall"] >= 0.85, metrics
    assert metrics["negative_control_fp"] == 0, metrics
    assert metrics["call_chain_reachability"] >= 0.85, metrics
    assert metrics["f1"] >= 0.90, metrics
    assert metrics["wall_ms"] < 30000.0, metrics

    serialized = json.dumps(scorecard)
    for forbidden in ("/Users/", "/home/", "/var/folders/"):
        assert forbidden not in serialized, f"Host path leak ({forbidden}) in scorecard"
