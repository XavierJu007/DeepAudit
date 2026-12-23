#!/usr/bin/env python3
"""Standalone runner for the ShadowLens multi-language accuracy benchmark."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.benchmarks.test_audit_accuracy_benchmark import run_benchmark  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", type=Path, help="Optional path to write JSON scorecard")
    parser.add_argument("--md-out", type=Path, help="Optional path to write Markdown scorecard")
    parser.add_argument(
        "--check-thresholds",
        action="store_true",
        help="Exit non-zero if any accuracy quality floor is not met",
    )
    args = parser.parse_args()

    report = run_benchmark()
    markdown = report.to_markdown()
    payload = report.to_dict()

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(markdown, encoding="utf-8")

    print(markdown)
    summary = {
        key: payload[key]
        for key in (
            "total_scenarios",
            "tp_total",
            "fp_total",
            "grounding_accuracy_disk",
            "grounding_accuracy_mem",
            "entrypoint_recall",
            "tp_recall",
            "tp_non_rejected_rate",
            "fp_suppression_rate",
            "counter_evidence_flag_rate",
            "fp_suppressed_or_counter_evidence_rate",
            "precision",
            "f1",
            "auth_guard_sqli_preserved_rate",
            "multihop_tp_recall",
            "python_diff_ast_sanity",
            "elapsed_ms",
        )
    }
    print(json.dumps(summary, indent=2))

    if args.check_thresholds:
        ok = (
            report.grounding_accuracy_disk >= 0.95
            and report.grounding_accuracy_mem >= 0.95
            and report.tp_recall >= 0.90
            and report.fp_suppressed_or_counter_evidence_rate >= 0.85
            and report.python_diff_ast_sanity == 1.0
        )
        return 0 if ok else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
