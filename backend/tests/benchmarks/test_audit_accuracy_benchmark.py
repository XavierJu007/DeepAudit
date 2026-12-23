"""Quantitative multi-language accuracy benchmark for grounding and FP gating."""

from __future__ import annotations

import ast
import difflib
import inspect
import json
import tempfile
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from app.services.audit_engine.grounding import (
    CrossFileContext,
    FPDecision,
    RepoSymbolIndex,
    anchor_finding_in_memory,
    anchor_finding_to_disk,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from tests.benchmarks.corpus_multilang import MULTILANG_SCENARIOS, BenchmarkScenario

_GROUNDED_STATUSES = frozenset({"grounded", "reanchored"})
_FP_GATE_PARAMS = frozenset(inspect.signature(evaluate_balanced_fp_gate).parameters)
_CTX_DISK_PARAMS = frozenset(inspect.signature(build_cross_file_context).parameters)
_CTX_MEM_PARAMS = frozenset(inspect.signature(build_cross_file_context_in_memory).parameters)


@dataclass(frozen=True)
class ScenarioOutcome:
    id: str
    language: str
    vuln_class: str
    expected_is_fp: bool
    expected_external_entrypoint: bool
    hops: int
    has_auth_guard_on_real_vuln: bool
    disk_grounding_status: str
    mem_grounding_status: str
    disk_grounded_ok: bool
    mem_grounded_ok: bool
    has_external_entrypoint_detected: bool
    verdict: str
    severity: str
    counter_evidence_flagged: bool
    counter_evidence_items: list[str]
    defense_kinds_found: list[str]
    diff_valid: bool
    py_ast_ok: bool | None


@dataclass(frozen=True)
class BenchmarkReport:
    total_scenarios: int
    tp_total: int
    fp_total: int
    grounding_accuracy_disk: float
    grounding_accuracy_mem: float
    entrypoint_recall: float
    tp_recall: float
    tp_non_rejected_rate: float
    fp_suppression_rate: float
    counter_evidence_flag_rate: float
    fp_suppressed_or_counter_evidence_rate: float
    precision: float
    f1: float
    auth_guard_sqli_preserved_rate: float
    multihop_tp_recall: float
    python_diff_ast_sanity: float
    elapsed_ms: float
    per_language: dict[str, dict[str, Any]]
    outcomes: list[ScenarioOutcome]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            "# ShadowLens Multi-Language Accuracy Benchmark Scorecard",
            "",
            f"- Scenarios: **{self.total_scenarios}** ({self.tp_total} TP / {self.fp_total} FP)",
            f"- Elapsed: **{self.elapsed_ms:.2f} ms**",
            "",
            "| Metric | Value | Target |",
            "| --- | ---: | ---: |",
            f"| Grounding Accuracy (disk) | {self.grounding_accuracy_disk:.3f} | >= 0.950 |",
            f"| Grounding Accuracy (in-memory) | {self.grounding_accuracy_mem:.3f} | >= 0.950 |",
            f"| Entrypoint Recall | {self.entrypoint_recall:.3f} | - |",
            f"| TP Recall (strict accepted) | {self.tp_recall:.3f} | >= 0.900 |",
            f"| TP Non-Rejected Rate | {self.tp_non_rejected_rate:.3f} | - |",
            f"| Hard-Negative FP Suppression | {self.fp_suppression_rate:.3f} | - |",
            f"| Counter-Evidence Flagging Rate | {self.counter_evidence_flag_rate:.3f} | - |",
            f"| FP Suppression OR Counter-Evidence | {self.fp_suppressed_or_counter_evidence_rate:.3f} | >= 0.850 |",
            f"| Precision (strict accepted) | {self.precision:.3f} | - |",
            f"| F1 (strict accepted) | {self.f1:.3f} | - |",
            f"| Auth-Guard Real SQLi Preserved | {self.auth_guard_sqli_preserved_rate:.3f} | - |",
            f"| 3-Hop TP Recall | {self.multihop_tp_recall:.3f} | - |",
            f"| Python Diff AST Sanity | {self.python_diff_ast_sanity:.3f} | == 1.000 |",
            "",
            "## Per-Language Breakdown",
            "",
            "| Language | Total | TP | FP | Grounded (disk) | Grounded (mem) | TP Recall | FP Suppressed | Counter-Ev |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for lang in sorted(self.per_language):
            row = self.per_language[lang]
            lines.append(
                f"| {lang} | {row['total']} | {row['tp']} | {row['fp']} | "
                f"{row['grounding_disk']:.3f} | {row['grounding_mem']:.3f} | "
                f"{row['tp_recall']:.3f} | {row['fp_suppression']:.3f} | "
                f"{row['counter_evidence_rate']:.3f} |"
            )
        return "\n".join(lines) + "\n"


def _safe_ratio(num: int, den: int) -> float:
    return (num / den) if den else 0.0


def _write_scenario_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _call_cross_file_disk(
    root: Path,
    scenario: BenchmarkScenario,
    source_text: str,
    index: RepoSymbolIndex,
) -> CrossFileContext:
    kwargs: dict[str, Any] = {"index": index}
    if "line_start" in _CTX_DISK_PARAMS:
        kwargs["line_start"] = scenario.expected_line_start
    if "line_end" in _CTX_DISK_PARAMS:
        kwargs["line_end"] = scenario.expected_line_end
    if "vuln_class" in _CTX_DISK_PARAMS:
        kwargs["vuln_class"] = scenario.vuln_class
    return build_cross_file_context(
        root,
        scenario.finding["file_path"],
        source_text,
        **kwargs,
    )


def _call_cross_file_mem(
    scenario: BenchmarkScenario,
    source_text: str,
    index: RepoSymbolIndex,
) -> CrossFileContext:
    kwargs: dict[str, Any] = {"index": index}
    if "line_start" in _CTX_MEM_PARAMS:
        kwargs["line_start"] = scenario.expected_line_start
    if "line_end" in _CTX_MEM_PARAMS:
        kwargs["line_end"] = scenario.expected_line_end
    if "vuln_class" in _CTX_MEM_PARAMS:
        kwargs["vuln_class"] = scenario.vuln_class
    return build_cross_file_context_in_memory(
        scenario.finding["file_path"],
        source_text,
        **kwargs,
    )


def _call_fp_gate(
    scenario: BenchmarkScenario,
    grounding_status: str,
    cross_file_ctx: CrossFileContext,
) -> FPDecision:
    kwargs: dict[str, Any] = {
        "file_path": scenario.finding["file_path"],
        "severity": scenario.finding["severity"],
        "grounding_status": grounding_status,
        "cross_file_ctx": cross_file_ctx,
    }
    if "vuln_class" in _FP_GATE_PARAMS:
        kwargs["vuln_class"] = scenario.vuln_class
    if "vulnerability_type" in _FP_GATE_PARAMS:
        kwargs["vulnerability_type"] = scenario.vuln_class
    return evaluate_balanced_fp_gate(**kwargs)


def _is_valid_unified_diff(diff: str, rel_path: str) -> bool:
    return f"--- a/{rel_path}" in diff and f"+++ b/{rel_path}" in diff and "@@ -" in diff


def _apply_unified_diff_to_source(source_text: str, diff_text: str) -> str:
    """Apply unified diff hunks to source_text lines for syntax sanity verification."""
    lines = source_text.replace("\r\n", "\n").splitlines()
    out: list[str] = []
    cursor = 0
    in_hunk = False
    for raw in diff_text.splitlines():
        if raw.startswith("@@ -"):
            header = raw.split(" ")[1]  # e.g. -12,2
            old_start = max(1, int(header[1:].split(",", 1)[0]))
            out.extend(lines[cursor : old_start - 1])
            cursor = old_start - 1
            in_hunk = True
            continue
        if not in_hunk or raw.startswith(("--- ", "+++ ")):
            continue
        if raw.startswith(" "):
            out.append(raw[1:])
            cursor += 1
        elif raw.startswith("-"):
            cursor += 1
        elif raw.startswith("+"):
            out.append(raw[1:])
    out.extend(lines[cursor:])
    return "\n".join(out) + "\n"


def _check_python_diff_ast_sanity(
    scenario: BenchmarkScenario,
    source_text: str,
    line_start: int,
    line_end: int,
    vulnerable_snippet: str,
) -> tuple[bool, bool]:
    """Check unified diff validity and that patched Python source parses cleanly."""
    rel_path = scenario.finding["file_path"]
    _, fallback_diff = ensure_remediation_and_diff(
        rel_path,
        line_start,
        line_end,
        vulnerable_snippet,
        None,
        None,
        vulnerability_type=scenario.vuln_class,
    )
    diff_ok = _is_valid_unified_diff(fallback_diff, rel_path)
    ast_ok = True
    try:
        ast.parse(_apply_unified_diff_to_source(source_text, fallback_diff))
    except SyntaxError:
        ast_ok = False

    if scenario.expected_fix_code is not None:
        _, explicit_diff = ensure_remediation_and_diff(
            rel_path,
            line_start,
            line_end,
            vulnerable_snippet,
            "Apply minimal safe remediation.",
            scenario.expected_fix_code,
            vulnerability_type=scenario.vuln_class,
        )
        diff_ok = diff_ok and _is_valid_unified_diff(explicit_diff, rel_path)
        lines = source_text.replace("\r\n", "\n").splitlines()
        expected_lines = scenario.expected_fix_code.replace("\r\n", "\n").splitlines()
        if expected_lines != lines[line_start - 1 : line_end]:
            check_diff = list(
                difflib.unified_diff(
                    lines[line_start - 1 : line_end],
                    expected_lines,
                    lineterm="",
                )
            )
            diff_ok = diff_ok and bool(check_diff)
        try:
            ast.parse(_apply_unified_diff_to_source(source_text, explicit_diff))
        except SyntaxError:
            ast_ok = False

    return diff_ok, ast_ok


def _counter_evidence_hits(
    scenario: BenchmarkScenario,
    cross_file_ctx: CrossFileContext,
    decision: FPDecision,
) -> tuple[bool, list[str], list[str]]:
    items: list[str] = list(decision.counter_evidence)
    ctx_ce = getattr(cross_file_ctx, "counter_evidence", None)
    if ctx_ce:
        items.extend(str(entry) for entry in ctx_ce if entry)
    deduped_items = list(dict.fromkeys(items))

    defense_kinds = list(dict.fromkeys(d.kind for d in cross_file_ctx.defenses))
    matched_defense = any(kind in scenario.expected_defense_kinds for kind in defense_kinds)
    flagged = bool(decision.verdict == "rejected_fp" or deduped_items or matched_defense)
    return flagged, deduped_items, defense_kinds


def run_benchmark(
    scenarios: Sequence[BenchmarkScenario] = MULTILANG_SCENARIOS,
) -> BenchmarkReport:
    t0 = time.perf_counter()
    outcomes: list[ScenarioOutcome] = []

    with tempfile.TemporaryDirectory(prefix="shadowlens_acc_bench_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for scenario in scenarios:
            case_root = tmp_root / scenario.id
            _write_scenario_files(case_root, scenario.files)

            finding = scenario.finding
            rel_path = finding["file_path"]
            source_text = scenario.files[rel_path]

            disk_ground = anchor_finding_to_disk(
                case_root,
                rel_path,
                line_start=finding["line_start"],
                line_end=finding["line_end"],
                code_snippet=finding["code_snippet"],
                symbol_name=finding["symbol_name"],
                context_lines=5,
            )
            mem_ground = anchor_finding_in_memory(
                rel_path,
                source_text,
                line_start=finding["line_start"],
                line_end=finding["line_end"],
                code_snippet=finding["code_snippet"],
                symbol_name=finding["symbol_name"],
                context_lines=5,
            )

            disk_grounded_ok = (
                disk_ground.grounding_status in _GROUNDED_STATUSES
                and disk_ground.line_start == scenario.expected_line_start
                and disk_ground.line_end == scenario.expected_line_end
                and disk_ground.code_context is not None
                and json.loads(disk_ground.code_context)["highlight_start"]
                == scenario.expected_line_start
            )
            mem_grounded_ok = (
                mem_ground.grounding_status in _GROUNDED_STATUSES
                and mem_ground.line_start == scenario.expected_line_start
                and mem_ground.line_end == scenario.expected_line_end
                and mem_ground.code_context is not None
                and json.loads(mem_ground.code_context)["highlight_start"]
                == scenario.expected_line_start
            )

            disk_index = RepoSymbolIndex(case_root).build()
            mem_index = RepoSymbolIndex.from_file_map(scenario.files)

            disk_ctx = _call_cross_file_disk(case_root, scenario, source_text, disk_index)
            mem_ctx = _call_cross_file_mem(scenario, source_text, mem_index)
            # Ensure parity check uses whichever context matches disk/in-memory;
            # evaluate FP gate with disk_ctx (production default).
            decision = _call_fp_gate(scenario, disk_ground.grounding_status, disk_ctx)
            flagged, ce_items, defense_kinds = _counter_evidence_hits(scenario, disk_ctx, decision)

            ep_detected = bool(
                disk_ctx.has_external_entrypoint_caller or mem_ctx.has_external_entrypoint_caller
            )

            if scenario.language == "python":
                diff_valid, py_ast_ok = _check_python_diff_ast_sanity(
                    scenario,
                    source_text,
                    disk_ground.line_start or scenario.expected_line_start,
                    disk_ground.line_end or scenario.expected_line_end,
                    disk_ground.code_snippet or finding["code_snippet"],
                )
            else:
                _, diff_text = ensure_remediation_and_diff(
                    rel_path,
                    disk_ground.line_start,
                    disk_ground.line_end,
                    disk_ground.code_snippet,
                    None,
                    scenario.expected_fix_code,
                    vulnerability_type=scenario.vuln_class,
                )
                diff_valid = _is_valid_unified_diff(diff_text, rel_path)
                py_ast_ok = None

            outcomes.append(
                ScenarioOutcome(
                    id=scenario.id,
                    language=scenario.language,
                    vuln_class=scenario.vuln_class,
                    expected_is_fp=scenario.expected_is_fp,
                    expected_external_entrypoint=scenario.expected_external_entrypoint,
                    hops=scenario.hops,
                    has_auth_guard_on_real_vuln=scenario.has_auth_guard_on_real_vuln,
                    disk_grounding_status=disk_ground.grounding_status,
                    mem_grounding_status=mem_ground.grounding_status,
                    disk_grounded_ok=disk_grounded_ok,
                    mem_grounded_ok=mem_grounded_ok,
                    has_external_entrypoint_detected=ep_detected,
                    verdict=decision.verdict,
                    severity=decision.severity,
                    counter_evidence_flagged=flagged,
                    counter_evidence_items=ce_items,
                    defense_kinds_found=defense_kinds,
                    diff_valid=diff_valid,
                    py_ast_ok=py_ast_ok,
                )
            )

    elapsed_ms = (time.perf_counter() - t0) * 1000
    total = len(outcomes)
    tps = [o for o in outcomes if not o.expected_is_fp]
    fps = [o for o in outcomes if o.expected_is_fp]
    ep_expected = [o for o in outcomes if o.expected_external_entrypoint]
    auth_sqli = [o for o in tps if o.has_auth_guard_on_real_vuln]
    multihop_tps = [o for o in tps if o.hops >= 3]
    py_items = [o for o in outcomes if o.language == "python"]

    tp_accepted = sum(1 for o in tps if o.verdict == "accepted")
    tp_non_rejected = sum(1 for o in tps if o.verdict != "rejected_fp")
    fp_rejected = sum(1 for o in fps if o.verdict == "rejected_fp")
    fp_ce = sum(1 for o in fps if o.counter_evidence_flagged)
    fp_suppressed_or_ce = sum(
        1 for o in fps if o.verdict == "rejected_fp" or o.counter_evidence_flagged
    )
    fp_leaked = sum(1 for o in fps if o.verdict == "accepted")

    precision = _safe_ratio(tp_accepted, tp_accepted + fp_leaked)
    recall = _safe_ratio(tp_accepted, len(tps))
    f1 = _safe_ratio(2 * precision * recall, precision + recall) if (precision + recall) else 0.0

    by_lang_raw: dict[str, list[ScenarioOutcome]] = defaultdict(list)
    for outcome in outcomes:
        by_lang_raw[outcome.language].append(outcome)

    per_language: dict[str, dict[str, Any]] = {}
    for lang, items in by_lang_raw.items():
        lang_tps = [o for o in items if not o.expected_is_fp]
        lang_fps = [o for o in items if o.expected_is_fp]
        per_language[lang] = {
            "total": len(items),
            "tp": len(lang_tps),
            "fp": len(lang_fps),
            "grounding_disk": _safe_ratio(sum(o.disk_grounded_ok for o in items), len(items)),
            "grounding_mem": _safe_ratio(sum(o.mem_grounded_ok for o in items), len(items)),
            "tp_recall": _safe_ratio(sum(o.verdict == "accepted" for o in lang_tps), len(lang_tps)),
            "fp_suppression": _safe_ratio(
                sum(o.verdict == "rejected_fp" for o in lang_fps), len(lang_fps)
            ),
            "counter_evidence_rate": _safe_ratio(
                sum(o.counter_evidence_flagged for o in lang_fps), len(lang_fps)
            ),
        }

    return BenchmarkReport(
        total_scenarios=total,
        tp_total=len(tps),
        fp_total=len(fps),
        grounding_accuracy_disk=_safe_ratio(sum(o.disk_grounded_ok for o in outcomes), total),
        grounding_accuracy_mem=_safe_ratio(sum(o.mem_grounded_ok for o in outcomes), total),
        entrypoint_recall=_safe_ratio(
            sum(o.has_external_entrypoint_detected for o in ep_expected), len(ep_expected)
        ),
        tp_recall=recall,
        tp_non_rejected_rate=_safe_ratio(tp_non_rejected, len(tps)),
        fp_suppression_rate=_safe_ratio(fp_rejected, len(fps)),
        counter_evidence_flag_rate=_safe_ratio(fp_ce, len(fps)),
        fp_suppressed_or_counter_evidence_rate=_safe_ratio(fp_suppressed_or_ce, len(fps)),
        precision=precision,
        f1=f1,
        auth_guard_sqli_preserved_rate=_safe_ratio(
            sum(o.verdict != "rejected_fp" for o in auth_sqli), len(auth_sqli)
        ),
        multihop_tp_recall=_safe_ratio(
            sum(o.verdict == "accepted" for o in multihop_tps), len(multihop_tps)
        ),
        python_diff_ast_sanity=_safe_ratio(
            sum(bool(o.diff_valid and o.py_ast_ok) for o in py_items), len(py_items)
        ),
        elapsed_ms=elapsed_ms,
        per_language=per_language,
        outcomes=outcomes,
    )


def test_multilang_corpus_shape() -> None:
    assert len(MULTILANG_SCENARIOS) >= 32
    by_lang: dict[str, list[BenchmarkScenario]] = defaultdict(list)
    for sc in MULTILANG_SCENARIOS:
        by_lang[sc.language].append(sc)
    assert set(by_lang) == {"python", "typescript", "go", "java"}
    for lang, items in by_lang.items():
        assert len(items) >= 8, f"{lang} has fewer than 8 scenarios"
        assert sum(not sc.expected_is_fp for sc in items) >= 4
        assert sum(sc.expected_is_fp for sc in items) >= 4
    assert sum(sc.hops >= 3 for sc in MULTILANG_SCENARIOS) >= 2
    assert sum(sc.has_auth_guard_on_real_vuln for sc in MULTILANG_SCENARIOS) >= 2


def test_audit_accuracy_benchmark() -> None:
    report = run_benchmark()
    print("\n" + report.to_markdown())
    print(
        f"[bench:multilang] total={report.total_scenarios} elapsed_ms={report.elapsed_ms:.2f} "
        f"ground_disk={report.grounding_accuracy_disk:.3f} ground_mem={report.grounding_accuracy_mem:.3f} "
        f"tp_recall={report.tp_recall:.3f} fp_supp={report.fp_suppression_rate:.3f} "
        f"ce_rate={report.counter_evidence_flag_rate:.3f} precision={report.precision:.3f} f1={report.f1:.3f}"
    )

    failures = [
        f"{o.id}(fp={o.expected_is_fp},verdict={o.verdict},ep={o.has_external_entrypoint_detected},"
        f"ce={o.counter_evidence_flagged},defs={o.defense_kinds_found})"
        for o in report.outcomes
        if (not o.disk_grounded_ok)
        or (not o.mem_grounded_ok)
        or (not o.expected_is_fp and o.verdict != "accepted")
        or (o.expected_is_fp and not (o.verdict == "rejected_fp" or o.counter_evidence_flagged))
    ]
    detail = "\n  ".join(failures)

    assert report.grounding_accuracy_disk >= 0.95, f"Disk grounding below 0.95:\n  {detail}"
    assert report.grounding_accuracy_mem >= 0.95, f"In-memory grounding below 0.95:\n  {detail}"
    assert report.tp_recall >= 0.90, f"TP recall below 0.90:\n  {detail}"
    assert report.fp_suppressed_or_counter_evidence_rate >= 0.85, (
        f"FP suppression or counter-evidence below 0.85:\n  {detail}"
    )
    assert report.python_diff_ast_sanity == 1.0, (
        "Python ensure_remediation_and_diff AST sanity below 1.0"
    )
