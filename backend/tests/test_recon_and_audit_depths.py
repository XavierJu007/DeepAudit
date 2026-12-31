"""Tests for Phase 0 recon modeling, 3-depth audit profiles, and scanner recon injection."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models.audit import AuditTask
from app.models.project import Project
from app.models.user import User
from app.services import scanner as scanner_mod
from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import orchestrator, prompts
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.audit_engine.sast.normalizer import make_signal
from app.services.llm import LLMConfig, LLMProvider, LLMService


def _tool(name: str, **args):
    return name, args


def _submit(kind: str, **payload):
    if kind == "candidate_finding":
        return _tool("submit_candidate_finding", **payload)
    if kind == "slice_complete":
        return _tool("complete_slice", **payload)
    return _tool("submit_artifact", artifact_type=kind, payload=payload)


def _plan(slices=(), defenses=(), spec=None):
    return _submit(
        "architecture_plan",
        slices=list(slices),
        defense_primitives=list(defenses),
        taint_spec=spec or {},
        entry_points=[],
        summary="Reviewed repository entrypoints.",
    )


class _ScriptedLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "gpt-4", max_tokens=256)
        self.respond = respond
        self.requests: list[tuple[str, dict, int]] = []

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
        self.requests.append((system, task, turn))
        actions = await self.respond(system, task, turn, messages)
        calls = [
            {
                "id": f"call-{turn}-{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }
            for i, (name, args) in enumerate(actions)
        ]
        yield {
            "type": "done",
            "content": "",
            "finish_reason": "tool_calls",
            "tool_calls": calls,
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "total_tokens": 15,
                "cached_tokens": 0,
                "cost_usd": 0.001,
            },
        }


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _build_mini_fastapi_repo(root: Path) -> None:
    _write(
        root,
        "app/auth.py",
        "\n".join(
            [
                "from fastapi import Depends",
                "",
                "def get_current_user():",
                "    return {'id': 1, 'role': 'user'}",
                "",
                "def verify_token(token: str) -> bool:",
                "    return bool(token)",
                "",
            ]
        ),
    )
    _write(
        root,
        "app/db.py",
        "\n".join(
            [
                "import sqlite3",
                "",
                "def fetch_user_by_name(name: str):",
                "    conn = sqlite3.connect('app.db')",
                "    cur = conn.cursor()",
                "    return cur.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\").fetchall()",
                "",
            ]
        ),
    )
    _write(
        root,
        "app/routes.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "from app.auth import get_current_user",
                "from app.db import fetch_user_by_name",
                "",
                "router = APIRouter()",
                "",
                "@router.get('/api/users')",
                "def list_users(user=Depends(get_current_user)):",
                "    return []",
                "",
                "@router.delete('/api/users/{user_id}')",
                "def delete_user(user_id: str):",
                "    return fetch_user_by_name(user_id)",
                "",
            ]
        ),
    )
    _write(
        root,
        "requirements.txt",
        "fastapi==0.100.0\npyyaml==5.3.1\n",
    )
    _write(
        root,
        "tests/test_routes.py",
        "\n".join(
            [
                "def test_smoke():",
                "    assert eval('1+1') == 2",
                "",
            ]
        ),
    )


def _sqli_finding(root: Path, slice_id: str, finding_id: str = "sqli-1") -> dict:
    route_lines = (root / "app/routes.py").read_text(encoding="utf-8").splitlines()
    db_lines = (root / "app/db.py").read_text(encoding="utf-8").splitlines()
    return {
        "finding_id": finding_id,
        "slice_id": slice_id,
        "title": "SQL injection in fetch_user_by_name",
        "vulnerability_type": "sql_injection",
        "cwe_id": "CWE-89",
        "severity": "high",
        "reachability": "external_proven",
        "file_path": "app/db.py",
        "line_start": 6,
        "line_end": 6,
        "symbol_name": "fetch_user_by_name",
        "summary": "DELETE route forwards unvalidated user_id into interpolated SQL.",
        "evidence_chain": [
            {
                "step": 1,
                "role": "source",
                "file_path": "app/routes.py",
                "line_start": 12,
                "line_end": 12,
                "symbol": "delete_user",
                "code_snippet": route_lines[11],
                "explanation": "HTTP DELETE route accepts user_id without auth guard.",
            },
            {
                "step": 2,
                "role": "propagator",
                "file_path": "app/routes.py",
                "line_start": 13,
                "line_end": 13,
                "symbol": "delete_user",
                "code_snippet": route_lines[12],
                "explanation": "Forwards user_id to fetch_user_by_name.",
            },
            {
                "step": 3,
                "role": "sink",
                "file_path": "app/db.py",
                "line_start": 6,
                "line_end": 6,
                "symbol": "fetch_user_by_name",
                "code_snippet": db_lines[5],
                "explanation": "Interpolated string passed directly to cur.execute.",
            },
        ],
    }


def _assert_no_host_path(obj, root: Path) -> None:
    serialized = json.dumps(obj, ensure_ascii=False)
    for prefix in (str(root), str(root.resolve(strict=False))):
        assert prefix not in serialized


def test_build_recon_model_extracts_signals_without_host_paths(tmp_path: Path):
    _build_mini_fastapi_repo(tmp_path)
    with CodeIndex(tmp_path) as index:
        index.build()
        recon = build_recon_model(tmp_path, code_index=index)
        # Scope filtering excludes test/excluded files cleanly.
        scoped = build_recon_model(tmp_path, exclude_patterns=["app/db.py"], code_index=index)

    assert set(recon) == {
        "generated_at",
        "languages",
        "frameworks",
        "summary",
        "entrypoints",
        "route_anomalies",
        "offline_hits",
        "dependency_cves",
        "defenses",
        "candidate_paths",
        "matched_knowledge_cards",
        "iac_findings",
        "secret_findings",
        "poisoning_alerts",
        "scan_breakdown",
        "baseline_project_map",
        "business_logic_anomalies",
        "reachable_sca",
    }
    _assert_no_host_path(recon, tmp_path)

    assert "python" in recon["languages"]
    assert "FastAPI" in recon["frameworks"] or "fastapi" in [f.lower() for f in recon["frameworks"]]
    assert recon["summary"]["routes_count"] >= 2
    assert recon["summary"]["authz_anomalies_count"] >= 1
    assert any(
        a["path"] == "/api/users/{user_id}" and a["file_path"] == "app/routes.py"
        for a in recon["route_anomalies"]
    )
    assert recon["summary"]["offline_hits_count"] >= 1
    assert any(h["file_path"] == "app/db.py" for h in recon["offline_hits"])
    assert all(not h["file_path"].startswith("tests/") for h in recon["offline_hits"])
    assert recon["summary"]["cve_hits_count"] >= 1
    assert any(c["package"].lower() == "pyyaml" for c in recon["dependency_cves"])
    assert recon["summary"]["defenses_count"] >= 1
    assert recon["summary"]["candidate_paths_count"] >= 1
    assert any(
        p["sink_file"] == "app/db.py" and p["file_path"] == "app/routes.py"
        for p in recon["candidate_paths"]
    )
    assert len(recon["matched_knowledge_cards"]) >= 1
    assert all(h["file_path"] != "app/db.py" for h in scoped["offline_hits"])


def test_format_recon_prompt_context_prioritizes_targets_and_bounds_length():
    recon = {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "languages": ["python"],
        "frameworks": ["FastAPI"],
        "summary": {
            "files_indexed": 10,
            "entrypoints_count": 2,
            "routes_count": 2,
            "authz_anomalies_count": 2,
            "offline_hits_count": 2,
            "cve_hits_count": 1,
            "defenses_count": 1,
            "candidate_paths_count": 1,
        },
        "route_anomalies": [
            {
                "method": "DELETE",
                "path": "/api/other",
                "file_path": "app/other.py",
                "line": 10,
                "guard_status": "missing_guard",
                "anomaly_reason": "Other anomaly",
            },
            {
                "method": "DELETE",
                "path": "/api/target",
                "file_path": "app/target.py",
                "line": 12,
                "guard_status": "missing_guard",
                "anomaly_reason": "Target anomaly",
            },
        ],
        "offline_hits": [
            {
                "pattern_id": "OTHER-1",
                "title": "Other hit",
                "cwe_id": "CWE-89",
                "severity": "high",
                "file_path": "app/other.py",
                "line": 4,
            },
            {
                "pattern_id": "TARGET-1",
                "title": "Target hit",
                "cwe_id": "CWE-78",
                "severity": "high",
                "file_path": "app/target.py",
                "line": 7,
            },
        ],
        "dependency_cves": [
            {
                "id": "CVE-2020-14343",
                "package": "pyyaml",
                "installed_version": "5.3.1",
                "fixed_version": "5.4",
                "severity": "critical",
                "manifest_path": "requirements.txt",
            }
        ],
        "entrypoints": [],
        "defenses": [
            {
                "category": "auth",
                "name": "get_current_user",
                "file_path": "app/auth.py",
                "line": 3,
                "scope": "def get_current_user()",
            }
        ],
        "candidate_paths": [],
        "matched_knowledge_cards": [
            {"id": "PY-SQLI", "title": "SQL Injection", "cwe_id": "CWE-89", "remediation": "Use ?"}
        ],
    }

    targeted = format_recon_prompt_context(recon, target_files=["app/target.py"], max_chars=2000)
    assert "TARGET-1" in targeted
    assert "/api/target" in targeted
    assert "OTHER-1" not in targeted
    assert "/api/other" not in targeted

    capped = format_recon_prompt_context(recon, max_chars=220)
    assert len(capped) <= 220
    assert "Phase 0 Recon Summary" in capped


async def test_quick_depth_skips_architect_critic_verifier_and_promotes_findings(tmp_path: Path):
    _build_mini_fastapi_repo(tmp_path)
    for i in range(6):
        _write(tmp_path, f"app/helpers/util_{i}.py", f"def helper_{i}(x):\n    return x + {i}\n")

    states = []

    async def sync(state):
        states.append(state)

    submitted_once = False

    async def script(system, task, turn, messages):
        nonlocal submitted_once
        assert system == prompts.QUICK_REVIEW_SYSTEM_PROMPT
        assert "recon_context" in task and "Phase 0 Recon Summary" in task["recon_context"]
        slice_id = task["slice"]["slice_id"]
        files = task["slice"]["target_files"]
        if not submitted_once and "app/db.py" in files:
            submitted_once = True
            return [
                _submit("candidate_finding", **_sqli_finding(tmp_path, slice_id)),
                _submit(
                    "slice_complete",
                    slice_id=slice_id,
                    summary="Reviewed recon P0 files.",
                ),
            ]
        return [_submit("slice_complete", slice_id=slice_id, summary="Line-by-line review done.")]

    config = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="quick",
        use_sandbox=False,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script), on_state_sync=sync)
    assert result.status == "completed", (result.error, result.warnings)
    assert list(dict.fromkeys(s.phase for s in states)) == ["baseline", "hunting", "reporting"]
    assert "recon_model" in result.repo_stats
    _assert_no_host_path(result.repo_stats["recon_model"], tmp_path)

    roles = {n.role for n in result.agent_nodes if n.role != "orchestrator"}
    assert roles == {"hunter"}

    expected_files = {
        "app/auth.py",
        "app/db.py",
        "app/routes.py",
        *(f"app/helpers/util_{i}.py" for i in range(6)),
    }
    sliced_files = {p for s in result.slices for p in s.target_files}
    assert expected_files == sliced_files
    assert "tests/test_routes.py" not in sliced_files
    assert all(len(s.target_files) <= 6 for s in result.slices)
    assert result.slices[0].priority == "P0"

    (finding,) = result.findings
    assert finding.hard_gate_passed is True
    assert finding.critic_verdict == "accepted"
    assert finding.verification_tier == "tier_c_static"
    assert finding.fix_diff and "--- a/app/db.py" in finding.fix_diff


async def test_quick_depth_uses_four_iteration_limit(tmp_path: Path):
    _write(tmp_path, "app/main.py", "def handler(x):\n    return x\n")
    turns = []

    async def script(system, task, turn, messages):
        assert system == prompts.QUICK_REVIEW_SYSTEM_PROMPT
        turns.append(turn)
        return [_tool("read_code", file_path="app/main.py", start_line=turn + 1, end_line=turn + 1)]

    result = await run_standalone_audit(
        AuditPipelineConfig(project_root=tmp_path, audit_profile="quick", use_sandbox=False),
        _ScriptedLLM(script),
    )
    # 4 base turns + 4 wrap-up turns granted by AgentRunner on max_iterations.
    assert turns == list(range(8))
    assert result.status == "partial"
    assert result.agent_nodes[-1].status == "max_iterations"


async def test_standard_depth_skips_p2_and_variants_but_runs_critic_and_verifier(
    tmp_path: Path, monkeypatch
):
    _build_mini_fastapi_repo(tmp_path)
    _write(
        tmp_path,
        "app/low_util.py",
        "def format_label(name: str) -> str:\n    return name.strip()\n",
    )
    _write(tmp_path, "app/extra_zero.py", "def noop(value):\n    return value\n")

    low_sig = make_signal("bandit", "B101", "app/low_util.py", 1, 1, "Low info check", "low")

    states = []
    variant_called = False
    original_variants = RiskWeightedSlicer.variants

    def tracked_variants(self, snapshot, initial):
        nonlocal variant_called
        variant_called = True
        return original_variants(self, snapshot, initial)

    monkeypatch.setattr(RiskWeightedSlicer, "variants", tracked_variants)

    async def sync(state):
        states.append(state)

    submitted_once = False

    async def script(system, task, turn, messages):
        nonlocal submitted_once
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            assert "recon_context" in task and "Phase 0 Recon Summary" in task["recon_context"]
            return [_plan()]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            assert "recon_context" in task
            slice_id = task["slice"]["slice_id"]
            if not submitted_once and "app/db.py" in task["slice"]["target_files"]:
                submitted_once = True
                return [
                    _submit("candidate_finding", **_sqli_finding(tmp_path, slice_id)),
                    _submit("slice_complete", slice_id=slice_id, summary="Found SQLi."),
                ]
            return [_submit("slice_complete", slice_id=slice_id, summary="Checked.")]
        if system == prompts.CRITIC_SYSTEM_PROMPT:
            return [
                _submit(
                    "critic_review",
                    finding_id="sqli-1",
                    verdict="accepted",
                    confidence=0.95,
                    reasoning="Confirmed route to SQL sink.",
                )
            ]
        assert system == prompts.VERIFIER_SYSTEM_PROMPT
        return [
            _submit(
                "verification_record",
                finding_id="sqli-1",
                verification_tier="tier_c_static",
                verification_status="confirmed",
                remediation_guide="Use parameterized SQL.",
                fix_diff=(
                    "@@ -6 +6 @@\n"
                    "-    return cur.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\").fetchall()\n"
                    '+    return cur.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()'
                ),
            )
        ]

    # Seed low_sig directly into the blackboard before architect via a lightweight baseline patch.
    orig_baseline = orchestrator.AuditOrchestrator._baseline

    async def seeded_baseline(self, stack, scratch):
        await orig_baseline(self, stack, scratch)
        await self.board.add_signal(low_sig)

    monkeypatch.setattr(orchestrator.AuditOrchestrator, "_baseline", seeded_baseline)

    config = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="standard",
        use_sandbox=False,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script), on_state_sync=sync)
    assert result.status == "completed", (result.error, result.warnings)
    assert list(dict.fromkeys(s.phase for s in states)) == [
        "baseline",
        "architect",
        "hunting",
        "critic",
        "verification",
        "reporting",
    ]
    assert not variant_called

    p2_slices = [s for s in result.slices if s.priority == "P2"]
    assert p2_slices and all(s.status == "skipped_scope" for s in p2_slices)
    assert any("app/low_util.py" in s.target_files for s in p2_slices)

    active_slices = [s for s in result.slices if s.priority in {"P0", "P1"}]
    assert active_slices and all(s.status == "completed" for s in active_slices)
    assert all("app/extra_zero.py" not in s.target_files for s in result.slices)

    (finding,) = result.findings
    assert finding.critic_verdict == "accepted"
    assert finding.verification_tier == "tier_c_static"
    assert finding.verification_status == "confirmed"


async def test_deep_depth_covers_zero_signal_helpers_and_runs_full_pipeline(tmp_path: Path):
    _build_mini_fastapi_repo(tmp_path)
    _write(
        tmp_path, "app/helpers/math_util.py", "def add(a: int, b: int) -> int:\n    return a + b\n"
    )
    # Exceed the 12-file small-repo coalescing cap so P2 helpers keep their own P2 slice.
    for i in range(9):
        _write(
            tmp_path,
            f"app/helpers/extra_{i}.py",
            f"def extra_{i}(v: int) -> int:\n    return v + {i}\n",
        )

    states = []

    async def sync(state):
        states.append(state)

    submitted_once = False

    async def script(system, task, turn, messages):
        nonlocal submitted_once
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            assert "recon_context" in task
            return [_plan()]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            slice_id = task["slice"]["slice_id"]
            if not submitted_once and "app/db.py" in task["slice"]["target_files"]:
                submitted_once = True
                return [
                    _submit("candidate_finding", **_sqli_finding(tmp_path, slice_id)),
                    _submit("slice_complete", slice_id=slice_id, summary="Found SQLi."),
                ]
            return [_submit("slice_complete", slice_id=slice_id, summary="Checked.")]
        if system == prompts.CRITIC_SYSTEM_PROMPT:
            return [
                _submit(
                    "critic_review",
                    finding_id="sqli-1",
                    verdict="accepted",
                    confidence=0.95,
                    reasoning="Confirmed.",
                )
            ]
        assert system == prompts.VERIFIER_SYSTEM_PROMPT
        return [
            _submit(
                "verification_record",
                finding_id="sqli-1",
                verification_tier="tier_c_static",
                verification_status="confirmed",
                remediation_guide="Use bound SQL params.",
                fix_diff=(
                    "@@ -6 +6 @@\n"
                    "-    return cur.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\").fetchall()\n"
                    '+    return cur.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()'
                ),
            )
        ]

    config = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="deep",
        use_sandbox=False,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script), on_state_sync=sync)
    assert result.status == "completed", (result.error, result.warnings)
    assert list(dict.fromkeys(s.phase for s in states)) == [
        "baseline",
        "architect",
        "hunting",
        "critic",
        "verification",
        "reporting",
    ]
    all_sliced = {p for s in result.slices for p in s.target_files}
    assert {"app/auth.py", "app/db.py", "app/routes.py", "app/helpers/math_util.py"} <= all_sliced
    assert "tests/test_routes.py" not in all_sliced
    assert all(s.status == "completed" for s in result.slices)
    (helper_slice,) = [s for s in result.slices if "app/helpers/math_util.py" in s.target_files]
    assert helper_slice.priority == "P2"
    assert helper_slice.slice_type == "entrypoint_module"


async def test_scanner_recon_helper_and_run_file_scan_injection(tmp_path: Path):
    _build_mini_fastapi_repo(tmp_path)
    recon = build_recon_model(tmp_path)

    # Direct unit test of helper.
    combined = scanner_mod.build_file_audit_prompt_with_recon(
        "Cross-file callers:\n- app/routes.py:13",
        recon,
        "app/db.py",
        max_chars=1800,
    )
    assert combined is not None
    assert "Cross-file callers:" in combined
    assert "Phase 0 Recon Summary" in combined
    assert "app/db.py" in combined

    only_recon = scanner_mod.build_file_audit_prompt_with_recon(None, recon, "app/db.py")
    assert only_recon is not None and "Phase 0 Recon Summary" in only_recon
    assert scanner_mod.build_file_audit_prompt_with_recon(None, None, "app/db.py") is None
    assert (
        scanner_mod.build_file_audit_prompt_with_recon("Only callers", None, "app/db.py")
        == "Only callers"
    )

    # Verify run_file_scan computes recon_summary once and injects recon into cross_file_context.
    seen_contexts: dict[str, str | None] = {}

    class FakeService:
        config = SimpleNamespace(model="gpt-4o-mini", provider=SimpleNamespace(value="openai"))

        async def analyze_code(self, code: str, language: str, *, cross_file_context=None):
            return {"issues": [], "quality_score": 100}

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with factory() as db:
            db.add(User(id="u1", email="u1@test.local", hashed_password="x"))
            db.add(Project(id="p1", name="P1", owner_id="u1"))
            task = AuditTask(
                id="scan-recon-1",
                project_id="p1",
                created_by="u1",
                task_type="repository",
                status="running",
            )
            db.add(task)
            await db.commit()

            files = [{"path": "app/db.py"}, {"path": "app/routes.py"}]

            async def load_content(info):
                return (tmp_path / info["path"]).read_text(encoding="utf-8")

            async def analyze_file(svc, content, lang, *, request, cross_file_context=None):
                key = "app/db.py" if "sqlite3" in content else "app/routes.py"
                seen_contexts[key] = cross_file_context
                return await request(content, lang, cross_file_context=cross_file_context)

            await scanner_mod.run_file_scan(
                db,
                task,
                files,
                {"max_analyze_files": 20, "llm_concurrency": 1, "llm_gap_ms": 0},
                FakeService(),
                {},
                load_content=load_content,
                analyze_file=analyze_file,
                issue_fields=scanner_mod._repo_issue_fields,
                repo_root=tmp_path,
            )

            await db.refresh(task)
            assert task.status == "completed"
            assert (
                seen_contexts["app/db.py"] and "Phase 0 Recon Summary" in seen_contexts["app/db.py"]
            )
            assert (
                seen_contexts["app/routes.py"]
                and "Phase 0 Recon Summary" in seen_contexts["app/routes.py"]
            )

            cfg = json.loads(task.scan_config or "{}")
            assert "recon_summary" in cfg
            assert cfg["recon_summary"]["routes_count"] >= 2
            assert cfg["recon_summary"]["offline_hits_count"] >= 1
            assert task.provenance and "recon_summary" in task.provenance
    finally:
        await engine.dispose()
