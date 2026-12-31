"""Tests for Wave 2 UX Phase 0 scan breakdown, project security map, and live stage telemetry."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.agents.prompts import ARCHITECT_SYSTEM_PROMPT
from app.services.audit_engine.blackboard import AuditSlice, CandidateFinding, SastSignal
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.recon_model import build_recon_model
from app.services.audit_engine.tools.submissions import (
    ArchitectSubmission,
    ArchitecturePlan,
    EntrypointReconciliation,
    ProjectSecurityMap,
)
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _ScriptedLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "gpt-4", max_tokens=256)
        self.respond = respond

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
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
            },
        }


def _create_sample_repo(root: Path) -> dict[str, str]:
    """Create a realistic multi-module repo containing routes, defenses, sinks, IaC, and secrets."""
    raw_secrets = {
        "aws": "AKIA" + "IOSFODNN7REAL991",
        "ghp": "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890",
        "stripe": "sk_live_" + "9876543210abcdefghijklmnop",
    }

    (root / "api").mkdir(parents=True)
    (root / "db").mkdir(parents=True)
    (root / "auth").mkdir(parents=True)
    (root / "deploy").mkdir(parents=True)
    (root / "config").mkdir(parents=True)

    (root / "auth" / "jwt_middleware.py").write_text(
        "import jwt\n"
        "def verify_token(token: str):\n"
        "    return jwt.decode(token, 'key', algorithms=['HS256'])\n"
        "def require_admin(user):\n"
        "    if not user.get('is_admin'):\n"
        "        raise PermissionError('forbidden')\n",
        encoding="utf-8",
    )
    (root / "api" / "users.py").write_text(
        "from fastapi import APIRouter, Depends\n"
        "from auth.jwt_middleware import verify_token\n"
        "from db.queries import fetch_user_unsafe\n\n"
        "router = APIRouter()\n\n"
        "@router.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n\n"
        "@router.get('/api/users/{uid}')\n"
        "def get_user(uid: str, user=Depends(verify_token)):\n"
        "    return fetch_user_unsafe(uid)\n",
        encoding="utf-8",
    )
    (root / "api" / "admin.py").write_text(
        "import subprocess\n"
        "from fastapi import APIRouter, Depends\n"
        "from auth.jwt_middleware import require_admin\n\n"
        "router = APIRouter()\n\n"
        "@router.delete('/api/admin/users/{uid}')\n"
        "def delete_user_unguarded(uid: str):\n"
        "    subprocess.run(f'cleanup {uid}', shell=True)\n"
        "    return {'deleted': uid}\n\n"
        "@router.post('/api/admin/audit')\n"
        "def audit_action(admin=Depends(require_admin)):\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    (root / "db" / "queries.py").write_text(
        "import sqlite3\n"
        "def fetch_user_unsafe(uid: str):\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE id = '{uid}'\").fetchall()\n",
        encoding="utf-8",
    )
    (root / "deploy" / "Dockerfile").write_text(
        f"# Built from {root}\n"
        "FROM python:latest\n"
        "USER root\n"
        "RUN curl -fsSL https://example.com/install.sh | bash\n",
        encoding="utf-8",
    )
    (root / "config" / "secrets.env").write_text(
        f"AWS_ACCESS_KEY_ID={raw_secrets['aws']}\n"
        f"GITHUB_TOKEN={raw_secrets['ghp']}\n"
        f"STRIPE_SECRET={raw_secrets['stripe']}\n",
        encoding="utf-8",
    )
    return raw_secrets


def test_build_recon_model_emits_scan_breakdown_and_baseline_project_map_safely(tmp_path: Path):
    raw_secrets = _create_sample_repo(tmp_path)

    with CodeIndex(tmp_path) as idx:
        idx.build()
        recon = build_recon_model(tmp_path, code_index=idx)

    assert "scan_breakdown" in recon
    assert "baseline_project_map" in recon

    breakdown = recon["scan_breakdown"]
    assert breakdown["files_scanned"] >= 4
    assert breakdown["entrypoints_total"] >= 3
    assert breakdown["entrypoint_dir_count"] >= 1
    assert len(breakdown["entrypoint_dirs"]) <= 30
    assert any(item["dir"] == "api" for item in breakdown["entrypoint_dirs"])
    assert [item["count"] for item in breakdown["entrypoint_dirs"]] == sorted(
        (item["count"] for item in breakdown["entrypoint_dirs"]), reverse=True
    )

    assert breakdown["dangerous_ops_total"] >= 3
    assert breakdown["dangerous_op_categories"] >= 2
    assert len(breakdown["dangerous_ops"]) <= 40
    assert [item["count"] for item in breakdown["dangerous_ops"]] == sorted(
        (item["count"] for item in breakdown["dangerous_ops"]), reverse=True
    )
    assert any(op["category"] == "secrets" for op in breakdown["dangerous_ops"])

    assert isinstance(breakdown["signal_rules"], list)
    assert len(breakdown["signal_rules"]) >= 1
    for rule in breakdown["signal_rules"]:
        assert {"rule_id", "label", "files_count", "hits", "triaged"} == set(rule)
        assert rule["hits"] >= 1
        assert rule["triaged"] == 0

    project_map = recon["baseline_project_map"]
    assert project_map["source"] == "phase0_static"
    assert "python" in project_map["system_overview"].lower()
    assert project_map["modules"]
    module_names = {m["name"] for m in project_map["modules"]}
    assert {"api", "db", "auth"}.issubset(module_names)
    for mod in project_map["modules"]:
        assert {"name", "files_count", "entrypoints_count"} == set(mod)

    assert project_map["roles_and_identities"]
    for role_item in project_map["roles_and_identities"]:
        assert {"role", "summary", "evidence_refs"} == set(role_item)
        assert role_item["evidence_refs"]

    assert project_map["trust_boundaries"]
    for tb in project_map["trust_boundaries"]:
        assert {"title", "detail", "file_path", "line"} == set(tb)
        assert not Path(tb["file_path"]).is_absolute()

    crown_jewels = project_map["crown_jewels"]
    assert set(crown_jewels) == {"data_and_storage", "credentials_and_secrets"}
    assert crown_jewels["data_and_storage"]
    assert crown_jewels["credentials_and_secrets"]
    cred_details = " ".join(item["detail"] for item in crown_jewels["credentials_and_secrets"])
    assert "secret-aws-access-key" in cred_details
    assert "secret-github-token" in cred_details
    assert "secret-stripe-live-key" in cred_details
    assert "****" in cred_details

    assert project_map["security_controls"]
    for ctrl in project_map["security_controls"]:
        assert {"name", "category", "scope", "file_path", "line", "status"} == set(ctrl)

    # Strict safety: zero raw secrets and zero host paths anywhere in serialized recon output.
    serialized = json.dumps(recon, ensure_ascii=False)
    for secret_name, raw_val in raw_secrets.items():
        assert raw_val not in serialized, f"Raw secret {secret_name} leaked in recon_model"
    for host_prefix in {str(tmp_path), str(tmp_path.resolve())}:
        assert host_prefix not in serialized, f"Host path {host_prefix} leaked in recon_model"


def test_baseline_project_map_does_not_hallucinate_roles_without_auth_or_routes(tmp_path: Path):
    (tmp_path / "lib.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    recon = build_recon_model(tmp_path)
    project_map = recon["baseline_project_map"]
    assert project_map["source"] == "phase0_static"
    assert project_map["roles_and_identities"] == []
    assert recon["scan_breakdown"]["entrypoints_total"] == 0


def test_architecture_plan_backward_compatibility_and_new_fields():
    # Legacy payload without new UX fields must validate cleanly.
    legacy = ArchitecturePlan.model_validate(
        {
            "defense_primitives": [],
            "taint_spec": {},
            "entry_points": ["api/users.py:12"],
            "slices": [],
            "summary": "Legacy plan summary.",
        }
    )
    assert legacy.entrypoint_reconciliation is None
    assert legacy.high_risk_flows == []
    assert legacy.project_map is None

    # Full payload with new grounded UX fields validates cleanly.
    full = ArchitectSubmission.model_validate(
        {
            "artifact_type": "architecture_plan",
            "payload": {
                "defense_primitives": [],
                "taint_spec": {},
                "entry_points": ["api/users.py:12", "api/admin.py:8"],
                "slices": [],
                "summary": "Grounded architecture plan.",
                "entrypoint_reconciliation": {
                    "scanned_count": 4,
                    "added_from_code": 1,
                    "removed_non_entrypoints": 2,
                    "final_audit_count": 3,
                    "added_items": ["api/admin.py:8 DELETE /api/admin/users/{uid}"],
                    "removed_items": ["api/users.py:7 GET /health"],
                },
                "high_risk_flows": [
                    "DELETE /api/admin/users/{uid} (api/admin.py:8) -> subprocess.run shell=True (api/admin.py:9)"
                ],
                "project_map": {
                    "source": "architect",
                    "system_overview": "FastAPI service with SQLite persistence.",
                    "modules": [{"name": "api", "files_count": 2, "entrypoints_count": 4}],
                    "roles_and_identities": [
                        {
                            "role": "Admin",
                            "summary": "Checked via require_admin",
                            "evidence_refs": ["auth/jwt_middleware.py:4"],
                        }
                    ],
                    "trust_boundaries": [
                        {
                            "title": "Unauthenticated admin delete",
                            "detail": "Missing require_admin dependency",
                            "file_path": "api/admin.py",
                            "line": 8,
                        }
                    ],
                    "crown_jewels": {
                        "data_and_storage": [
                            {
                                "label": "Users SQLite DB",
                                "detail": "Direct SQL queries in db/queries.py",
                                "evidence_refs": ["db/queries.py:4"],
                            }
                        ],
                        "credentials_and_secrets": [],
                    },
                    "security_controls": [
                        {
                            "name": "verify_token",
                            "category": "auth",
                            "scope": "api/users.py",
                            "file_path": "auth/jwt_middleware.py",
                            "line": 2,
                            "status": "verified",
                        }
                    ],
                },
            },
        }
    )
    assert isinstance(full.payload.entrypoint_reconciliation, EntrypointReconciliation)
    assert full.payload.entrypoint_reconciliation.final_audit_count == 3
    assert len(full.payload.high_risk_flows) == 1
    assert isinstance(full.payload.project_map, ProjectSecurityMap)
    assert full.payload.project_map.source == "architect"

    # Extra unknown keys are still rejected by ToolArgs(extra="forbid").
    with pytest.raises(ValidationError):
        EntrypointReconciliation.model_validate({"unknown_key": 123})
    with pytest.raises(ValidationError):
        ProjectSecurityMap.model_validate({"unknown_section": []})

    # ARCHITECT_SYSTEM_PROMPT instructs Architect about the new grounded fields.
    assert "entrypoint_reconciliation" in ARCHITECT_SYSTEM_PROMPT
    assert "high_risk_flows" in ARCHITECT_SYSTEM_PROMPT
    assert "project_map" in ARCHITECT_SYSTEM_PROMPT


def test_orchestrator_refresh_stage_telemetry_and_signal_rules(tmp_path: Path):
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    orch = AuditOrchestrator(
        AuditPipelineConfig(
            task_id="telemetry-test",
            project_root=tmp_path,
            max_concurrency=2,
            use_sandbox=False,
        ),
        _ScriptedLLM(lambda *_: []),
    )
    orch.status = "running"
    orch.phase = "hunting"
    orch.repo_stats["scan_breakdown"] = {
        "files_scanned": 5,
        "entrypoints_total": 2,
        "entrypoint_dir_count": 1,
        "entrypoint_dirs": [{"dir": "api", "count": 2}],
        "dangerous_ops_total": 3,
        "dangerous_op_categories": 2,
        "dangerous_ops": [],
        "signal_rules": [
            {
                "rule_id": "py-sqli-fstring",
                "label": "SQL f-string injection",
                "files_count": 1,
                "hits": 2,
                "triaged": 0,
            }
        ],
    }

    # 1. Zero completed slices -> eta_seconds is None.
    orch._refresh_stage_telemetry(
        {
            "slices": [
                AuditSlice(
                    slice_id="s1",
                    slice_type="entrypoint_module",
                    title="Slice 1",
                    priority="P0",
                    status="pending",
                ).model_dump()
            ],
            "signals": {},
            "findings": {},
        }
    )
    assert orch.repo_stats["stage_telemetry"]["eta_seconds"] is None
    ts_initial = orch.repo_stats["stage_telemetry"]["last_progress_at"]
    datetime.fromisoformat(ts_initial)  # Valid UTC ISO timestamp

    # 2. Completed slices with durations [10s, 20s, 90s] -> median=20s; 4 remaining / concurrency 2 -> 40s.
    slices = {
        "c1": AuditSlice(
            slice_id="c1",
            slice_type="entrypoint_module",
            title="C1",
            priority="P0",
            status="completed",
            duration_ms=10_000,
        ).model_dump(),
        "c2": AuditSlice(
            slice_id="c2",
            slice_type="entrypoint_module",
            title="C2",
            priority="P0",
            status="completed",
            duration_ms=20_000,
        ).model_dump(),
        "c3": AuditSlice(
            slice_id="c3",
            slice_type="entrypoint_module",
            title="C3",
            priority="P0",
            status="completed",
            duration_ms=90_000,
        ).model_dump(),
        "r1": AuditSlice(
            slice_id="r1",
            slice_type="entrypoint_module",
            title="R1",
            priority="P1",
            status="running",
        ).model_dump(),
        "p1": AuditSlice(
            slice_id="p1",
            slice_type="entrypoint_module",
            title="P1",
            priority="P1",
            status="pending",
        ).model_dump(),
        "p2": AuditSlice(
            slice_id="p2",
            slice_type="entrypoint_module",
            title="P2",
            priority="P1",
            status="pending",
        ).model_dump(),
        "p3": AuditSlice(
            slice_id="p3",
            slice_type="entrypoint_module",
            title="P3",
            priority="P2",
            status="pending",
        ).model_dump(),
    }
    signals = {
        "sig-1": SastSignal(
            signal_id="sig-1",
            tool_name="offline_vuln_db",
            rule_id="py-sqli-fstring",
            cwe_id="CWE-89",
            severity="high",
            file_path="db/a.py",
            line_start=10,
            line_end=10,
            message="SQL injection",
            cluster_key="CWE-89:db/a.py",
            triage_status="confirmed",
        ).model_dump(),
        "sig-2": SastSignal(
            signal_id="sig-2",
            tool_name="offline_vuln_db",
            rule_id="py-sqli-fstring",
            cwe_id="CWE-89",
            severity="high",
            file_path="db/b.py",
            line_start=20,
            line_end=20,
            message="SQL injection",
            cluster_key="CWE-89:db/b.py",
            triage_status="false_positive",
        ).model_dump(),
        "sig-3": SastSignal(
            signal_id="sig-3",
            tool_name="offline_vuln_db",
            rule_id="py-sqli-fstring",
            cwe_id="CWE-89",
            severity="high",
            file_path="db/b.py",
            line_start=35,
            line_end=35,
            message="SQL injection",
            cluster_key="CWE-89:db/b.py",
            triage_status="pending",
        ).model_dump(),
        "sig-4": SastSignal(
            signal_id="sig-4",
            tool_name="bandit",
            rule_id="B602",
            cwe_id="CWE-78",
            severity="high",
            file_path="api/admin.py",
            line_start=9,
            line_end=9,
            message="Subprocess call with shell=True",
            cluster_key="CWE-78:api/admin.py",
            triage_status="confirmed",
        ).model_dump(),
    }
    findings = {
        "f1": CandidateFinding(
            finding_id="f1",
            author_agent_id="hunter-1",
            title="SQLi",
            vulnerability_type="sql_injection",
            severity="high",
            hard_gate_passed=True,
            critic_verdict="accepted",
            verification_tier="tier_a_poc",
            verification_status="confirmed",
        ).model_dump(),
        "f2": CandidateFinding(
            finding_id="f2",
            author_agent_id="hunter-1",
            title="CMDi",
            vulnerability_type="command_injection",
            severity="high",
            hard_gate_passed=True,
            critic_verdict="accepted",
            verification_tier="tier_b_script",
            verification_status="confirmed",
        ).model_dump(),
        "f3": CandidateFinding(
            finding_id="f3",
            author_agent_id="hunter-1",
            title="Path traversal",
            vulnerability_type="path_traversal",
            severity="medium",
            hard_gate_passed=True,
            critic_verdict="downgraded",
            verification_tier="tier_c_static",
            verification_status="confirmed",
        ).model_dump(),
        "f4": CandidateFinding(
            finding_id="f4",
            author_agent_id="hunter-2",
            title="Pending verify",
            vulnerability_type="ssrf",
            severity="medium",
            hard_gate_passed=True,
            critic_verdict=None,
            verification_tier="unverified",
        ).model_dump(),
        "f5": CandidateFinding(
            finding_id="f5",
            author_agent_id="hunter-2",
            title="False positive",
            vulnerability_type="xss",
            severity="low",
            hard_gate_passed=True,
            critic_verdict="rejected_fp",
            verification_tier="unverified",
        ).model_dump(),
        "f6": CandidateFinding(
            finding_id="f6",
            author_agent_id="hunter-2",
            title="Gate failed",
            vulnerability_type="xss",
            severity="low",
            hard_gate_passed=False,
            critic_verdict="rejected_fp",
            verification_tier="unverified",
        ).model_dump(),
    }
    orch._arbitrations = [{"finding_id": "f3", "decision": "downgrade_override"}]
    orch.repo_stats["dual_proof_summary"] = {"attempted": 2, "verified_fix": 1}

    orch._refresh_stage_telemetry({"slices": slices, "signals": signals, "findings": findings})

    telemetry = orch.repo_stats["stage_telemetry"]
    assert telemetry["eta_seconds"] == 40
    assert telemetry["critic_funnel"] == {
        "candidates": 6,
        "hard_gate_passed": 5,
        "accepted": 2,
        "downgraded": 1,
        "rejected_fp": 2,
        "arbitrated": 1,
    }
    # rejected_fp findings (f5, f6) must NOT inflate verification_breakdown.unverified!
    assert telemetry["verification_breakdown"] == {
        "tier_a_poc": 1,
        "tier_b_script": 1,
        "tier_c_static": 1,
        "unverified": 1,
        "dual_proof_verified": 1,
    }

    rules = {r["rule_id"]: r for r in orch.repo_stats["scan_breakdown"]["signal_rules"]}
    assert rules["py-sqli-fstring"] == {
        "rule_id": "py-sqli-fstring",
        "label": "SQL f-string injection",
        "files_count": 2,
        "hits": 3,
        "triaged": 2,
    }
    assert rules["B602"] == {
        "rule_id": "B602",
        "label": "Subprocess call with shell=True",
        "files_count": 1,
        "hits": 1,
        "triaged": 1,
    }

    # 3. Finished status -> eta_seconds becomes None.
    orch.status = "completed"
    orch._refresh_stage_telemetry({"slices": slices, "signals": signals, "findings": findings})
    assert orch.repo_stats["stage_telemetry"]["eta_seconds"] is None


@pytest.mark.asyncio
async def test_orchestrator_end_to_end_merges_architect_project_map_with_phase0_fallback(
    tmp_path: Path,
):
    raw_secrets = _create_sample_repo(tmp_path)

    async def scripted(system, task, turn, messages):
        if system == ARCHITECT_SYSTEM_PROMPT:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": ["api/admin.py:8", "api/users.py:12"],
                            "slices": [
                                {
                                    "slice_id": "s-admin",
                                    "slice_type": "entrypoint_module",
                                    "title": "Admin endpoints",
                                    "priority": "P0",
                                    "target_files": ["api/admin.py"],
                                }
                            ],
                            "summary": "Mapped FastAPI admin surface.",
                            "entrypoint_reconciliation": {
                                "scanned_count": 4,
                                "added_from_code": 1,
                                "removed_non_entrypoints": 1,
                                "final_audit_count": 4,
                                "added_items": ["api/admin.py:8 DELETE /api/admin/users/{uid}"],
                                "removed_items": ["api/users.py:7 GET /health"],
                            },
                            "high_risk_flows": [
                                f"api/admin.py:8 -> subprocess.run shell=True (root={tmp_path})"
                            ],
                            # Intentionally omit modules, roles_and_identities,
                            # crown_jewels.credentials_and_secrets, and security_controls
                            # to verify fallback to Phase 0 baseline_project_map!
                            "project_map": {
                                "source": "architect",
                                "system_overview": "Architect verified FastAPI + SQLite app.",
                                "trust_boundaries": [
                                    {
                                        "title": "Unauthenticated admin delete",
                                        "detail": f"Missing auth check near {raw_secrets['aws']}",
                                        "file_path": "api/admin.py",
                                        "line": 8,
                                    }
                                ],
                                "crown_jewels": {
                                    "data_and_storage": [
                                        {
                                            "label": "Users table",
                                            "detail": "SQLite app.db queried in db/queries.py",
                                            "evidence_refs": ["db/queries.py:4"],
                                        }
                                    ]
                                },
                            },
                        },
                    },
                )
            ]
        # Hunter completes slice cleanly with zero findings.
        slice_id = task["slice"]["slice_id"]
        return [("complete_slice", {"slice_id": slice_id, "summary": "Checked slice."})]

    result = await run_standalone_audit(
        AuditPipelineConfig(
            task_id="ux-e2e-task",
            project_root=tmp_path,
            use_sandbox=False,
            use_offline_vuln_db=True,
            enable_llm_summaries=False,
            enable_verifier=False,
            audit_profile="standard",
        ),
        _ScriptedLLM(scripted),
    )

    assert result.status == "completed"
    stats = result.repo_stats
    assert "scan_breakdown" in stats
    assert "project_map" in stats
    assert "entrypoint_reconciliation" in stats
    assert "high_risk_flows" in stats
    assert "stage_telemetry" in stats

    pm = stats["project_map"]
    assert pm["source"] == "architect"
    assert pm["system_overview"] == "Architect verified FastAPI + SQLite app."
    # Architect-supplied sections take precedence:
    assert pm["trust_boundaries"][0]["title"] == "Unauthenticated admin delete"
    assert pm["crown_jewels"]["data_and_storage"][0]["label"] == "Users table"
    # Empty Architect sections fall back cleanly to Phase 0 baseline_project_map:
    assert pm["modules"]
    assert pm["roles_and_identities"]
    assert pm["crown_jewels"]["credentials_and_secrets"]
    assert pm["security_controls"]

    assert stats["entrypoint_reconciliation"]["final_audit_count"] == 4
    assert len(stats["high_risk_flows"]) == 1
    assert str(tmp_path) not in stats["high_risk_flows"][0]
    assert raw_secrets["aws"] not in json.dumps(pm, ensure_ascii=False)
    assert str(tmp_path) not in json.dumps(pm, ensure_ascii=False)
    assert stats["stage_telemetry"]["eta_seconds"] is None
    assert stats["stage_telemetry"]["critic_funnel"]["candidates"] == 0
