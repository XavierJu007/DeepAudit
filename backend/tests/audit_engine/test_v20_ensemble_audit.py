"""Unit and end-to-end integration tests for ShadowLens v20 Ensemble ("大力模式") audit mode."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.core.encryption import decrypt_sensitive_data
from app.services.audit_engine.blackboard.models import AuditSlice, CandidateFinding, EvidenceStep
from app.services.audit_engine.ensemble import (
    EnsemblePassOutcome,
    decrypt_ensemble_config,
    default_ensemble_config,
    encrypt_ensemble_config,
    merge_ensemble_pass_findings,
    order_slices_for_pass,
    resolve_ensemble_pass_plan,
    sanitize_ensemble_config,
    validate_ensemble_config,
)
from app.services.audit_engine.pipeline import (
    AuditPipelineConfig,
    build_ensemble_pass_llms,
    run_standalone_audit,
)
from app.services.llm.service import LLMService
from app.services.llm.types import LLMConfig, LLMProvider


class _PassScriptedLLM(LLMService):
    def __init__(self, label: str, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", label, max_tokens=256)
        self.label = label
        self.respond = respond
        self.calls: list[dict[str, Any]] = []

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
        self.calls.append(
            {
                "label": self.label,
                "system": system,
                "task": task,
                "turn": turn,
                "temperature": options.get("temperature"),
            }
        )
        actions = await self.respond(self.label, system, task, turn, options)
        calls = [
            {
                "id": f"{self.label}-call-{turn}-{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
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


def _make_finding(
    fid: str,
    *,
    file_path: str = "app.py",
    line_start: int = 10,
    vuln_type: str = "sql_injection",
    cwe_id: str = "CWE-89",
    severity: str = "high",
    title: str = "SQL injection",
    summary: str = "Raw SQL string interpolation",
    snippet: str = "cursor.execute(f'SELECT * FROM t WHERE id={uid}')",
    extra_steps: int = 0,
) -> CandidateFinding:
    chain = [
        EvidenceStep(
            step=1,
            role="sink",
            file_path=file_path,
            line_start=line_start,
            line_end=line_start,
            symbol="run",
            code_snippet=snippet,
            explanation="unsanitized query",
        )
    ]
    for i in range(extra_steps):
        chain.append(
            EvidenceStep(
                step=i + 2,
                role="propagator",
                file_path=file_path,
                line_start=max(1, line_start - i - 1),
                line_end=max(1, line_start - i - 1),
                symbol=f"hop_{i}",
                code_snippet=f"x_{i} = uid",
                explanation=f"propagation hop {i}",
            )
        )
    return CandidateFinding(
        finding_id=fid,
        slice_id="slice-1",
        author_agent_id="hunter-test",
        title=title,
        vulnerability_type=vuln_type,
        cwe_id=cwe_id,
        severity=severity,
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        symbol_name="run",
        summary=summary,
        evidence_chain=chain,
        hard_gate_passed=True,
    )


def test_validate_encrypt_decrypt_sanitize_ensemble_config() -> None:
    assert validate_ensemble_config(None) is None
    with pytest.raises(ValueError):
        validate_ensemble_config({"pass_count": 2, "models": []})
    with pytest.raises(ValueError):
        validate_ensemble_config({"pass_count": 6, "models": []})
    with pytest.raises(ValueError):
        validate_ensemble_config(
            {
                "pass_count": 3,
                "models": [
                    {
                        "provider": "openai_compatible",
                        "model": "evil",
                        "baseUrl": "http://169.254.169.254/latest/meta-data",
                    }
                ],
            }
        )

    valid = validate_ensemble_config(
        {
            "pass_count": 4,
            "execution_mode": "parallel",
            "models": [
                {
                    "provider": "openai",
                    "model": "gpt-4.1",
                    "apiKey": "sk-test-secret-key-9999",
                    "label": "OpenAI Primary",
                },
                {
                    "provider": "claude",
                    "model": "claude-sonnet-4",
                },
            ],
        }
    )
    assert valid is not None
    assert valid["pass_count"] == 4
    assert valid["execution_mode"] == "parallel"

    encrypted = encrypt_ensemble_config(valid)
    assert encrypted is not None
    stored_key = encrypted["models"][0]["apiKey"]
    assert stored_key != "sk-test-secret-key-9999"
    assert decrypt_sensitive_data(stored_key) == "sk-test-secret-key-9999"

    decrypted = decrypt_ensemble_config(encrypted)
    assert decrypted is not None
    assert decrypted["models"][0]["apiKey"] == "sk-test-secret-key-9999"

    sanitized = sanitize_ensemble_config(encrypted)
    assert sanitized is not None
    assert "apiKey" not in sanitized["models"][0]
    assert sanitized["models"][0]["hasApiKey"] is True
    assert "hasApiKey" not in sanitized["models"][1]
    assert default_ensemble_config()["pass_count"] == 3


def test_resolve_ensemble_pass_plan_diversity_and_slice_ordering() -> None:
    # Heterogeneous 3-model pool stays at base temperature.
    plan_multi = resolve_ensemble_pass_plan(
        {
            "pass_count": 3,
            "execution_mode": "sequential",
            "models": [
                {"provider": "openai", "model": "model-a"},
                {"provider": "claude", "model": "model-b"},
                {"provider": "gemini", "model": "model-c"},
            ],
        },
        default_provider="openai",
        default_model="model-a",
        base_temperature=0.0,
    )
    assert [(p.model, p.temperature) for p in plan_multi] == [
        ("model-a", 0.0),
        ("model-b", 0.0),
        ("model-c", 0.0),
    ]
    assert len({p.slice_order_strategy for p in plan_multi}) == 3
    assert len({p.perspective_hint for p in plan_multi}) == 3

    # Single model repeated across 5 passes ramps bounded temperatures.
    plan_single = resolve_ensemble_pass_plan(
        {"pass_count": 5, "execution_mode": "sequential", "models": []},
        default_provider="openai_compatible",
        default_model="qwen4-35b-a3b",
        base_temperature=0.0,
    )
    assert [p.temperature for p in plan_single] == [0.0, 0.25, 0.45, 0.6, 0.7]

    # Empty models falls back to distinct role_models when configured.
    plan_roles = resolve_ensemble_pass_plan(
        {"pass_count": 3, "execution_mode": "sequential", "models": []},
        default_provider="openai",
        default_model="base-m",
        role_models={"critic_secondary": {"provider": "claude", "model": "alt-m"}},
    )
    assert [p.model for p in plan_roles] == ["base-m", "alt-m", "base-m"]
    assert [p.temperature for p in plan_roles] == [0.0, 0.0, 0.25]

    slices = [
        AuditSlice(slice_id="s1", slice_type="entrypoint_module", title="A", priority="P0", target_files=["a.py"], status="completed"),
        AuditSlice(slice_id="s2", slice_type="entrypoint_module", title="B", priority="P0", target_files=["b.py"], status="completed"),
        AuditSlice(slice_id="s3", slice_type="entrypoint_module", title="C", priority="P1", target_files=["c.py"], status="completed"),
    ]
    p1 = order_slices_for_pass(slices, 1)
    p2 = order_slices_for_pass(slices, 2)
    assert all(s.status == "pending" for s in p1 + p2)
    assert [s.slice_id for s in p1] == ["s1", "s2", "s3"]
    assert [s.slice_id for s in p2] == ["s2", "s1", "s3"]


def test_merge_ensemble_pass_findings_full_union_and_no_self_ballot_stuffing() -> None:
    sqli_p1_a = _make_finding("f-p1-sqli-1", line_start=10, summary="SQLi summary p1")
    sqli_p1_dup = _make_finding("f-p1-sqli-2", line_start=12, summary="SQLi dup inside p1")
    pt_p1 = _make_finding(
        "f-p1-pt",
        file_path="files.py",
        line_start=40,
        vuln_type="path_traversal",
        cwe_id="CWE-22",
        title="Path traversal",
        summary="Unsanitized join",
    )
    sqli_p2 = _make_finding("f-p2-sqli", line_start=25, summary="SQLi summary p2")
    ssrf_p2 = _make_finding(
        "f-p2-ssrf",
        file_path="proxy.py",
        line_start=80,
        vuln_type="ssrf",
        cwe_id="CWE-918",
        title="SSRF fetch",
        summary="Unvalidated url fetch",
    )
    sqli_p3_rich = _make_finding(
        "f-p3-sqli",
        line_start=10,
        summary="SQLi richest intact chain from p3",
        extra_steps=2,
    )
    pt_p3 = _make_finding(
        "f-p3-pt",
        file_path="files.py",
        line_start=42,
        vuln_type="path_traversal",
        cwe_id="CWE-22",
        title="Path traversal",
        summary="Unsanitized file path",
    )

    outcomes = [
        EnsemblePassOutcome(
            pass_index=1,
            model_label="model-a",
            provider="openai",
            model="model-a",
            temperature=0.0,
            status="completed",
            slices_completed=1,
            duration_ms=100,
            tokens_used=100,
            findings=[sqli_p1_a, sqli_p1_dup, pt_p1],
            raw_findings_count=3,
        ),
        EnsemblePassOutcome(
            pass_index=2,
            model_label="model-b",
            provider="anthropic",
            model="model-b",
            temperature=0.0,
            status="completed",
            slices_completed=1,
            duration_ms=120,
            tokens_used=120,
            findings=[sqli_p2, ssrf_p2],
            raw_findings_count=2,
        ),
        EnsemblePassOutcome(
            pass_index=3,
            model_label="model-c",
            provider="google",
            model="model-c",
            temperature=0.0,
            status="completed",
            slices_completed=1,
            duration_ms=110,
            tokens_used=110,
            findings=[sqli_p3_rich, pt_p3],
            raw_findings_count=2,
        ),
    ]

    merged, summary = merge_ensemble_pass_findings(outcomes, total_passes=3)
    assert len(merged) == 3  # FULL UNION preserved including 1/3 SSRF!
    assert summary["raw_candidates_total"] == 7
    assert summary["merged_candidates_total"] == 3
    assert summary["unanimous_count"] == 1
    assert summary["majority_count"] == 1
    assert summary["single_pass_count"] == 1

    # Sorted by descending consensus votes.
    assert [f.cwe_id for f in merged] == ["CWE-89", "CWE-22", "CWE-918"]
    sqli, pt, ssrf = merged
    assert sqli.ensemble_meta is not None
    assert sqli.ensemble_meta["votes"] == 3  # P1 duplicate did NOT stuff votes!
    assert sqli.ensemble_meta["consensus_level"] == "unanimous"
    assert sqli.ensemble_meta["models"] == ["model-a", "model-b", "model-c"]
    assert sqli.ensemble_meta["representative_pass"] == 3
    assert len(sqli.evidence_chain) == 3  # Intact richest chain from P3.

    assert pt.ensemble_meta is not None
    assert pt.ensemble_meta["votes"] == 2
    assert pt.ensemble_meta["consensus_level"] == "majority"

    assert ssrf.ensemble_meta is not None
    assert ssrf.ensemble_meta["votes"] == 1
    assert ssrf.ensemble_meta["consensus_level"] == "single_pass"


@pytest.mark.asyncio
async def test_orchestrator_ensemble_memory_isolation_barrier_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "mini_app"
    repo.mkdir()
    src = (
        "import sqlite3\n"
        "import urllib.request\n"
        "from pathlib import Path\n\n"
        "def get_user(uid):\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()\n\n"
        "def read_doc(name):\n"
        "    return Path('/data/' + name).read_text()\n\n"
        "def fetch_url(url):\n"
        "    return urllib.request.urlopen(url).read()\n"
    )
    (repo / "app.py").write_text(src, encoding="utf-8")

    # Assert ProjectSecurityMemory is NEVER consulted or written in ensemble mode.
    from app.services.audit_engine import project_security_memory

    def _forbid_memory(*_args, **_kwargs):
        raise AssertionError("ProjectSecurityMemory MUST be bypassed during ensemble passes")

    monkeypatch.setattr(
        project_security_memory.ProjectSecurityMemory, "lookup_reusable_slice", _forbid_memory
    )
    monkeypatch.setattr(
        project_security_memory.ProjectSecurityMemory, "record_verified_slice", _forbid_memory
    )

    timeline: list[tuple[str, str]] = []
    critic_tasks_seen: list[dict[str, Any]] = []
    hunter_digests: dict[str, list[str]] = {"model-a": [], "model-b": [], "model-c": []}

    def _candidate_args(
        slice_id: str,
        fid: str,
        cwe: str,
        vtype: str,
        title: str,
        src_line: int,
        src_snippet: str,
        line: int,
        snippet: str,
    ) -> dict[str, Any]:
        sym = "get_user" if cwe == "CWE-89" else ("read_doc" if cwe == "CWE-22" else "fetch_url")
        return {
            "finding_id": fid,
            "slice_id": slice_id,
            "title": title,
            "vulnerability_type": vtype,
            "cwe_id": cwe,
            "severity": "high",
            "file_path": "app.py",
            "line_start": line,
            "line_end": line,
            "symbol_name": sym,
            "summary": f"Finding {title}",
            "caller_checked": True,
            "defense_checked": True,
            "evidence_chain": [
                {
                    "step": 1,
                    "role": "source",
                    "file_path": "app.py",
                    "line_start": src_line,
                    "line_end": src_line,
                    "symbol": sym,
                    "code_snippet": src_snippet,
                    "explanation": f"Input parameter enters {sym}",
                },
                {
                    "step": 2,
                    "role": "sink",
                    "file_path": "app.py",
                    "line_start": line,
                    "line_end": line,
                    "symbol": sym,
                    "code_snippet": snippet,
                    "explanation": title,
                },
            ],
        }

    def _make_responder(model_label: str):
        async def _respond(label, system, task, turn, _options):
            # Detect role from task shape (orchestrator JSON payloads).
            if "slice" in task and "finding_ids" not in task:
                timeline.append(("hunter", label))
                hunter_digests[label].append(str(task.get("blackboard_digest") or ""))
                slice_id = task["slice"]["slice_id"]
                if turn == 0:
                    actions = []
                    if label == "model-a":
                        actions.append(
                            (
                                "submit_candidate_finding",
                                _candidate_args(
                                    slice_id,
                                    "f-sqli",
                                    "CWE-89",
                                    "sql_injection",
                                    "SQLi in get_user",
                                    5,
                                    "def get_user(uid):",
                                    7,
                                    "return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()",
                                ),
                            )
                        )
                        actions.append(
                            (
                                "submit_candidate_finding",
                                _candidate_args(
                                    slice_id,
                                    "f-pt",
                                    "CWE-22",
                                    "path_traversal",
                                    "PathTraversal in read_doc",
                                    9,
                                    "def read_doc(name):",
                                    10,
                                    "return Path('/data/' + name).read_text()",
                                ),
                            )
                        )
                    elif label == "model-b":
                        actions.append(
                            (
                                "submit_candidate_finding",
                                _candidate_args(
                                    slice_id,
                                    "f-sqli-b",
                                    "CWE-89",
                                    "sql_injection",
                                    "SQLi in get_user",
                                    5,
                                    "def get_user(uid):",
                                    7,
                                    "return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()",
                                ),
                            )
                        )
                    elif label == "model-c":
                        actions.append(
                            (
                                "submit_candidate_finding",
                                _candidate_args(
                                    slice_id,
                                    "f-ssrf-c",
                                    "CWE-918",
                                    "ssrf",
                                    "SSRF in fetch_url",
                                    12,
                                    "def fetch_url(url):",
                                    13,
                                    "return urllib.request.urlopen(url).read()",
                                ),
                            )
                        )
                    return actions or [
                        (
                            "complete_slice",
                            {
                                "slice_id": slice_id,
                                "summary": f"done {label}",
                                "triaged_signals": [],
                            },
                        )
                    ]
                return [
                    (
                        "complete_slice",
                        {
                            "slice_id": slice_id,
                            "summary": f"done {label}",
                            "triaged_signals": [],
                        },
                    )
                ]

            if "finding_ids" in task:
                timeline.append(("critic", label))
                critic_tasks_seen.append(task)
                return [
                    (
                        "submit_artifact",
                        {
                            "artifact_type": "critic_review",
                            "payload": {
                                "finding_id": fid,
                                "verdict": "accepted",
                                "confidence": 0.9,
                                "reasoning": "Verified in source code.",
                            },
                        },
                    )
                    for fid in task["finding_ids"]
                ]

            # Architect turn: propose one deterministic slice covering app.py.
            timeline.append(("architect", label))
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "summary": "One app slice",
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": ["app.py:get_user"],
                            "slices": [
                                {
                                    "slice_id": "slice-app",
                                    "slice_type": "entrypoint_module",
                                    "title": "Review app.py",
                                    "priority": "P0",
                                    "target_files": ["app.py"],
                                    "entry_points": ["app.py:get_user"],
                                    "signal_ids": [],
                                }
                            ],
                        },
                    },
                )
            ]

        return _respond

    base_llm = _PassScriptedLLM("model-a", _make_responder("model-a"))
    llm_b = _PassScriptedLLM("model-b", _make_responder("model-b"))
    llm_c = _PassScriptedLLM("model-c", _make_responder("model-c"))

    pass_llms = [
        {
            "pass_index": 1,
            "label": "model-a",
            "provider": "openai",
            "model": "model-a",
            "temperature": 0.0,
            "slice_order_strategy": "risk_order",
            "perspective_hint": "lens 1",
            "llm_service": base_llm,
        },
        {
            "pass_index": 2,
            "label": "model-b",
            "provider": "claude",
            "model": "model-b",
            "temperature": 0.0,
            "slice_order_strategy": "reverse_within_priority",
            "perspective_hint": "lens 2",
            "llm_service": llm_b,
        },
        {
            "pass_index": 3,
            "label": "model-c",
            "provider": "gemini",
            "model": "model-c",
            "temperature": 0.0,
            "slice_order_strategy": "seeded_shuffle_3",
            "perspective_hint": "lens 3",
            "llm_service": llm_c,
        },
    ]

    checkpoints: list[dict[str, Any]] = []

    async def save_ckpt(record: dict[str, Any]) -> None:
        checkpoints.append(record)

    config = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-ens-1",
        audit_profile="ensemble",
        ensemble_config={"pass_count": 3, "execution_mode": "sequential", "models": []},
        ensemble_pass_llms=pass_llms,
        enable_verifier=False,
        use_sandbox=False,
        enable_project_security_memory=True,
        streaming_pipeline=True,  # Must still be forced OFF in ensemble mode!
        max_concurrency=2,
    )
    result = await run_standalone_audit(config, base_llm, on_checkpoint=save_ckpt)
    assert result.status == "completed"

    # 1. Strict memory isolation: Pass 2 and Pass 3 digests see ZERO prior-pass findings!
    for label in ("model-b", "model-c"):
        assert hunter_digests[label], f"{label} never hunted"
        for digest in hunter_digests[label]:
            assert "SQLi in get_user" not in digest
            assert "PathTraversal in read_doc" not in digest
            assert "SSRF in fetch_url" not in digest

    # 2. Strict pre-confirmation barrier: NO critic call before ALL 3 passes completed!
    last_hunter_idx = max(i for i, (role, _) in enumerate(timeline) if role == "hunter")
    first_critic_idx = min(i for i, (role, _) in enumerate(timeline) if role == "critic")
    assert last_hunter_idx < first_critic_idx

    # 3. Full union merged and reviewed ONCE (2/3 SQLi, 1/3 PathTraversal, 1/3 SSRF).
    by_cwe = {f.cwe_id: f for f in result.findings}
    assert set(by_cwe) == {"CWE-89", "CWE-22", "CWE-918"}
    assert by_cwe["CWE-89"].ensemble_meta["votes"] == 2
    assert by_cwe["CWE-89"].ensemble_meta["consensus_level"] == "majority"
    assert by_cwe["CWE-22"].ensemble_meta["votes"] == 1
    assert by_cwe["CWE-918"].ensemble_meta["votes"] == 1
    assert all(f.critic_verdict in {"accepted", "downgraded"} for f in result.findings)
    assert result.repo_stats["ensemble_summary"]["completed_passes"] == 3
    assert result.repo_stats["ensemble_summary"]["merged_candidates_total"] == 3

    # Critic received ensemble consensus metadata + anti-bias note.
    assert critic_tasks_seen
    assert any(
        "ensemble_review_note" in t and ("ensemble_consensus" in t or "ensemble_consensus_by_finding" in t)
        for t in critic_tasks_seen
    )

    # 4. Breakpoint resume from Pass 1 checkpoint skips Pass 1 entirely!
    pass1_ckpt = next(c for c in checkpoints if c.get("checkpoint_name") == "ensemble_pass_1")
    timeline.clear()
    base_llm.calls.clear()
    llm_b.calls.clear()
    llm_c.calls.clear()

    resumed_cfg = config.model_copy(
        update={"task_id": result.task_id, "resume_state": pass1_ckpt["state_data"]}
    )
    resumed = await run_standalone_audit(resumed_cfg, base_llm)
    assert resumed.status == "completed"
    # model-a did NOT re-run hunting (only architect/critic may use base_llm).
    assert not any(role == "hunter" and lbl == "model-a" for role, lbl in timeline)
    assert any(role == "hunter" and lbl == "model-b" for role, lbl in timeline)
    assert any(role == "hunter" and lbl == "model-c" for role, lbl in timeline)
    resumed_by_cwe = {f.cwe_id: f for f in resumed.findings}
    assert resumed_by_cwe["CWE-89"].ensemble_meta["votes"] == 2
    assert set(resumed_by_cwe) == {"CWE-89", "CWE-22", "CWE-918"}


def test_build_ensemble_pass_llms_constructs_pass_entries() -> None:
    base = LLMService()
    base._config = LLMConfig(LLMProvider.OPENAI, "sk-base", "gpt-4.1", max_tokens=128)
    base._user_config = {"llmConfig": {"llmProvider": "openai", "llmModel": "gpt-4.1", "llmApiKey": "sk-base"}}
    entries = build_ensemble_pass_llms(
        base,
        {"pass_count": 3, "execution_mode": "sequential", "models": []},
        base_temperature=0.0,
    )
    assert len(entries) == 3
    assert [e["temperature"] for e in entries] == [0.0, 0.25, 0.45]
    assert all(e["llm_service"] is base for e in entries)


def test_api_schemas_strip_ensemble_api_keys_and_preserve_ensemble_meta() -> None:
    from datetime import UTC, datetime

    from app.api.v1.endpoints.agent_tasks import (
        AgentFindingResponse,
        AgentTaskCreate,
        AgentTaskResponse,
    )

    create_req = AgentTaskCreate(
        project_id="proj-1",
        audit_profile="ensemble",
        ensemble_config={
            "pass_count": 3,
            "execution_mode": "sequential",
            "models": [
                {
                    "provider": "openai",
                    "model": "gpt-4.1",
                    "apiKey": "sk-api-secret-xyz123",
                    "label": "OpenAI",
                }
            ],
        },
    )
    assert create_req.audit_profile == "ensemble"
    assert create_req.ensemble_config is not None
    assert create_req.ensemble_config.pass_count == 3

    task_resp = AgentTaskResponse(
        id="task-1",
        project_id="proj-1",
        status="running",
        audit_profile="ensemble",
        created_at=datetime.now(UTC),
        ensemble_config=encrypt_ensemble_config(
            validate_ensemble_config(create_req.ensemble_config)
        ),
    )
    assert task_resp.ensemble_config is not None
    assert "apiKey" not in task_resp.ensemble_config["models"][0]
    assert task_resp.ensemble_config["models"][0]["hasApiKey"] is True

    finding_resp = AgentFindingResponse(
        id="find-1",
        task_id="task-1",
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi",
        ensemble_meta={
            "votes": 2,
            "total_passes": 3,
            "consensus_level": "majority",
            "passes": [1, 2],
            "models": ["model-a", "model-b"],
        },
        created_at=datetime.now(UTC),
    )
    assert finding_resp.ensemble_meta is not None
    assert finding_resp.ensemble_meta["votes"] == 2
    assert finding_resp.ensemble_meta["consensus_level"] == "majority"


def test_build_ensemble_pass_llms_honors_api_key_only_override() -> None:
    base = LLMService()
    base._config = LLMConfig(LLMProvider.OPENAI, "sk-default", "gpt-4.1", max_tokens=128)
    base._user_config = {
        "llmConfig": {"llmProvider": "openai", "llmModel": "gpt-4.1", "llmApiKey": "sk-default"}
    }
    entries = build_ensemble_pass_llms(
        base,
        {
            "pass_count": 3,
            "execution_mode": "sequential",
            "models": [
                {"apiKey": "sk-pass-override-1"},
                {},
            ],
        },
        base_temperature=0.0,
    )
    assert entries[0]["llm_service"] is not base
    assert entries[0]["llm_service"].config.api_key == "sk-pass-override-1"
    assert entries[1]["llm_service"] is base
    assert entries[2]["llm_service"] is not base
    assert entries[2]["llm_service"].config.api_key == "sk-pass-override-1"


@pytest.mark.asyncio
async def test_ensemble_parallel_cancels_siblings_and_counts_per_pass_tokens(
    tmp_path: Path,
) -> None:
    import asyncio

    repo = tmp_path / "par_app"
    repo.mkdir()
    (repo / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")

    sibling_cancelled = False
    p2_started = asyncio.Event()

    async def _p1_fail(label, system, task, turn, options):
        if "slice" in task:
            from app.services.audit_engine.runtime.gateway import FatalLLMError

            await p2_started.wait()
            raise FatalLLMError("Fatal pass 1 boom")
        return [
            (
                "submit_artifact",
                {
                    "artifact_type": "architecture_plan",
                    "payload": {
                        "summary": "one",
                        "defense_primitives": [],
                        "taint_spec": {},
                        "entry_points": [],
                        "slices": [
                            {
                                "slice_id": "s1",
                                "slice_type": "entrypoint_module",
                                "title": "app.py",
                                "priority": "P0",
                                "target_files": ["app.py"],
                                "entry_points": [],
                                "signal_ids": [],
                            }
                        ],
                    },
                },
            )
        ]

    class _SlowSiblingLLM(LLMService):
        def __init__(self, label: str):
            super().__init__()
            self._config = LLMConfig(LLMProvider.OPENAI, "u", label, max_tokens=128)

        async def chat_completion_stream(self, messages, **options):
            nonlocal sibling_cancelled
            p2_started.set()
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                sibling_cancelled = True
                raise
            yield {"type": "done", "content": "", "finish_reason": "stop", "tool_calls": [], "usage": {}}

    base_llm = _PassScriptedLLM("p1", _p1_fail)
    slow_llm = _SlowSiblingLLM("p2")
    pass_llms = [
        {"pass_index": 1, "label": "p1", "provider": "openai", "model": "p1", "temperature": 0.0, "slice_order_strategy": "risk_order", "perspective_hint": "", "llm_service": base_llm},
        {"pass_index": 2, "label": "p2", "provider": "openai", "model": "p2", "temperature": 0.25, "slice_order_strategy": "reverse_within_priority", "perspective_hint": "", "llm_service": slow_llm},
        {"pass_index": 3, "label": "p3", "provider": "openai", "model": "p3", "temperature": 0.45, "slice_order_strategy": "seeded_shuffle_3", "perspective_hint": "", "llm_service": _SlowSiblingLLM("p3")},
    ]
    cfg = AuditPipelineConfig(
        project_root=repo,
        audit_profile="ensemble",
        ensemble_config={"pass_count": 3, "execution_mode": "parallel", "models": []},
        ensemble_pass_llms=pass_llms,
        enable_verifier=False,
        use_sandbox=False,
        max_auto_retries=0,
    )
    res = await run_standalone_audit(cfg, base_llm)
    assert res.status in {"partial", "failed"}
    assert sibling_cancelled is True


@pytest.mark.asyncio
async def test_ensemble_resumes_partial_pass_and_keeps_merged_false_until_all_complete(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "resume_partial"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import sqlite3\n"
        "def get_user(uid):\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()\n",
        encoding="utf-8",
    )
    calls_by_pass: dict[str, int] = {"p1": 0, "p2": 0, "p3": 0}
    fail_p2_once = True

    def _make_llm(label: str):
        async def _resp(lbl, system, task, turn, options):
            if "slice" in task and "finding_ids" not in task:
                calls_by_pass[lbl] += 1
                sid = task["slice"]["slice_id"]
                if lbl == "p2" and fail_p2_once:
                    return []  # Missing required complete_slice -> partial pass!
                if turn == 0 and lbl in {"p1", "p2"}:
                    return [
                        (
                            "submit_candidate_finding",
                            {
                                "finding_id": f"f-{lbl}",
                                "slice_id": sid,
                                "title": "SQLi in get_user",
                                "vulnerability_type": "sql_injection",
                                "cwe_id": "CWE-89",
                                "severity": "high",
                                "file_path": "app.py",
                                "line_start": 4,
                                "line_end": 4,
                                "symbol_name": "get_user",
                                "summary": f"SQLi from {lbl}",
                                "caller_checked": True,
                                "defense_checked": True,
                                "evidence_chain": [
                                    {"step": 1, "role": "source", "file_path": "app.py", "line_start": 2, "line_end": 2, "symbol": "get_user", "code_snippet": "def get_user(uid):", "explanation": "src"},
                                    {"step": 2, "role": "sink", "file_path": "app.py", "line_start": 4, "line_end": 4, "symbol": "get_user", "code_snippet": "return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()", "explanation": "sink"},
                                ],
                            },
                        )
                    ]
                return [("complete_slice", {"slice_id": sid, "summary": f"done {lbl}", "triaged_signals": []})]
            if "finding_ids" in task:
                return [
                    (
                        "submit_artifact",
                        {
                            "artifact_type": "critic_review",
                            "payload": {"finding_id": fid, "verdict": "accepted", "confidence": 0.9, "reasoning": "ok"},
                        },
                    )
                    for fid in task["finding_ids"]
                ]
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "summary": "one",
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": [],
                            "slices": [
                                {
                                    "slice_id": "s1",
                                    "slice_type": "entrypoint_module",
                                    "title": "app.py",
                                    "priority": "P0",
                                    "target_files": ["app.py"],
                                    "entry_points": [],
                                    "signal_ids": [],
                                }
                            ],
                        },
                    },
                )
            ]

        return _PassScriptedLLM(label, _resp)

    l1, l2, l3 = _make_llm("p1"), _make_llm("p2"), _make_llm("p3")
    pass_llms = [
        {"pass_index": 1, "label": "p1", "provider": "openai", "model": "p1", "temperature": 0.0, "slice_order_strategy": "risk_order", "perspective_hint": "", "llm_service": l1},
        {"pass_index": 2, "label": "p2", "provider": "openai", "model": "p2", "temperature": 0.25, "slice_order_strategy": "reverse_within_priority", "perspective_hint": "", "llm_service": l2},
        {"pass_index": 3, "label": "p3", "provider": "openai", "model": "p3", "temperature": 0.45, "slice_order_strategy": "seeded_shuffle_3", "perspective_hint": "", "llm_service": l3},
    ]
    ckpts: list[dict[str, Any]] = []

    async def save(rec: dict[str, Any]) -> None:
        ckpts.append(rec)

    cfg = AuditPipelineConfig(
        project_root=repo,
        audit_profile="ensemble",
        ensemble_config={"pass_count": 3, "execution_mode": "sequential", "models": []},
        ensemble_pass_llms=pass_llms,
        enable_verifier=False,
        use_sandbox=False,
        max_auto_retries=0,
    )
    first = await run_standalone_audit(cfg, l1, on_checkpoint=save)
    assert first.status == "partial"
    merged_ckpt = next(c for c in ckpts if c.get("checkpoint_name") == "ensemble_merged")
    assert merged_ckpt["state_data"]["ensemble_state"]["merged"] is False

    # Resume with P2 fixed: P1 & P3 stay skipped, ONLY P2 re-runs, then all 3 merge as completed!
    fail_p2_once = False
    calls_by_pass = {"p1": 0, "p2": 0, "p3": 0}
    resumed = await run_standalone_audit(
        cfg.model_copy(update={"task_id": first.task_id, "resume_state": merged_ckpt["state_data"]}),
        l1,
    )
    assert resumed.status == "completed"
    assert calls_by_pass["p1"] == 0
    assert calls_by_pass["p2"] > 0
    assert calls_by_pass["p3"] == 0
    assert resumed.findings[0].ensemble_meta["votes"] == 2
