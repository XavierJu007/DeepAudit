"""Tests for Wave 14A: enriched evidence prefetch, adaptive model routing, and baseline diff."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from app.services.audit_engine.call_chain_engine import TracedCallChain
from app.services.audit_engine.evidence_prefetch import build_slice_prefetch_packet
from app.services.audit_engine.impact_cone import compare_findings_to_baseline
from app.services.audit_engine.pipeline import (
    ADAPTIVE_TIER_ROLE_KEYS,
    ROLE_MODEL_KEYS,
    build_adaptive_tier_llms,
    build_role_llm_overrides,
    build_role_llm_service,
    merge_role_models,
    sanitize_role_models,
    select_adaptive_role_llm,
)
from app.services.audit_engine.runtime.gateway import ModelRole
from app.services.llm import LLMService


@dataclass
class _FakeConfigFact:
    key: str
    value_masked: str
    value_hash: str
    is_secret: bool
    file_path: str
    line_start: int
    framework: str
    raw_bool: bool | None = None


@dataclass
class _FakeFilterRule:
    pattern: str
    expression: str
    auth_required: bool
    file_path: str
    line_start: int
    framework: str


class _FakeTruthTable:
    def __init__(self, config_facts, filter_rules, *, raw_secret: str = ""):
        self.config_facts = config_facts
        self.filter_rules = filter_rules
        self._raw_secret = raw_secret

    def to_public_dict(self) -> dict:
        return {
            "config_facts": [
                {
                    "key": f.key,
                    "value_masked": f.value_masked,
                    "is_secret": f.is_secret,
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "framework": f.framework,
                    "raw_bool": f.raw_bool,
                    "raw_value": self._raw_secret,
                }
                for f in self.config_facts
            ],
            "filter_rules": [
                {
                    "pattern": r.pattern,
                    "expression": r.expression,
                    "auth_required": r.auth_required,
                    "file_path": r.file_path,
                    "line_start": r.line_start,
                    "framework": r.framework,
                }
                for r in self.filter_rules
            ],
        }


def _make_base_llm(model: str = "gpt-4o-mini") -> LLMService:
    return LLMService(
        user_config={
            "llmConfig": {
                "llmProvider": "openai",
                "llmModel": model,
                "llmApiKey": "sk-test-primary",
                "llmBaseUrl": "https://api.openai.com/v1",
            }
        }
    )


# ---------------------------------------------------------------------------
# 1. evidence_prefetch.py: backward compatibility, truth, routes, safe snippets
# ---------------------------------------------------------------------------


def test_prefetch_packet_preserves_empty_and_legacy_shape():
    sl = SimpleNamespace(target_files=["src/Empty.java"])
    assert build_slice_prefetch_packet(sl, None, (), {}) == {}

    pkt = build_slice_prefetch_packet(
        sl,
        None,
        (),
        {},
        signals=[
            {
                "signal_id": "sig-1",
                "tool_name": "semgrep",
                "rule_id": "r1",
                "cwe_id": "CWE-89",
                "severity": "high",
                "file_path": "src/Empty.java",
                "line_start": 10,
                "message": "SQL sink",
            }
        ],
    )
    assert set(pkt) == {"call_chain_packets", "compositional_summaries", "signal_hints"}


def test_prefetch_packet_attaches_redacted_truth_and_matching_route_rows():
    sl = SimpleNamespace(target_files=["./src/main/java/UserController.java"])
    raw_secret = "SuperSecretDbPass!999"
    truth = _FakeTruthTable(
        config_facts=[
            _FakeConfigFact(
                key="spring.datasource.druid.statViewServlet.loginPassword",
                value_masked=raw_secret,
                value_hash="sha256:abc",
                is_secret=True,
                file_path="src/main/resources/application-druid.yml",
                line_start=12,
                framework="druid",
            ),
            _FakeConfigFact(
                key="gen.allowOverwrite",
                value_masked="false",
                value_hash="sha256:def",
                is_secret=False,
                file_path="src/main/resources/generator.yml",
                line_start=4,
                framework="spring",
                raw_bool=False,
            ),
        ],
        filter_rules=[
            _FakeFilterRule(
                pattern="/**",
                expression="user",
                auth_required=True,
                file_path="src/main/java/ShiroConfig.java",
                line_start=31,
                framework="shiro",
            )
        ],
        raw_secret=raw_secret,
    )
    routes = {
        "routes": [
            {
                "method": "get",
                "path": f"/api/users/{i}",
                "file_path": "src/main/java/UserController.java",
                "line": 20 + i,
                "guard_status": "explicit_authz",
                "guards": ["@RequiresPermissions('sys:user:list')"],
            }
            for i in range(15)
        ]
        + [
            {
                "method": "POST",
                "path": "/api/other",
                "file_path": "src/main/java/OtherController.java",
                "line": 5,
                "guard_status": "missing_guard",
                "guards": [],
            }
        ]
    }

    pkt = build_slice_prefetch_packet(
        sl,
        None,
        (),
        {},
        framework_truth=truth,
        route_matrix=routes,
    )
    serialized = json.dumps(pkt, ensure_ascii=False)
    assert raw_secret not in serialized
    assert len(pkt["relevant_config_facts"]) == 2
    secret_fact = next(
        f for f in pkt["relevant_config_facts"] if f["key"].endswith("loginPassword")
    )
    assert secret_fact["value_masked"] == "****"
    assert secret_fact["is_secret"] is True
    assert pkt["active_guards"][0]["pattern"] == "/**"
    assert pkt["active_guards"][0]["auth_required"] is True

    assert len(pkt["route_authz_rows"]) == 12
    assert all(
        r["file_path"] == "src/main/java/UserController.java" for r in pkt["route_authz_rows"]
    )
    assert pkt["route_authz_rows"][0]["method"] == "GET"
    assert pkt["route_authz_rows"][0]["auth_status"] == "explicit_authz"


def test_prefetch_packet_mybatis_xml_and_direct_callee_snippets_stay_contained(tmp_path: Path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET_OUTSIDE = 'must-not-read'\n", encoding="utf-8")

    mapper_java = repo / "src" / "main" / "java" / "com" / "acme" / "UserMapper.java"
    mapper_java.parent.mkdir(parents=True)
    mapper_java.write_text(
        "package com.acme;\n"
        "public interface UserMapper {\n"
        "    String selectUsers(String orderBy);\n"
        "    int updateName(String name);\n"
        "}\n",
        encoding="utf-8",
    )
    mapper_xml = repo / "src" / "main" / "resources" / "mapper" / "UserMapper.xml"
    mapper_xml.parent.mkdir(parents=True)
    mapper_xml.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mapper namespace="com.acme.UserMapper">\n'
        '  <update id="updateName">\n'
        "    UPDATE users SET name = #{name}\n"
        "  </update>\n"
        '  <select id="selectUsers" resultType="string">\n'
        "    SELECT * FROM users ORDER BY ${orderBy}\n"
        "  </select>\n"
        "</mapper>\n",
        encoding="utf-8",
    )
    callee = repo / "src" / "main" / "java" / "com" / "acme" / "SqlHelper.java"
    callee.write_text(
        "package com.acme;\n"
        "class SqlHelper {\n"
        "    static String sanitize(String s) {\n"
        "        return s.trim();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    escape_link = repo / "escape_link.py"
    escape_link.symlink_to(outside)

    chain = TracedCallChain(
        chain_id="ch-1",
        cwe_id="CWE-89",
        pattern_id="mybatis-order-by",
        severity="high",
        entrypoint_id="ep-1",
        entrypoint_label="selectUsers",
        entrypoint_file="src/main/java/com/acme/UserMapper.java",
        sink_id="sk-1",
        sink_label="sanitize",
        sink_file="src/main/java/com/acme/SqlHelper.java",
        sink_line=3,
        guards_along_chain=[],
        hop_count=3,
        edge_kinds=["direct"],
        files=[
            "src/main/java/com/acme/UserMapper.java",
            "src/main/java/com/acme/SqlHelper.java",
        ],
        hops=[
            {
                "symbol": "selectUsers",
                "file_path": "src/main/java/com/acme/UserMapper.java",
                "line_start": 3,
                "line_end": 3,
            },
            {
                "symbol": "sanitize",
                "file_path": "src/main/java/com/acme/SqlHelper.java",
                "line_start": 3,
                "line_end": 5,
            },
            {
                "symbol": "traversal",
                "file_path": "../outside.py",
                "line_start": 1,
                "line_end": 1,
            },
            {
                "symbol": "symlink_escape",
                "file_path": "escape_link.py",
                "line_start": 1,
                "line_end": 1,
            },
        ],
    )
    sl = SimpleNamespace(target_files=["src/main/java/com/acme/UserMapper.java"])
    pkt = build_slice_prefetch_packet(
        sl,
        None,
        [chain],
        {},
        repo_root=repo,
        max_snippet_chars=1200,
    )
    snippets = pkt["direct_callee_snippets"]
    assert len(json.dumps(snippets, ensure_ascii=False)) <= 1200
    serialized = json.dumps(snippets, ensure_ascii=False)
    assert "must-not-read" not in serialized
    assert "../outside.py" not in serialized
    assert "escape_link.py" not in serialized
    # Interpolated `${orderBy}` block is prioritized ahead of safe `#{name}` block.
    assert snippets[0]["kind"] == "mybatis_xml"
    assert snippets[0]["tag"] == "select"
    assert "${orderBy}" in snippets[0]["snippet"]
    assert any(
        s["kind"] == "direct_callee" and s["file_path"] == "src/main/java/com/acme/SqlHelper.java"
        for s in snippets
    )


# ---------------------------------------------------------------------------
# 2. pipeline.py: adaptive role tier construction & routing
# ---------------------------------------------------------------------------


def test_adaptive_tier_llms_and_role_model_sanitization():
    for key in ADAPTIVE_TIER_ROLE_KEYS:
        assert key in ROLE_MODEL_KEYS

    raw_models = {
        "hunter": {"model": "gpt-4.1-mini"},
        "hunter_fast": {"model": "gpt-4o-mini", "apiKey": "sk-fast-secret"},
        "hunter_deep": {"model": "gpt-4.1", "reasoningEffort": "high"},
        "critic_fast": {"model": "gpt-4o-mini"},
        "critic_deep": {"provider": "claude", "model": "claude-sonnet-4", "apiKey": "sk-deep-sec"},
    }
    merged = merge_role_models(raw_models)
    assert set(ADAPTIVE_TIER_ROLE_KEYS).issubset(merged)

    sanitized = sanitize_role_models(raw_models)
    assert sanitized is not None
    assert "apiKey" not in sanitized["hunter_fast"]
    assert "apiKey" not in sanitized["critic_deep"]
    assert sanitized["hunter_deep"]["model"] == "gpt-4.1"

    base = _make_base_llm()
    overrides, secondary = build_role_llm_overrides(base, role_models=raw_models)
    assert set(overrides) == {ModelRole.HUNTER}
    assert secondary is None

    tiers = build_adaptive_tier_llms(base, role_models=raw_models)
    assert set(tiers) == set(ADAPTIVE_TIER_ROLE_KEYS)
    assert tiers["hunter_fast"].config.model == "gpt-4o-mini"
    assert tiers["hunter_deep"].config.model == "gpt-4.1"
    assert tiers["critic_deep"].config.provider.value == "claude"
    assert build_role_llm_service(base, "hunter_deep", role_models=raw_models) is not None


def test_select_adaptive_role_llm_routes_complex_vs_routine_with_safe_fallback():
    default_llm = _make_base_llm("default-model")
    hunter_base = _make_base_llm("hunter-base")
    hunter_fast = _make_base_llm("hunter-fast")
    hunter_deep = _make_base_llm("hunter-deep")
    critic_base = _make_base_llm("critic-base")
    critic_fast = _make_base_llm("critic-fast")
    critic_deep = _make_base_llm("critic-deep")

    overrides = {ModelRole.HUNTER: hunter_base, ModelRole.CRITIC: critic_base}
    tiers = {
        "hunter_fast": hunter_fast,
        "hunter_deep": hunter_deep,
        "critic_fast": critic_fast,
        "critic_deep": critic_deep,
    }

    # Complex triggers route to *_deep
    assert (
        select_adaptive_role_llm(
            "hunter", overrides, default_llm, tier_llms=tiers, slice_priority="P0"
        )
        is hunter_deep
    )
    assert (
        select_adaptive_role_llm(
            "hunter", overrides, default_llm, tier_llms=tiers, slice_type="call_chain"
        )
        is hunter_deep
    )
    assert (
        select_adaptive_role_llm(
            "hunter", overrides, default_llm, tier_llms=tiers, slice_type="second_order"
        )
        is hunter_deep
    )
    assert (
        select_adaptive_role_llm(
            "hunter", overrides, default_llm, tier_llms=tiers, slice_type="business_logic"
        )
        is hunter_deep
    )
    assert (
        select_adaptive_role_llm("hunter", overrides, default_llm, tier_llms=tiers, hop_count=3)
        is hunter_deep
    )
    assert (
        select_adaptive_role_llm("critic", overrides, default_llm, tier_llms=tiers, severity="High")
        is critic_deep
    )
    assert (
        select_adaptive_role_llm(
            "critic", overrides, default_llm, tier_llms=tiers, critic_disagreement=True
        )
        is critic_deep
    )

    # Routine work routes to *_fast
    assert (
        select_adaptive_role_llm(
            "hunter",
            overrides,
            default_llm,
            tier_llms=tiers,
            slice_priority="P1",
            slice_type="entrypoint_module",
            hop_count=1,
        )
        is hunter_fast
    )
    assert (
        select_adaptive_role_llm(
            "critic", overrides, default_llm, tier_llms=tiers, severity="medium"
        )
        is critic_fast
    )

    # Missing deep tier never downgrades complex work to fast tier; falls back to role override -> default
    assert (
        select_adaptive_role_llm(
            "critic",
            overrides,
            default_llm,
            tier_llms={"critic_fast": critic_fast},
            severity="critical",
        )
        is critic_base
    )
    assert (
        select_adaptive_role_llm("verifier", overrides, default_llm, tier_llms=tiers) is default_llm
    )


# ---------------------------------------------------------------------------
# 3. impact_cone.py: compare_findings_to_baseline
# ---------------------------------------------------------------------------


def test_compare_findings_to_baseline_classifies_all_buckets():
    baseline = [
        # Persistent, unchanged severity (matched by fingerprint)
        {
            "finding_id": "b-persist",
            "fingerprint": "fp-persist",
            "cwe_id": "CWE-79",
            "severity": "medium",
            "file_path": "app/ui.py",
            "symbol_name": "render",
        },
        # Severity regression (matched by fallback CWE + normalized file + symbol)
        {
            "finding_id": "b-sev-up",
            "cwe_id": "CWE-89",
            "severity": "medium",
            "file_path": "app/repo.py",
            "symbol_name": "UserDao#search(String q)",
        },
        # Re-appeared after rejected_fp in baseline
        {
            "finding_id": "b-reopen",
            "fingerprint": "fp-reopen",
            "cwe_id": "CWE-78",
            "severity": "high",
            "file_path": "app/exec.py",
            "critic_verdict": "rejected_fp",
        },
        # Removed in current -> fixed_since_baseline
        {
            "finding_id": "b-fixed",
            "fingerprint": "fp-fixed",
            "cwe_id": "CWE-22",
            "severity": "high",
            "file_path": "app/files.py",
        },
        # Already rejected_fp and absent in current -> not counted as fixed
        {
            "finding_id": "b-old-fp",
            "fingerprint": "fp-old-fp",
            "cwe_id": "CWE-200",
            "severity": "low",
            "file_path": "app/info.py",
            "critic_verdict": "rejected_fp",
        },
    ]

    current = [
        {
            "finding_id": "c-persist",
            "fingerprint": "fp-persist",
            "cwe_id": "CWE-79",
            "severity": "medium",
            "file_path": "app/ui.py",
            "symbol_name": "render",
        },
        {
            "finding_id": "c-sev-up",
            "title": "SQL injection (CWE-89)",
            "vulnerability_type": "sqli",
            "severity": "high",
            "file_path": "./app/repo.py",
            "symbol_name": "UserDao::search",
        },
        {
            "finding_id": "c-reopen",
            "fingerprint": "fp-reopen",
            "cwe_id": "CWE-78",
            "severity": "high",
            "file_path": "app/exec.py",
            "critic_verdict": "accepted",
        },
        {
            "finding_id": "c-new-in",
            "fingerprint": "fp-new-in",
            "cwe_id": "CWE-918",
            "severity": "high",
            "file_path": "app/changed.py",
        },
        {
            "finding_id": "c-new-out",
            "fingerprint": "fp-new-out",
            "cwe_id": "CWE-352",
            "severity": "low",
            "file_path": "app/unrelated.py",
        },
    ]

    diff = compare_findings_to_baseline(
        current,
        baseline,
        impact_cone={"changed_files": ["app/changed.py"], "impacted_files": ["app/repo.py"]},
    )

    assert [f["finding_id"] for f in diff["new_in_diff"]] == ["c-new-in"]
    assert [f["finding_id"] for f in diff["out_of_cone_new"]] == ["c-new-out"]
    assert [f["finding_id"] for f in diff["fixed_since_baseline"]] == ["b-fixed"]
    assert sorted(f["finding_id"] for f in diff["persistent"]) == [
        "c-persist",
        "c-reopen",
        "c-sev-up",
    ]
    assert sorted(f["finding_id"] for f in diff["regressed"]) == ["c-reopen", "c-sev-up"]
    assert diff["summary"] == {
        "new_in_diff": 1,
        "out_of_cone_new": 1,
        "fixed_since_baseline": 1,
        "persistent": 3,
        "regressed": 2,
    }

    # Without an impact cone, all new findings land in new_in_diff.
    no_cone = compare_findings_to_baseline(current, baseline, impact_cone=None)
    assert sorted(f["finding_id"] for f in no_cone["new_in_diff"]) == ["c-new-in", "c-new-out"]
    assert no_cone["out_of_cone_new"] == []
