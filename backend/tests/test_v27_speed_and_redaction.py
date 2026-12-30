"""Tests for v27 URL redaction tightening, security small-repo slicing, and adaptive critic batching."""

from __future__ import annotations

from pathlib import Path

from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import AuditSlice, SastSignal
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.review_batcher import (
    group_findings_for_critic,
    should_use_adaptive_dual_critic,
)
from app.utils.redaction import redact_secrets


def _sig(sig_id: str, path: str, severity: str = "high", cwe: str = "CWE-89") -> SastSignal:
    return SastSignal(
        signal_id=sig_id,
        tool_name="semgrep",
        rule_id=f"rule-{sig_id}",
        cwe_id=cwe,
        severity=severity,
        file_path=path,
        line_start=1,
        line_end=1,
        message=f"hit {sig_id}",
        cluster_key=f"{cwe}:{path}",
    )


def _write_files(root: Path, mapping: dict[str, str]) -> None:
    for rel, content in mapping.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. URL credential redaction tightening
# ---------------------------------------------------------------------------


def test_redact_secrets_preserves_at_parser_differential_pocs() -> None:
    pocs = [
        r"https://evil.com\@app.pulsedocs.example/",
        "https://evil.com@target.com/",
        r"https://evil.com:443\@app.pulsedocs.example/login",
        "https://oauth2.evil.com@target.com/",
        "https://user@example.com/profile",
    ]
    for poc in pocs:
        assert redact_secrets(poc) == poc


def test_redact_secrets_still_redacts_embedded_url_credentials_and_tokens() -> None:
    cases = [
        (
            "https://user:pass@relay.example.com/v1",
            "https://[REDACTED]@relay.example.com/v1",
        ),
        (
            "https://ghp_abc123@github.com/org/repo",
            "https://[REDACTED]@github.com/org/repo",
        ),
        (
            "https://github_pat_xyz789@github.com/org/repo",
            "https://[REDACTED]@github.com/org/repo",
        ),
        (
            "https://glpat-token123@gitlab.example.com/org/repo",
            "https://[REDACTED]@gitlab.example.com/org/repo",
        ),
        (
            "https://x-access-token@github.com/org/repo",
            "https://[REDACTED]@github.com/org/repo",
        ),
        (
            "https://oauth2@gitlab.example.com/org/repo",
            "https://[REDACTED]@gitlab.example.com/org/repo",
        ),
        (
            "https://oauth2:secret@gitlab.example.com/org/repo",
            "https://[REDACTED]@gitlab.example.com/org/repo",
        ),
    ]
    for raw, expected in cases:
        redacted = redact_secrets(raw)
        assert redacted == expected
        assert redact_secrets(redacted) == redacted


# ---------------------------------------------------------------------------
# 2. Security small-repo coalescing in RiskWeightedSlicer
# ---------------------------------------------------------------------------


def test_security_slicer_coalesces_8_file_small_repo_into_one_slice(tmp_path: Path) -> None:
    files = {
        "api/auth.py": "def login_handler(request):\n    return request\n",
        "api/docs.py": "def get_doc_handler(request):\n    return request\n",
        "api/fetch.py": "def fetch_handler(request):\n    return request\n",
        "api/redirect.py": "def redirect_handler(request):\n    return request\n",
        "services/db.py": "def run_query(q):\n    return q\n",
        "services/http.py": "def fetch_url(u):\n    return u\n",
        "web/proxy.js": "export function proxy(req) { return req; }\n",
        "web/util.js": "export function clean(v) { return v; }\n",
        "tests/test_big.py": "\n".join(f"x_{i} = {i}" for i in range(1200)) + "\n",
    }
    _write_files(tmp_path, files)
    signals = [
        _sig("sig-sql", "services/db.py", "high", "CWE-89"),
        _sig("sig-ssrf", "services/http.py", "high", "CWE-918"),
        _sig("sig-redir", "api/redirect.py", "medium", "CWE-601"),
        _sig("sig-js", "web/proxy.js", "low", "CWE-918"),
    ]
    recon = {
        "entrypoints": [
            {"file_path": "api/auth.py", "line": 1, "symbol": "POST /login"},
            {"file_path": "api/docs.py", "line": 1, "symbol": "GET /docs"},
        ]
    }
    with CodeIndex(tmp_path) as index:
        index.build()
        expected_entries = {
            f"{s.file_path}:{s.line_start} {s.qualified_name}"
            for s in index.list_entrypoints(limit=200)
            if not s.file_path.startswith("tests/")
        } | {"api/auth.py:1 POST /login", "api/docs.py:1 GET /docs"}
        slices = RiskWeightedSlicer("deep", audit_domain="security").plan(
            index,
            signals,
            recon_model=recon,
            call_chains=[
                {
                    "chain_id": "cc-1",
                    "hop_count": 3,
                    "files": ["api/docs.py", "services/db.py"],
                    "entrypoint_file": "api/docs.py",
                    "entrypoint_label": "GET /docs/{id}",
                    "cwe_id": "CWE-89",
                }
            ],
        )

    assert len(slices) == 1
    sl = slices[0]
    assert sl.title.startswith("Security review: ")
    assert sl.priority == "P0"
    assert sl.target_files == sorted(p for p in files if not p.startswith("tests/"))
    assert set(sl.signal_ids) == {"sig-sql", "sig-ssrf", "sig-redir", "sig-js"}
    assert expected_entries.issubset(set(sl.entry_points))
    assert "api/docs.py GET /docs/{id}" in sl.entry_points


def test_security_slicer_coalesces_10_file_repo_into_at_most_two_slices(tmp_path: Path) -> None:
    files = {
        **{f"backend/mod_{i}.py": f"def fn_{i}():\n    return {i}\n" for i in range(5)},
        **{f"frontend/comp_{i}.ts": f"export const c{i} = {i};\n" for i in range(5)},
    }
    _write_files(tmp_path, files)
    signals = [_sig("sig-py", "backend/mod_0.py", "low", "CWE-200")]
    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("deep", audit_domain="security").plan(
            index, signals, recon_model={}
        )

    assert 1 <= len(slices) <= 2
    covered = [p for s in slices for p in s.target_files]
    assert sorted(covered) == sorted(files)
    assert len(covered) == len(set(covered))
    assert {sid for s in slices for sid in s.signal_ids} == {"sig-py"}


def test_security_slicer_leaves_larger_or_high_loc_repos_uncoalesced(tmp_path: Path) -> None:
    many_root = tmp_path / "many"
    _write_files(
        many_root,
        {f"pkg_{i}/mod_{i}.py": f"def f_{i}(request):\n    return request\n" for i in range(13)},
    )
    with CodeIndex(many_root) as index:
        index.build()
        many_slices = RiskWeightedSlicer("deep", audit_domain="security").plan(
            index, [], recon_model={}
        )
    assert len(many_slices) == 13
    assert all(not s.title.startswith("Security review:") for s in many_slices)

    # Zero-risk files exceeding 1500 total LOC must also not be coalesced.
    tall_root = tmp_path / "tall"
    _write_files(
        tall_root,
        {f"pkg_{i}/big.py": "\n".join(f"v_{j} = {j}" for j in range(260)) + "\n" for i in range(6)},
    )
    with CodeIndex(tall_root) as index:
        index.build()
        tall_slices = RiskWeightedSlicer("deep", audit_domain="security").plan(
            index, [], recon_model={}
        )
    assert len(tall_slices) == 6
    assert all(not s.title.startswith("Security review:") for s in tall_slices)


def test_security_slicer_coalesces_architect_and_wave14b_proposals_on_8_file_standard_repo(
    tmp_path: Path,
) -> None:
    files = {
        "backend/app.py": "def api_get_document(doc_id, current_user):\n    return doc_id\n",
        "backend/repositories/user_repo.py": "def find_users_by_term(q):\n    return q\n",
        "backend/services/user_service.py": "def search_directory(q):\n    return q\n",
        "backend/services/doc_service.py": "def load_document_for_view(doc_id):\n    return doc_id\n",
        "backend/utils/http_client.py": "def fetch_remote_metadata(u):\n    return u\n",
        "backend/utils/redirect_guard.py": "def validate_redirect_target(u):\n    return u\n",
        "frontend_api/http_helper.ts": "export function fetchRemoteAsset(u: string) { return u; }\n",
        "frontend_api/preview.ts": "export function previewHandler(u: string) { return u; }\n",
    }
    _write_files(tmp_path, files)
    signals = [
        _sig("sig-sqli", "backend/repositories/user_repo.py", "high", "CWE-89"),
        _sig("sig-ssrf-py", "backend/utils/http_client.py", "high", "CWE-918"),
        _sig("sig-ssrf-ts", "frontend_api/http_helper.ts", "medium", "CWE-918"),
    ]
    proposals = [
        AuditSlice(
            slice_id="prop-sqli",
            slice_type="call_chain",
            title="SQLi search chain",
            priority="P0",
            target_files=["backend/repositories/user_repo.py", "backend/services/user_service.py"],
        ),
        AuditSlice(
            slice_id="prop-ssrf",
            slice_type="sink_family",
            title="SSRF cluster",
            priority="P0",
            target_files=[
                "backend/utils/http_client.py",
                "frontend_api/http_helper.ts",
                "frontend_api/preview.ts",
            ],
        ),
        AuditSlice(
            slice_id="prop-idor",
            slice_type="business_logic",
            title="Horizontal IDOR",
            priority="P0",
            target_files=["backend/services/doc_service.py"],
        ),
        AuditSlice(
            slice_id="prop-redir",
            slice_type="entrypoint_module",
            title="Open Redirect check",
            priority="P0",
            target_files=["backend/utils/redirect_guard.py"],
        ),
    ]
    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("standard", audit_domain="security").plan(
            index,
            signals,
            proposals,
            recon_model={"entrypoints": [{"file_path": "backend/app.py", "line": 1, "symbol": "GET /api/docs"}]},
            business_logic_seeds=[
                {
                    "seed_id": "bl-idor",
                    "files": ["backend/app.py"],
                    "pattern": "horizontal_idor_candidate",
                    "cwe_id": "CWE-639",
                    "priority": "P0",
                }
            ],
        )

    assert len(slices) == 1
    sl = slices[0]
    assert sl.status == "pending"
    assert sl.priority == "P0"
    assert sl.target_files == sorted(files)
    assert set(sl.signal_ids) == {"sig-sqli", "sig-ssrf-py", "sig-ssrf-ts"}
    assert "Focus (call_chain): SQLi search chain" in sl.entry_points
    assert "Focus (sink_family): SSRF cluster" in sl.entry_points
    assert "Focus (business_logic): Horizontal IDOR" in sl.entry_points
    assert "Focus (entrypoint_module): Open Redirect check" in sl.entry_points


def test_security_slicer_coalesces_architect_proposals_on_10_file_repo_into_at_most_two_slices(
    tmp_path: Path,
) -> None:
    files = {
        **{f"backend/mod_{i}.py": f"def fn_{i}():\n    return {i}\n" for i in range(5)},
        **{f"frontend/comp_{i}.ts": f"export const c{i} = {i};\n" for i in range(5)},
    }
    _write_files(tmp_path, files)
    proposals = [
        AuditSlice(
            slice_id=f"prop-{i}",
            slice_type="entrypoint_module",
            title=f"Proposal {i}",
            priority="P1",
            target_files=[f"backend/mod_{i}.py", f"frontend/comp_{i}.ts"],
        )
        for i in range(5)
    ]
    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("standard", audit_domain="security").plan(
            index,
            [_sig("sig-py", "backend/mod_0.py", "high", "CWE-89")],
            proposals,
            recon_model={},
        )

    assert 1 <= len(slices) <= 2
    covered = [p for s in slices for p in s.target_files]
    assert sorted(covered) == sorted(files)
    assert len(covered) == len(set(covered))
    assert {sid for s in slices for sid in s.signal_ids} == {"sig-py"}


def test_security_slicer_standard_keeps_p2_dto_skipped_scope_while_coalescing_active_proposals(
    tmp_path: Path,
) -> None:
    files = {
        "api/auth.py": "def login(req):\n    return req\n",
        "api/docs.py": "def docs(req):\n    return req\n",
        "api/fetch.py": "def fetch(req):\n    return req\n",
        "services/db.py": "def query(q):\n    return q\n",
        "services/http.py": "def call(u):\n    return u\n",
        "dto/item_dto.py": "class ItemDto:\n    pass\n",
    }
    _write_files(tmp_path, files)
    proposals = [
        AuditSlice(
            slice_id="p0-auth",
            slice_type="entrypoint_module",
            title="Auth API",
            priority="P0",
            target_files=["api/auth.py"],
        ),
        AuditSlice(
            slice_id="p0-docs",
            slice_type="entrypoint_module",
            title="Docs & DB",
            priority="P0",
            target_files=["api/docs.py", "services/db.py"],
        ),
        AuditSlice(
            slice_id="p1-fetch",
            slice_type="entrypoint_module",
            title="Fetch & HTTP",
            priority="P1",
            target_files=["api/fetch.py", "services/http.py"],
        ),
        AuditSlice(
            slice_id="p2-dto",
            slice_type="entrypoint_module",
            title="DTO models",
            priority="P2",
            target_files=["dto/item_dto.py"],
        ),
    ]
    with CodeIndex(tmp_path) as index:
        index.build()
        slices = RiskWeightedSlicer("standard", audit_domain="security").plan(
            index, [], proposals, recon_model={}
        )

    pending = [s for s in slices if s.status == "pending"]
    skipped = [s for s in slices if s.status == "skipped_scope"]
    assert len(pending) == 1
    assert pending[0].target_files == sorted(p for p in files if p != "dto/item_dto.py")
    assert "Focus (entrypoint_module): Auth API" in pending[0].entry_points
    assert "Focus (entrypoint_module): Docs & DB" in pending[0].entry_points
    assert "Focus (entrypoint_module): Fetch & HTTP" in pending[0].entry_points
    assert len(skipped) == 1
    assert skipped[0].slice_id == "p2-dto"
    assert skipped[0].target_files == ["dto/item_dto.py"]


# ---------------------------------------------------------------------------
# 3. Adaptive dual-critic predicate
# ---------------------------------------------------------------------------


def test_should_use_adaptive_dual_critic_matrix() -> None:
    sqli_anchored_sig = {
        "severity": "high",
        "vulnerability_type": "sql_injection",
        "cwe_id": "CWE-89",
        "sast_signal_ids": ["sig-1"],
    }
    sqli_anchored_chain = {
        "severity": "critical",
        "vulnerability_type": "sqli",
        "call_chain_id": "cc-42",
    }
    sqli_anchored_hops = {
        "severity": "high",
        "vulnerability_type": "ssrf",
        "evidence_chain": [
            {"file_path": "api.py", "line_start": 10, "code_snippet": "u = req.args['u']", "origin": "ast"},
            {"file_path": "svc.py", "line_start": 25, "code_snippet": "httpx.get(u)", "origin": "deterministic_taint"},
        ],
    }
    sqli_llm_hops = {
        "severity": "high",
        "vulnerability_type": "sql_injection",
        "evidence_chain": [
            {"file_path": "api.py", "line_start": 10, "code_snippet": "q = req.args['q']", "origin": "llm"},
            {"file_path": "svc.py", "line_start": 25, "code_snippet": "db.execute(q)", "origin": "llm"},
        ],
    }
    sqli_unanchored = {
        "severity": "high",
        "vulnerability_type": "sql_injection",
        "cwe_id": "CWE-89",
    }
    idor_anchored = {
        "severity": "high",
        "vulnerability_type": "idor",
        "cwe_id": "CWE-639",
        "sast_signal_ids": ["sig-idor"],
        "call_chain_id": "cc-idor",
    }
    authz_bypass = {
        "severity": "critical",
        "vulnerability_type": "access_control_bypass",
        "sast_signal_ids": ["sig-authz"],
    }
    crypto_weak = {
        "severity": "high",
        "vulnerability_type": "weak_crypto",
        "cwe_id": "CWE-327",
        "sast_signal_ids": ["sig-crypto"],
    }
    race_cond = {
        "severity": "high",
        "vulnerability_type": "race_condition",
        "cwe_id": "CWE-362",
        "sast_signal_ids": ["sig-race"],
    }

    assert should_use_adaptive_dual_critic(idor_anchored, dual_critic_high_severity=True) is True
    assert should_use_adaptive_dual_critic(authz_bypass, dual_critic_high_severity=True) is True
    assert should_use_adaptive_dual_critic(crypto_weak, dual_critic_high_severity=True) is True
    assert should_use_adaptive_dual_critic(race_cond, dual_critic_high_severity=True) is True
    assert should_use_adaptive_dual_critic(sqli_unanchored, dual_critic_high_severity=True) is True
    assert should_use_adaptive_dual_critic(sqli_llm_hops, dual_critic_high_severity=True) is True

    assert should_use_adaptive_dual_critic(sqli_anchored_sig, dual_critic_high_severity=True) is False
    assert (
        should_use_adaptive_dual_critic(
            {
                "severity": "high",
                "vulnerability_type": "sql_injection",
                "cwe_id": "CWE-89",
                "signal_id": "sig-singular-1",
            },
            dual_critic_high_severity=True,
        )
        is False
    )
    assert should_use_adaptive_dual_critic(sqli_anchored_chain, dual_critic_high_severity=True) is False
    assert should_use_adaptive_dual_critic(sqli_anchored_hops, dual_critic_high_severity=True) is False

    # Disabled flag, medium severity, and non-security domains always return False.
    assert should_use_adaptive_dual_critic(idor_anchored, dual_critic_high_severity=False) is False
    assert (
        should_use_adaptive_dual_critic(
            {**idor_anchored, "severity": "medium"},
            dual_critic_high_severity=True,
        )
        is False
    )
    assert (
        should_use_adaptive_dual_critic(
            {**idor_anchored, "issue_domain": "quality"},
            dual_critic_high_severity=True,
        )
        is False
    )
    assert (
        should_use_adaptive_dual_critic(
            idor_anchored,
            dual_critic_high_severity=True,
            audit_domain="performance",
        )
        is False
    )


# ---------------------------------------------------------------------------
# 4. Cross-slice Critic batching for small repos
# ---------------------------------------------------------------------------


def test_group_findings_for_critic_batch_across_slices() -> None:
    findings = [
        {"finding_id": "H1", "severity": "high", "slice_id": "s1", "file_path": "a/1.py"},
        {"finding_id": "C1", "severity": "critical", "slice_id": "s2", "file_path": "b/1.py"},
        {"finding_id": "M1", "severity": "medium", "slice_id": "s1", "file_path": "a/2.py"},
        {"finding_id": "M2", "severity": "medium", "slice_id": "s2", "file_path": "b/2.py"},
        {"finding_id": "L1", "severity": "low", "slice_id": "s3", "file_path": "c/1.py"},
        {"finding_id": "I1", "severity": "info", "slice_id": "", "file_path": "d/1.py"},
        {"finding_id": "M3", "severity": "medium", "slice_id": "", "file_path": "e/1.py"},
    ]

    # Default behavior keeps slices separated.
    default_batches = [
        [f["finding_id"] for f in batch]
        for batch in group_findings_for_critic(findings, max_batch_size=4, audit_domain="security")
    ]
    assert ["H1"] in default_batches
    assert ["C1"] in default_batches
    assert ["M1"] in default_batches
    assert ["M2"] in default_batches

    # batch_across_slices=True groups med/low/info security across slices up to max_batch_size
    # while keeping high/critical security isolated as singletons.
    shared_batches = [
        [f["finding_id"] for f in batch]
        for batch in group_findings_for_critic(
            findings,
            max_batch_size=4,
            audit_domain="security",
            batch_across_slices=True,
        )
    ]
    assert ["H1"] in shared_batches
    assert ["C1"] in shared_batches
    assert ["M1", "M2", "L1", "I1"] in shared_batches
    assert ["M3"] in shared_batches

    # Empty slice_id on non-security findings falls back to top-level module directory.
    qual_findings = [
        {
            "finding_id": "Q1",
            "severity": "medium",
            "slice_id": "",
            "file_path": "app/api/routes.py",
            "issue_domain": "quality",
        },
        {
            "finding_id": "Q2",
            "severity": "low",
            "slice_id": "",
            "file_path": "app/services/helper.py",
            "issue_domain": "quality",
        },
        {
            "finding_id": "Q3",
            "severity": "medium",
            "slice_id": "",
            "file_path": "worker/jobs.py",
            "issue_domain": "quality",
        },
    ]
    qual_batches = [
        [f["finding_id"] for f in batch]
        for batch in group_findings_for_critic(
            qual_findings,
            max_batch_size=4,
            audit_domain="quality",
            batch_across_slices=True,
        )
    ]
    assert qual_batches == [["Q1", "Q2"], ["Q3"]]
