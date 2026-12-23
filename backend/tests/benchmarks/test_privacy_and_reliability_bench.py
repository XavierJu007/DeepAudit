"""Deterministic CI-safe benchmarks for masking privacy, grounding, and FP reduction."""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path

from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    anchor_finding_to_disk,
    build_cross_file_context,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from app.services.masking import (
    MaskingCategories,
    MaskingPolicy,
    MaskingScope,
    StreamRestorer,
    mask_text,
)
from app.services.masking.scope import PLACEHOLDER_RE

_PRIVACY_POLICY = MaskingPolicy(
    enabled=True,
    secrets=True,
    personal=True,
    categories=MaskingCategories(private_ip=True),
)
_SHAPE_POLICY = MaskingPolicy(
    enabled=True,
    secrets=True,
    personal=True,
    shape=True,
    categories=MaskingCategories(private_ip=True),
)

_FIXTURE_SECRETS = {
    "openai_key": "sk-proj-BenchOpenAIKey1234567890abcdef",
    "anthropic_key": "sk-ant-api03-BenchAnthropicKey1234567890",
    "aws_key": "AKIAIOSFODNN7BENCH01",
    "bearer_token": "eyJhbGciOiJIUzI1NiJ9.benchPayloadValue123.benchSig456789",
    "email": "security-ops@shadowlens-bench.internal",
    "private_ip": "10.24.18.92",
    "db_user_pass": "svc_audit:BenchDbPass_9941",
}


def _build_200kb_source() -> str:
    header = "\n".join(
        [
            '"""Synthetic service module for reversible masking benchmark."""',
            f'OPENAI_API_KEY = "{_FIXTURE_SECRETS["openai_key"]}"',
            f'ANTHROPIC_API_KEY = "{_FIXTURE_SECRETS["anthropic_key"]}"',
            f'AWS_ACCESS_KEY_ID = "{_FIXTURE_SECRETS["aws_key"]}"',
            f'AUTH_HEADER = "Bearer {_FIXTURE_SECRETS["bearer_token"]}"',
            f'ONCALL_EMAIL = "{_FIXTURE_SECRETS["email"]}"',
            f'INTERNAL_DB_HOST = "{_FIXTURE_SECRETS["private_ip"]}"',
            f'DATABASE_URL = "postgresql://{_FIXTURE_SECRETS["db_user_pass"]}@db.internal:5432/audit"',
            "",
        ]
    )
    chunk_lines = [
        "def process_record_{idx}(record: dict[str, str], client_ip: str) -> dict[str, str]:",
        "    # Normal business logic with zero secrets on this line.",
        '    status = record.get("status", "pending").strip().lower()',
        '    tenant = record.get("tenant_id", "default-tenant")',
        '    return {{"tenant": tenant, "status": status, "ip": client_ip, "seq": "{idx}"}}',
        "",
    ]
    block_template = "\n".join(chunk_lines)
    parts = [header]
    total_bytes = len(header.encode("utf-8"))
    idx = 0
    target = 205 * 1024
    while total_bytes < target:
        if idx % 100 == 0:
            injected = (
                f"# Mirror contact {_FIXTURE_SECRETS['email']} via "
                f"{_FIXTURE_SECRETS['private_ip']} (Bearer {_FIXTURE_SECRETS['bearer_token']})\n"
            )
            parts.append(injected)
            total_bytes += len(injected.encode("utf-8"))
        rendered = block_template.format(idx=idx)
        parts.append(rendered)
        total_bytes += len(rendered.encode("utf-8"))
        idx += 1
    return "\n".join(parts)


def test_200kb_reversible_masking_latency_and_zero_leaks() -> None:
    source = _build_200kb_source()
    source_bytes = len(source.encode("utf-8"))
    assert source_bytes >= 200 * 1024

    scope = MaskingScope()
    t0 = time.perf_counter()
    masked, hits = mask_text(source, _PRIVACY_POLICY, scope)
    mask_elapsed = time.perf_counter() - t0

    t1 = time.perf_counter()
    restored = scope.restore_text(masked)
    restore_elapsed = time.perf_counter() - t1

    print(
        f"[bench:masking_200kb] bytes={source_bytes} hits={len(hits)} "
        f"mask_ms={mask_elapsed * 1000:.2f} restore_ms={restore_elapsed * 1000:.2f}"
    )

    assert mask_elapsed < 1.5, f"200KB masking exceeded 1.5s budget: {mask_elapsed:.3f}s"
    assert len(hits) > 0
    for label, secret in _FIXTURE_SECRETS.items():
        assert secret not in masked, f"Raw secret leaked ({label}) in masked payload"
    assert restored == source


def test_streaming_token_split_restoration_integrity() -> None:
    original = (
        f"config={{not_a_placeholder}} key={_FIXTURE_SECRETS['openai_key']} "
        f"alt={_FIXTURE_SECRETS['anthropic_key']} "
        f"Authorization: Bearer {_FIXTURE_SECRETS['bearer_token']} "
        f"email={_FIXTURE_SECRETS['email']} ip={_FIXTURE_SECRETS['private_ip']} "
        f"db=postgresql://{_FIXTURE_SECRETS['db_user_pass']}@internal.db/app "
        f"tail_brace={{"
    )
    chunk_sizes = (1, 2, 3, 7, 13)
    for label, policy in (("placeholder", _PRIVACY_POLICY), ("shape", _SHAPE_POLICY)):
        scope = MaskingScope()
        masked, hits = mask_text(original, policy, scope)
        assert hits
        for secret in _FIXTURE_SECRETS.values():
            assert secret not in masked

        for size in chunk_sizes:
            t0 = time.perf_counter()
            restorer = StreamRestorer(scope)
            out_parts = [restorer.feed(masked[i : i + size]) for i in range(0, len(masked), size)]
            out_parts.append(restorer.flush())
            reconstructed = "".join(out_parts)
            elapsed_ms = (time.perf_counter() - t0) * 1000

            assert PLACEHOLDER_RE.search(reconstructed) is None
            assert "<<SL_" not in reconstructed
            assert reconstructed == original
            print(f"[bench:stream_restore] mode={label} chunk={size} ms={elapsed_ms:.3f}")


async def test_concurrent_multitask_masking_scope_isolation() -> None:
    shared_secret = "sk-proj-SharedOverlapSecret9876543210"
    secret_a = "sk-ant-api03-ScopeAlphaOnly111111111111"
    secret_b = "sk-ant-api03-ScopeBetaOnly2222222222222"

    async def _worker(tag: str, unique_secret: str) -> tuple[MaskingScope, str, str, str]:
        scope = MaskingScope()
        text = f"tenant={tag} shared={shared_secret} unique={unique_secret} email={tag}@example.org"
        masked, hits = mask_text(text, _PRIVACY_POLICY, scope)
        assert len(hits) == 3
        await asyncio.sleep(0)
        assert shared_secret not in masked
        assert unique_secret not in masked
        restored = scope.restore_text(masked)
        await asyncio.sleep(0)
        assert restored == text
        return scope, text, masked, restored

    t0 = time.perf_counter()
    (
        (scope_a, text_a, masked_a, restored_a),
        (scope_b, text_b, masked_b, restored_b),
    ) = await asyncio.gather(
        _worker("alpha", secret_a),
        _worker("beta", secret_b),
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000

    assert scope_a.count == 3
    assert scope_b.count == 3
    assert masked_a != masked_b
    # Cross-scope restoration must never reveal another task's secrets.
    assert secret_a not in scope_b.restore_text(masked_a)
    assert secret_b not in scope_a.restore_text(masked_b)
    assert shared_secret not in scope_b.restore_text(masked_a)
    assert shared_secret not in scope_a.restore_text(masked_b)
    assert restored_a == text_a
    assert restored_b == text_b
    print(
        f"[bench:scope_isolation] tasks=2 ms={elapsed_ms:.3f} counts=({scope_a.count},{scope_b.count})"
    )


def test_grounding_reanchor_context_traversal_and_diff(tmp_path: Path) -> None:
    target = tmp_path / "app" / "service.py"
    target.parent.mkdir(parents=True)
    lines = [
        "import sqlite3",
        "",
        "def pad_fn_1(): return 1",
        "def pad_fn_2(): return 2",
        "def pad_fn_3(): return 3",
        "def pad_fn_4(): return 4",
        "def pad_fn_5(): return 5",
        "def pad_fn_6(): return 6",
        "def pad_fn_7(): return 7",
        "",
        "def fetch_account(conn, account_name):",
        "    query = f\"SELECT * FROM accounts WHERE name = '{account_name}'\"",
        "    return conn.execute(query).fetchall()",
        "",
        "def tail_fn_1(): return 10",
        "def tail_fn_2(): return 20",
        "def tail_fn_3(): return 30",
        "def tail_fn_4(): return 40",
        "def tail_fn_5(): return 50",
        "def tail_fn_6(): return 60",
    ]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Actual vulnerable lines are 12..13; report them drifted by +7 with altered leading whitespace.
    drifted_snippet = (
        "        query = f\"SELECT * FROM accounts WHERE name = '{account_name}'\"\n"
        "        return conn.execute(query).fetchall()"
    )
    t0 = time.perf_counter()
    grounded = anchor_finding_to_disk(
        tmp_path,
        "app/service.py",
        line_start=19,
        line_end=20,
        code_snippet=drifted_snippet,
        context_lines=5,
    )
    reanchor_ms = (time.perf_counter() - t0) * 1000

    assert grounded.grounding_status == "reanchored"
    assert grounded.line_start == 12
    assert grounded.line_end == 13
    assert grounded.code_context is not None

    ctx = json.loads(grounded.code_context)
    assert ctx["start_line"] == 7
    assert ctx["end_line"] == 18
    highlighted = [entry["line"] for entry in ctx["lines"] if entry["highlighted"]]
    assert highlighted == [12, 13]

    traversal = anchor_finding_to_disk(tmp_path, "../../etc/passwd", line_start=1)
    assert traversal.grounding_status == "ungrounded"
    assert traversal.anchor_note == "path_outside_root"

    remediation, diff = ensure_remediation_and_diff(
        "app/service.py",
        grounded.line_start,
        grounded.line_end,
        grounded.code_snippet,
        "Use parameterized query binding.",
        '    return conn.execute("SELECT * FROM accounts WHERE name = ?", (account_name,)).fetchall()',
        vulnerability_type="SQL Injection (CWE-89)",
    )
    assert remediation
    assert "--- a/app/service.py" in diff
    assert "+++ b/app/service.py" in diff
    assert "@@ -12," in diff

    _, fallback_diff = ensure_remediation_and_diff(
        "app/service.py",
        grounded.line_start,
        grounded.line_end,
        grounded.code_snippet,
        None,
        None,
        vulnerability_type="SQL Injection",
    )
    assert "--- a/app/service.py" in fallback_diff
    assert "+++ b/app/service.py" in fallback_diff
    assert "@@ -12," in fallback_diff
    print(
        f"[bench:grounding] reanchor_ms={reanchor_ms:.3f} "
        f"snapped={grounded.line_start}-{grounded.line_end} ctx_lines={len(ctx['lines'])}"
    )


def test_cross_file_fp_reduction_accuracy_benchmark(tmp_path: Path) -> None:
    (tmp_path / "app" / "routes").mkdir(parents=True)
    (tmp_path / "app" / "services").mkdir(parents=True)
    (tmp_path / "tests").mkdir(parents=True)

    (tmp_path / "app" / "routes" / "users.py").write_text(
        "\n".join(
            [
                "from fastapi import APIRouter",
                "from app.services.user_repo import find_user_by_name",
                "",
                "router = APIRouter()",
                "",
                '@router.get("/users")',
                "def get_user(name: str):",
                "    return find_user_by_name(name)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "services" / "user_repo.py").write_text(
        "\n".join(
            [
                "import sqlite3",
                "",
                "def _connect():",
                '    return sqlite3.connect(":memory:")',
                "",
                "def pad_comment_line_1(): return None",
                "def pad_comment_line_2(): return None",
                "",
                "def find_user_by_name(name: str):",
                "    conn = _connect()",
                "    cursor = conn.cursor()",
                "    cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
                "    return cursor.fetchall()",
                "",
                "def footer_line_1(): return 1",
                "def footer_line_2(): return 2",
                "def footer_line_3(): return 3",
                "def footer_line_4(): return 4",
                "def footer_line_5(): return 5",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "services" / "internal_helper.py").write_text(
        "\n".join(
            [
                "def build_internal_report_query(col: str) -> str:",
                '    return f"SELECT {col} FROM internal_metrics"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_user_repo.py").write_text(
        "\n".join(
            [
                "from app.services.user_repo import find_user_by_name",
                "",
                "def test_fixture_query():",
                "    fake_sql = f\"SELECT * FROM users WHERE name = 'alice'\"",
                "    assert fake_sql and find_user_by_name",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "services" / "guarded_helper.py").write_text(
        "\n".join(
            [
                "def lookup_guarded(cursor, user_id: str):",
                '    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    t0 = time.perf_counter()
    index = RepoSymbolIndex(tmp_path).build()

    # Case 1a: FP in test/fixture file -> rejected_fp with file:line counter_evidence.
    test_text = (tmp_path / "tests" / "test_user_repo.py").read_text(encoding="utf-8")
    test_ctx = build_cross_file_context(tmp_path, "tests/test_user_repo.py", test_text, index=index)
    case1_test = evaluate_balanced_fp_gate(
        file_path="tests/test_user_repo.py",
        severity="high",
        grounding_status="grounded",
        cross_file_ctx=test_ctx,
    )
    assert case1_test.verdict == "rejected_fp"
    assert any(re.search(r":\d+", item) for item in case1_test.counter_evidence)

    # Case 1b: Guarded / unreachable FP -> rejected_fp with file:line counter_evidence.
    guarded_text = (tmp_path / "app" / "services" / "guarded_helper.py").read_text(encoding="utf-8")
    guarded_ctx = build_cross_file_context(
        tmp_path, "app/services/guarded_helper.py", guarded_text, index=index
    )
    case1_guarded = evaluate_balanced_fp_gate(
        file_path="app/services/guarded_helper.py",
        severity="high",
        reachability="unreachable_or_guarded",
        grounding_status="grounded",
        cross_file_ctx=guarded_ctx,
    )
    assert case1_guarded.verdict == "rejected_fp"
    assert any(re.search(r":\d+", item) for item in case1_guarded.counter_evidence)

    # Case 2: Internal helper without external caller -> needs_review downgraded to medium.
    helper_text = (tmp_path / "app" / "services" / "internal_helper.py").read_text(encoding="utf-8")
    helper_ctx = build_cross_file_context(
        tmp_path, "app/services/internal_helper.py", helper_text, index=index
    )
    assert not helper_ctx.has_external_entrypoint_caller
    case2 = evaluate_balanced_fp_gate(
        file_path="app/services/internal_helper.py",
        severity="high",
        grounding_status="grounded",
        cross_file_ctx=helper_ctx,
    )
    assert case2.verdict == "needs_review"
    assert case2.severity == "medium"

    # Case 3: Real cross-file HTTP route -> SQL sink -> accepted at original high severity.
    repo_text = (tmp_path / "app" / "services" / "user_repo.py").read_text(encoding="utf-8")
    repo_ground = anchor_finding_to_disk(
        tmp_path,
        "app/services/user_repo.py",
        line_start=12,
        line_end=12,
        code_snippet="    cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        context_lines=5,
    )
    repo_ctx = build_cross_file_context(
        tmp_path, "app/services/user_repo.py", repo_text, index=index
    )
    assert repo_ground.grounding_status == "grounded"
    assert repo_ctx.has_external_entrypoint_caller
    case3 = evaluate_balanced_fp_gate(
        file_path="app/services/user_repo.py",
        severity="high",
        reachability="external_proven",
        grounding_status=repo_ground.grounding_status,
        cross_file_ctx=repo_ctx,
        caller_checked=True,
    )
    assert case3.verdict == "accepted"
    assert case3.severity == "high"
    assert repo_ground.line_start == 12
    assert repo_ground.line_end == 12
    assert repo_ground.code_context is not None
    repo_ctx_payload = json.loads(repo_ground.code_context)
    assert repo_ctx_payload["start_line"] == 7
    assert repo_ctx_payload["end_line"] == 17
    _, fix_diff = ensure_remediation_and_diff(
        "app/services/user_repo.py",
        repo_ground.line_start,
        repo_ground.line_end,
        repo_ground.code_snippet,
        "Parameterize SQL query.",
        '    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))',
        vulnerability_type="SQL Injection",
    )
    assert "--- a/app/services/user_repo.py" in fix_diff
    assert "+++ b/app/services/user_repo.py" in fix_diff
    assert "@@ -12," in fix_diff

    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(
        f"[bench:fp_accuracy] elapsed_ms={elapsed_ms:.3f} "
        f"case1_test={case1_test.verdict} case1_guarded={case1_guarded.verdict} "
        f"case2={case2.verdict}:{case2.severity} case3={case3.verdict}:{case3.severity}"
    )
