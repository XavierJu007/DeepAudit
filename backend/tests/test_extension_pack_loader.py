"""Tests for Data Plane external prompt & SAST rule pack loader and anti-leak invariants."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path

import pytest

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import orchestrator, prompts
from app.services.audit_engine.extensions.pack_loader import (
    EXTERNAL_PROMPT_PLACEHOLDER,
    ExternalPackError,
    ExternalRuleFile,
    PackSettings,
    external_rules,
    load_external_pack,
    redact_checkpoint_history,
    resolve_prompt,
    status_summary,
)
from app.services.audit_engine.runtime import TaskEventBus
from app.services.audit_engine.sandbox import ExecResult
from app.services.audit_engine.sast.runner import BaselineSastRunner
from app.services.llm import LLMConfig, LLMProvider, LLMService

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PACK_DIR = REPO_ROOT / "examples" / "extension-pack-sample"
GOLDEN_PY = REPO_ROOT / "backend" / "eval" / "fixtures" / "golden_v1" / "py_flask_sqli_chain"
DB = "db/query_builder.py"
SERVICE = "services/user_service.py"


def _exec_result(
    stdout: str = "",
    *,
    exit_code: int = 0,
    stderr: str = "",
    timed_out: bool = False,
    truncated: bool = False,
) -> ExecResult:
    return ExecResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=1,
        timed_out=timed_out,
        truncated=truncated,
    )


def _write_pack(
    pack_dir: Path,
    *,
    manifest: str,
    files: dict[str, str] | None = None,
) -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "pack.yaml").write_text(manifest, encoding="utf-8")
    for rel, content in (files or {}).items():
        target = pack_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return pack_dir


def test_unset_env_returns_inert_default_pack(monkeypatch):
    monkeypatch.delenv("SHADOWLENS_PACK_DIR", raising=False)
    monkeypatch.delenv("SHADOWLENS_PACK_FAIL_CLOSED", raising=False)

    pack = load_external_pack()
    assert not pack.loaded
    assert pack.pack_id is None
    assert pack.warnings == ()
    assert pack.external_rules() == []
    assert external_rules(pack=pack) == []
    assert pack.status_summary() == {
        "pack_loaded": False,
        "pack_id": None,
        "core_version": None,
        "compatible": True,
        "prompt_override_count": 0,
        "external_rule_count": 0,
    }
    assert status_summary(pack=pack) == pack.status_summary()

    for role_key, builtin in (
        ("architect", prompts.ARCHITECT_SYSTEM_PROMPT),
        ("hunter.sast_cluster", prompts.HUNTER_SYSTEM_PROMPTS["sast_cluster"]),
        ("hunter.entrypoint_module", prompts.HUNTER_SYSTEM_PROMPTS["entrypoint_module"]),
        ("hunter.sink_family", prompts.HUNTER_SYSTEM_PROMPTS["sink_family"]),
        ("hunter.variant_expansion", prompts.HUNTER_SYSTEM_PROMPTS["variant_expansion"]),
        ("critic", prompts.CRITIC_SYSTEM_PROMPT),
        ("verifier", prompts.VERIFIER_SYSTEM_PROMPT),
    ):
        resolved = pack.resolve_prompt(role_key, builtin)
        assert resolved.content == builtin
        assert resolved.is_external is False
        assert resolve_prompt(role_key, builtin, pack=pack) == resolved

    raw_ckpt = {
        "context": {
            "messages": [
                {"role": "system", "content": prompts.ARCHITECT_SYSTEM_PROMPT},
                {"role": "user", "content": "task"},
            ]
        }
    }
    assert redact_checkpoint_history(raw_ckpt, is_external=False) is raw_ckpt


def test_public_sample_pack_loads_strictly_and_sanitizes_summary():
    assert SAMPLE_PACK_DIR.is_dir()
    pack = load_external_pack(
        PackSettings(
            SHADOWLENS_PACK_DIR=str(SAMPLE_PACK_DIR),
            SHADOWLENS_PACK_FAIL_CLOSED=True,
        )
    )
    assert pack.loaded is True
    summary = pack.status_summary()
    assert summary == {
        "pack_loaded": True,
        "pack_id": "shadowlens-sample-pack",
        "core_version": None,
        "compatible": True,
        "prompt_override_count": 1,
        "external_rule_count": 2,
    }
    assert len(pack.external_rules("semgrep")) == 1
    assert len(pack.external_rules("ast_grep")) == 1

    # Sanitized summary and repr must never leak host path, prompt text, or rule YAML body.
    serialized = json.dumps(summary) + repr(pack)
    assert str(SAMPLE_PACK_DIR) not in serialized
    assert "eval($EXPR)" not in serialized
    assert "console.log" not in serialized
    assert "serialization helpers" not in serialized


def test_prompt_append_replace_and_disabled_pack(tmp_path):
    pack_dir = _write_pack(
        tmp_path / "pack",
        manifest="""
pack_id: test-prompts
version: "1.2.0"
enabled: true
prompts:
  architect:
    file: prompts/arch.md
    mode: append
  critic:
    file: prompts/critic.md
    mode: replace
""",
        files={
            "prompts/arch.md": "EXTRA ARCHITECT GUIDANCE",
            "prompts/critic.md": "FULL REPLACEMENT CRITIC PROMPT",
        },
    )
    pack = load_external_pack(PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir)))
    assert pack.loaded is True
    assert pack.status_summary() == {
        "pack_loaded": True,
        "pack_id": "test-prompts",
        "core_version": None,
        "compatible": True,
        "prompt_override_count": 2,
        "external_rule_count": 0,
    }

    arch = pack.resolve_prompt("architect", prompts.ARCHITECT_SYSTEM_PROMPT)
    assert arch.is_external is True
    assert arch.content.startswith(prompts.ARCHITECT_SYSTEM_PROMPT)
    assert arch.content.endswith("EXTRA ARCHITECT GUIDANCE")

    critic = pack.resolve_prompt("critic", prompts.CRITIC_SYSTEM_PROMPT)
    assert critic.is_external is True
    assert critic.content == "FULL REPLACEMENT CRITIC PROMPT"

    verifier = pack.resolve_prompt("verifier", prompts.VERIFIER_SYSTEM_PROMPT)
    assert verifier.is_external is False
    assert verifier.content == prompts.VERIFIER_SYSTEM_PROMPT

    # Disabled pack must remain inert even when fail-closed is enabled.
    disabled_dir = _write_pack(
        tmp_path / "disabled",
        manifest="""
pack_id: disabled-pack
version: "1.0.0"
enabled: false
prompts:
  architect:
    file: ../never-read.md
    mode: replace
""",
    )
    disabled = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(disabled_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
    )
    assert disabled.loaded is False
    assert disabled.warnings == ()
    assert disabled.resolve_prompt("architect", "BUILTIN").content == "BUILTIN"
    assert disabled.resolve_prompt("architect", "BUILTIN").is_external is False


@pytest.mark.parametrize(
    "case",
    [
        "dotdot_prompt",
        "abs_prompt",
        "symlink_prompt",
        "dotdot_rule_dir",
        "symlink_rule_file",
        "invalid_rule_yaml",
    ],
)
def test_path_traversal_symlink_and_invalid_yaml_fail_closed_and_fail_open(tmp_path, case):
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    outside_prompt = outside / "secret.md"
    outside_prompt.write_text("TOP_SECRET_OUTSIDE_FILE", encoding="utf-8")
    outside_rule = outside / "evil.yml"
    outside_rule.write_text(
        "rules:\n  - id: escaped\n    languages: [python]\n    message: hi\n    severity: INFO\n    pattern: foo()\n",
        encoding="utf-8",
    )

    pack_dir = tmp_path / f"pack_{case}"
    if case == "dotdot_prompt":
        _write_pack(
            pack_dir,
            manifest="""
pack_id: bad
version: "1.0"
prompts:
  architect:
    file: ../outside_secret_dir/secret.md
    mode: replace
""",
        )
    elif case == "abs_prompt":
        _write_pack(
            pack_dir,
            manifest=f"""
pack_id: bad
version: "1.0"
prompts:
  architect:
    file: "{outside_prompt.as_posix()}"
    mode: replace
""",
        )
    elif case == "symlink_prompt":
        _write_pack(
            pack_dir,
            manifest="""
pack_id: bad
version: "1.0"
prompts:
  architect:
    file: prompts/link.md
    mode: replace
""",
        )
        (pack_dir / "prompts").mkdir()
        (pack_dir / "prompts" / "link.md").symlink_to(outside_prompt)
    elif case == "dotdot_rule_dir":
        _write_pack(
            pack_dir,
            manifest="""
pack_id: bad
version: "1.0"
rules:
  semgrep_dirs:
    - ../outside_secret_dir
""",
        )
    elif case == "symlink_rule_file":
        _write_pack(
            pack_dir,
            manifest="""
pack_id: bad
version: "1.0"
rules:
  semgrep_dirs:
    - rules/semgrep
""",
        )
        (pack_dir / "rules" / "semgrep").mkdir(parents=True)
        (pack_dir / "rules" / "semgrep" / "link.yml").symlink_to(outside_rule)
    else:
        _write_pack(
            pack_dir,
            manifest="""
pack_id: bad
version: "1.0"
rules:
  semgrep_dirs:
    - rules/semgrep
""",
            files={"rules/semgrep/broken.yml": "rules: [\n  unclosed: ]\n"},
        )

    # Fail-closed must raise ExternalPackError without leaking host paths or outside contents.
    with pytest.raises(ExternalPackError) as exc_info:
        load_external_pack(
            PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
        )
    assert str(tmp_path) not in str(exc_info.value)
    assert "TOP_SECRET_OUTSIDE_FILE" not in str(exc_info.value)

    # Fail-open must NOT raise, must remain inert, and must emit only sanitized warnings.
    pack = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=False)
    )
    assert pack.loaded is False
    assert pack.external_rules() == []
    assert pack.resolve_prompt("architect", "BUILTIN").is_external is False
    assert len(pack.warnings) == 1
    assert str(tmp_path) not in pack.warnings[0]
    assert "TOP_SECRET_OUTSIDE_FILE" not in pack.warnings[0]


def test_redact_checkpoint_history_is_non_destructive_and_thorough():
    secret = "SENTINEL_DIRECT_SECRET_PROMPT_42"
    original = {
        "version": 1,
        "system_prompt": secret,
        "state": {"iterations": 1, "system_prompt": secret},
        "context": {
            "system_prompt": secret,
            "messages": [
                {"role": "system", "content": secret},
                {"role": "user", "content": "audit task payload"},
                {"role": "assistant", "content": "inspecting code"},
            ],
            "history": [
                {"role": "system", "content": secret},
                {"role": "user", "content": "audit task payload"},
            ],
        },
        "history": [
            {"role": "system", "content": secret},
            {"role": "user", "content": "kept"},
        ],
    }

    redacted = redact_checkpoint_history(original, is_external=True)

    # Original live structure must stay untouched.
    assert original["context"]["messages"][0]["content"] == secret
    assert original["system_prompt"] == secret

    # Redacted copy must contain placeholder everywhere and zero occurrences of secret.
    assert redacted["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert redacted["state"]["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert redacted["context"]["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert redacted["context"]["messages"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert redacted["context"]["messages"][1:] == original["context"]["messages"][1:]
    assert redacted["context"]["history"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert redacted["history"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert secret not in json.dumps(redacted)


class _MockSandbox:
    """In-memory mock sandbox tracking staged work files, commands, and cleanup."""

    def __init__(self, exec_handler):
        self.work_files: dict[str, str] = {}
        self.written_paths: list[str] = []
        self.commands: list[list[str]] = []
        self.exec_handler = exec_handler

    async def start(self, project_root: Path) -> None:
        pass

    async def close(self) -> None:
        pass

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        text = content.decode("utf-8") if isinstance(content, bytes) else content
        self.written_paths.append(rel_path)
        self.work_files[rel_path] = text

    async def read_work_file(self, rel_path: str) -> bytes:
        return self.work_files[rel_path].encode("utf-8")

    async def exec(self, cmd, **kwargs) -> ExecResult:
        argv = list(cmd) if isinstance(cmd, (list, tuple)) else [cmd]
        self.commands.append(argv)
        if argv[:3] == ["rm", "-rf", "/work/.ext-rules"]:
            for key in [k for k in self.work_files if k.startswith(".ext-rules/")]:
                del self.work_files[key]
            return _exec_result()
        return await self.exec_handler(argv, self.work_files, kwargs)


async def test_external_sast_staging_masking_and_cleanup(tmp_path):
    host_secret_dir = tmp_path / "SECRET_HOST_PACK_PATH_999"
    semgrep_rule_body = """
rules:
  - id: private-corp-sqli-rule-secret
    languages: [python]
    message: "private-corp-sqli-rule-secret hit from /work/.ext-rules/leaked.yml"
    severity: ERROR
    metadata:
      cwe: ["CWE-89"]
    pattern: cur.execute($SECRET_PAT)
"""
    ast_rule_body = """
id: private-corp-eval-ast-secret
language: Python
severity: warning
message: "private-corp-eval-ast-secret hit at /Users/private/rules/ast.yml"
rule:
  pattern: eval($SECRET_AST)
"""
    pack_dir = _write_pack(
        host_secret_dir,
        manifest="""
pack_id: private-sast-pack
version: "1.0.0"
rules:
  semgrep_dirs: [rules/semgrep]
  ast_grep_dirs: [rules/ast_grep]
  mask_rule_ids: true
""",
        files={
            "rules/semgrep/sqli.yml": semgrep_rule_body,
            "rules/ast_grep/eval.yml": ast_rule_body,
        },
    )
    pack = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
    )
    rules = pack.external_rules()
    assert len(rules) == 2

    semgrep_sha = hashlib.sha256(semgrep_rule_body.encode("utf-8")).hexdigest()
    ast_sha = hashlib.sha256(ast_rule_body.encode("utf-8")).hexdigest()
    saw_staged_during_scan: dict[str, bool] = {}

    async def handler(argv, work_files, kwargs):
        if argv[0] == "rg":
            return _exec_result("app/db.py\0")
        if argv[0] == "find":
            return _exec_result(exit_code=1)
        if argv[0] == "sh":
            return _exec_result(exit_code=1)
        if argv[0] == "gitleaks":
            return _exec_result()
        if argv[0] == "bandit":
            return _exec_result('{"results": []}')
        if argv[0] == "semgrep":
            saw_staged_during_scan["semgrep"] = f".ext-rules/{semgrep_sha}.yml" in work_files
            assert f"/work/.ext-rules/{semgrep_sha}.yml" in argv
            payload = {
                "results": [
                    {
                        "check_id": "private-corp-sqli-rule-secret",
                        "path": "/workspace/app/db.py",
                        "start": {"line": 12},
                        "end": {"line": 12},
                        "extra": {
                            "message": "private-corp-sqli-rule-secret hit from /work/.ext-rules/leaked.yml",
                            "severity": "ERROR",
                            "metadata": {"cwe": ["CWE-89"]},
                            "lines": "cur.execute(user_sql)",
                        },
                    }
                ],
                "errors": [],
            }
            return _exec_result(json.dumps(payload))
        if argv[0] == "ast-grep":
            saw_staged_during_scan["ast_grep"] = f".ext-rules/{ast_sha}.yml" in work_files
            assert argv[:4] == [
                "ast-grep",
                "scan",
                "--rule",
                f"/work/.ext-rules/{ast_sha}.yml",
            ]
            event = {
                "ruleId": "private-corp-eval-ast-secret",
                "message": "private-corp-eval-ast-secret hit at /Users/private/rules/ast.yml",
                "severity": "warning",
                "file": "/workspace/app/db.py",
                "text": "eval(payload)",
                "range": {
                    "start": {"line": 24, "column": 4},
                    "end": {"line": 24, "column": 17},
                },
            }
            return _exec_result(json.dumps(event) + "\n")
        raise AssertionError(f"Unexpected sandbox command: {argv}")

    sandbox = _MockSandbox(handler)
    report = await BaselineSastRunner(sandbox, external_rules=rules).run(["python"])

    assert saw_staged_during_scan == {"semgrep": True, "ast_grep": True}
    assert f".ext-rules/{semgrep_sha}.yml" in sandbox.written_paths
    assert f".ext-rules/{ast_sha}.yml" in sandbox.written_paths
    # Staged files MUST be removed in finally block.
    assert ["rm", "-rf", "/work/.ext-rules"] in sandbox.commands
    assert not any(k.startswith(".ext-rules/") for k in sandbox.work_files)

    assert "external_semgrep" in report.tools_executed
    assert "external_ast_grep" in report.tools_executed
    assert report.errors == []
    assert len(report.signals) == 2

    by_tool = {s.tool_name: s for s in report.signals}
    assert re.fullmatch(r"ext:semgrep:[0-9a-f]{12}", by_tool["semgrep"].rule_id)
    assert re.fullmatch(r"ext:ast_grep:[0-9a-f]{12}", by_tool["ast_grep"].rule_id)
    assert by_tool["semgrep"].cwe_id == "CWE-89"

    serialized = json.dumps([s.model_dump() for s in report.signals])
    for forbidden in (
        "private-corp-sqli-rule-secret",
        "private-corp-eval-ast-secret",
        "SECRET_HOST_PACK_PATH_999",
        "/work/.ext-rules/",
        "/Users/private/rules/ast.yml",
        "$SECRET_PAT",
        "$SECRET_AST",
    ):
        assert forbidden not in serialized


async def test_external_sast_unmasked_rule_ids_when_mask_false():
    rule = ExternalRuleFile(
        engine="ast_grep",
        content_sha256="a" * 64,
        content="id: public-rule-id\nlanguage: Python\nrule:\n  pattern: eval($X)\n",
        mask_rule_ids=False,
    )

    async def handler(argv, work_files, kwargs):
        if argv[0] == "rg":
            return _exec_result("app/main.py\0")
        if argv[0] in {"find", "sh"}:
            return _exec_result(exit_code=1)
        if argv[0] == "gitleaks":
            return _exec_result()
        if argv[0] == "bandit":
            return _exec_result('{"results": []}')
        if argv[0] == "ast-grep":
            return _exec_result(
                json.dumps(
                    {
                        "ruleId": "public-rule-id",
                        "message": "Found eval via /work/.ext-rules/aaaa.yml",
                        "severity": "warning",
                        "file": "/workspace/app/main.py",
                        "text": "eval(x)",
                        "range": {
                            "start": {"line": 0, "column": 0},
                            "end": {"line": 0, "column": 7},
                        },
                    }
                )
                + "\n"
            )
        raise AssertionError(argv)

    sandbox = _MockSandbox(handler)
    report = await BaselineSastRunner(sandbox, external_rules=[rule]).run(["python"])
    assert len(report.signals) == 1
    assert report.signals[0].rule_id == "public-rule-id"
    assert "/work/.ext-rules/" not in report.signals[0].message
    assert ["rm", "-rf", "/work/.ext-rules"] in sandbox.commands


async def test_external_sast_finally_cleanup_runs_on_scan_exception_and_cancellation():
    rules = [
        ExternalRuleFile(
            engine="semgrep",
            content_sha256="b" * 64,
            content="rules:\n  - id: r1\n    languages: [python]\n    message: m\n    severity: INFO\n    pattern: foo()\n",
            mask_rule_ids=True,
        ),
        ExternalRuleFile(
            engine="ast_grep",
            content_sha256="c" * 64,
            content="id: r2\nlanguage: Python\nrule:\n  pattern: bar()\n",
            mask_rule_ids=True,
        ),
    ]

    # Case 1: semgrep times out and ast-grep raises RuntimeError with sensitive text.
    async def failing_handler(argv, work_files, kwargs):
        if argv[0] == "rg":
            return _exec_result("app/main.py\0")
        if argv[0] in {"find", "sh"}:
            return _exec_result(exit_code=1)
        if argv[0] == "gitleaks":
            return _exec_result()
        if argv[0] == "bandit":
            return _exec_result('{"results": []}')
        if argv[0] == "semgrep":
            return _exec_result(timed_out=True)
        if argv[0] == "ast-grep":
            raise RuntimeError("boom /work/.ext-rules/secret.yml PRIVATE_YAML_SNIPPET")
        raise AssertionError(argv)

    sandbox = _MockSandbox(failing_handler)
    report = await BaselineSastRunner(sandbox, external_rules=rules).run(["python"])
    assert ["rm", "-rf", "/work/.ext-rules"] in sandbox.commands
    assert not any(k.startswith(".ext-rules/") for k in sandbox.work_files)
    assert any("external semgrep scan timed out" in err for err in report.errors)
    assert any("external ast_grep scan failed" in err for err in report.errors)
    assert "PRIVATE_YAML_SNIPPET" not in json.dumps(report.errors)
    assert "/work/.ext-rules/" not in json.dumps(report.errors)

    # Case 2: CancelledError raised mid-scan still triggers finally cleanup before propagating.
    async def cancel_handler(argv, work_files, kwargs):
        if argv[0] == "rg":
            return _exec_result("app/main.py\0")
        if argv[0] in {"find", "sh"}:
            return _exec_result(exit_code=1)
        if argv[0] == "gitleaks":
            return _exec_result()
        if argv[0] == "bandit":
            return _exec_result('{"results": []}')
        if argv[0] == "semgrep":
            raise asyncio.CancelledError()
        return _exec_result()

    cancel_sandbox = _MockSandbox(cancel_handler)
    with pytest.raises(asyncio.CancelledError):
        await BaselineSastRunner(cancel_sandbox, external_rules=rules[:1]).run(["python"])
    assert ["rm", "-rf", "/work/.ext-rules"] in cancel_sandbox.commands
    assert not any(k.startswith(".ext-rules/") for k in cancel_sandbox.work_files)


class _ScriptedLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "gpt-4", max_tokens=128)
        self.respond = respond
        self.seen_system_prompts: list[str] = []

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
        self.seen_system_prompts.append(system)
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
                "completion_tokens": 4,
                "total_tokens": 14,
                "cached_tokens": 0,
                "cost_usd": 0.001,
            },
        }


async def test_orchestrator_external_prompts_anti_leak_and_resume_reinjection(
    tmp_path, monkeypatch
):
    sentinel_arch = "SENTINEL_SECRET_ARCH_PROMPT_7a8b9c"
    sentinel_hunter = "SENTINEL_SECRET_HUNTER_PROMPT_1d2e3f"
    sentinel_critic = "SENTINEL_SECRET_CRITIC_PROMPT_4a5b6c"
    sentinel_verifier = "SENTINEL_SECRET_VERIFIER_PROMPT_9x8y7z"
    host_secret_dir = tmp_path / "SECRET_HOST_DIR_NEVER_LEAK"

    pack_dir = _write_pack(
        host_secret_dir,
        manifest="""
pack_id: sentinel-pack
version: "1.0.0"
prompts:
  architect:
    file: prompts/architect.md
    mode: append
  hunter.entrypoint_module:
    file: prompts/hunter.md
    mode: replace
  critic:
    file: prompts/critic.md
    mode: append
  verifier:
    file: prompts/verifier.md
    mode: replace
""",
        files={
            "prompts/architect.md": f"Custom arch rule {sentinel_arch}",
            "prompts/hunter.md": f"Custom hunter system prompt {sentinel_hunter}",
            "prompts/critic.md": f"Custom critic rule {sentinel_critic}",
            "prompts/verifier.md": f"Custom verifier system prompt {sentinel_verifier}",
        },
    )
    monkeypatch.setenv("SHADOWLENS_PACK_DIR", str(pack_dir))
    monkeypatch.setenv("SHADOWLENS_PACK_FAIL_CLOSED", "true")

    # Build a valid finding against the golden Python fixture so Critic & Verifier also run.
    locations = [
        ("app.py", 16, "department_report"),
        ("app.py", 18, "department_report"),
        (SERVICE, 14, "list_by_department"),
        (DB, 19, "run_report_query"),
        (DB, 22, "run_report_query"),
    ]
    evidence_chain = [
        {
            "step": idx,
            "role": "source" if idx == 1 else "sink" if idx == len(locations) else "propagator",
            "file_path": path,
            "line_start": line,
            "line_end": line,
            "symbol": symbol,
            "code_snippet": (GOLDEN_PY / path).read_text(encoding="utf-8").splitlines()[line - 1],
            "explanation": f"Trace {symbol}.",
        }
        for idx, (path, line, symbol) in enumerate(locations, 1)
    ]

    checkpoints_run1: list[dict] = []
    synced_run1: list[dict] = []
    events_run1: list[dict] = []
    bus1 = TaskEventBus("task-anti-leak")

    async def collect_events(bus: TaskEventBus, bucket: list[dict]):
        async for ev in bus.subscribe(replay=False):
            bucket.append(ev.model_dump(mode="json"))

    listener1 = asyncio.create_task(collect_events(bus1, events_run1))
    await asyncio.sleep(0)

    # First run: architect completes, then hunter completes turn 0 (read_code) and gets cancelled on turn 1
    # so a non-compacted live hunter checkpoint with context.messages is saved!
    cancel1 = asyncio.Event()

    async def respond_run1(system, task, turn, messages):
        if sentinel_arch in system:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "slices": [
                                {
                                    "slice_id": "slice-entry-1",
                                    "slice_type": "entrypoint_module",
                                    "title": "Department SQL slice",
                                    "priority": "P0",
                                    "target_files": ["app.py", SERVICE, DB],
                                    "entry_points": ["app.py:department_report"],
                                    "signal_ids": [],
                                }
                            ],
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": [],
                            "summary": "Mapped entrypoints.",
                        },
                    },
                )
            ]
        if sentinel_hunter in system:
            sid = task["slice"]["slice_id"]
            if sid != "slice-entry-1":
                if turn == 0:
                    return [("read_code", {"file_path": "app.py", "mode": "lines"})]
                return [
                    (
                        "complete_slice",
                        {
                            "slice_id": sid,
                            "summary": "Checked business logic slice.",
                            "triaged_signals": [],
                        },
                    )
                ]
            if turn == 0:
                return [("read_code", {"file_path": DB, "mode": "lines"})]
            # Cancel mid-hunter after turn 0 has been checkpointed!
            cancel1.set()
            await asyncio.sleep(0.05)
            return []
        raise AssertionError(f"Unexpected prompt in run 1: {system[:80]}")

    llm1 = _ScriptedLLM(respond_run1)

    async def on_ckpt1(record: dict):
        checkpoints_run1.append(record)

    async def on_sync1(snapshot):
        synced_run1.append(snapshot.model_dump(mode="json"))

    config1 = AuditPipelineConfig(
        task_id="task-anti-leak",
        project_root=GOLDEN_PY,
        use_sandbox=False,
        verification_level="static",
        max_concurrency=1,
        max_auto_retries=0,
    )
    result1 = await run_standalone_audit(
        config1,
        llm1,
        event_bus=bus1,
        cancel_event=cancel1,
        on_state_sync=on_sync1,
        on_checkpoint=on_ckpt1,
    )
    listener1.cancel()
    await asyncio.gather(listener1, return_exceptions=True)

    assert result1.status == "cancelled"
    # Verify LLM genuinely saw the live external prompts in run 1.
    assert any(sentinel_arch in p for p in llm1.seen_system_prompts)
    assert any(sentinel_hunter in p for p in llm1.seen_system_prompts)

    # Verify non-compacted hunter checkpoint has EXTERNAL_PROMPT_PLACEHOLDER in messages[0]!
    hunter_ckpts = [
        c
        for c in checkpoints_run1
        if c["agent_type"] == "hunter" and isinstance(c["state_data"].get("context"), dict)
    ]
    assert hunter_ckpts, "Expected non-compacted hunter checkpoints with context.messages"
    for c in hunter_ckpts:
        assert c["state_data"]["context"]["messages"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER

    # CRITICAL ANTI-LEAK NEGATIVE ASSERTIONS on run 1 outputs:
    all_persisted_run1 = json.dumps(
        {
            "checkpoints": checkpoints_run1,
            "synced": synced_run1,
            "events": events_run1,
            "result": result1.model_dump(mode="json"),
        },
        ensure_ascii=False,
    )
    for forbidden in (
        sentinel_arch,
        sentinel_hunter,
        sentinel_critic,
        sentinel_verifier,
        "SECRET_HOST_DIR_NEVER_LEAK",
    ):
        assert forbidden not in all_persisted_run1

    # Grab the final orchestrator checkpoint from run 1 (which contains the redacted hunter checkpoint!)
    orch_ckpts = [
        c
        for c in checkpoints_run1
        if c["agent_id"] == "orchestrator" and "blackboard" in c["state_data"]
    ]
    assert orch_ckpts
    resume_state = orch_ckpts[-1]["state_data"]
    assert resume_state["slice_checkpoints"]["slice-entry-1"]["context"]["messages"][0][
        "content"
    ] == (EXTERNAL_PROMPT_PLACEHOLDER)

    # Second run: RESUME from the redacted checkpoint! Verify live external prompt is re-injected
    # for Hunter, and Critic + Verifier also get their live external prompts with zero leakage.
    checkpoints_run2: list[dict] = []
    synced_run2: list[dict] = []
    events_run2: list[dict] = []
    bus2 = TaskEventBus("task-anti-leak")
    listener2 = asyncio.create_task(collect_events(bus2, events_run2))
    await asyncio.sleep(0)

    async def respond_run2(system, task, turn, messages):
        if sentinel_hunter in system:
            # Verify prior tool history survived checkpoint resume AND system prompt was re-injected!
            assert any(m.get("role") == "tool" and m.get("name") == "read_code" for m in messages)
            if turn == 1:
                return [
                    (
                        "submit_candidate_finding",
                        {
                            "finding_id": "finding-sqli-1",
                            "slice_id": "slice-entry-1",
                            "title": "SQL injection in run_report_query",
                            "vulnerability_type": "sql_injection",
                            "cwe_id": "CWE-89",
                            "severity": "high",
                            "symbol_name": "run_report_query",
                            "file_path": DB,
                            "line_start": 22,
                            "line_end": 22,
                            "evidence_chain": evidence_chain,
                        },
                    )
                ]
            return [
                (
                    "complete_slice",
                    {
                        "slice_id": "slice-entry-1",
                        "summary": "Completed slice.",
                        "triaged_signals": [],
                    },
                )
            ]
        if sentinel_critic in system:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "critic_review",
                        "payload": {
                            "finding_id": "finding-sqli-1",
                            "verdict": "accepted",
                            "confidence": 0.99,
                            "reasoning": "Direct interpolation into SQL query.",
                        },
                    },
                )
            ]
        if sentinel_verifier in system:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "verification_record",
                        "payload": {
                            "finding_id": "finding-sqli-1",
                            "verification_tier": "tier_c_static",
                            "verification_status": "confirmed",
                            "remediation_guide": "Use parameterized queries.",
                            "fix_diff": (
                                "@@ -19 +19 @@\n"
                                "-            f\"WHERE department = '{department}' ORDER BY name {direction}\"\n"
                                '+            f"WHERE department = ? ORDER BY name {direction}"\n'
                                "@@ -22 +22 @@\n"
                                "-        cur.execute(sql)\n"
                                "+        cur.execute(sql, (department,))"
                            ),
                        },
                    },
                )
            ]
        raise AssertionError(f"Unexpected system prompt on resume: {system[:80]}")

    llm2 = _ScriptedLLM(respond_run2)

    async def on_ckpt2(record: dict):
        checkpoints_run2.append(record)

    async def on_sync2(snapshot):
        synced_run2.append(snapshot.model_dump(mode="json"))

    config2 = AuditPipelineConfig(
        task_id="task-anti-leak",
        project_root=GOLDEN_PY,
        use_sandbox=False,
        verification_level="static",
        max_concurrency=1,
        max_auto_retries=0,
        resume_state=resume_state,
    )
    result2 = await run_standalone_audit(
        config2,
        llm2,
        event_bus=bus2,
        on_state_sync=on_sync2,
        on_checkpoint=on_ckpt2,
    )
    listener2.cancel()
    await asyncio.gather(listener2, return_exceptions=True)

    assert result2.status == "completed"
    assert any(sentinel_hunter in p for p in llm2.seen_system_prompts)
    assert any(sentinel_critic in p for p in llm2.seen_system_prompts)
    assert any(sentinel_verifier in p for p in llm2.seen_system_prompts)

    all_persisted_run2 = json.dumps(
        {
            "checkpoints": checkpoints_run2,
            "synced": synced_run2,
            "events": events_run2,
            "result": result2.model_dump(mode="json"),
        },
        ensure_ascii=False,
    )
    for forbidden in (
        sentinel_arch,
        sentinel_hunter,
        sentinel_critic,
        sentinel_verifier,
        "SECRET_HOST_DIR_NEVER_LEAK",
    ):
        assert forbidden not in all_persisted_run2


async def test_orchestrator_fail_open_surfaces_sanitized_warning_only(tmp_path, monkeypatch):
    bad_dir = _write_pack(
        tmp_path / "SECRET_BAD_DIR_PATH",
        manifest="""
pack_id: broken
version: "1.0"
prompts:
  architect:
    file: ../escape.md
    mode: replace
""",
    )
    monkeypatch.setenv("SHADOWLENS_PACK_DIR", str(bad_dir))
    monkeypatch.setenv("SHADOWLENS_PACK_FAIL_CLOSED", "false")

    async def respond(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "slices": [],
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": [],
                            "summary": "No slices.",
                        },
                    },
                )
            ]
        assert system in prompts.HUNTER_SYSTEM_PROMPTS.values()
        return [
            (
                "complete_slice",
                {
                    "slice_id": task["slice"]["slice_id"],
                    "summary": "No findings.",
                    "triaged_signals": [],
                },
            )
        ]

    llm = _ScriptedLLM(respond)
    result = await run_standalone_audit(
        AuditPipelineConfig(
            task_id="task-fail-open",
            project_root=GOLDEN_PY,
            use_sandbox=False,
            max_concurrency=1,
            max_auto_retries=0,
        ),
        llm,
    )
    assert result.status == "completed"
    assert any("External pack disabled" in w for w in result.warnings)
    assert "SECRET_BAD_DIR_PATH" not in json.dumps(result.warnings)
    assert "../escape.md" not in json.dumps(result.warnings)


async def test_orchestrator_passes_external_sast_rules_to_baseline_and_masks_signals(
    tmp_path, monkeypatch
):
    pack_dir = _write_pack(
        tmp_path / "SECRET_SAST_HOST_ROOT",
        manifest="""
pack_id: orch-sast-pack
version: "1.0.0"
rules:
  semgrep_dirs: [rules/semgrep]
  ast_grep_dirs: [rules/ast_grep]
  mask_rule_ids: true
""",
        files={
            "rules/semgrep/custom.yml": """
rules:
  - id: secret-org-sqli-signature
    languages: [python]
    message: "Unsafe dynamic SQL detected"
    severity: ERROR
    metadata:
      cwe: ["CWE-89"]
    pattern: cur.execute($Q)
""",
            "rules/ast_grep/custom.yml": """
id: secret-org-ast-signature
language: Python
severity: warning
message: "Unsafe query builder pattern"
rule:
  pattern: cur.execute($Q)
""",
        },
    )
    monkeypatch.setenv("SHADOWLENS_PACK_DIR", str(pack_dir))
    monkeypatch.setenv("SHADOWLENS_PACK_FAIL_CLOSED", "true")

    sandboxes: list[_MockSandbox] = []

    async def handler(argv, work_files, kwargs):
        if argv[0] == "rg":
            return _exec_result(f"{DB}\0app.py\0{SERVICE}\0")
        if argv[0] in {"find", "sh"}:
            return _exec_result(exit_code=1)
        if argv[0] == "gitleaks":
            return _exec_result()
        if argv[0] == "bandit":
            return _exec_result('{"results": []}')
        if argv[0] == "semgrep":
            return _exec_result(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "secret-org-sqli-signature",
                                "path": f"/workspace/{DB}",
                                "start": {"line": 22},
                                "end": {"line": 22},
                                "extra": {
                                    "message": "Unsafe dynamic SQL detected",
                                    "severity": "ERROR",
                                    "metadata": {"cwe": ["CWE-89"]},
                                    "lines": "cur.execute(sql)",
                                },
                            }
                        ],
                        "errors": [],
                    }
                )
            )
        if argv[0] == "ast-grep":
            return _exec_result(
                json.dumps(
                    {
                        "ruleId": "secret-org-ast-signature",
                        "message": "Unsafe query builder pattern",
                        "severity": "warning",
                        "file": f"/workspace/{DB}",
                        "text": "cur.execute(sql)",
                        "range": {
                            "start": {"line": 21, "column": 8},
                            "end": {"line": 21, "column": 24},
                        },
                    }
                )
                + "\n"
            )
        return _exec_result()

    def make_sandbox(spec):
        box = _MockSandbox(handler)
        sandboxes.append(box)
        return box

    monkeypatch.setattr(orchestrator, "PersistentSandbox", make_sandbox)

    async def respond(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "slices": [],
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": [],
                            "summary": "Baseline only.",
                        },
                    },
                )
            ]
        return [
            (
                "complete_slice",
                {
                    "slice_id": task["slice"]["slice_id"],
                    "summary": "Triaged.",
                    "triaged_signals": [
                        {"signal_id": s["signal_id"], "triage_status": "false_positive"}
                        for s in task["signals"]
                    ],
                },
            )
        ]

    result = await run_standalone_audit(
        AuditPipelineConfig(
            task_id="task-orch-ext-sast",
            project_root=GOLDEN_PY,
            use_sandbox=True,
            verification_level="static",
            max_concurrency=1,
            max_auto_retries=0,
        ),
        _ScriptedLLM(respond),
    )
    assert result.status == "completed"
    assert len(sandboxes) == 1
    assert ["rm", "-rf", "/work/.ext-rules"] in sandboxes[0].commands
    assert not any(k.startswith(".ext-rules/") for k in sandboxes[0].work_files)
    assert result.signals
    assert any(s.rule_id.startswith("ext:") for s in result.signals)
    dumped = result.model_dump_json()
    assert "secret-org-sqli-signature" not in dumped
    assert "secret-org-ast-signature" not in dumped
    assert "SECRET_SAST_HOST_ROOT" not in dumped
    assert "/work/.ext-rules/" not in dumped
