"""Comprehensive tests for outbound LLM data masking, restoration, policy enforcement, and API preview."""

import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from pydantic import ValidationError

from app.api.v1.endpoints import config as config_api
from app.core.security import create_access_token
from app.db.session import get_db
from app.main import app
from app.services.audit_engine.blackboard.hard_gate import HardGateValidator
from app.services.audit_engine.blackboard.models import CandidateFinding, EvidenceStep
from app.services.llm.service import LLMService
from app.services.llm.types import LLMResponse, LLMUsage
from app.services.masking import (
    ExtraMaskPattern,
    MaskingPolicy,
    MaskingScope,
    StreamRestorer,
    mask_messages,
    mask_text,
    preview_masking,
    resolve_effective_policy,
)
from app.services.masking import policy as policy_mod

FAKE_OPENAI_KEY = "sk-proj-TestOpenAIKey1234567890abcdef"
FAKE_ANTHROPIC_KEY = "sk-ant-api03-TestAnthropicKey123456"
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_GITHUB_CLASSIC = "ghp_1234567890abcdefghij1234567890"
FAKE_GITHUB_PAT = "github_pat_11ABCDEFG0123456789_abcdefghij"
FAKE_GITLAB_TOKEN = "glpat-1234567890abcdefghij"
FAKE_GOOGLE_KEY = "AIzaSyDummyGoogleApiKey1234567890abcdef"
FAKE_GROQ_KEY = "gsk_1234567890abcdefghij1234"
FAKE_XAI_KEY = "xai-1234567890abcdefghij1234"
FAKE_SLACK_TOKEN = "xoxb-1234567890-1234567890-abcdef"
FAKE_VAULT_TOKEN = "hvs.1234567890abcdefghij"
FAKE_ALICLOUD_KEY = "LTAI5tDummyAlibabaKey1234"
FAKE_TENCENT_KEY = "AKIDDummyTencentKey123456"
FAKE_VOLC_AKLT = "AKLTDummyVolcKey1234567890"
FAKE_VOLC_AKTP = "AKTPDummyVolcKey123456789012"
FAKE_ZHIPU_KEY = "0123456789abcdef0123456789abcdef.AbCd1234Ef"
FAKE_FEISHU_WEBHOOK = "https://open.feishu.cn/open-apis/bot/v2/hook/abc123-def456"
FAKE_WECOM_WEBHOOK = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom-secret-key-123"
FAKE_DINGTALK_WEBHOOK = (
    "https://oapi.dingtalk.com/robot/send?access_token=dingtalk-secret-token-123"
)
FAKE_SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXX"
FAKE_DISCORD_WEBHOOK = "https://discord.com/api/webhooks/123456789012345678/abcdef_secret_token"
FAKE_PEM_FULL = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAtestline1234567890\n"
    "secondline+with/special=chars\n"
    "-----END RSA PRIVATE KEY-----"
)
FAKE_PEM_TRUNCATED = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdGVzdA"
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
FAKE_CN_ID_VALID = "11010519491231002X"
FAKE_CN_ID_INVALID = "110105194912310021"
FAKE_CARD_VALID = "4111111111111111"
FAKE_CARD_INVALID = "4111111111111112"


@pytest.fixture(autouse=True)
def reset_masking_settings(monkeypatch):
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", False)


def _db_with_other_config(other_config: dict | None = None):
    row = None
    if other_config is not None:
        row = SimpleNamespace(
            id="cfg-1",
            user_id="member",
            llm_config=json.dumps({}),
            other_config=json.dumps(other_config),
            created_at=None,
            updated_at=None,
        )
    db = AsyncMock()
    db.execute.return_value = MagicMock()
    db.execute.return_value.scalar_one_or_none.return_value = row
    return db


def _chunk_text(text: str, size: int) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


class TestBuiltinSecretRules:
    @pytest.mark.parametrize(
        ("sample", "secret", "expected_kind"),
        [
            (f"OPENAI_API_KEY = '{FAKE_OPENAI_KEY}'", FAKE_OPENAI_KEY, "OPENAI_KEY"),
            (f"ANTHROPIC_API_KEY = '{FAKE_ANTHROPIC_KEY}'", FAKE_ANTHROPIC_KEY, "ANTHROPIC_KEY"),
            (f"aws_id = '{FAKE_AWS_KEY}'", FAKE_AWS_KEY, "AWS_KEY"),
            (f"gh = '{FAKE_GITHUB_CLASSIC}'", FAKE_GITHUB_CLASSIC, "GITHUB_TOKEN"),
            (f"pat = '{FAKE_GITHUB_PAT}'", FAKE_GITHUB_PAT, "GITHUB_TOKEN"),
            (f"gl = '{FAKE_GITLAB_TOKEN}'", FAKE_GITLAB_TOKEN, "GITLAB_TOKEN"),
            (f"goog = '{FAKE_GOOGLE_KEY}'", FAKE_GOOGLE_KEY, "GOOGLE_API_KEY"),
            (f"groq = '{FAKE_GROQ_KEY}'", FAKE_GROQ_KEY, "GROQ_KEY"),
            (f"xai = '{FAKE_XAI_KEY}'", FAKE_XAI_KEY, "XAI_KEY"),
            (f"slack = '{FAKE_SLACK_TOKEN}'", FAKE_SLACK_TOKEN, "SLACK_TOKEN"),
            (f"vault = '{FAKE_VAULT_TOKEN}'", FAKE_VAULT_TOKEN, "VAULT_TOKEN"),
            (f"ali = '{FAKE_ALICLOUD_KEY}'", FAKE_ALICLOUD_KEY, "ALICLOUD_KEY"),
            (f"tx = '{FAKE_TENCENT_KEY}'", FAKE_TENCENT_KEY, "TENCENT_KEY"),
            (f"volc = '{FAKE_VOLC_AKLT}'", FAKE_VOLC_AKLT, "VOLC_KEY"),
            (f"volc2 = '{FAKE_VOLC_AKTP}'", FAKE_VOLC_AKTP, "VOLC_KEY"),
            (f"zhipu = '{FAKE_ZHIPU_KEY}'", FAKE_ZHIPU_KEY, "ZHIPU_KEY"),
            (f"hook = '{FAKE_FEISHU_WEBHOOK}'", FAKE_FEISHU_WEBHOOK, "WEBHOOK_URL"),
            (f"hook = '{FAKE_WECOM_WEBHOOK}'", FAKE_WECOM_WEBHOOK, "WEBHOOK_URL"),
            (f"hook = '{FAKE_DINGTALK_WEBHOOK}'", FAKE_DINGTALK_WEBHOOK, "WEBHOOK_URL"),
            (f"hook = '{FAKE_SLACK_WEBHOOK}'", FAKE_SLACK_WEBHOOK, "WEBHOOK_URL"),
            (f"hook = '{FAKE_DISCORD_WEBHOOK}'", FAKE_DISCORD_WEBHOOK, "WEBHOOK_URL"),
            (FAKE_PEM_FULL, FAKE_PEM_FULL, "PRIVATE_KEY"),
            (
                FAKE_PEM_TRUNCATED,
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "PRIVATE_KEY",
            ),
            (
                "DATABASE_URL=postgres://alice:s3cr3tPass@db.internal:5432/app",
                "alice:s3cr3tPass",
                "URL_AUTH",
            ),
            ("Authorization: Bearer tok_9876543210", "tok_9876543210", "BEARER_TOKEN"),
            ("Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz", "BASIC_AUTH"),
            (
                'Authorization: Digest username="admin", realm="api", response="abcd1234"',
                'username="admin", realm="api", response="abcd1234"',
                "DIGEST_AUTH",
            ),
            (f"token = {FAKE_JWT}", FAKE_JWT, "JWT"),
            ("Cookie: session=abc123def456", "session=abc123def456", "COOKIE"),
            ("session_id = 'sess_0123456789abcdef'", "sess_0123456789abcdef", "SESSION_TOKEN"),
            ('password = "MySecretPassword!"', "MySecretPassword!", "PASSWORD"),
            ('api_key = "custom-value-123456"', "custom-value-123456", "API_KEY"),
        ],
    )
    def test_masks_and_restores_secret_rules(self, sample, secret, expected_kind):
        policy = MaskingPolicy()
        scope = MaskingScope()
        masked, hits = mask_text(sample, policy, scope)
        assert secret not in masked
        assert any(hit.kind == expected_kind for hit in hits)
        assert scope.restore_text(masked) == sample

    @pytest.mark.parametrize(
        "sample",
        [
            "Use Bearer authentication for protected endpoints.",
            "HTTP Basic authentication is disabled in production.",
            "password = None",
            'api_key = ""',
            "api_key = ${ENV_API_KEY}",
        ],
    )
    def test_secret_negative_controls(self, sample):
        policy = MaskingPolicy()
        scope = MaskingScope()
        masked, hits = mask_text(sample, policy, scope)
        assert masked == sample
        assert hits == []


class TestBuiltinPIIRules:
    def test_pii_disabled_by_default(self):
        sample = (
            f"email=alice@example.com phone=13800138000 id={FAKE_CN_ID_VALID} "
            f"card={FAKE_CARD_VALID} ip=192.168.1.25"
        )
        policy = MaskingPolicy(personal=False, categories={"privateIp": True})
        masked, hits = mask_text(sample, policy, MaskingScope())
        assert masked == sample
        assert hits == []

    def test_pii_rules_and_validators(self):
        sample = (
            f"email=alice@example.com phone=13800138000 "
            f"valid_id={FAKE_CN_ID_VALID} bad_id={FAKE_CN_ID_INVALID} "
            f"valid_card={FAKE_CARD_VALID} bad_card={FAKE_CARD_INVALID} "
            f"host=10.20.30.40 version 10.0.1.2"
        )
        policy = MaskingPolicy(personal=True, categories={"privateIp": True})
        scope = MaskingScope()
        masked, hits = mask_text(sample, policy, scope)
        kinds = {hit.kind for hit in hits}
        assert {"EMAIL", "PHONE", "ID_CARD", "BANK_CARD", "PRIVATE_IP"} <= kinds
        assert "alice@example.com" not in masked
        assert "13800138000" not in masked
        assert FAKE_CN_ID_VALID not in masked
        assert FAKE_CN_ID_INVALID in masked
        assert FAKE_CARD_VALID not in masked
        assert FAKE_CARD_INVALID in masked
        assert "10.20.30.40" not in masked
        assert "version 10.0.1.2" in masked
        assert scope.restore_text(masked) == sample


class TestCustomWordsAllowlistAndExtraPatterns:
    def test_custom_words_case_and_whole_word(self):
        text = "AcmeCore and acmecore and myacmecore_extra"
        exact_policy = MaskingPolicy(words=["AcmeCore"], wordsAnyCase=False, wordsWhole=False)
        masked, _ = mask_text(text, exact_policy, MaskingScope())
        assert "AcmeCore" not in masked
        assert "acmecore" in masked
        assert "myacmecore_extra" in masked

        whole_any_policy = MaskingPolicy(words=["AcmeCore"], wordsAnyCase=True, wordsWhole=True)
        scope = MaskingScope()
        masked_whole, _ = mask_text(text, whole_any_policy, scope)
        parts = masked_whole.split(" and ")
        assert parts[0] != "AcmeCore"
        assert parts[1] != "acmecore"
        assert parts[2] == "myacmecore_extra"
        assert scope.restore_text(masked_whole) == text

    def test_wildcard_allowlist_skips_matching_value(self):
        sample = f"k1 = '{FAKE_OPENAI_KEY}' k2 = 'sk-proj-allowed_example_123456'"
        policy = MaskingPolicy(allow=["sk-proj-allowed_*"])
        masked, _ = mask_text(sample, policy, MaskingScope())
        assert FAKE_OPENAI_KEY not in masked
        assert "sk-proj-allowed_example_123456" in masked

    def test_extra_patterns_gated_by_operator_env(self, monkeypatch):
        raw = {"extraPatterns": [{"kind": "emp_id", "pattern": r"EMP-\d{6}"}]}
        sample = "owner=EMP-123456"

        policy_blocked, enforcement_blocked, _ = resolve_effective_policy(raw)
        assert enforcement_blocked.allow_custom_regex is False
        assert policy_blocked.extra_patterns == []
        masked_blocked, _ = mask_text(sample, policy_blocked, MaskingScope())
        assert masked_blocked == sample

        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", True)
        policy_allowed, enforcement_allowed, _ = resolve_effective_policy(raw)
        assert enforcement_allowed.allow_custom_regex is True
        scope = MaskingScope()
        masked_allowed, hits = mask_text(sample, policy_allowed, scope)
        assert "EMP-123456" not in masked_allowed
        assert hits[0].kind == "EMP_ID"
        assert hits[0].by == "extra:emp_id"
        assert scope.restore_text(masked_allowed) == sample

    @pytest.mark.parametrize("pattern", ["(a+)+", "(.*)*", "(.+)+", "(a{2,})+x"])
    def test_nested_quantifier_redos_rejected(self, pattern):
        with pytest.raises(ValidationError, match="nested quantifiers"):
            ExtraMaskPattern(kind="bad_re", pattern=pattern)


class TestDeterminismShapeAndLRU:
    def test_same_scope_is_deterministic_and_distinct_across_scopes(self):
        policy = MaskingPolicy()
        scope_a = MaskingScope()
        scope_b = MaskingScope()
        first, _ = mask_text(f"a={FAKE_OPENAI_KEY}", policy, scope_a)
        second, _ = mask_text(f"b={FAKE_OPENAI_KEY}", policy, scope_a)
        other, _ = mask_text(f"a={FAKE_OPENAI_KEY}", policy, scope_b)
        assert first.split("=", 1)[1] == second.split("=", 1)[1]
        assert first != other

    def test_cross_turn_known_span_masking(self):
        policy = MaskingPolicy()
        scope = MaskingScope()
        secret = "SuperSecretToken9876"
        first_masked, first_hits = mask_text(f'api_key = "{secret}"', policy, scope)
        assert first_hits and secret not in first_masked
        second_masked, second_hits = mask_text(f"echoing bare value {secret} here", policy, scope)
        assert secret not in second_masked
        assert second_hits[0].by == "known"
        assert scope.restore_text(second_masked) == f"echoing bare value {secret} here"

    def test_shape_preserves_format_and_restores_exact_value(self):
        policy = MaskingPolicy(shape=True)
        scope = MaskingScope()
        text = f"key = '{FAKE_OPENAI_KEY}'\n"
        masked, hits = mask_text(text, policy, scope)
        placeholder = hits[0].placeholder
        assert placeholder != FAKE_OPENAI_KEY
        assert placeholder.startswith("sk-proj-")
        assert len(placeholder) == len(FAKE_OPENAI_KEY)
        assert not placeholder.startswith("{{")
        for orig_ch, stand_ch in zip(FAKE_OPENAI_KEY, placeholder, strict=True):
            assert orig_ch.isupper() == stand_ch.isupper()
            assert orig_ch.islower() == stand_ch.islower()
            assert orig_ch.isdigit() == stand_ch.isdigit()
        assert scope.restore_text(masked) == text

    def test_lru_eviction_keeps_internal_maps_consistent(self):
        scope = MaskingScope(max_values=2)
        p1 = scope.placeholder_for("OPENAI_KEY", "sk-proj-FirstKey000000000001", shape=True)
        p2 = scope.placeholder_for("OPENAI_KEY", "sk-proj-SecondKey00000000002", shape=True)
        # Touch p1 so p2 becomes least-recently used.
        assert scope.placeholder_for("OPENAI_KEY", "sk-proj-FirstKey000000000001", shape=True) == p1
        p3 = scope.placeholder_for("API_KEY", "third-secret-value-000000003", shape=False)

        assert scope.count == 2
        assert len(scope._placeholder_to_raw) == 2
        assert len(scope._raw_to_placeholder) == 2
        assert len(scope._token_to_kind) == 2
        assert p2 not in scope._shapes
        assert "sk-proj-SecondKey00000000002" not in scope._known
        assert scope.restore_text(p1) == "sk-proj-FirstKey000000000001"
        assert scope.restore_text(p2) == p2
        assert scope.restore_text(p3) == "third-secret-value-000000003"


class TestStreamRestorerAndJsonSafety:
    @pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 13])
    @pytest.mark.parametrize("use_shape", [False, True])
    def test_stream_restorer_across_chunk_sizes(self, chunk_size, use_shape):
        policy = MaskingPolicy(shape=use_shape)
        scope = MaskingScope()
        original = f"prefix {FAKE_OPENAI_KEY} middle {FAKE_AWS_KEY} suffix"
        masked, _ = mask_text(original, policy, scope)
        restorer = StreamRestorer(scope)
        rebuilt = "".join(restorer.feed(chunk) for chunk in _chunk_text(masked, chunk_size))
        rebuilt += restorer.flush()
        assert rebuilt == original

    def test_tool_call_arguments_json_safe_restoration_with_pem_quotes_and_backslashes(self):
        policy = MaskingPolicy(words=['quoted"path\\secret'])
        scope = MaskingScope()
        pem_with_escapes = f'{FAKE_PEM_FULL}\n# note: "quoted" \\ path'
        raw_args = json.dumps({"key": pem_with_escapes, "note": 'quoted"path\\secret'})
        tool_calls = [
            {"id": "tc_1", "type": "function", "function": {"name": "store", "arguments": raw_args}}
        ]
        masked_msgs, count = mask_messages(
            [{"role": "assistant", "content": "", "tool_calls": tool_calls}],
            policy,
            scope,
        )
        assert count >= 2
        masked_args = masked_msgs[0]["tool_calls"][0]["function"]["arguments"]
        assert FAKE_PEM_FULL not in masked_args
        assert 'quoted"path\\secret' not in masked_args
        # Masked arguments remain valid JSON.
        json.loads(masked_args)

        restored_args = scope.restore_json_string(masked_args)
        parsed = json.loads(restored_args)
        assert parsed["key"] == pem_with_escapes
        assert parsed["note"] == 'quoted"path\\secret'

        # Partial/invalid JSON fallback still escapes newlines/quotes/backslashes.
        placeholder = scope.placeholder_for("PRIVATE_KEY", FAKE_PEM_FULL)
        partial = f'{{"key": "{placeholder}", "broken":'
        restored_partial = scope.restore_json_string(partial)
        assert "\\n" in restored_partial
        assert "\n" not in restored_partial


class TestLLMServiceIntegration:
    def _make_service(self, *, provider: str = "openai", base_url: str | None = None):
        cfg = {
            "llmConfig": {
                "llmProvider": provider,
                "llmApiKey": "provider-key-not-source-secret",
                "llmModel": "gpt-4o-mini",
            },
            "otherConfig": {"outputLanguage": "en-US"},
        }
        if base_url is not None:
            cfg["llmConfig"]["llmBaseUrl"] = base_url
        return LLMService(cfg)

    async def test_analyze_code_masks_request_restores_findings_aligns_hard_gate_and_logs_cleanly(
        self, tmp_path, caplog
    ):
        source = f'def connect():\n    api_key = "{FAKE_OPENAI_KEY}"\n    return api_key\n'
        (tmp_path / "app.py").write_text(source, encoding="utf-8")
        service = self._make_service()
        seen_requests = []

        class FakeAdapter:
            async def complete(self, request):
                seen_requests.append(request)
                user_text = request.messages[1].content
                assert FAKE_OPENAI_KEY not in user_text
                masked_line = next(line for line in user_text.splitlines() if "api_key =" in line)
                placeholder = masked_line.split('"', 2)[1]
                payload = {
                    "issues": [
                        {
                            "type": "security",
                            "severity": "high",
                            "title": "Hardcoded key",
                            "description": f"Found {placeholder}",
                            "suggestion": "Use env var",
                            "line": 2,
                            "code_snippet": f'    api_key = "{placeholder}"',
                        }
                    ],
                    "quality_score": 40,
                }
                return LLMResponse(content=json.dumps(payload), usage=LLMUsage(1, 1, 2))

        service.adapter_factory = lambda _cfg: FakeAdapter()
        with caplog.at_level(logging.DEBUG, logger="app.services.llm.service"):
            result = await service.analyze_code(source, "python")

        assert len(seen_requests) == 1
        issue = result["issues"][0]
        assert FAKE_OPENAI_KEY in issue["description"]
        assert issue["code_snippet"] == f'    api_key = "{FAKE_OPENAI_KEY}"'
        assert FAKE_OPENAI_KEY not in caplog.text

        finding = CandidateFinding(
            finding_id="f-1",
            author_agent_id="agent-1",
            title=issue["title"],
            vulnerability_type="hardcoded_secret",
            severity="high",
            file_path="app.py",
            line_start=2,
            line_end=2,
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="app.py",
                    line_start=2,
                    line_end=2,
                    code_snippet=issue["code_snippet"],
                    explanation=issue["description"],
                )
            ],
        )
        passed, errors, _repairs = HardGateValidator(tmp_path).validate(finding)
        assert passed, errors

    async def test_analyze_code_with_custom_prompt(self):
        source = f'token = "{FAKE_ANTHROPIC_KEY}"'
        service = self._make_service()

        class FakeAdapter:
            async def complete(self, request):
                user_text = request.messages[1].content
                assert FAKE_ANTHROPIC_KEY not in user_text
                placeholder = user_text.split('"', 2)[1]
                return LLMResponse(
                    content=json.dumps(
                        {
                            "issues": [
                                {
                                    "type": "security",
                                    "severity": "critical",
                                    "title": "Exposed Anthropic key",
                                    "description": placeholder,
                                    "line": 1,
                                    "code_snippet": f'token = "{placeholder}"',
                                }
                            ],
                            "quality_score": 20,
                        }
                    )
                )

        service.adapter_factory = lambda _cfg: FakeAdapter()
        result = await service.analyze_code_with_custom_prompt(
            source, "python", "Audit secrets", output_language="en"
        )
        assert result["issues"][0]["description"] == FAKE_ANTHROPIC_KEY

    async def test_chat_completion_and_raw_restore_content_reasoning_and_tool_calls(self):
        service = self._make_service()

        class FakeAdapter:
            async def complete(self, request):
                content = request.messages[0].content
                assert FAKE_PEM_FULL not in content
                placeholder = content.strip()
                return LLMResponse(
                    content=f"saw {placeholder}",
                    reasoning_content=f"thinking about {placeholder}",
                    finish_reason="tool_calls",
                    usage=LLMUsage(10, 5, 15),
                    tool_calls=[
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "write_key",
                                "arguments": json.dumps({"pem": placeholder}),
                            },
                        }
                    ],
                )

        service.adapter_factory = lambda _cfg: FakeAdapter()
        res = await service.chat_completion([{"role": "user", "content": FAKE_PEM_FULL}])
        assert res["content"] == f"saw {FAKE_PEM_FULL}"
        assert res["reasoning_content"] == f"thinking about {FAKE_PEM_FULL}"
        assert json.loads(res["tool_calls"][0]["function"]["arguments"])["pem"] == FAKE_PEM_FULL

        raw_res = await service.chat_completion_raw([{"role": "user", "content": FAKE_PEM_FULL}])
        assert raw_res["content"] == f"saw {FAKE_PEM_FULL}"

    async def test_chat_completion_stream_restores_split_tokens_reasoning_and_tool_calls(self):
        service = self._make_service()

        class FakeAdapter:
            async def stream_complete(self, request):
                user_text = request.messages[0].content
                assert FAKE_OPENAI_KEY not in user_text
                placeholder = user_text.strip()
                full_content = f"key={placeholder}!"
                full_reasoning = f"check {placeholder}"
                for part in _chunk_text(full_content, 3):
                    yield {"type": "token", "content": part}
                for part in _chunk_text(full_reasoning, 2):
                    yield {"type": "reasoning", "content": part}
                yield {
                    "type": "done",
                    "content": "",
                    "reasoning_content": "",
                    "finish_reason": "stop",
                    "tool_calls": [
                        {
                            "id": "call_s",
                            "type": "function",
                            "function": {
                                "name": "report",
                                "arguments": json.dumps({"k": placeholder}),
                            },
                        }
                    ],
                }

        service.adapter_factory = lambda _cfg: FakeAdapter()
        events = [
            event
            async for event in service.chat_completion_stream(
                [{"role": "user", "content": FAKE_OPENAI_KEY}]
            )
        ]
        done = events[-1]
        assert done["type"] == "done"
        assert done["content"] == f"key={FAKE_OPENAI_KEY}!"
        assert done["reasoning_content"] == f"check {FAKE_OPENAI_KEY}"
        assert json.loads(done["tool_calls"][0]["function"]["arguments"])["k"] == FAKE_OPENAI_KEY
        streamed = "".join(e["content"] for e in events if e["type"] == "token")
        assert streamed == f"key={FAKE_OPENAI_KEY}!"

    def test_parse_json_error_log_redacts_secrets(self, caplog):
        service = self._make_service()
        raw_bad_json = f"not json at all {FAKE_OPENAI_KEY} password=SuperBadPassword!"
        with caplog.at_level(logging.ERROR, logger="app.services.llm.service"):
            with pytest.raises(ValueError):
                service._parse_json(raw_bad_json)
        assert FAKE_OPENAI_KEY not in caplog.text
        assert "SuperBadPassword!" not in caplog.text
        assert "[REDACTED]" in caplog.text


class TestAdminEnforcementModes:
    def test_force_mode_blocks_disable_and_allowlist_for_secrets(self, monkeypatch):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "force")
        policy, enforcement, forced_secrets = resolve_effective_policy(
            {
                "enabled": False,
                "secrets": False,
                "categories": {
                    "credentials": False,
                    "privateKeys": False,
                    "authorization": False,
                    "webhooks": False,
                },
                "allow": [FAKE_OPENAI_KEY, "sk-proj-*"],
                "skipTrustedLocal": True,
            },
            base_url="http://localhost:11434/v1",
        )
        assert enforcement.mode == "force"
        assert enforcement.locked is True
        assert forced_secrets is True
        assert policy.enabled is True
        assert policy.secrets is True
        assert policy.categories.credentials is True
        assert policy.categories.private_keys is True
        assert policy.categories.authorization is True
        assert policy.categories.webhooks is True

        masked, _ = mask_text(
            f"k={FAKE_OPENAI_KEY}", policy, MaskingScope(), forced_secrets=forced_secrets
        )
        assert FAKE_OPENAI_KEY not in masked

    def test_disabled_mode_turns_off_masking_even_with_force_pii(self, monkeypatch):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "disabled")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)
        policy, enforcement, forced_secrets = resolve_effective_policy({"enabled": True})
        assert enforcement.mode == "disabled"
        assert enforcement.locked is True
        assert forced_secrets is False
        assert policy.enabled is False
        sample = f"{FAKE_OPENAI_KEY} alice@example.com"
        masked, hits = mask_text(sample, policy, MaskingScope(), forced_secrets=forced_secrets)
        assert masked == sample
        assert hits == []

    def test_force_pii_enables_pii_categories(self, monkeypatch):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)
        policy, enforcement, _ = resolve_effective_policy(
            {
                "personal": False,
                "categories": {"email": False, "phone": False, "idCard": False, "bankCard": False},
            }
        )
        assert enforcement.force_pii is True
        assert policy.personal is True
        assert policy.categories.email is True
        assert policy.categories.phone is True
        assert policy.categories.id_card is True
        assert policy.categories.bank_card is True

    @pytest.mark.parametrize(
        ("allow_env", "base_url", "expected_enabled"),
        [
            (False, "http://localhost:11434/v1", True),
            (True, "http://localhost:11434/v1", False),
            (True, "http://127.0.0.1:11434/v1", False),
            (True, "http://[::1]:11434/v1", False),
            (True, "https://api.openai.com/v1", True),
        ],
    )
    def test_local_bypass_requires_env_and_loopback_endpoint(
        self, monkeypatch, allow_env, base_url, expected_enabled
    ):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", allow_env)
        policy, enforcement, _ = resolve_effective_policy(
            {"skipTrustedLocal": True}, base_url=base_url
        )
        assert enforcement.allow_local_bypass is allow_env
        assert policy.enabled is expected_enabled


class TestConfigMaskingEndpoints:
    async def test_masking_preview_auth_headers_validation_and_redaction(self, monkeypatch):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.post(
                "/api/v1/config/masking-preview", json={"text": FAKE_OPENAI_KEY}
            )
            assert unauth.status_code in {401, 403}

        fake_user = SimpleNamespace(id="member", is_active=True)
        app.dependency_overrides[get_db] = lambda: _db_with_other_config(
            {"maskingConfig": {"enabled": True, "words": ["SavedSecretWord"]}}
        )
        app.dependency_overrides[config_api.deps.get_current_user] = lambda: fake_user
        try:
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://test",
                headers={"Authorization": f"Bearer {create_access_token('member')}"},
            ) as client:
                too_large = await client.post(
                    "/api/v1/config/masking-preview",
                    json={"text": "a" * (32 * 1024 + 1)},
                )
                assert too_large.status_code == 413

                invalid_cfg = await client.post(
                    "/api/v1/config/masking-preview",
                    json={
                        "text": "hello",
                        "maskingConfig": {"extraPatterns": [{"kind": "bad", "pattern": "(a+)+"}]},
                    },
                )
                assert invalid_cfg.status_code == 422

                ok = await client.post(
                    "/api/v1/config/masking-preview",
                    json={"text": f"token = '{FAKE_OPENAI_KEY}'"},
                )
                assert ok.status_code == 200
                assert ok.headers["cache-control"] == "no-store"
                data = ok.json()
                assert data["roundtripOk"] is True
                assert data["count"] >= 1
                assert FAKE_OPENAI_KEY not in json.dumps(data)

                saved = await client.post(
                    "/api/v1/config/masking-preview",
                    json={"text": "contains SavedSecretWord"},
                )
                assert saved.status_code == 200
                assert "SavedSecretWord" not in saved.json()["masked"]

                defaults = await client.get("/api/v1/config/defaults")
                assert defaults.status_code == 200
                assert "maskingConfig" in defaults.json()["otherConfig"]

                me = await client.get("/api/v1/config/me")
                assert me.status_code == 200
                me_data = me.json()
                assert "maskingConfig" in me_data["otherConfig"]
                assert "maskingEnforcement" in me_data
                assert me_data["maskingEnforcement"]["mode"] == "default"

                # Checked last so all endpoint checks run before flagging missing header on 413.
                assert too_large.headers.get("cache-control") == "no-store"
        finally:
            app.dependency_overrides.clear()


def test_benchmark_200kb_source_file_under_budget():
    chunk = (
        "def process_item(idx: int) -> dict:\n"
        "    # Normal application logic without secrets\n"
        "    return {'id': idx, 'name': f'item-{idx}', 'status': 'active'}\n\n"
    )
    large_code = (chunk * ((200 * 1024) // len(chunk) + 1))[: 200 * 1024]
    large_code += f'\nAPI_KEY = "{FAKE_OPENAI_KEY}"\n'
    policy = MaskingPolicy(personal=True, categories={"privateIp": True})
    scope = MaskingScope()
    started = time.perf_counter()
    masked, hits = mask_text(large_code, policy, scope)
    elapsed = time.perf_counter() - started
    assert FAKE_OPENAI_KEY not in masked
    assert hits
    assert elapsed < 0.25, f"200KB masking took {elapsed:.3f}s (budget 0.25s)"


def test_preview_masking_helper_reports_roundtrip_and_hides_raw_secret():
    res = preview_masking(f"url=https://user:pw123@db.local/app key={FAKE_AWS_KEY}", None)
    assert res.roundtrip_ok is True
    assert res.count == 2
    dumped = json.dumps(res.model_dump(by_alias=True))
    assert "user:pw123" not in dumped
    assert FAKE_AWS_KEY not in dumped
