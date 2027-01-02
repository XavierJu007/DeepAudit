"""Wave 11 deterministic security fuzz/stress suite for masking, ReDoS guards, and redaction.

Targets:
- app/services/masking/policy.py
- app/services/masking/engine.py (+ scope.py MaskingScope & StreamRestorer)
- app/services/audit_engine/variant_sweeper.py
- app/utils/redaction.py
- app/services/audit_engine/persistence_store/events_and_artifacts.py

All randomized corpora use ``random.Random(20270102)`` with zero external deps and zero network IO.
"""

from __future__ import annotations

import codecs
import dataclasses
import json
import random
import re
import string
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.models.agent_task import (
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import persistence, variant_sweeper
from app.services.audit_engine.persistence_store.events_and_artifacts import (
    build_json_report,
    build_markdown_report,
    stream_activity_log,
)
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
from app.utils.redaction import redact_log_value, redact_secrets

SEED = 20270102
REDOS_BUDGET_MS = 50.0

_ALNUM = string.ascii_letters + string.digits
_HEX = "0123456789abcdef"
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_URLSAFE = string.ascii_letters + string.digits + "_-"


@pytest.fixture(autouse=True)
def _reset_masking_policy_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", False)


# ---------------------------------------------------------------------------
# Deterministic synthetic secret & UTF-8 generators
# ---------------------------------------------------------------------------


def _rand_str(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choices(alphabet, k=length))


def _make_synthetic_secrets(rng: random.Random, *, short_jwt: bool = False) -> dict[str, str]:
    """Synthesize deterministic fake secrets spanning all built-in masking & redaction rules."""
    jwt_h = "eyJ" + _rand_str(rng, _URLSAFE, 14 if short_jwt else 28)
    jwt_p = "eyJ" + _rand_str(rng, _URLSAFE, 16 if short_jwt else 36)
    jwt_s = _rand_str(rng, _URLSAFE, 16 if short_jwt else 32)
    url_pass = "Pw" + _rand_str(rng, _ALNUM, 14)
    return {
        "openai": f"sk-proj-{_rand_str(rng, _ALNUM, 24)}",
        "anthropic": f"sk-ant-api03-{_rand_str(rng, _ALNUM, 22)}",
        "openrouter": f"sk-or-v1-{_rand_str(rng, _HEX, 24)}",
        "github_classic": f"ghp_{_rand_str(rng, _ALNUM, 32)}",
        "github_pat": f"github_pat_{_rand_str(rng, _ALNUM, 26)}",
        "gitlab": f"glpat-{_rand_str(rng, _URLSAFE, 20)}",
        "aws": f"AKIA{_rand_str(rng, _UPPER_ALNUM, 16)}",
        "google": f"AIza{_rand_str(rng, _URLSAFE, 35)}",
        "groq": f"gsk_{_rand_str(rng, _ALNUM, 24)}",
        "xai": f"xai-{_rand_str(rng, _URLSAFE, 24)}",
        "alicloud": f"LTAI{_rand_str(rng, _ALNUM, 20)}",
        "tencent": f"AKID{_rand_str(rng, _ALNUM, 20)}",
        "volc_aklt": f"AKLT{_rand_str(rng, _URLSAFE, 22)}",
        "volc_aktp": f"AKTP{_rand_str(rng, _ALNUM, 24)}",
        "zhipu": f"{_rand_str(rng, _HEX, 32)}.{_rand_str(rng, _ALNUM, 12)}",
        "slack_tok": f"xoxb-{_rand_str(rng, string.digits, 10)}-{_rand_str(rng, _ALNUM, 14)}",
        "vault_tok": f"hvs.{_rand_str(rng, _URLSAFE, 20)}",
        "jwt": f"{jwt_h}.{jwt_p}.{jwt_s}",
        "url_pass": url_pass,
        "url_cred": f"https://svcuser:{url_pass}@git.internal.local/org/repo.git",
        "feishu_hook": f"https://open.feishu.cn/open-apis/bot/v2/hook/{_rand_str(rng, _URLSAFE, 18)}",
        "wecom_hook": (
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?"
            f"debug=1&key={_rand_str(rng, _URLSAFE, 18)}"
        ),
        "dingtalk_hook": (
            f"https://oapi.dingtalk.com/robot/send?v=1&access_token={_rand_str(rng, _URLSAFE, 18)}"
        ),
        "slack_hook": (
            f"https://hooks.slack.com/services/T{_rand_str(rng, _UPPER_ALNUM, 8)}"
            f"/B{_rand_str(rng, _UPPER_ALNUM, 8)}/{_rand_str(rng, _ALNUM, 16)}"
        ),
        "discord_hook": (
            f"https://discord.com/api/webhooks/{_rand_str(rng, string.digits, 16)}"
            f"/{_rand_str(rng, _URLSAFE, 22)}"
        ),
        "pem_body": f"MIIE{_rand_str(rng, _ALNUM, 28)}",
        "bearer": f"tok_{_rand_str(rng, _ALNUM, 20)}",
        "basic": f"dXNlcj{_rand_str(rng, _ALNUM, 18)}",
        "cookie_val": f"sess_{_rand_str(rng, _ALNUM, 18)}",
        "password": f"P4ss!{_rand_str(rng, _ALNUM, 12)}",
        "api_key": f"ak_{_rand_str(rng, _ALNUM, 20)}",
    }


def _make_pem(body: str, *, truncated: bool = False) -> str:
    if truncated:
        return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}"
    return f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"


def _utf8_byte_split(raw: bytes, chunk_size: int) -> list[bytes]:
    return [raw[i : i + chunk_size] for i in range(0, len(raw), chunk_size)]


def _random_byte_splits(rng: random.Random, raw: bytes, max_chunk: int = 24) -> list[bytes]:
    chunks: list[bytes] = []
    idx = 0
    n = len(raw)
    while idx < n:
        if rng.random() < 0.08:
            chunks.append(b"")
        step = rng.randint(1, max_chunk)
        chunks.append(raw[idx : idx + step])
        idx += step
    return chunks


def _stream_restore_utf8_bytes(scope: MaskingScope, chunks: list[bytes]) -> str:
    decoder = codecs.getincrementaldecoder("utf-8")()
    restorer = StreamRestorer(scope)
    parts: list[str] = []
    for raw_chunk in chunks:
        decoded = decoder.decode(raw_chunk, final=False)
        parts.append(restorer.feed(decoded))
    tail = decoder.decode(b"", final=True)
    if tail:
        parts.append(restorer.feed(tail))
    parts.append(restorer.flush())
    return "".join(parts)


# ---------------------------------------------------------------------------
# 1. Adversarial ReDoS corpus & grammar fuzzer (policy.py & variant_sweeper.py)
# ---------------------------------------------------------------------------


_ADVERSARIAL_REDOS_CORPUS: tuple[str, ...] = (
    # Nested * / +
    "(a+)+!",
    "(a*)+!",
    "(a+)*!",
    "(a*)*!",
    "(.+)+!",
    "(.*)*!",
    "(a+?)+!",
    "(a*?)*!",
    "(a++)+!",
    "(a*+)*!",
    # Nested ? and {0,1} / {,1}
    "(a?)+!",
    "(a?a?)+!",
    "([a-z]?[a-z])+!",
    "([a-z]?[a-z]?)+!",
    "([a-z]??[a-z])+!",
    "([a-z]?+[a-z])+!",
    "([a-z]{0,1}[a-z])+!",
    "([a-z]{0,1}[a-z]{0,1})+!",
    "([a-z]{,1}[a-z]{,1})+!",
    "(a?){2,}!",
    "(a{0,1}){2,}!",
    "(a{,1}){2,}!",
    "(a?){2,5}!",
    "(a{0,1}){1,3}!",
    "([a-z]?[a-z]){2}!",
    # Bounded inner repeats with outer repeat
    "([a-z]{0,2}[a-z])+!",
    "([a-z]{1,2}[a-z])+!",
    "([a-z]{2}[a-z])+!",
    "(?:a{1,2})*!",
    "(?:a{0,2})+!",
    "(?:a{2})*!",
    "(a{2,})+!",
    "(a{1,}){1,}!",
    # Multi-level nesting, non-capturing, named, and scoped flag groups
    "((a+))+!",
    "((a?b)?)+!",
    "((a{0,1}b)+)+!",
    "(?:a?a?)+!",
    "(?i:a?a?)+!",
    "(?P<tok>a?a?)+!",
    "((?:a|aa))+!",
    "(?i:(?:a+))+!",
    # Quantified alternations
    "(a|a)+!",
    "(a|aa)+!",
    "(a|aa)*!",
    "(?:a|ab|abc)+!",
    "(a|a){2,}!",
    "(a|aa){1,4}!",
    "([a-z]|[a-z0-9])+!",
    "(?P<alt>foo|foobar)+!",
    # Adjacent unbounded quantifiers
    ".*.*!",
    ".+.+!",
    "a*a*!",
    "a+a+!",
    "a+a*!",
    "a*a+!",
    "a+b*!",
    "a*b+!",
    "[a-z]+[a-z]+!",
    r"\w+\w+!",
    r"\d+\d*!",
    "a{1,}a{1,}!",
    "a{2,}b{0,}!",
    "a{0,}a{1,}!",
    r"\w+\b\w+!",
    r"\w+\B\w+!",
    "a*^a*!",
    "a*$a*!",
    "([a-z])+a+!",
    "(a)+b*!",
    # (?x) verbose whitespace & '#' comment bypasses
    "(?x)(a+) +!",
    "(?x)#[\n(a+ ) + !#]",
    "(?x)a* a* a* a* a* a* a*!",
    "(?ix:(a+) +!)",
    "(?x-i:(a+) +!)",
    # (?#...) comments hiding '[' or quantifiers
    "((?#[)a+)+!",
    "(a+)(?#comment)+!",
    "a(?#c)*a(?#c)*!",
    r"((?#\))a+)+!",
    "((?#[)(a?a?)+(?#]))!",
    # Nullable / grouped atoms between unbounded quantifiers
    "a*b?a*b?a*b?a*b?a*b?a*b?a*!",
    "a*(?:)a*(?:)a*(?:)a*(?:)a*(?:)a*(?:)a*!",
    "(?:a+)(?:a+)(?:a+)(?:a+)(?:a+)(?:a+)(?:a+)!",
    "a*b{0,2}a*!",
    "a*(?:b|)a*!",
    "(?:a+b?)(?:c?a+)!",
    "a*(?=b)a*!",
    "a*(?i)a*!",
    "(?:a+|b)(?:c|a+)!",
    # Cox optional / alternation exponential chains
    "a?" * 24 + "a" * 24,
    "a{0,1}" * 24 + "a" * 24,
    "(a|a)" * 23 + "!",
    "(a|a|a)" * 10 + "!",
    "a{0,2}" * 10 + "a" * 10 + "!",
    "(?:a|)" * 20 + "!",
)


def _generate_adversarial_regex(rng: random.Random) -> str:
    """Build deterministic adversarial regex candidates targeting ReDoS guards."""
    atoms = ["a", "[a-z]", "[a-z0-9]", r"\w", r"\d", "."]
    inner_quants = ["?", "??", "?+", "{0,1}", "{,1}", "{0,2}", "{1,2}", "{2}", "*", "+", "*?", "+?"]
    outer_quants = ["+", "*", "+?", "*?", "{2,}", "{1,}", "{2,5}", "{2}"]
    unbounded_quants = ["+", "*", "+?", "*?", "{1,}", "{2,}", "{0,}"]
    group_wrappers = [
        lambda s: f"({s})",
        lambda s: f"(?:{s})",
        lambda s: f"(?i:{s})",
        lambda s: f"(?P<g{rng.randint(0, 9)}>{s})",
    ]
    kind = rng.choice(
        [
            "nested_quant",
            "nested_opt",
            "quant_alt",
            "adj_unbounded",
            "deep_nested",
            "safe_or_borderline",
        ]
    )
    wrap = rng.choice(group_wrappers)
    if kind == "nested_quant":
        body = f"{rng.choice(atoms)}{rng.choice(inner_quants)}"
        if rng.random() < 0.5:
            body += rng.choice(atoms)
        return f"{wrap(body)}{rng.choice(outer_quants)}!"
    if kind == "nested_opt":
        q1 = rng.choice(["?", "{0,1}", "{,1}", "??", "?+"])
        q2 = rng.choice(["", "?", "{0,1}", "{,1}"])
        body = f"{rng.choice(atoms)}{q1}{rng.choice(atoms)}{q2}"
        return f"{wrap(body)}{rng.choice(outer_quants)}!"
    if kind == "quant_alt":
        a1 = rng.choice(["a", "ab", "[a-z]", r"\w"])
        a2 = rng.choice(["aa", "a", "abc", "[a-z0-9]"])
        return f"{wrap(f'{a1}|{a2}')}{rng.choice(outer_quants)}!"
    if kind == "adj_unbounded":
        sep = rng.choice(["", r"\b", r"\B", "^", "$"])
        a1 = rng.choice(atoms)
        a2 = rng.choice(atoms)
        q1 = rng.choice(unbounded_quants)
        q2 = rng.choice(unbounded_quants)
        return f"{a1}{q1}{sep}{a2}{q2}!"
    if kind == "deep_nested":
        inner = wrap(f"{rng.choice(atoms)}{rng.choice(inner_quants)}")
        outer = wrap(f"{inner}{rng.choice(['', '?', '{0,1}'])}")
        return f"{outer}{rng.choice(outer_quants)}!"
    # Borderline / safe patterns: single group without inner ambiguity or unquantified alternation
    prefix = rng.choice(["EMP", "TOK", "KEY", "REQ", "ID"])
    alt = rng.choice([f"(?:{prefix}|ALT)", f"(?:{prefix})?", r"[A-Z]{2,4}"])
    tail = rng.choice([r"-\d{4,8}", r"_[a-z0-9]{1,16}", r"\.[a-z]{2,8}"])
    return f"{alt}{tail}"


class TestAdversarialReDoSGuards:
    @pytest.mark.parametrize("pattern", _ADVERSARIAL_REDOS_CORPUS)
    def test_adversarial_redos_corpus_rejected_by_policy_and_sweeper(self, pattern: str) -> None:
        with pytest.raises(ValidationError, match="nested quantifiers"):
            ExtraMaskPattern(kind="redos_corpus", pattern=pattern)
        with pytest.raises(ValueError, match="unsafe nested quantifiers"):
            variant_sweeper.validate_custom_pattern(pattern, allow_ast_grep=False)

    def test_randomized_adversarial_regex_fuzz_rejected_or_under_50ms(self) -> None:
        rng = random.Random(SEED)
        attack_inputs = [
            "a" * 36 + "?",
            "ab" * 18 + "!",
            "0123456789" * 4 + "?",
            "foo" * 12 + "bar?",
        ]
        policy_rejected = 0
        sweeper_rejected = 0
        total = 200

        for idx in range(total):
            pat = _generate_adversarial_regex(rng)
            try:
                ExtraMaskPattern(kind=f"fuzz_{idx % 16}", pattern=pat)
                pol_accepted = True
            except ValidationError:
                pol_accepted = False
                policy_rejected += 1

            try:
                variant_sweeper.validate_custom_pattern(pat, allow_ast_grep=False)
                swp_accepted = True
            except ValueError:
                swp_accepted = False
                sweeper_rejected += 1

            if pol_accepted or swp_accepted:
                compiled = re.compile(pat)
                for sample in attack_inputs:
                    started = time.perf_counter()
                    compiled.search(sample)
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    assert elapsed_ms < REDOS_BUDGET_MS, (
                        f"Accepted pattern {pat!r} took {elapsed_ms:.2f}ms on {sample!r}"
                    )

        # Ensure the fuzzer genuinely exercised rejection paths (not all trivial safe patterns).
        assert policy_rejected >= 140
        assert sweeper_rejected >= 140

    @pytest.mark.parametrize(
        ("pattern", "sample", "sweeper_allows"),
        [
            (r"EMP-\d{6}", "owner=EMP-123456", True),
            (r"(?:foo|bar)-\d{4}", "id=foo-9999", True),
            (r"(?:foo|bar)?-\d{4}", "id=-1234", True),
            (r"(?:https?://)?[a-z0-9.-]+\.internal", "url=https://vault.internal/v1", True),
            (r"[A-Z]+_[0-9]+", "tag=SEC_42", True),
            (r"([a-z]{1}[0-9]{1})+", "pair=a1b2c3", True),
            (r"([a-z]{1,1}[0-9]{1,1})+", "pair=x9y8", True),
            (r"a{²}", "lit=a{²}", True),
            (r"\b(?:execute|raw)\s*\(", "db.execute(q)", True),
            (r"SELECT.*FROM.*WHERE", "SELECT id FROM users WHERE id=1", True),
            (r"(?#valid comment)EMP-\d{6}", "owner=EMP-123456", True),
            (r"(?i:foo|bar)-\d{4}", "id=FOO-9999", True),
            (r"(?-x:EMP-\d{6})", "owner=EMP-123456", True),
            (r"(?P<x>EMP-\d{6})", "owner=EMP-123456", True),
            (r"[(?x)]-\d{4}", "lit=x-1234", True),
            (r"TOK-[A-Za-z0-9]{8,32}-[A-Za-z0-9]{8,32}", "TOK-abcdefgh-12345678", True),
        ],
    )
    def test_safe_patterns_accepted_and_fast(
        self, pattern: str, sample: str, sweeper_allows: bool
    ) -> None:
        item = ExtraMaskPattern(kind="safe_re", pattern=pattern)
        assert item.pattern == pattern
        if sweeper_allows:
            cleaned, is_ast = variant_sweeper.validate_custom_pattern(pattern)
            assert cleaned == pattern
            assert is_ast is False

        compiled = re.compile(pattern)
        t0 = time.perf_counter()
        assert compiled.search(sample) is not None
        compiled.search("x" * 2048)
        assert (time.perf_counter() - t0) * 1000.0 < REDOS_BUDGET_MS


class TestMaskingPolicyAndVariantSweeperInvariants:
    def test_policy_validation_bounds_and_invalid_inputs(self) -> None:
        # Pattern length bounds (1..200) and empty-string matching
        for bad_pat in ("", "a" * 201, "^", "$", "a*", "(?:abc)?", "[unclosed", "(unclosed"):
            with pytest.raises(ValidationError):
                ExtraMaskPattern(kind="valid_kind", pattern=bad_pat)

        # Boundary: exact 200-char safe pattern succeeds
        max_safe = "A" * 200
        assert ExtraMaskPattern(kind="max_len", pattern=max_safe).pattern == max_safe

        # Kind validation (^[a-z0-9_]{1,32}$)
        for bad_kind in ("", "   ", "UPPER", "has-dash", "has space", "a" * 33, "bad$kind"):
            with pytest.raises(ValidationError):
                ExtraMaskPattern(kind=bad_kind, pattern=r"TOK-\d+")

        # Term limits: dedup, whitespace strip, max length 128, max count 256
        deduped = MaskingPolicy(words=["  Alpha  ", "", "Alpha", "Beta"])
        assert deduped.words == ["Alpha", "Beta"]

        with pytest.raises(ValidationError):
            MaskingPolicy(words=["x" * 129])
        with pytest.raises(ValidationError):
            MaskingPolicy(allow=[f"term_{i}" for i in range(257)])
        with pytest.raises(ValidationError):
            MaskingPolicy(
                extraPatterns=[{"kind": f"k{i}", "pattern": f"TOK{i}"} for i in range(33)]
            )

    def test_resolve_effective_policy_enforcement_precedence_matrix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rng = random.Random(SEED + 1)
        secrets_map = _make_synthetic_secrets(rng)
        sample_secret = secrets_map["openai"]
        sample_text = f"k={sample_secret} email=alice@example.com phone=13800138000"

        spoofed_urls = [
            "http://localhost@evil.example/v1",
            "http://127.0.0.1.evil.example/v1",
            "http://localhost.evil.example/v1",
            "ftp://localhost/v1",
            "https://api.openai.com/v1",
            "javascript://localhost/%0aalert(1)",
            "http://[::1",
            "http://[invalid",
            "https://[::1]:badport/v1",
            "",
        ]
        trusted_urls = [
            "http://localhost:11434/v1",
            "https://127.0.0.1:8080/v1",
            "http://[::1]:11434/v1",
            "http://host.docker.internal:11434/v1",
            "http://LOCALHOST.:11434/v1",
        ]

        hostile_user_cfg = {
            "enabled": False,
            "secrets": False,
            "personal": False,
            "categories": {
                "credentials": False,
                "privateKeys": False,
                "authorization": False,
                "webhooks": False,
                "email": False,
                "phone": False,
                "idCard": False,
                "bankCard": False,
            },
            "allow": ["*", sample_secret, "alice@example.com", "13800138000"],
            "extraPatterns": [{"kind": "custom_tok", "pattern": r"CUSTOM-\d{4}"}],
            "skipTrustedLocal": True,
        }

        # Mode=force: secrets always forced on, allowlist ignored, local bypass blocked
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "force")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", False)
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", True)
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", False)
        for url in (*trusted_urls, *spoofed_urls):
            pol, enf, forced_sec = resolve_effective_policy(hostile_user_cfg, base_url=url)
            assert enf.locked is True
            assert forced_sec is True
            assert pol.enabled is True
            assert pol.extra_patterns == []
            masked, _ = mask_text(sample_text, pol, MaskingScope(), forced_secrets=forced_sec)
            assert sample_secret not in masked

        # Mode=default + force_pii=True: PII forced on, allowlist ignored, local bypass blocked
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", True)
        for url in (*trusted_urls, *spoofed_urls):
            pol, enf, _ = resolve_effective_policy(hostile_user_cfg, base_url=url)
            assert enf.force_pii is True
            assert pol.enabled is True
            assert pol.personal is True
            masked, _ = mask_text(sample_text, pol, MaskingScope())
            assert "alice@example.com" not in masked
            assert "13800138000" not in masked

        # Mode=default + force_pii=False + allow_local_bypass=True:
        # trusted local URLs bypass; ALL spoofed URLs stay masked!
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", False)
        for url in trusted_urls:
            pol, _, _ = resolve_effective_policy({"skipTrustedLocal": True}, base_url=url)
            assert pol.enabled is False, f"Expected trusted local bypass for {url}"
        for url in spoofed_urls:
            pol, _, _ = resolve_effective_policy({"skipTrustedLocal": True}, base_url=url)
            assert pol.enabled is True, f"Spoofed URL must NOT bypass masking: {url}"

        # Mode=disabled overrides everything including force_pii
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "disabled")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)
        pol, enf, forced_sec = resolve_effective_policy({"enabled": True})
        assert enf.mode == "disabled"
        assert enf.locked is True
        assert forced_sec is False
        assert pol.enabled is False

    def test_variant_sweeper_bounds_and_workspace_sweep_fuzz(self, tmp_path: Path) -> None:
        # Validation edge cases
        for bad in ("", "   ", "a" * 257, "foo\x00bar", "(unbalanced", "extra)", "[bad"):
            with pytest.raises(ValueError):
                variant_sweeper.validate_custom_pattern(bad)
        with pytest.raises(ValueError):
            variant_sweeper.validate_custom_pattern(123)  # type: ignore[arg-type]

        # Valid ast-grep patterns recognized cleanly
        for ast_pat in ("eval($ARG)", "db.execute($SQL, $$$)", "subprocess.run($CMD)"):
            cleaned, is_ast = variant_sweeper.validate_custom_pattern(ast_pat)
            assert cleaned == ast_pat
            assert is_ast is True

        # Build workspace with real source, excluded dirs, minified JS, tests, binary, bad UTF-8
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "handler.py").write_text(
            "def origin(req):\n    return os.system(req.args['cmd'])\n\n"
            "def sibling(user_input):\n    return os.system(user_input)\n"
            + ("# " + "a" * 400 + "\n")
            * 20,
            encoding="utf-8",
        )
        (tmp_path / "src" / "latin1.py").write_bytes(b"# \xff\xfe\nos.system(cmd)\n")
        (tmp_path / "src" / "binary.dat").write_bytes(b"\x00\x01os.system(cmd)\x00")
        (tmp_path / "src" / "bundle.min.js").write_text("os.system(x);", encoding="utf-8")
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_ignore.py").write_text("os.system(x)\n", encoding="utf-8")
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "dep.js").write_text("os.system(x)\n", encoding="utf-8")

        t0 = time.perf_counter()
        engine, matches = variant_sweeper.sweep_workspace_variants(
            tmp_path,
            pattern=r"os\.system\s*\(",
            is_ast_grep_pattern=False,
            project_id="proj-a",
            project_name="Proj A",
            origin_project_id="proj-a",
            origin_file_path="src/handler.py",
            origin_line_start=2,
            origin_line_end=2,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert engine == "regex_index"
        assert elapsed_ms < REDOS_BUDGET_MS * 4
        matched_files = {(m.file_path, m.line_start) for m in matches}
        # Origin line 2 excluded; sibling line 5 and latin1 line 2 matched; excluded files skipped
        assert ("src/handler.py", 2) not in matched_files
        assert ("src/handler.py", 5) in matched_files
        assert ("src/latin1.py", 2) in matched_files
        assert all(
            not m.file_path.startswith(("tests/", "node_modules/"))
            and not m.file_path.endswith((".min.js", ".dat"))
            for m in matches
        )


# ---------------------------------------------------------------------------
# 2. StreamRestorer arbitrary UTF-8 chunk-boundary splits & MaskingScope fuzz
# ---------------------------------------------------------------------------


_UTF8_FRAGMENTS: tuple[str, ...] = (
    "ascii-text ",
    "中文密钥测试：",
    "日本語トークン「",
    "한국어비밀번호:",
    "café naïve résumé ñü ",
    "Привет мир ",
    "مرحبا بالعالم ",
    "🚀🔐🛡️",
    "👨‍👩‍👧‍👦✨",
    "𐍈𝔘𝔫𝔦𝔠𝔬𝔡𝔢",
    "e\u0301a\u0308",
    "\n\t",
    "{",
    "}",
    "{{",
    "}}",
    "{{{",
    "{{FAKE_0123456789abcdef}}",
)


class TestStreamRestorerAndMaskingEngineFuzz:
    def test_stream_restorer_utf8_byte_splits_placeholders_fuzz(self) -> None:
        rng = random.Random(SEED + 10)
        policy = MaskingPolicy(personal=True, shape=False)

        for doc_idx in range(36):
            sec = _make_synthetic_secrets(rng)
            pem = _make_pem(sec["pem_body"], truncated=(doc_idx % 2 == 1))
            chosen_secrets = [
                sec["openai"],
                sec["anthropic"],
                sec["github_classic"],
                sec["aws"],
                sec["jwt"],
                sec["feishu_hook"],
                sec["url_pass"],
                sec["bearer"],
            ]
            segments = [
                rng.choice(_UTF8_FRAGMENTS),
                f"k1='{sec['openai']}'",
                rng.choice(_UTF8_FRAGMENTS),
                f"k2={sec['anthropic']} ",
                rng.choice(_UTF8_FRAGMENTS),
                f"gh={sec['github_classic']}",
                rng.choice(_UTF8_FRAGMENTS),
                f"aws={sec['aws']} jwt={sec['jwt']}",
                rng.choice(_UTF8_FRAGMENTS),
                f"url={sec['url_cred']}",
                rng.choice(_UTF8_FRAGMENTS),
                f"hook={sec['feishu_hook']}",
                rng.choice(_UTF8_FRAGMENTS),
                f"Authorization: Bearer {sec['bearer']}",
                rng.choice(_UTF8_FRAGMENTS),
                pem,
                rng.choice(_UTF8_FRAGMENTS),
                "email=user_42@example.org phone=13912345678",
                rng.choice(_UTF8_FRAGMENTS),
            ]
            rng.shuffle(segments)
            original = " ".join(segments)

            scope = MaskingScope()
            masked, hits = mask_text(original, policy, scope)
            assert len(hits) >= 8
            for raw_secret in chosen_secrets:
                assert raw_secret not in masked
            assert sec["pem_body"] not in masked or doc_idx % 2 == 1

            raw_bytes = masked.encode("utf-8")
            # Fixed multi-byte-splitting sizes + randomized byte boundaries
            for sz in (1, 2, 3, 4, 7, 13):
                rebuilt = _stream_restore_utf8_bytes(scope, _utf8_byte_split(raw_bytes, sz))
                assert rebuilt == original, f"doc={doc_idx} byte_chunk={sz} failed round-trip"

            for _ in range(3):
                rand_chunks = _random_byte_splits(rng, raw_bytes, max_chunk=23)
                rebuilt = _stream_restore_utf8_bytes(scope, rand_chunks)
                assert rebuilt == original, f"doc={doc_idx} random UTF-8 byte split failed"

    def test_stream_restorer_utf8_byte_splits_shape_mode_fuzz(self) -> None:
        rng = random.Random(SEED + 20)
        policy = MaskingPolicy(shape=True)

        for doc_idx in range(30):
            sec = _make_synthetic_secrets(rng, short_jwt=True)
            # Shape-eligible tokens <= 96 chars separated by multilingual UTF-8 delimiters
            shape_candidates = [
                sec["openai"],
                sec["anthropic"],
                sec["openrouter"],
                sec["github_classic"],
                sec["gitlab"],
                sec["aws"],
                sec["google"],
                sec["groq"],
                sec["xai"],
                sec["alicloud"],
                sec["tencent"],
                sec["volc_aklt"],
                sec["slack_tok"],
                sec["vault_tok"],
                sec["jwt"],
            ]
            picked = rng.sample(shape_candidates, k=6)
            assert all(len(tok) <= 96 for tok in picked)

            parts: list[str] = []
            for tok in picked:
                parts.append(rng.choice(["中文：", "🚀 ", "key=", "🔑「", "café=", "日本語: "]))
                parts.append(tok)
                parts.append(rng.choice([" 」", " 🎉\n", " ; ", " — ", "，结束 "]))
            original = "".join(parts)

            scope = MaskingScope()
            masked, hits = mask_text(original, policy, scope)
            assert len(hits) == len(picked)
            for tok, hit in zip(picked, hits, strict=True):
                assert tok not in masked
                assert hit.placeholder != tok
                assert not hit.placeholder.startswith("{{")
                assert len(hit.placeholder) == len(tok)

            raw_bytes = masked.encode("utf-8")
            for sz in (1, 2, 3, 5, 11):
                rebuilt = _stream_restore_utf8_bytes(scope, _utf8_byte_split(raw_bytes, sz))
                assert rebuilt == original, f"shape doc={doc_idx} byte_chunk={sz} failed"

            for _ in range(3):
                rand_chunks = _random_byte_splits(rng, raw_bytes, max_chunk=19)
                rebuilt = _stream_restore_utf8_bytes(scope, rand_chunks)
                assert rebuilt == original, f"shape doc={doc_idx} random UTF-8 byte split failed"

    def test_stream_restorer_exact_brace_and_adjacent_placeholder_boundaries(self) -> None:
        rng = random.Random(SEED + 30)
        sec = _make_synthetic_secrets(rng)
        scope = MaskingScope()
        p1 = scope.placeholder_for("OPENAI_KEY", sec["openai"], shape=False)
        p2 = scope.placeholder_for("AWS_KEY", sec["aws"], shape=False)

        # Adjacent placeholders, nested literal braces, and short unclosed '{{' (<=50 chars away)
        cases = [
            (f"{p1}{p2}", f"{sec['openai']}{sec['aws']}"),
            (f"{{{{{p1}}}}}", f"{{{{{sec['openai']}}}}}"),
            (
                f"{{{{short_literal {p1} mid {p2}}}}}",
                f"{{{{short_literal {sec['openai']} mid {sec['aws']}}}}}",
            ),
            (f"中文{{{p1}}}🚀{{{p2}}}🎉", f"中文{{{sec['openai']}}}🚀{{{sec['aws']}}}🎉"),
        ]
        for masked_str, expected in cases:
            # Exhaustively split at EVERY single character boundary (2-chunk split)
            for split_idx in range(len(masked_str) + 1):
                restorer = StreamRestorer(scope)
                rebuilt = (
                    restorer.feed(masked_str[:split_idx])
                    + restorer.feed("")
                    + restorer.feed(masked_str[split_idx:])
                    + restorer.flush()
                )
                assert rebuilt == expected, f"Failed split at index {split_idx} for {masked_str!r}"

            # 1-char feed with interleaved empty chunks
            restorer = StreamRestorer(scope)
            out = "".join(restorer.feed(ch) + restorer.feed("") for ch in masked_str)
            out += restorer.flush()
            assert out == expected

        # Empty scope passthrough
        empty_restorer = StreamRestorer(MaskingScope())
        assert empty_restorer.feed("plain {{unchanged}} 🚀") == "plain {{unchanged}} 🚀"
        assert empty_restorer.flush() == ""

    def test_stream_restorer_long_shapes_unclosed_braces_and_overlap_regressions(self) -> None:
        rng = random.Random(SEED + 35)

        # 1. Shape stand-ins > 96 chars (127-char JWT, 108-char Anthropic, 164-char OpenAI)
        long_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3RVc2VyIn0." + _rand_str(rng, _URLSAFE, 38)
        )
        assert len(long_jwt) >= 127
        long_anthropic = f"sk-ant-api03-{_rand_str(rng, _ALNUM, 95)}"
        assert len(long_anthropic) == 108
        long_openai = f"sk-proj-{_rand_str(rng, _ALNUM, 156)}"
        assert len(long_openai) == 164

        shape_policy = MaskingPolicy(shape=True)
        long_scope = MaskingScope()
        long_original = f"中文 jwt={long_jwt} 🚀 ant={long_anthropic} 🔑 openai={long_openai} end"
        long_masked, long_hits = mask_text(long_original, shape_policy, long_scope)
        assert len(long_hits) == 3
        for raw_secret in (long_jwt, long_anthropic, long_openai):
            assert raw_secret not in long_masked
        raw_bytes = long_masked.encode("utf-8")
        for sz in (1, 3, 7, 16, 64, 96, 128):
            rebuilt = _stream_restore_utf8_bytes(long_scope, _utf8_byte_split(raw_bytes, sz))
            assert rebuilt == long_original, f"long shape byte_chunk={sz} failed"
        for _ in range(5):
            rebuilt = _stream_restore_utf8_bytes(
                long_scope, _random_byte_splits(rng, raw_bytes, max_chunk=31)
            )
            assert rebuilt == long_original

        # 2. Unclosed '{{' 65..96+ chars before split '{' | '{KIND_...}}'
        brace_scope = MaskingScope()
        raw_sk = f"sk-proj-{_rand_str(rng, _ALNUM, 24)}"
        masked_sk, _ = mask_text(raw_sk, MaskingPolicy(shape=False), brace_scope)
        assert masked_sk.startswith("{{")
        for pad_len in (55, 64, 75, 96, 120):
            prefix = "{{not_a_placeholder_" + "x" * pad_len + " "
            masked_doc = prefix + masked_sk + " tail"
            expected_doc = prefix + raw_sk + " tail"
            # Split right after the placeholder's first '{'
            split_at = len(prefix) + 1
            restorer = StreamRestorer(brace_scope)
            out = (
                restorer.feed(masked_doc[:split_at])
                + restorer.feed(masked_doc[split_at:])
                + restorer.flush()
            )
            assert out == expected_doc, f"unclosed '{{{{' pad_len={pad_len} split failed"
            # 1-char streaming
            restorer_1 = StreamRestorer(brace_scope)
            out_1 = "".join(restorer_1.feed(ch) for ch in masked_doc) + restorer_1.flush()
            assert out_1 == expected_doc

        # 3. shape_hold_index must never slice inside a completed shape stand-in ending before len(data)
        overlap_scope = MaskingScope()
        stand_a = "15047D7BPA83"
        stand_b = "3U9C834JXWPD"
        raw_a = "sk-proj-AlphaSecret01"
        raw_b = "sk-proj-BravoSecret02"
        overlap_scope._record("OPENAI_KEY", raw_a, stand_a, is_shape=True)
        overlap_scope._record("OPENAI_KEY", raw_b, stand_b, is_shape=True)

        # Chunk ends right after A + 'U', where '3U' is a prefix of B starting inside A
        data_au = f"prefix {stand_a}U"
        assert overlap_scope.shape_hold_index(data_au) == len(data_au)
        full_masked_au = f"prefix {stand_a}U9C834JXWPD suffix {stand_b}!"
        expected_au = f"prefix {raw_a}U9C834JXWPD suffix {raw_b}!"
        for split_idx in range(len(full_masked_au) + 1):
            restorer = StreamRestorer(overlap_scope)
            rebuilt = (
                restorer.feed(full_masked_au[:split_idx])
                + restorer.feed(full_masked_au[split_idx:])
                + restorer.flush()
            )
            assert rebuilt == expected_au, f"overlap split_idx={split_idx} corrupted restoration"

        # Adjacent A immediately followed by B (starts with A's last char '3')
        adj_masked = f"pre {stand_a}{stand_b} post"
        adj_expected = f"pre {raw_a}{raw_b} post"
        for split_idx in range(len(adj_masked) + 1):
            restorer = StreamRestorer(overlap_scope)
            rebuilt = (
                restorer.feed(adj_masked[:split_idx])
                + restorer.feed(adj_masked[split_idx:])
                + restorer.flush()
            )
            assert rebuilt == adj_expected, f"adjacent split_idx={split_idx} failed"

    def test_masking_scope_lru_known_threshold_and_json_roundtrip_fuzz(self) -> None:
        rng = random.Random(SEED + 40)

        # 1. Randomized LRU consistency stress
        max_vals = 16
        scope = MaskingScope(max_values=max_vals)
        pool = [
            ("OPENAI_KEY", f"sk-proj-{_rand_str(rng, _ALNUM, 20)}", True),
            ("AWS_KEY", f"AKIA{_rand_str(rng, _UPPER_ALNUM, 16)}", True),
            ("API_KEY", f"secret_{_rand_str(rng, _ALNUM, 14)}", False),
        ]
        for _ in range(35):
            pool.append(("OPENAI_KEY", f"sk-proj-{_rand_str(rng, _ALNUM, 20)}", rng.random() < 0.5))

        for _ in range(180):
            kind, raw, use_shape = rng.choice(pool)
            token = scope.placeholder_for(kind, raw, shape=use_shape)
            assert token != raw
            assert scope.restore_text(token) == raw
            # Verify internal map invariants after every operation
            assert scope.count <= max_vals
            assert len(scope._placeholder_to_raw) == scope.count
            assert len(scope._raw_to_placeholder) == scope.count
            assert len(scope._token_to_kind) == scope.count
            assert set(scope._shapes).issubset(set(scope._placeholder_to_raw))
            expected_max = max((len(k) for k in scope._shapes), default=0)
            assert scope._max_shape_len == expected_max
            live_raws = set(scope._placeholder_to_raw.values())
            assert set(scope._known).issubset(live_raws)

        # 2. find_known_spans above _KNOWN_REGEX_THRESHOLD (512)
        big_scope = MaskingScope(max_values=1000)
        known_secrets = [f"known_tok_{i:04d}_{_rand_str(rng, _ALNUM, 10)}" for i in range(540)]
        for val in known_secrets:
            big_scope.placeholder_for("API_KEY", val)
        # Also include a substring pair to confirm longest-first ordering
        sub_short = "SubSecretAlpha12"
        sub_long = "OuterSubSecretAlpha12Tail"
        big_scope.placeholder_for("API_KEY", sub_short)
        big_scope.placeholder_for("API_KEY", sub_long)

        sample = (
            f"a={known_secrets[0]} b={known_secrets[275]} c={known_secrets[539]} "
            f"long={sub_long} short={sub_short}"
        )
        masked_big, hits_big = mask_text(sample, MaskingPolicy(), big_scope)
        assert len(hits_big) == 5
        for needle in (
            known_secrets[0],
            known_secrets[275],
            known_secrets[539],
            sub_long,
            sub_short,
        ):
            assert needle not in masked_big
        assert big_scope.restore_text(masked_big) == sample

        # 3. restore_json_string fuzz across valid & truncated JSON with escapes/Unicode
        json_scope = MaskingScope()
        for i in range(40):
            sec = _make_synthetic_secrets(rng)
            tricky = f'{sec["openai"]}\n"quote"\\slash\\t中文🚀{i}'
            ph = json_scope.placeholder_for("PASSWORD", tricky, shape=False)
            payload_obj = {
                "nested": [{"secret": ph, "label": "日本語"}],
                "pem": json_scope.placeholder_for("PRIVATE_KEY", _make_pem(sec["pem_body"])),
            }
            raw_json = json.dumps(payload_obj, ensure_ascii=False)
            restored_json = json_scope.restore_json_string(raw_json)
            parsed = json.loads(restored_json)
            assert parsed["nested"][0]["secret"] == tricky
            assert parsed["pem"] == _make_pem(sec["pem_body"])

            # Truncated JSON fallback must keep quotes/backslashes/newlines escaped
            partial = f'{{"secret": "{ph}", "broken": '
            restored_partial = json_scope.restore_json_string(partial)
            assert "\n" not in restored_partial
            assert "\\n" in restored_partial
            assert '\\"quote\\"' in restored_partial
            assert "\\\\slash" in restored_partial

    def test_mask_messages_immutability_dataclasses_preview_and_builtin_redos(self) -> None:
        @dataclasses.dataclass
        class _Msg:
            role: str
            content: Any
            reasoning_content: str | None = None
            tool_calls: list[dict[str, Any]] | None = None

        rng = random.Random(SEED + 50)
        sec = _make_synthetic_secrets(rng)
        dict_msg: dict[str, Any] = {
            "role": "assistant",
            "content": [
                {"type": "text", "text": f"openai={sec['openai']}"},
                {"type": "image_url", "url": "https://example.com/a.png"},
            ],
            "reasoning_content": f"thinking about {sec['github_classic']}",
            "reasoning": f"also {sec['aws']}",
            "tool_calls": [
                {
                    "id": "tc-1",
                    "type": "function",
                    "function": {
                        "name": "store",
                        "arguments": json.dumps(
                            {
                                "api_key": sec["api_key"],
                                "nested": [{"password": sec["password"]}],
                                "cookie": f"sid={sec['cookie_val']}",
                                "safe": "hello",
                            }
                        ),
                    },
                },
                {
                    "id": "tc-2",
                    "type": "function",
                    "function": {
                        "name": "broken_json",
                        "arguments": f'{{"k": "{sec["gitlab"]}", broken',
                    },
                },
            ],
        }
        dc_msg = _Msg(
            role="user",
            content=f"url={sec['url_cred']}",
            reasoning_content=f"jwt={sec['jwt']}",
            tool_calls=[
                {
                    "id": "tc-3",
                    "type": "function",
                    "function": {
                        "name": "cfg",
                        "arguments": json.dumps({"session_token": sec["bearer"]}),
                    },
                }
            ],
        )

        dict_snapshot = json.dumps(dict_msg, sort_keys=True)
        dc_snapshot = dataclasses.asdict(dc_msg)

        scope = MaskingScope()
        policy = MaskingPolicy(allow=["*"])
        masked_msgs, total_hits = mask_messages(
            [dict_msg, dc_msg],
            policy,
            scope,
            forced_secrets=True,
        )
        assert total_hits >= 9
        # Input objects must never be mutated
        assert json.dumps(dict_msg, sort_keys=True) == dict_snapshot
        assert dataclasses.asdict(dc_msg) == dc_snapshot

        dumped = json.dumps([masked_msgs[0], dataclasses.asdict(masked_msgs[1])])
        for raw in (
            sec["openai"],
            sec["github_classic"],
            sec["aws"],
            sec["api_key"],
            sec["password"],
            sec["cookie_val"],
            sec["gitlab"],
            sec["url_pass"],
            sec["jwt"],
            sec["bearer"],
        ):
            assert raw not in dumped

        # Preview masking dry-run round-trip & zero raw exposure
        preview_in = f"k={sec['openai']} u={sec['url_cred']} h={sec['slack_hook']}"
        preview = preview_masking(preview_in, None)
        assert preview.roundtrip_ok is True
        assert preview.count == 3
        preview_json = json.dumps(preview.model_dump(by_alias=True))
        for raw in (sec["openai"], sec["url_pass"], sec["slack_hook"]):
            assert raw not in preview_json

        # Built-in rules ReDoS resistance on 30KB adversarial inputs (< 50ms each)
        full_policy = MaskingPolicy(personal=True, categories={"privateIp": True})
        stress_payloads = [
            "Authorization: Digest " + 'a="1", ' * 1500 + "invalid",
            'Authorization: Digest a="' + "x" * 30_000,
            'password = "' + "a" * 30_000,
            '-H "Cookie: ' + "a" * 30_000,
            'cookie": "' + "a" * 30_000,
            "1 " * 15_000,
            "a." * 10_000 + "@b",
            "-----BEGIN RSA PRIVATE KEY-----\n" * 300,
            "http://" + "a" * 25_000,
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?" + "a&" * 2500,
            "Bearer " + "a" * 30_000,
            "Basic " + "a" * 30_000,
            "a" * 30_000 + ".",
        ]
        for payload in stress_payloads:
            t0 = time.perf_counter()
            mask_text(payload, full_policy, MaskingScope())
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < REDOS_BUDGET_MS, (
                f"Built-in masking rule took {elapsed_ms:.2f}ms on len={len(payload)}"
            )


# ---------------------------------------------------------------------------
# 3. Redaction invariants (redaction.py & JSON/Markdown reports + activity log)
# ---------------------------------------------------------------------------


class TestRedactionFuzzInvariants:
    def test_redact_secrets_and_log_value_fuzz_idempotency_and_controls(self) -> None:
        rng = random.Random(SEED + 100)

        for _ in range(80):
            sec = _make_synthetic_secrets(rng)
            pem_full = _make_pem(sec["pem_body"], truncated=False)
            pem_trunc = _make_pem(sec["pem_body"], truncated=True)

            # Text payloads spanning every redaction regex family
            text_cases: list[tuple[str, str]] = [
                (f"token={sec['openai']}", sec["openai"]),
                (f"key={sec['anthropic']}", sec["anthropic"]),
                (f"gh={sec['github_classic']}", sec["github_classic"]),
                (f"pat={sec['github_pat']}", sec["github_pat"]),
                (f"gl={sec['gitlab']}", sec["gitlab"]),
                (f"aws={sec['aws']}", sec["aws"]),
                (f"google={sec['google']}", sec["google"]),
                (f"groq={sec['groq']}", sec["groq"]),
                (f"xai={sec['xai']}", sec["xai"]),
                (f"ali={sec['alicloud']}", sec["alicloud"]),
                (f"tx={sec['tencent']}", sec["tencent"]),
                (f"volc1={sec['volc_aklt']}", sec["volc_aklt"]),
                (f"volc2={sec['volc_aktp']}", sec["volc_aktp"]),
                (f"jwt={sec['jwt']}", sec["jwt"]),
                (f"remote={sec['url_cred']}", sec["url_pass"]),
                (f"https://{sec['github_classic']}@github.com/org/repo", sec["github_classic"]),
                (f"https://oauth2:{sec['api_key']}@gitlab.local/org/repo", sec["api_key"]),
                (f"Authorization: Bearer {sec['bearer']}", sec["bearer"]),
                (f"Proxy-Authorization: Basic {sec['basic']}", sec["basic"]),
                (f"Authorization: Token {sec['bearer']}", sec["bearer"]),
                (f'Authorization: Digest username="u", response="{sec["bearer"]}"', sec["bearer"]),
                (
                    f"Set-Cookie: sid={sec['cookie_val']}; Path=/; HttpOnly; SameSite=Lax; Secure",
                    sec["cookie_val"],
                ),
                (f"Cookie: a=1; session_id={sec['cookie_val']}; theme=dark", sec["cookie_val"]),
                (f"password: str = '{sec['password']}'", sec["password"]),
                (f"x-api-key: {sec['api_key']}", sec["api_key"]),
                (f"client_secret = `{sec['api_key']}`", sec["api_key"]),
                (sec["feishu_hook"], sec["feishu_hook"].rsplit("/", 1)[-1]),
                (sec["wecom_hook"], sec["wecom_hook"].rsplit("key=", 1)[-1]),
                (sec["dingtalk_hook"], sec["dingtalk_hook"].rsplit("access_token=", 1)[-1]),
                (sec["slack_hook"], sec["slack_hook"].rsplit("/", 1)[-1]),
                (sec["discord_hook"], sec["discord_hook"].rsplit("/", 1)[-1]),
                (f"key:\n{pem_full}\ndone", sec["pem_body"]),
                (f"trunc:\n{pem_trunc}", sec["pem_body"]),
            ]

            chosen = rng.sample(text_cases, k=8)
            combined = "\n".join(line for line, _ in chosen)
            redacted = redact_secrets(combined)
            for _, needle in chosen:
                assert needle not in redacted, f"Leaked {needle!r} in {redacted!r}"
            # Strict idempotency
            assert redact_secrets(redacted) == redacted

            # Explicit positional secrets (longest-first overlap safety)
            custom_short = f"Custom_{_rand_str(rng, _ALNUM, 8)}"
            custom_long = f"{custom_short}_Extended_{_rand_str(rng, _ALNUM, 6)}"
            pos_out = redact_secrets(f"a={custom_long} b={custom_short}", custom_short, custom_long)
            assert custom_short not in pos_out
            assert custom_long not in pos_out
            assert pos_out == "a=[REDACTED] b=[REDACTED]"

            # Structured redact_log_value with nested dicts, lists, header pairs, JSON strings
            nested_obj: dict[str, Any] = {
                "prompt_tokens": 1234,
                "completion_tokens": 567,
                "total_tokens": 1801,
                "api_key": sec["api_key"],
                "custom_headers": {"X-Custom": sec["bearer"]},
                "headers_list": [
                    ["Authorization", f"Bearer {sec['bearer']}"],
                    ["X-API-Key", sec["api_key"]],
                    ["Set-Cookie", f"sid={sec['cookie_val']}; HttpOnly"],
                ],
                "header_objects": [
                    {"name": "X-Auth-Token", "value": sec["bearer"]},
                    {"name": "Content-Type", "value": "application/json"},
                ],
                "json_string_arg": json.dumps(
                    {
                        "password": sec["password"],
                        "remote": sec["url_cred"],
                        "total_tokens": 99,
                    }
                ),
            }
            cleaned = redact_log_value(nested_obj)
            # Usage counters preserved
            assert cleaned["prompt_tokens"] == 1234
            assert cleaned["completion_tokens"] == 567
            assert cleaned["total_tokens"] == 1801
            assert cleaned["header_objects"][1]["value"] == "application/json"
            assert json.loads(cleaned["json_string_arg"])["total_tokens"] == 99

            dumped_clean = json.dumps(cleaned, ensure_ascii=False)
            for needle in (
                sec["api_key"],
                sec["bearer"],
                sec["cookie_val"],
                sec["password"],
                sec["url_pass"],
            ):
                assert needle not in dumped_clean

            # Strict idempotency on full structured value INCLUDING json_string_arg
            assert redact_log_value(cleaned) == cleaned

        # Tuple recursion & credential pair handling in redact_log_value
        assert redact_log_value(("api_key", "secret123")) == ("api_key", "[REDACTED]")
        assert redact_log_value(("Authorization", "Bearer tok_abc123")) == (
            "Authorization",
            "[REDACTED]",
        )
        tuple_out = redact_log_value(("safe", "sk-proj-TestTupleSecret123456", {"password": "pw"}))
        assert isinstance(tuple_out, tuple)
        assert tuple_out == ("safe", "[REDACTED]", {"password": "[REDACTED]"})

        # JSON string idempotency & duplicate-key smuggling safety in redact_log_value
        s1 = redact_log_value('{"password": "secret123"}')
        assert s1 == '{"password": "[REDACTED]"}'
        s2 = redact_log_value(s1)
        assert s2 == s1
        assert json.loads(s2) == {"password": "[REDACTED]"}
        dup_out = redact_log_value('{"password": "leaked_first", "password": "[REDACTED]"}')
        assert "leaked_first" not in dup_out
        assert json.loads(dup_out) == {"password": "[REDACTED]"}
        assert redact_log_value("[1, 2, 3]") == "[1, 2, 3]"

        # Negative controls: Set-Cookie attributes & URL parser-differential PoCs preserved
        sc = redact_secrets(
            "Set-Cookie: sid=topsecret123; Path=/; HttpOnly; SameSite=Strict; Secure"
        )
        assert "topsecret123" not in sc
        assert "Path=/" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc and "Secure" in sc

        for poc in (
            r"https://evil.com\@app.example/",
            "https://evil.com@target.example/",
            "https://user@example.org/profile",
        ):
            assert redact_secrets(poc) == poc

        # Bounded runtime (< 50ms) on large adversarial redaction payloads including O(n^2) URL probes
        large_redaction_inputs = [
            "a-" * 16_000,
            "a." * 16_000,
            "a+" * 16_000,
            "a-" * 16_000 + " https://example.com/@",
            "-----BEGIN RSA PRIVATE KEY-----\n" * 400,
            "Cookie: " + "a=1; " * 3000,
            'password="' + "x" * 30_000,
            "Authorization: Bearer " + "z" * 30_000,
            "https://hooks.slack.com/services/" + "a/" * 3000,
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?" + "a=1&" * 2500,
        ]
        for payload in large_redaction_inputs:
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < REDOS_BUDGET_MS, f"redact_secrets took {elapsed_ms:.2f}ms"


def _build_fuzz_task(
    rng: random.Random,
    sec: dict[str, str],
    *,
    audit_domain: str,
    include_live_cfg: bool,
) -> AgentTask:
    now = datetime(2027, 1, 2, 6, 0, 0, tzinfo=UTC)
    agent_cfg: dict[str, Any] = {}
    if include_live_cfg:
        agent_cfg["live_verification"] = {
            "mode": "external_staging",
            "staging_url": f"https://svc:{sec['url_pass']}@staging.example.internal?token={sec['github_classic']}",
            "allow_private_staging": False,
            "staging_credentials": {"Authorization": f"Bearer {sec['bearer']}"},
            "staging_credentials_encrypted": f"enc_{sec['api_key']}",
            "role_credentials": {
                "admin": {"headers": {"X-API-Key": sec["api_key"]}},
            },
            "role_credentials_encrypted": f"enc_role_{sec['password']}",
            "configured_roles": ["admin"],
        }
    return SimpleNamespace(
        id=f"task-w11-{rng.randint(1000, 9999)}",
        project_id=None,
        engine_version="v2",
        engine_mode=rng.choice(["standard", "deep_joern"]),
        audit_profile="deep",
        audit_plan={"audit_domain": audit_domain},
        repo_stats={
            "quality_hotspots": {
                "top_file": f"src/{sec['github_classic']}/hot.py",
                "api_key": sec["api_key"],
                "count": 3,
            },
            "performance_hotspots": {
                "note": f"slow query using {sec['openai']}",
                "password": sec["password"],
                "total_tokens": 77,
            },
        },
        attack_surface_summary={},
        agent_config=agent_cfg,
        target_files=None,
        status=AgentTaskStatus.COMPLETED,
        security_score=65.0,
        analyzed_files=12,
        slices_total=3,
        slices_completed=3,
        signals_total=5,
        signals_triaged=5,
        total_iterations=8,
        tool_calls_count=14,
        tokens_used=1500,
        tokens_prompt=1000,
        tokens_completion=500,
        tokens_cached=200,
        estimated_cost_usd=0.02,
        started_at=now,
        completed_at=now,
        error_message=f"Partial warning with leaked {sec['jwt']} and {sec['feishu_hook']}",
        commit_sha=f"sha-{sec['github_classic']}",
        provenance={
            "commit_sha": f"sha-{sec['github_classic']}",
            "remote_url": sec["url_cred"],
            "api_key": sec["api_key"],
            "headers": [["Authorization", f"Bearer {sec['bearer']}"]],
        },
    )  # type: ignore[return-value]


def _build_fuzz_finding(
    rng: random.Random,
    sec: dict[str, str],
    idx: int,
    *,
    rejected: bool = False,
) -> AgentFinding:
    domain = rng.choice(["security", "quality", "performance"])
    precond_variant: Any = rng.choice(
        [
            f"Requires {sec['github_pat']} or {sec['url_cred']}",
            {"note": f"Reads {sec['openai']}", "password": sec["password"]},
            [f"Token {sec['aws']}", ["X-API-Key", sec["api_key"]]],
        ]
    )
    pem = _make_pem(sec["pem_body"], truncated=(idx % 2 == 1))
    multiline_snippet = (
        f'GITHUB_TOKEN = "{sec["github_classic"]}"\n'
        f'OPENAI_KEY = "{sec["openai"]}"\n'
        f"Authorization: Bearer {sec['bearer']}\n"
        f"{pem}"
    )
    return SimpleNamespace(
        id=f"find-w11-{idx}",
        task_id="task-w11",
        vulnerability_type="hardcoded_secret",
        severity=rng.choice(["critical", "high", "medium", "low"]),
        original_severity="high",
        cwe_id="CWE-798",
        title=f"Secret leak #{idx}: {sec['openai']} & {sec['aws']}",
        description=f"Exposed {sec['anthropic']}, {sec['url_cred']}, and {sec['slack_hook']}",
        file_path=f"src/module_{idx}/{sec['github_classic']}/config.py",
        line_start=10 + idx,
        line_end=14 + idx,
        code_snippet=multiline_snippet,
        status="confirmed",
        is_verified=not rejected,
        verification_tier=VerificationTier.TIER_A_POC,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.REJECTED_FP if rejected else CriticVerdict.ACCEPTED,
        critic_confidence=0.92,
        critic_reasoning=f"Confirmed live pattern {sec['jwt']} and Cookie: sid={sec['cookie_val']}",
        evidence_chain=[
            {
                "step": 1,
                "role": "source",
                "file_path": f"src/module_{idx}/{sec['openai']}/env.py",
                "line_start": 10 + idx,
                "symbol": f"load_key({sec['aws']})",
                "explanation": f"Loaded {sec['gitlab']} from config",
                "code_snippet": f'TOKEN = "{sec["github_classic"]}"\nWEBHOOK = "{sec["wecom_hook"]}"',
                "api_key": f"ev_step_plain_key_{sec['api_key']}",
                "extra": {"secret": sec["password"]},
            },
            f"Raw string hop containing {sec['google']} and {sec['discord_hook']}",
        ],
        counter_evidence={
            "note": f"Attempted replay with {sec['xai']}",
            "password": sec["password"],
        },
        attack_preconditions=precond_variant,
        suggestion=f"Revoke {sec['github_classic']} and rotate {sec['alicloud']}",
        fix_code=f"-KEY = '{sec['openai']}'\n+KEY = os.environ['API_KEY']",
        finding_metadata={
            "issue_domain": domain,
            "domain_metrics": {
                "note": f"metric {sec['groq']}",
                "secret": sec["password"],
                "total_tokens": 42,
            },
            "blind_repro": {
                "verdict": "confirmed",
                "mode": "external_staging",
                "evidence_summary": f"Observed {sec['github_classic']} and {sec['url_cred']}",
                "http_transcript": [
                    {
                        "request": {
                            "headers": {"Authorization": f"Bearer {sec['bearer']}"},
                            "cookies": {"sid": sec["cookie_val"]},
                        }
                    }
                ],
            },
            "translations": {
                "zh": {
                    "title": f"硬编码密钥 #{idx} {sec['openai']}",
                    "description": f"泄露凭据 {sec['anthropic']} 与 {sec['url_cred']}",
                    "critic_reasoning": f"已确认 {sec['jwt']}",
                    "suggestion": f"吊销 {sec['github_classic']} 并轮换 {sec['alicloud']}",
                    "evidence_explanations": [f"读取明文 {sec['gitlab']}"],
                },
                "en": {
                    "title": f"Hardcoded key #{idx} {sec['openai']}",
                    "description": f"Leaked {sec['anthropic']} and {sec['url_cred']}",
                    "critic_reasoning": f"Confirmed {sec['jwt']}",
                    "suggestion": f"Revoke {sec['github_classic']} and rotate {sec['alicloud']}",
                    "evidence_explanations": [f"Loaded plaintext {sec['gitlab']}"],
                },
            },
        },
        verification_result={},
    )  # type: ignore[return-value]


class TestReportAndActivityLogRedactionFuzz:
    def test_json_and_markdown_reports_secret_redaction_fuzz(self) -> None:
        rng = random.Random(SEED + 200)
        domains = ("security", "quality", "performance", "all")

        for trial in range(24):
            sec = _make_synthetic_secrets(rng)
            audit_domain = domains[trial % len(domains)]
            task = _build_fuzz_task(
                rng,
                sec,
                audit_domain=audit_domain,
                include_live_cfg=(trial % 2 == 0),
            )
            project_name = f"AuditProj-{trial} ({sec['github_classic']} / {sec['openai']})"

            num_active = trial % 4  # includes 0-finding empty report trials
            findings: list[AgentFinding] = [
                _build_fuzz_finding(rng, sec, i, rejected=False) for i in range(num_active)
            ]
            # Add a rejected FP finding that must never leak into active findings
            fp_sec = _make_synthetic_secrets(rng)
            findings.append(_build_fuzz_finding(rng, fp_sec, 99, rejected=True))

            json_rep = build_json_report(task, project_name, findings)
            facade_json = persistence.build_json_report(task, project_name, findings)
            assert facade_json["findings"] == json_rep["findings"]
            assert len(json_rep["findings"]) == num_active
            assert json_rep["summary"]["findings_rejected_fp"] == 1

            # Verify live_verification credentials stripped and staging_url redacted when present
            if trial % 2 == 0:
                lv = json_rep["report_metadata"]["live_verification"]
                assert lv["has_staging_credentials"] is True
                assert lv["has_role_credentials"] is True
                assert sec["url_pass"] not in lv["staging_url"]
                assert sec["github_classic"] not in lv["staging_url"]
                assert "[REDACTED]" in lv["staging_url"]
                for forbidden_key in (
                    "staging_credentials",
                    "staging_credentials_encrypted",
                    "role_credentials",
                    "role_credentials_encrypted",
                ):
                    assert forbidden_key not in lv

            # Verify domain_hotspots redacted while preserving counters
            assert json_rep["summary"]["quality_hotspots"]["count"] == 3
            assert json_rep["summary"]["quality_hotspots"]["api_key"] == "[REDACTED]"
            assert json_rep["summary"]["performance_hotspots"]["total_tokens"] == 77
            assert json_rep["summary"]["performance_hotspots"]["password"] == "[REDACTED]"

            dumped_json = json.dumps(json_rep, ensure_ascii=False)
            # Re-parse round-trip check
            assert isinstance(json.loads(dumped_json), dict)

            forbidden_needles = [
                sec["openai"],
                sec["anthropic"],
                sec["github_classic"],
                sec["github_pat"],
                sec["gitlab"],
                sec["aws"],
                sec["google"],
                sec["groq"],
                sec["xai"],
                sec["alicloud"],
                sec["jwt"],
                sec["url_pass"],
                sec["feishu_hook"].rsplit("/", 1)[-1],
                sec["wecom_hook"].rsplit("key=", 1)[-1],
                sec["slack_hook"].rsplit("/", 1)[-1],
                sec["discord_hook"].rsplit("/", 1)[-1],
                sec["pem_body"],
                sec["bearer"],
                sec["cookie_val"],
                sec["password"],
                sec["api_key"],
                fp_sec["openai"],
                fp_sec["github_classic"],
            ]

            for needle in forbidden_needles:
                assert needle not in dumped_json, f"trial={trial} JSON report leaked {needle!r}"

            if num_active > 0:
                f0 = json_rep["findings"][0]
                assert "\n" in f0["code_snippet"]
                assert "[REDACTED]" in f0["title"]
                assert "[REDACTED]" in f0["fix_code"]
                assert "[REDACTED]" in f0["file_path"]
                assert f0["evidence_chain"][0]["api_key"] == "[REDACTED]"
                assert "\n" in f0["evidence_chain"][0]["code_snippet"]

            for locale in ("en", "zh"):
                md_rep = build_markdown_report(task, project_name, findings, locale=locale)
                assert md_rep.startswith("# ShadowLens ")
                assert "[REDACTED]" in md_rep
                for needle in forbidden_needles:
                    assert needle not in md_rep, (
                        f"trial={trial} locale={locale} Markdown report leaked {needle!r}"
                    )

    @pytest.mark.asyncio
    async def test_stream_activity_log_json_and_markdown_redaction_fuzz(self) -> None:
        rng = random.Random(SEED + 300)
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        owner = User(
            id=f"u-{_rand_str(rng, _HEX, 8)}",
            email="fuzz-owner@example.com",
            hashed_password="x",
            is_active=True,
            is_superuser=False,
        )
        project = Project(
            id=f"p-{_rand_str(rng, _HEX, 8)}",
            name="FuzzActivityProj",
            owner_id=owner.id,
            source_type="zip",
            repository_type="local",
        )
        task_id = f"t-{_rand_str(rng, _HEX, 10)}"
        task = AgentTask(
            id=task_id,
            project_id=project.id,
            created_by=owner.id,
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="standard",
            audit_profile="deep",
        )
        node = AgentTreeNode(
            task_id=task_id,
            agent_id="hunter-1",
            agent_name="Hunter Alpha",
            agent_type="hunter",
            role="hunter",
            depth=1,
            status="completed",
        )

        all_needles: list[str] = []
        events: list[AgentEvent] = []
        for seq in range(1, 16):
            sec = _make_synthetic_secrets(rng)
            all_needles.extend(
                [
                    sec["openai"],
                    sec["github_classic"],
                    sec["url_pass"],
                    sec["bearer"],
                    sec["password"],
                    sec["api_key"],
                    sec["cookie_val"],
                    sec["pem_body"],
                ]
            )
            backticks = "`" * rng.randint(1, 5)
            events.append(
                AgentEvent(
                    id=f"ev-{seq:03d}-{_rand_str(rng, _HEX, 6)}",
                    task_id=task_id,
                    event_type="tool_call",
                    phase="hunting",
                    message=f"Step {seq}: {backticks} {sec['openai']} {sec['url_cred']}",
                    agent_id="hunter-1",
                    payload={"agent_name": "Hunter Alpha", "api_key": sec["api_key"]},
                    tool_name="http_probe",
                    tool_input={
                        "headers": [
                            ["Authorization", f"Bearer {sec['bearer']}"],
                            ["Cookie", f"sid={sec['cookie_val']}"],
                        ],
                        "raw_json": json.dumps({"password": sec["password"], "total_tokens": seq}),
                    },
                    tool_output=(
                        f"{backticks}\n{_make_pem(sec['pem_body'])}\n"
                        f"gh={sec['github_classic']}\n{backticks}"
                    ),
                    tool_duration_ms=10 + seq,
                    tokens_used=50 * seq,
                    event_metadata={
                        "name": "X-API-Key",
                        "value": sec["api_key"],
                        "prompt_tokens": 100 + seq,
                    },
                    sequence=seq,
                )
            )

        try:
            async with session_factory() as db:
                db.add_all([owner, project, task, node, *events])
                await db.commit()

            async with session_factory() as db:
                json_chunks = [
                    chunk async for chunk in stream_activity_log(db, task, "json", "hunter-1")
                ]
                json_stream = "".join(json_chunks)
                parsed = json.loads(json_stream)
                assert parsed["metadata"]["total_events"] == 15
                assert len(parsed["events"]) == 15
                assert parsed["events"][0]["metadata"]["prompt_tokens"] == 101
                for needle in all_needles:
                    assert needle not in json_stream, f"Activity log JSON leaked {needle!r}"

            async with session_factory() as db:
                md_chunks = [
                    chunk async for chunk in stream_activity_log(db, task, "markdown", "hunter-1")
                ]
                md_stream = "".join(md_chunks)
                assert md_stream.startswith("# ShadowLens Activity Log")
                assert "## Event #15" in md_stream
                assert "[REDACTED]" in md_stream
                # Backtick fence escaping must wrap embedded 5-backtick payloads cleanly
                assert "``````text" in md_stream
                for needle in all_needles:
                    assert needle not in md_stream, f"Activity log Markdown leaked {needle!r}"
        finally:
            await engine.dispose()
