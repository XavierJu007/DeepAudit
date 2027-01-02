"""Tests for Wave 13 expanded provider secret patterns and IaC misconfig rules."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from app.services.audit_engine.vuln_db.iac_secrets import (
    _COMPOSE_EXPOSED_DB_PORT_RE,
    _DOTENV_ASSIGN_RE,
    _HELM_SECRET_KEY_RE,
    _SECRET_PATTERNS,
    redact_secret_text,
    scan_iac_and_secrets,
)

# Synthetic fake tokens assembled by concatenation so static secret scanners stay quiet.
_PROVIDER_CASES: tuple[tuple[str, str, str, str], ...] = (
    (
        "secret-anthropic-api-key",
        "sk-ant-api03-" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uWn0M",
        "sk-ant-api03-" + "example_placeholder_key_value_00000000",
        "sk-ant-api03-" + "AAAAAAAAAAAAAAAAAAAAAAAA",
    ),
    (
        "secret-openai-api-key",
        "sk-proj-" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7e",
        "sk-proj-" + "example_placeholder_key_value",
        "sk-proj-" + "your_openai_api_key_here",
    ),
    (
        "secret-google-api-key",
        "AIza" + "SyQm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eR",
        "",
        "",
    ),
    (
        "secret-groq-api-key",
        "gsk_" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5",
        "gsk_" + "examplePlaceholderKey123456",
        "gsk_" + "ZZZZZZZZZZZZZZZZZZZZZZZZ",
    ),
    (
        "secret-huggingface-token",
        "hf_" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5",
        "hf_" + "examplePlaceholderHfToken123456",
        "hf_" + "BBBBBBBBBBBBBBBBBBBBBBBBBB",
    ),
    (
        "secret-replicate-api-token",
        "r8_" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uW",
        "r8_" + "examplePlaceholderToken12345678",
        "r8_" + "CCCCCCCCCCCCCCCCCCCCCCCCCC",
    ),
    (
        "secret-stripe-restricted-key",
        "rk_live_" + "51Qm9rLp2wNx8vCz4jHf6tGy1sKd",
        "rk_live_" + "examplePlaceholderKey12345",
        "rk_live_" + "999999999999999999999999",
    ),
    (
        "secret-slack-webhook-url",
        "https://hooks.slack.com/services/" + "T9A8B7C6D/B5E4F3G2H/Qm9rLp2wNx8vCz4jHf6tGy1s",
        "https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        "https://hooks.slack.com/services/" + "T9A8B7C6D/B5E4F3G2H/exampleSlackWebhookToken",
    ),
    (
        "secret-discord-webhook-url",
        "https://discord.com/api/webhooks/"
        + "123456789012345678/"
        + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uWn0M",
        "https://discord.com/api/webhooks/"
        + "000000000000000000/"
        + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uWn0M",
        "https://discord.com/api/webhooks/"
        + "123456789012345678/"
        + "example_placeholder_discord_webhook_token",
    ),
    (
        "secret-telegram-bot-token",
        "729184635:" + "AA" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eR",
        "000000000:" + "AA" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eR",
        "729184635:" + "AA" + "example_placeholder_telegram_tok",
    ),
    (
        "secret-db-dsn-password",
        "postgresql://appuser:"
        + "K9mP2xQ7vL4rT8wN"
        + "@prod-db.abc99.us-east-1.rds.amazonaws.com:5432/app",
        "postgresql://appuser:" + "password" + "@localhost:5432/app",
        "mysql://root:" + "${DB_PASSWORD}" + "@db.internal:3306/app",
    ),
    (
        "secret-azure-storage-key",
        "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey="
        + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uWn0M12+/34ABcDeFgHiJkLmNoPqRsTuVwXyZ==",
        "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey="
        + "EXAMPLEPLACEHOLDERKEY000000000000000000000000000000000000000000000000000==",
        "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + "A" * 86 + "==",
    ),
    (
        "secret-npm-token",
        "npm_" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5u",
        "npm_" + "examplePlaceholderNpmToken12345678",
        "npm_" + "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ),
    (
        "secret-pypi-token",
        "pypi-" + "AgEIcHlwaS5vcmcCJDk4NzY1NDMyLTFiMmMtNGQ1ZS",
        "pypi-" + "example_placeholder_pypi_token_value_12345",
        "pypi-" + "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
    ),
    (
        "secret-dockerhub-pat",
        "dckr_pat_" + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3",
        "dckr_pat_" + "example_placeholder_dckr_pat",
        "dckr_pat_" + "VVVVVVVVVVVVVVVVVVVVVVVVVVV",
    ),
    (
        "secret-nuget-api-key",
        "oy2" + "a1b2c3d4e5f6g7h8i9j0k1m2n3p4q5r6s7t8u9v0w1x",
        "oy2" + "example00000000placeholder00000000000000000",
        "oy2" + "m" * 43,
    ),
    (
        "secret-rubygems-api-key",
        "rubygems_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718",
        "rubygems_" + "0" * 48,
        "rubygems_" + "ab" * 24,
    ),
    (
        "secret-vault-token",
        "hvs." + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7e",
        "hvs." + "example_placeholder_vault_token",
        "hvs." + "KKKKKKKKKKKKKKKKKKKKKKKKKKKK",
    ),
)


def _secret_value_for_leak_check(rule_id: str, sample: str) -> str:
    if rule_id == "secret-db-dsn-password":
        return "K9mP2xQ7vL4rT8wN"
    if rule_id == "secret-azure-storage-key":
        return sample.split("AccountKey=", 1)[1]
    return sample


@pytest.mark.parametrize(
    ("rule_id", "positive", "negative_a", "negative_b"),
    _PROVIDER_CASES,
    ids=[case[0] for case in _PROVIDER_CASES],
)
def test_provider_secret_positive_redacted_and_negative_controls(
    tmp_path: Path,
    rule_id: str,
    positive: str,
    negative_a: str,
    negative_b: str,
) -> None:
    pos_file = tmp_path / "pos.cfg"
    pos_file.write_text(f"TOKEN_ENTRY={positive}\n", encoding="utf-8")
    _, pos_secrets = scan_iac_and_secrets(tmp_path, ["pos.cfg"])
    matched_rules = {item["rule_id"] for item in pos_secrets}
    assert rule_id in matched_rules
    if rule_id == "secret-anthropic-api-key":
        assert "secret-openai-api-key" not in matched_rules

    raw_secret = _secret_value_for_leak_check(rule_id, positive)
    serialized = json.dumps(pos_secrets)
    assert raw_secret not in serialized

    redacted_text = redact_secret_text(f"TOKEN_ENTRY={positive}")
    assert raw_secret not in redacted_text
    assert "****" in redacted_text

    if negative_a or negative_b:
        neg_lines = [line for line in (negative_a, negative_b) if line]
        neg_file = tmp_path / "neg.cfg"
        neg_file.write_text("\n".join(f"ENTRY={val}" for val in neg_lines) + "\n", encoding="utf-8")
        _, neg_secrets = scan_iac_and_secrets(tmp_path, ["neg.cfg"])
        assert rule_id not in {item["rule_id"] for item in neg_secrets}


def test_github_fine_grained_gitlab_vault_batch_and_rds_variants(tmp_path: Path) -> None:
    gh_fg = "github_pat_" + "11ABCDEFG0Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb"
    gl_pat = "glpat-" + "Qm9rLp2wNx8vCz4jHf6tGy1s"
    vault_batch = "hvb." + "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7e"
    mysql_pw = "M8qR4tV6zB2nC5xL"
    redis_pw = "R3d1sPr0dK3y987z"
    (tmp_path / "extra.conf").write_text(
        "\n".join(
            [
                f"GH={gh_fg}",
                f"GL={gl_pat}",
                f"VB={vault_batch}",
                f"MYSQL=mysql://svc:{mysql_pw}@aurora.us-west-2.rds.amazonaws.com:3306/shop",
                f"REDIS=redis://:{redis_pw}@cache.internal:6379/0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    _, secrets = scan_iac_and_secrets(tmp_path, ["extra.conf"])
    assert {
        "secret-github-token",
        "secret-gitlab-token",
        "secret-vault-token",
        "secret-db-dsn-password",
    }.issubset({item["rule_id"] for item in secrets})
    serialized = json.dumps(secrets)
    for raw in (gh_fg, gl_pat, vault_batch, mysql_pw, redis_pw):
        assert raw not in serialized


def test_redact_secret_text_preserves_dsn_and_azure_context() -> None:
    pw = "T7yU9iO2pA5sD8fG"
    dsn = f"postgres://appuser:{pw}@prod.rds.amazonaws.com:5432/core"
    redacted_dsn = redact_secret_text(dsn)
    assert redacted_dsn == "postgres://appuser:****@prod.rds.amazonaws.com:5432/core"
    assert redact_secret_text("postgres://appuser:password@localhost:5432/core") == (
        "postgres://appuser:password@localhost:5432/core"
    )

    az_key = "Qm9rLp2wNx8vCz4jHf6tGy1sKd3aVb7eRc5uWn0M12+/34ABcDeFgHiJkLmNoPqRsTuVwXyZ=="
    conn = f"DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={az_key};EndpointSuffix=core.windows.net"
    redacted_conn = redact_secret_text(conn)
    assert "AccountKey=Qm9r****" in redacted_conn
    assert az_key not in redacted_conn


def test_iac_dotenv_positive_redacted_and_negative_controls(tmp_path: Path) -> None:
    fake_pw = "Pr0dEnvPass_847291"
    fake_tok = "env_live_" + "Qm9rLp2wNx8vCz4jHf6tGy1s"
    dsn_pw = "DsnEnvPass_739182"
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                f'DB_PASSWORD="{fake_pw}"',
                f"API_TOKEN={fake_tok}",
                f"DATABASE_URL=postgresql://app:{dsn_pw}@db.rds.amazonaws.com:5432/app",
                "ACCESS_TOKEN_EXPIRE_MINUTES=60",
                "TOKEN_TYPE=bearer",
                'SAFE_SECRET="${RUNTIME_SECRET}"',
                "PLACEHOLDER_KEY=your_api_key_here",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        f"DB_PASSWORD={fake_pw}\nAPI_TOKEN={fake_tok}\n",
        encoding="utf-8",
    )
    iac_pos, _ = scan_iac_and_secrets(tmp_path, [".env"])
    dotenv_hits = [item for item in iac_pos if item["rule_id"] == "iac-dotenv-committed-secret"]
    assert len(dotenv_hits) == 3
    serialized = json.dumps(dotenv_hits)
    for raw in (fake_pw, fake_tok, dsn_pw):
        assert raw not in serialized
    assert "<redacted>" in serialized

    iac_neg, _ = scan_iac_and_secrets(tmp_path, [".env.example"])
    assert not [item for item in iac_neg if item["rule_id"] == "iac-dotenv-committed-secret"]


def test_iac_helm_values_positive_redacted_and_negative_controls(tmp_path: Path) -> None:
    weak_pw = "admin"
    synth_secret = "HelmPr0dJwt_918273"
    (tmp_path / "values.yaml").write_text(
        "\n".join(
            [
                "auth:",
                f'  rootPassword: "{weak_pw}"',
                f'  jwtSecret: "{synth_secret}"',
                '  existingSecret: "my-k8s-secret"',
                '  emptyPassword: ""',
                "  nullPassword: null",
                '  templatedSecret: "{{ .Values.auth.existingSecret }}"',
                '  envPassword: "${DB_PASSWORD}"',
                '  placeholderToken: "example-placeholder-value"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "values.example.yaml").write_text(
        'auth:\n  rootPassword: "admin"\n',
        encoding="utf-8",
    )
    iac_pos, _ = scan_iac_and_secrets(tmp_path, ["values.yaml"])
    helm_hits = [item for item in iac_pos if item["rule_id"] == "iac-helm-default-secret"]
    assert len(helm_hits) == 2
    serialized = json.dumps(helm_hits)
    assert weak_pw not in serialized
    assert synth_secret not in serialized
    assert "<redacted>" in serialized

    iac_neg, _ = scan_iac_and_secrets(tmp_path, ["values.example.yaml"])
    assert not [item for item in iac_neg if item["rule_id"] == "iac-helm-default-secret"]


def test_iac_compose_exposed_db_ports_positive_and_negative_controls(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        "\n".join(
            [
                "services:",
                "  postgres:",
                "    image: postgres:16",
                "    ports:",
                '      - "0.0.0.0:5432:5432"',
                "  mysql:",
                "    image: mysql:8",
                "    ports:",
                '      - "0.0.0.0:13306:3306/tcp"',
                "  redis:",
                "    image: redis:7",
                "    ports:",
                '      - "[::]:6379:6379"',
                "  mongo:",
                "    image: mongo:7",
                "    ports:",
                '      - "0.0.0.0:27017:27017"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.safe.yml").write_text(
        "\n".join(
            [
                "services:",
                "  postgres:",
                "    image: postgres:16",
                "    ports:",
                '      - "127.0.0.1:5432:5432"',
                '      # - "0.0.0.0:5432:5432"',
                "  api:",
                "    image: app:1",
                "    ports:",
                '      - "0.0.0.0:8080:8080"',
                "  redis:",
                "    image: redis:7",
                "    expose:",
                '      - "6379"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    iac_pos, _ = scan_iac_and_secrets(tmp_path, ["docker-compose.yml"])
    db_hits = [item for item in iac_pos if item["rule_id"] == "iac-compose-exposed-db-port"]
    assert len(db_hits) == 4

    iac_neg, _ = scan_iac_and_secrets(tmp_path, ["docker-compose.safe.yml"])
    assert not [item for item in iac_neg if item["rule_id"] == "iac-compose-exposed-db-port"]


def test_secret_patterns_linear_time_no_redos_on_64kb(tmp_path: Path) -> None:
    payloads = [
        "sk-ant-api03-" + "a" * 65536,
        "https://hooks.slack.com/services/" + "T" * 65536,
        "https://discord.com/api/webhooks/" + "1" * 65536,
        "postgres://" + "u:p" * 22000,
        "postgres://" + "a:b@" * 16500,
        "AccountKey=" + "A" * 65536,
        "oy2" + "a" * 65536,
        "a" * 65536,
    ]
    all_patterns: list[tuple[str, re.Pattern[str]]] = [
        (rule_id, pattern) for rule_id, _, _, pattern, _ in _SECRET_PATTERNS
    ] + [
        ("iac-compose-exposed-db-port", _COMPOSE_EXPOSED_DB_PORT_RE),
        ("iac-dotenv-assign", _DOTENV_ASSIGN_RE),
        ("iac-helm-secret-key", _HELM_SECRET_KEY_RE),
    ]
    for rule_id, pattern in all_patterns:
        for payload in payloads:
            best_ms = min(_time_search_ms(pattern, payload) for _ in range(3))
            assert best_ms < 50.0, f"{rule_id} exceeded 50ms on 64KB input: {best_ms:.2f}ms"

    # End-to-end scan stays fast on a 64KB non-matching file.
    big = tmp_path / "big.txt"
    big.write_text("postgres://" + "u:p" * 22000 + "\n", encoding="utf-8")
    best_scan_ms = min(_time_scan_ms(tmp_path, ["big.txt"]) for _ in range(3))
    assert best_scan_ms < 50.0, f"scan_iac_and_secrets exceeded 50ms: {best_scan_ms:.2f}ms"


def _time_search_ms(pattern: re.Pattern[str], payload: str) -> float:
    start = time.perf_counter()
    pattern.search(payload)
    return (time.perf_counter() - start) * 1000


def _time_scan_ms(root: Path, rel_paths: list[str]) -> float:
    start = time.perf_counter()
    scan_iac_and_secrets(root, rel_paths)
    return (time.perf_counter() - start) * 1000
