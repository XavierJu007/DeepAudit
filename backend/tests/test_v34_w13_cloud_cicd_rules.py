"""Tests for ShadowLens v34 Wave 13 cloud, CI/CD, container, and IaC rules."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.vuln_db.rules_packs.cloud_cicd_and_supply_chain import (
    _RULES,
    _RX,
    _parse_env_arg_pairs,
    scan_cloud_cicd_rules,
)

_EXPECTED_18_RULES: frozenset[str] = frozenset(
    {
        # GitHub Actions (4)
        "v34-cicd-gha-run-expression-injection",
        "v34-cicd-gha-pr-target-checkout",
        "v34-cicd-gha-unpinned-action-ref",
        "v34-cicd-gha-write-all-permissions",
        # Dockerfile (4)
        "v34-cicd-docker-remote-pipe-shell",
        "v34-cicd-docker-add-remote-url",
        "v34-cicd-docker-privileged-root-user",
        "v34-cicd-docker-secret-env-arg",
        # Kubernetes YAML / Helm (5)
        "v34-cicd-k8s-privileged-container",
        "v34-cicd-k8s-host-namespace-share",
        "v34-cicd-k8s-sensitive-hostpath",
        "v34-cicd-k8s-rbac-wildcard-grant",
        "v34-cicd-k8s-workload-privilege-hardening",
        # Terraform HCL (5)
        "v34-cicd-tf-sg-open-sensitive-port",
        "v34-cicd-tf-s3-public-exposure",
        "v34-cicd-tf-storage-unencrypted",
        "v34-cicd-tf-iam-wildcard-admin",
        "v34-cicd-tf-rds-public-access",
    }
)

_REQUIRED_FINDING_KEYS: frozenset[str] = frozenset(
    {
        "pattern_id",
        "rule_id",
        "title",
        "title_zh",
        "description",
        "cwe_id",
        "cwe",
        "severity",
        "category",
        "language",
        "confidence",
        "file_path",
        "line",
        "snippet",
        "evidence",
        "remediation",
        "engine",
    }
)


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


def test_rule_catalog_schema_and_zero_duplicates_with_iac_secrets() -> None:
    assert set(_RULES) == _EXPECTED_18_RULES
    assert len(_RULES) == 18

    iac_src = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "services"
        / "audit_engine"
        / "vuln_db"
        / "iac_secrets.py"
    ).read_text(encoding="utf-8")
    iac_ids = set(re.findall(r"""["']((?:iac|secret)-[a-z0-9-]+)["']""", iac_src))
    assert iac_ids.isdisjoint(_EXPECTED_18_RULES)

    sample_hits = scan_cloud_cicd_rules(
        ".github/workflows/ci.yml",
        "on: push\npermissions: write-all\njobs: {}\n",
    )
    assert len(sample_hits) == 1
    hit = sample_hits[0]
    assert _REQUIRED_FINDING_KEYS.issubset(hit.keys())
    assert hit["pattern_id"] == hit["rule_id"] == "v34-cicd-gha-write-all-permissions"
    assert hit["cwe"] == hit["cwe_id"] == "CWE-250"
    assert hit["engine"] == "semantic"
    assert hit["title_zh"]


def test_file_type_detection_and_test_fixture_path_skipping() -> None:
    vuln_gha = "on: push\npermissions: write-all\n"
    assert scan_cloud_cicd_rules("tests/.github/workflows/ci.yml", vuln_gha) == []
    assert scan_cloud_cicd_rules("fixtures/.github/workflows/ci.yml", vuln_gha) == []
    assert scan_cloud_cicd_rules("testdata/Dockerfile", "FROM ubuntu:24.04\nUSER root\n") == []
    assert (
        scan_cloud_cicd_rules(
            "mocks/main.tf", 'resource "aws_db_instance" "x" {\n  publicly_accessible = true\n}\n'
        )
        == []
    )
    # Real CI test workflow under .github/workflows/test.yml MUST still be scanned.
    assert _rule_ids(scan_cloud_cicd_rules(".github/workflows/test.yml", vuln_gha)) == {
        "v34-cicd-gha-write-all-permissions"
    }
    # Non-matching file types never fire.
    assert scan_cloud_cicd_rules("app/main.py", "privileged: true\nUSER root\n") == []
    assert (
        scan_cloud_cicd_rules("docker-compose.yml", "services:\n  app:\n    privileged: true\n")
        == []
    )
    assert scan_cloud_cicd_rules("config/settings.yaml", "privileged: true\nhostPID: true\n") == []
    assert scan_cloud_cicd_rules("", vuln_gha) == []
    assert scan_cloud_cicd_rules("Dockerfile", "") == []


# ---------------------------------------------------------------------------
# 1. GitHub Actions (4 rules)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expr",
    [
        "${{ github.event.issue.title }}",
        "${{ github.event.issue.body }}",
        "${{ github.event.pull_request.title }}",
        "${{ github.event.pull_request.body }}",
        "${{ github.event.comment.body }}",
        "${{ github.event.head_ref }}",
        "${{ github.head_ref }}",
        "${{ github.event.commits[0].message }}",
    ],
)
def test_gha_rule1_run_expression_injection_positive_and_negative(expr: str) -> None:
    vuln_multiline = (
        "on: pull_request\n"
        "jobs:\n"
        "  triage:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Echo untrusted\n"
        "        run: |\n"
        f'          echo "{expr}"\n'
    )
    hits = scan_cloud_cicd_rules(".github/workflows/triage.yml", vuln_multiline)
    assert "v34-cicd-gha-run-expression-injection" in _rule_ids(hits)

    vuln_inline = (
        "on: issues\n"
        "jobs:\n"
        "  greet:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f'      - run: echo "{expr}"\n'
    )
    assert "v34-cicd-gha-run-expression-injection" in _rule_ids(
        scan_cloud_cicd_rules(".github/workflows/greet.yaml", vuln_inline)
    )

    safe_env = (
        "on: pull_request\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  triage:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Safe env binding\n"
        "        env:\n"
        f"          UNTRUSTED_VAL: {expr}\n"
        "        run: |\n"
        '          echo "$UNTRUSTED_VAL"\n'
    )
    assert scan_cloud_cicd_rules(".github/workflows/triage.yml", safe_env) == []


def test_gha_rule2_pull_request_target_checkout_positive_and_negative() -> None:
    vuln = (
        "on:\n"
        "  pull_request_target:\n"
        "    types: [opened, synchronize]\n"
        "jobs:\n"
        "  lint:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Checkout PR head\n"
        "        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: npm test\n"
    )
    hits = scan_cloud_cicd_rules(".github/workflows/pr.yml", vuln)
    assert _rule_ids(hits) == {"v34-cicd-gha-pr-target-checkout"}

    safe_base_checkout = (
        "on: pull_request_target\n"
        "jobs:\n"
        "  label:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo base-only\n"
    )
    assert scan_cloud_cicd_rules(".github/workflows/pr.yml", safe_base_checkout) == []

    safe_normal_pr = (
        "on: pull_request\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.ref }}\n"
    )
    assert scan_cloud_cicd_rules(".github/workflows/pr.yml", safe_normal_pr) == []


def test_gha_rule3_unpinned_action_ref_positive_and_negative() -> None:
    vuln = (
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: thirdparty/scanner@main\n"
        "      - uses: org/linter@master\n"
        "      - uses: vendor/deploy@latest\n"
    )
    hits = scan_cloud_cicd_rules(".github/workflows/build.yml", vuln)
    assert _rule_ids(hits) == {"v34-cicd-gha-unpinned-action-ref"}
    assert len(hits) == 3

    safe = (
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "      - uses: actions/setup-python@v5.1.0\n"
        "      - uses: actions/cache@v4\n"
        "      - uses: ./.github/actions/local-build\n"
        "      - uses: docker://alpine:3.19\n"
    )
    assert scan_cloud_cicd_rules(".github/workflows/build.yml", safe) == []


def test_gha_rule4_permissions_write_all_positive_and_negative() -> None:
    vuln = (
        "on: push\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  ci:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules(".github/workflows/ci.yml", vuln)) == {
        "v34-cicd-gha-write-all-permissions"
    }

    safe = (
        "on: push\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  ci:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
    )
    assert scan_cloud_cicd_rules(".github/workflows/ci.yml", safe) == []


# ---------------------------------------------------------------------------
# 2. Dockerfile (4 rules)
# ---------------------------------------------------------------------------


def test_docker_rule5_remote_pipe_to_shell_positive_and_negative() -> None:
    vuln = (
        "FROM ubuntu:24.04\n"
        "RUN curl -fsSL https://downloads.example.invalid/install.sh \\\n"
        "    | bash\n"
        "RUN wget -qO- https://downloads.example.invalid/init.sh | sudo sh\n"
        "USER appuser\n"
    )
    hits = scan_cloud_cicd_rules("Dockerfile", vuln)
    assert _rule_ids(hits) == {"v34-cicd-docker-remote-pipe-shell"}
    assert len(hits) == 2

    safe = (
        "FROM ubuntu:24.04\n"
        "RUN curl -fsSL https://downloads.example.invalid/tool.tgz -o /tmp/tool.tgz \\\n"
        '    && echo "deadbeef  /tmp/tool.tgz" | sha256sum -c - \\\n'
        "    && tar -xzf /tmp/tool.tgz -C /usr/local/bin\n"
        "USER appuser\n"
    )
    assert scan_cloud_cicd_rules("Dockerfile", safe) == []


def test_docker_rule6_add_remote_url_positive_and_negative() -> None:
    vuln = (
        "FROM python:3.12-slim\n"
        "ADD https://downloads.example.invalid/release.tar.gz /opt/app/\n"
        "USER appuser\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("services/api/Dockerfile.prod", vuln)) == {
        "v34-cicd-docker-add-remote-url"
    }

    safe = (
        "FROM python:3.12-slim\n"
        "COPY ./dist /opt/app/\n"
        "ADD ./local-bundle.tar.gz /opt/app/\n"
        "ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d "
        "https://downloads.example.invalid/release.tar.gz /opt/app/\n"
        "USER appuser\n"
    )
    assert scan_cloud_cicd_rules("services/api/Dockerfile.prod", safe) == []


def test_docker_rule7_privileged_root_user_positive_and_negative() -> None:
    vuln_root = (
        'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nUSER root\nCMD ["python", "app.py"]\n'
    )
    assert _rule_ids(scan_cloud_cicd_rules("Dockerfile", vuln_root)) == {
        "v34-cicd-docker-privileged-root-user"
    }

    vuln_missing_user_priv = (
        "FROM docker:26-cli\nRUN docker run --privileged --cap-add=ALL alpine true\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("build.dockerfile", vuln_missing_user_priv)) == {
        "v34-cicd-docker-privileged-root-user"
    }

    safe_multistage = (
        "FROM node:20-alpine AS builder\n"
        "USER root\n"
        "RUN npm ci && npm run build\n"
        "FROM node:20-alpine\n"
        "COPY --from=builder /app/dist /app/dist\n"
        "USER node\n"
        'CMD ["node", "/app/dist/server.js"]\n'
    )
    assert scan_cloud_cicd_rules("Dockerfile", safe_multistage) == []


def test_docker_rule8_secret_env_arg_positive_negative_and_redaction() -> None:
    # Clearly synthetic non-real test tokens
    fake_aws = "AKIA" + "IOSFODNN7SYNTH12"
    fake_gh = "ghp_" + "SyntheticTokenValue1234567890abcd"
    fake_pw = "SynthProdDbPass98765!"
    vuln = (
        "FROM python:3.12-slim\n"
        f"ENV AWS_ACCESS_KEY_ID={fake_aws}\n"
        f"ARG GITHUB_TOKEN={fake_gh}\n"
        f"ENV DB_PASSWORD={fake_pw}\n"
        f"ENV AUTH_TOKEN {fake_pw}\n"
        "USER appuser\n"
    )
    hits = scan_cloud_cicd_rules("Dockerfile", vuln)
    assert _rule_ids(hits) == {"v34-cicd-docker-secret-env-arg"}
    assert len(hits) == 4
    for h in hits:
        serialized = f"{h['title']} {h['description']} {h['snippet']} {h['evidence']}"
        assert fake_aws not in serialized
        assert fake_gh not in serialized
        assert fake_pw not in serialized

    safe = (
        "FROM python:3.12-slim\n"
        "ARG NPM_TOKEN\n"
        "ENV DB_PASSWORD=${DB_PASSWORD}\n"
        "ENV API_KEY=changeme\n"
        "ENV SECRET_PATH=/run/secrets/db_password\n"
        "ENV APP_PORT=8080\n"
        "USER appuser\n"
    )
    assert scan_cloud_cicd_rules("Dockerfile", safe) == []


# ---------------------------------------------------------------------------
# 3. Kubernetes YAML / Helm (5 rules)
# ---------------------------------------------------------------------------


def test_k8s_rule9_privileged_container_positive_and_negative() -> None:
    vuln = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: priv-pod\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:1.25\n"
        "      securityContext:\n"
        "        privileged: true\n"
        "        allowPrivilegeEscalation: false\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("k8s/pod.yaml", vuln)) == {
        "v34-cicd-k8s-privileged-container"
    }

    safe = vuln.replace("privileged: true", "privileged: false")
    assert scan_cloud_cicd_rules("k8s/pod.yaml", safe) == []


def test_k8s_rule10_host_namespace_share_positive_and_negative() -> None:
    vuln = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: host-ns\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostPID: true\n"
        "      hostNetwork: true\n"
        "      hostIPC: true\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: app:1.0\n"
        "          securityContext:\n"
        "            allowPrivilegeEscalation: false\n"
    )
    hits = scan_cloud_cicd_rules("charts/app/templates/deployment.yaml", vuln)
    assert _rule_ids(hits) == {"v34-cicd-k8s-host-namespace-share"}
    assert len(hits) == 3

    safe = vuln.replace(": true", ": false")
    assert scan_cloud_cicd_rules("charts/app/templates/deployment.yaml", safe) == []


def test_k8s_rule11_sensitive_hostpath_positive_and_negative() -> None:
    vuln = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: hostpath-pod\n"
        "spec:\n"
        "  volumes:\n"
        "    - name: dockersock\n"
        "      hostPath:\n"
        "        path: /var/run/docker.sock\n"
        "    - name: hostroot\n"
        "      hostPath:\n"
        "        path: /\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: app:1.0\n"
        "      securityContext:\n"
        "        allowPrivilegeEscalation: false\n"
    )
    hits = scan_cloud_cicd_rules("k8s/agent.yaml", vuln)
    assert _rule_ids(hits) == {"v34-cicd-k8s-sensitive-hostpath"}
    assert len(hits) == 2

    safe = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: safe-pod\n"
        "spec:\n"
        "  volumes:\n"
        "    - name: logs\n"
        "      hostPath:\n"
        "        path: /var/log/app\n"
        "    - name: tmp\n"
        "      emptyDir: {}\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: app:1.0\n"
        "      livenessProbe:\n"
        "        httpGet:\n"
        "          path: /\n"
        "          port: 8080\n"
        "      securityContext:\n"
        "        allowPrivilegeEscalation: false\n"
    )
    assert scan_cloud_cicd_rules("k8s/agent.yaml", safe) == []


def test_k8s_rule12_rbac_wildcard_positive_and_negative() -> None:
    vuln = (
        "{{- if .Values.rbac.create }}\n"
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRole\n"
        "metadata:\n"
        "  name: super-admin\n"
        "rules:\n"
        '  - apiGroups: [""]\n'
        '    resources: ["*"]\n'
        '    verbs: ["get"]\n'
        "  - apiGroups: [apps]\n"
        "    resources:\n"
        "      - deployments\n"
        "    verbs:\n"
        '      - "*"\n'
        "{{- end }}\n"
    )
    hits = scan_cloud_cicd_rules("charts/app/templates/rbac.yaml", vuln)
    assert _rule_ids(hits) == {"v34-cicd-k8s-rbac-wildcard-grant"}
    assert len(hits) == 2

    safe = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: Role\n"
        "metadata:\n"
        "  name: pod-reader\n"
        "rules:\n"
        '  - apiGroups: [""]\n'
        '    resources: ["pods", "services"]\n'
        '    verbs: ["get", "list", "watch"]\n'
    )
    assert scan_cloud_cicd_rules("k8s/role.yaml", safe) == []


def test_k8s_rule13_workload_privilege_hardening_and_no_noisy_duplicates() -> None:
    vuln_combined = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: api\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      automountServiceAccountToken: true\n"
        "      securityContext:\n"
        "        runAsUser: 0\n"
        "      containers:\n"
        "        - name: web\n"
        "          image: api:1.0\n"
        "        - name: worker\n"
        "          image: worker:1.0\n"
    )
    hits = scan_cloud_cicd_rules("k8s/deploy.yaml", vuln_combined)
    assert _rule_ids(hits) == {"v34-cicd-k8s-workload-privilege-hardening"}
    # Deduplicated to 1 crisp workload finding instead of noisy duplicates.
    assert len(hits) == 1
    assert "runAsUser: 0" in hits[0]["title"]
    assert "automountServiceAccountToken: true" in hits[0]["title"]
    assert "missing allowPrivilegeEscalation: false" in hits[0]["title"]

    # Individual sub-conditions each fire independently.
    for snippet, expected_tag in (
        (
            "apiVersion: v1\nkind: Pod\nspec:\n  automountServiceAccountToken: true\n"
            "  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: false\n",
            "automountServiceAccountToken: true",
        ),
        (
            "apiVersion: v1\nkind: Pod\nspec:\n  securityContext:\n    runAsUser: 0\n"
            "  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: false\n",
            "runAsUser: 0",
        ),
        (
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: app:1.0\n",
            "missing allowPrivilegeEscalation: false",
        ),
    ):
        sub_hits = scan_cloud_cicd_rules("k8s/pod.yaml", snippet)
        assert _rule_ids(sub_hits) == {"v34-cicd-k8s-workload-privilege-hardening"}
        assert len(sub_hits) == 1
        assert expected_tag in sub_hits[0]["title"]

    safe = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: api\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      automountServiceAccountToken: false\n"
        "      securityContext:\n"
        "        runAsNonRoot: true\n"
        "        runAsUser: 10001\n"
        "      containers:\n"
        "        - name: web\n"
        "          image: api:1.0\n"
        "          securityContext:\n"
        "            allowPrivilegeEscalation: false\n"
        "        - name: worker\n"
        "          image: worker:1.0\n"
        "          securityContext:\n"
        "            allowPrivilegeEscalation: false\n"
    )
    assert scan_cloud_cicd_rules("k8s/deploy.yaml", safe) == []


# ---------------------------------------------------------------------------
# 4. Terraform HCL (5 rules)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "port,cidr_line",
    [
        (22, 'cidr_blocks = ["0.0.0.0/0"]'),
        (3389, 'ipv6_cidr_blocks = ["::/0"]'),
        (5432, 'cidr_blocks = ["0.0.0.0/0"]'),
        (3306, 'cidr_blocks = ["0.0.0.0/0"]'),
        (6379, 'cidr_blocks = ["0.0.0.0/0"]'),
        (27017, 'cidr_blocks = ["0.0.0.0/0"]'),
    ],
)
def test_tf_rule14_sg_open_sensitive_port_positive_and_negative(port: int, cidr_line: str) -> None:
    vuln = (
        'resource "aws_security_group" "exposed" {\n'
        '  name = "exposed"\n'
        "  ingress {\n"
        f"    from_port   = {port}\n"
        f"    to_port     = {port}\n"
        '    protocol    = "tcp"\n'
        f"    {cidr_line}\n"
        "  }\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/sg.tf", vuln)) == {
        "v34-cicd-tf-sg-open-sensitive-port"
    }

    safe = (
        'resource "aws_security_group" "hardened" {\n'
        '  name = "hardened"\n'
        "  ingress {\n"
        "    from_port   = 443\n"
        "    to_port     = 443\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "  ingress {\n"
        f"    from_port   = {port}\n"
        f"    to_port     = {port}\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["10.20.0.0/16"]\n'
        "  }\n"
        "  egress {\n"
        "    from_port   = 0\n"
        "    to_port     = 0\n"
        '    protocol    = "-1"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n"
    )
    assert scan_cloud_cicd_rules("infra/sg.tf", safe) == []


def test_tf_rule15_s3_public_exposure_positive_and_negative() -> None:
    vuln_acl = (
        'resource "aws_s3_bucket_acl" "data" {\n'
        "  bucket = aws_s3_bucket.data.id\n"
        '  acl    = "public-read-write"\n'
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/s3.tf", vuln_acl)) == {
        "v34-cicd-tf-s3-public-exposure"
    }

    vuln_heredoc = (
        'resource "aws_s3_bucket_policy" "heredoc" {\n'
        "  bucket = aws_s3_bucket.data.id\n"
        "  policy = <<EOF\n"
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}\n'
        "EOF\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/s3.tf", vuln_heredoc)) == {
        "v34-cicd-tf-s3-public-exposure"
    }

    vuln_policy = (
        'resource "aws_s3_bucket_policy" "public_read" {\n'
        "  bucket = aws_s3_bucket.data.id\n"
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect    = "Allow"\n'
        '      Principal = "*"\n'
        '      Action    = "s3:GetObject"\n'
        '      Resource  = "arn:aws:s3:::my-data/*"\n'
        "    }]\n"
        "  })\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/s3.tf", vuln_policy)) == {
        "v34-cicd-tf-s3-public-exposure"
    }

    safe_tls_deny = (
        'resource "aws_s3_bucket_acl" "private" {\n'
        "  bucket = aws_s3_bucket.data.id\n"
        '  acl    = "private"\n'
        "}\n"
        'resource "aws_s3_bucket_policy" "enforce_tls" {\n'
        "  bucket = aws_s3_bucket.data.id\n"
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect    = "Deny"\n'
        '      Principal = "*"\n'
        '      Action    = "s3:*"\n'
        '      Resource  = "arn:aws:s3:::my-data/*"\n'
        "    }, {\n"
        '      Effect    = "Allow"\n'
        '      Principal = { AWS = "arn:aws:iam::123456789012:role/app" }\n'
        '      Action    = "s3:GetObject"\n'
        '      Resource  = "arn:aws:s3:::my-data/*"\n'
        "    }]\n"
        "  })\n"
        "}\n"
    )
    assert scan_cloud_cicd_rules("infra/s3.tf", safe_tls_deny) == []


def test_tf_rule16_storage_unencrypted_positive_and_negative() -> None:
    vuln = (
        'resource "aws_db_instance" "main" {\n'
        '  engine            = "postgres"\n'
        "  storage_encrypted = false\n"
        "}\n"
        'resource "aws_ebs_volume" "disk" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  encrypted         = false\n"
        "}\n"
        'resource "aws_instance" "web" {\n'
        '  ami = "ami-12345678"\n'
        "  root_block_device {\n"
        "    encrypted = false\n"
        "  }\n"
        "}\n"
    )
    hits = scan_cloud_cicd_rules("infra/storage.tf", vuln)
    assert _rule_ids(hits) == {"v34-cicd-tf-storage-unencrypted"}
    assert len(hits) == 3

    safe = vuln.replace("= false", "= true")
    assert scan_cloud_cicd_rules("infra/storage.tf", safe) == []


def test_tf_rule17_iam_wildcard_admin_positive_and_negative() -> None:
    vuln_json = (
        'resource "aws_iam_policy" "admin" {\n'
        '  name = "overbroad"\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect   = "Allow"\n'
        '      Action   = "*"\n'
        '      Resource = "*"\n'
        "    }]\n"
        "  })\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/iam.tf", vuln_json)) == {
        "v34-cicd-tf-iam-wildcard-admin"
    }

    vuln_doc = (
        'data "aws_iam_policy_document" "admin_doc" {\n'
        "  statement {\n"
        '    effect    = "Allow"\n'
        '    actions   = ["*"]\n'
        '    resources = ["*"]\n'
        "  }\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/iam.tf", vuln_doc)) == {
        "v34-cicd-tf-iam-wildcard-admin"
    }

    safe = (
        'resource "aws_iam_policy" "scoped" {\n'
        '  name = "scoped"\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect   = "Deny"\n'
        '      Action   = "*"\n'
        '      Resource = "*"\n'
        "    }, {\n"
        '      Effect   = "Allow"\n'
        '      Action   = ["ec2:DescribeInstances"]\n'
        '      Resource = "*"\n'
        "    }, {\n"
        '      Effect   = "Allow"\n'
        '      Action   = "*"\n'
        '      Resource = "arn:aws:s3:::sandbox-only/*"\n'
        "    }]\n"
        "  })\n"
        "}\n"
    )
    assert scan_cloud_cicd_rules("infra/iam.tf", safe) == []


def test_tf_rule18_rds_public_access_positive_and_negative() -> None:
    vuln = (
        'resource "aws_db_instance" "prod" {\n'
        '  engine              = "postgres"\n'
        "  storage_encrypted   = true\n"
        "  publicly_accessible = true\n"
        "}\n"
    )
    assert _rule_ids(scan_cloud_cicd_rules("infra/rds.tf", vuln)) == {
        "v34-cicd-tf-rds-public-access"
    }

    safe = (
        'resource "aws_db_instance" "prod" {\n'
        '  engine              = "postgres"\n'
        "  storage_encrypted   = true\n"
        "  publicly_accessible = false\n"
        "  # publicly_accessible = true (comment must not fire)\n"
        "}\n"
    )
    assert scan_cloud_cicd_rules("infra/rds.tf", safe) == []


# ---------------------------------------------------------------------------
# 5. 64KB ReDoS Latency Guarantee (< 50ms per file type)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel_posix", "payload"),
    [
        (
            ".github/workflows/redos.yml",
            "on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n"
            + ("      - run: echo '" + "${{ github.event.commits[" + "0" * 40 + "].a" * 3 + "'\n")
            * 800,
        ),
        (
            "Dockerfile",
            "FROM ubuntu:24.04\n"
            + ("RUN " + "curl -s https://example.invalid/a " * 30 + "\n") * 65
            + "USER appuser\n",
        ),
        (
            "k8s/large.yaml",
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n"
            + ("  - resources: [" + '"pods", ' * 60 + '"services"]\n') * 130,
        ),
        (
            "infra/large.tf",
            'resource "aws_iam_policy" "big" {\n  policy = <<EOF\n{\n  "Statement": [\n'
            + (
                '    {"Effect": "Allow", "Action": ["'
                + "s3:GetObject" * 8
                + '"], "Resource": "arn:aws:s3:::b/'
                + "x" * 200
                + '"},\n'
            )
            * 210
            + '    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::b"}\n  ]\n}\nEOF\n}\n',
        ),
        (
            "infra/unclosed_stmt_array.tf",
            'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n'
            + '"Statement": [' * 4800
            + "\nEOF\n}\n",
        ),
        (
            "infra/unclosed_stmt_obj.tf",
            'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n'
            + '"Statement": {' * 4800
            + "\nEOF\n}\n",
        ),
        (
            "infra/many_tiny_stmts.tf",
            'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{"Statement": [\n'
            + "{},\n" * 17000
            + "]}\nEOF\n}\n",
        ),
    ],
)
def test_64kb_redos_linear_time_under_50ms(rel_posix: str, payload: str) -> None:
    assert len(payload.encode("utf-8")) >= 64 * 1024
    start = time.perf_counter()
    scan_cloud_cicd_rules(rel_posix, payload)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 50.0, f"{rel_posix} took {elapsed_ms:.2f}ms on >=64KB payload"


def test_64kb_all_compiled_regexes_and_env_parser_linear_time() -> None:
    probes = (
        " " * 65536,
        'A="' + '\\"' * 32760,
        "A='" + "\\'" * 32760,
        "A" * 65536 + "!",
        "verbs: [" + "a" * 65520,
        "Principal = {" + " " * 65520,
        "${{ github.event.commits" + ".a" * 32750,
    )
    for name, rx in _RX.items():
        for probe in probes:
            runs: list[float] = []
            for _ in range(2):
                t0 = time.perf_counter()
                rx.search(probe)
                runs.append((time.perf_counter() - t0) * 1000.0)
            best_ms = min(runs)
            assert best_ms < 50.0, f"Regex {name} exceeded 50ms: {best_ms:.2f}ms"

    for probe in probes[:4]:
        t0 = time.perf_counter()
        _parse_env_arg_pairs("ENV", probe)
        assert (time.perf_counter() - t0) * 1000.0 < 50.0
