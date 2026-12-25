"""Wave 11C tests: Business Logic / IDOR analyzer, Reachable SCA, recon_model & AttackChainComposer."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from app.services.audit_engine.attack_chain_composer import compose_attack_chains
from app.services.audit_engine.blackboard import CandidateFinding
from app.services.audit_engine.blackboard.models import EvidenceStep
from app.services.audit_engine.business_logic_analyzer import analyze_business_logic_anomalies
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.reachable_sca import classify_cve_reachability
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.audit_engine.route_matrix import extract_route_matrix


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _assert_no_host_path(obj: object, root: Path) -> None:
    blob = json.dumps(obj, ensure_ascii=False)
    for prefix in (str(root), str(root.resolve(strict=False))):
        assert prefix not in blob, f"Host path leaked: {prefix}"


# ---------------------------------------------------------------------------
# 1. Business Logic / IDOR / Sibling Missing-Authz Analyzer
# ---------------------------------------------------------------------------


def test_business_logic_sibling_missing_authz_and_public_exclusions(tmp_path: Path):
    _write(
        tmp_path,
        "app/users_router.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "from app.auth import get_current_user, require_admin",
                "",
                "router = APIRouter()",
                "",
                "@router.get('/api/users')",
                "def list_users(user=Depends(get_current_user)):",
                "    return []",
                "",
                "@router.post('/api/users')",
                "def create_user(admin=Depends(require_admin)):",
                "    return {'ok': True}",
                "",
                "@router.put('/api/users/settings')",
                "def update_settings(admin=Depends(require_admin)):",
                "    return {'ok': True}",
                "",
                "@router.post('/api/users/purge')",
                "def purge_users():",
                "    return {'purged': True}",
                "",
                "@router.get('/api/health')",
                "def health_check():",
                "    return {'status': 'ok'}",
                "",
            ]
        ),
    )
    # Small controller with only 2 routes (< 3 total) -> must NOT trigger sibling_missing_authz.
    _write(
        tmp_path,
        "app/small_router.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "from app.auth import get_current_user",
                "router = APIRouter()",
                "@router.get('/api/small/a')",
                "def a(u=Depends(get_current_user)):",
                "    return 1",
                "@router.post('/api/small/b')",
                "def b():",
                "    return 2",
            ]
        ),
    )
    # Low-ratio controller (2 protected out of 4 = 50% < 60%) -> must NOT trigger sibling_missing_authz.
    _write(
        tmp_path,
        "app/low_ratio.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends",
                "from app.auth import get_current_user",
                "router = APIRouter()",
                "@router.get('/api/low/1')",
                "def r1(u=Depends(get_current_user)): return 1",
                "@router.get('/api/low/2')",
                "def r2(u=Depends(get_current_user)): return 2",
                "@router.post('/api/low/3')",
                "def r3(): return 3",
                "@router.post('/api/low/4')",
                "def r4(): return 4",
            ]
        ),
    )

    matrix = extract_route_matrix(tmp_path)
    anomalies = analyze_business_logic_anomalies(tmp_path, matrix["routes"])
    _assert_no_host_path(anomalies, tmp_path)

    sibling_hits = [a for a in anomalies if a["kind"] == "sibling_missing_authz"]
    assert len(sibling_hits) == 1
    hit = sibling_hits[0]
    assert hit["file_path"] == "app/users_router.py"
    assert hit["method"] == "POST"
    assert hit["path"] == "/api/users/purge"
    assert hit["severity"] == "high"
    assert hit["cwe_id"] == "CWE-862"
    assert hit["peer_protected_ratio"] == 0.6
    assert hit["anomaly_id"].startswith("bla-")
    assert set(hit) == {
        "anomaly_id",
        "kind",
        "severity",
        "method",
        "path",
        "file_path",
        "line",
        "peer_protected_ratio",
        "evidence",
        "cwe_id",
    }

    # Explicit public routes (/login, /register, /health, /captcha) must never be flagged.
    synthetic_routes = [
        {
            "method": "GET",
            "path": "/api/items",
            "file_path": "app/users_router.py",
            "line": 6,
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/items",
            "file_path": "app/users_router.py",
            "line": 10,
            "guard_status": "explicit_authz",
        },
        {
            "method": "PUT",
            "path": "/api/items/cfg",
            "file_path": "app/users_router.py",
            "line": 14,
            "guard_status": "router_inherited",
        },
        {
            "method": "POST",
            "path": "/api/login",
            "file_path": "app/users_router.py",
            "line": 22,
            "guard_status": "missing_guard",
        },
        {
            "method": "POST",
            "path": "/api/captcha",
            "file_path": "app/users_router.py",
            "line": 22,
            "guard_status": "missing_guard",
        },
    ]
    pub_anoms = analyze_business_logic_anomalies(tmp_path, synthetic_routes)
    assert all(a["path"] not in {"/api/login", "/api/captcha"} for a in pub_anoms)


def test_business_logic_idor_and_workflow_guards_with_negative_controls(tmp_path: Path):
    _write(
        tmp_path,
        "app/orders_api.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends, HTTPException",
                "from app.auth import get_current_user, require_admin",
                "",
                "router = APIRouter()",
                "",
                "# VULNERABLE IDOR: uses path {order_id} without ownership/tenant check in body.",
                "@router.get('/api/orders/{order_id}')",
                "def get_order_vuln(order_id: int, user=Depends(get_current_user)):",
                "    # TODO: verify owner_id == current_user.id someday",
                "    return repo.fetch_order(order_id)",
                "",
                "# SAFE IDOR NEGATIVE CONTROL: checks owner_id against current_user.id.",
                "@router.get('/api/orders/{order_id}/safe')",
                "def get_order_safe(order_id: int, current_user=Depends(get_current_user)):",
                "    order = repo.fetch_order(order_id)",
                "    if order.owner_id != current_user.id:",
                "        raise HTTPException(403, 'Forbidden')",
                "    return order",
                "",
                "# VULNERABLE WORKFLOW: sensitive approve action with neither role guard nor state check.",
                "@router.post('/api/orders/approve')",
                "def approve_order_vuln(user=Depends(get_current_user)):",
                "    order = repo.fetch_latest()",
                "    order.status = 'approved'",
                "    return repo.save(order)",
                "",
                "# SAFE WORKFLOW NEGATIVE CONTROL 1: explicit role/admin guard.",
                "@router.post('/api/orders/refund')",
                "def refund_order_admin(admin=Depends(require_admin)):",
                "    return repo.refund_latest()",
                "",
                "# SAFE WORKFLOW NEGATIVE CONTROL 2: authenticated + workflow state-check guard.",
                "@router.post('/api/orders/reject')",
                "def reject_order_checked(user=Depends(get_current_user)):",
                "    order = repo.fetch_latest()",
                "    if order.status != 'pending':",
                "        raise HTTPException(409, 'Invalid transition')",
                "    order.status = 'rejected'",
                "    return repo.save(order)",
                "",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/OrderController.java",
        "\n".join(
            [
                "package com.acme;",
                "import org.springframework.web.bind.annotation.*;",
                "import org.springframework.security.access.prepost.PreAuthorize;",
                "",
                "@RestController",
                '@RequestMapping("/api/v1/orders")',
                "public class OrderController {",
                '    @GetMapping("/{orderId}")',
                "    public Object getOrderUnsafe(@PathVariable Long orderId) {",
                "        return orderService.findById(orderId);",
                "    }",
                "",
                '    @GetMapping("/{orderId}/mine")',
                "    public Object getOrderOwned(@PathVariable Long orderId) {",
                "        Long uid = SecurityUtils.getUserId();",
                "        return orderService.findByIdAndUser(orderId, uid);",
                "    }",
                "",
                "    @PreAuthorize(\"hasAuthority('order:export')\")",
                '    @GetMapping("/export")',
                "    public Object exportOrdersSafe() {",
                "        return orderService.exportAll();",
                "    }",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/accounts.ts",
        "\n".join(
            [
                "import express from 'express';",
                "const router = express.Router();",
                "router.get('/api/accounts/:accountId', authMiddleware, (req, res) => {",
                "    return res.json(db.findAccount(req.params.accountId));",
                "});",
                "router.get('/api/accounts/:accountId/tenant', authMiddleware, (req, res) => {",
                "    return res.json(db.findAccount(req.params.accountId, req.user.tenantId));",
                "});",
            ]
        ),
    )

    matrix = extract_route_matrix(tmp_path)
    anomalies = analyze_business_logic_anomalies(tmp_path, matrix["routes"])
    _assert_no_host_path(anomalies, tmp_path)

    idor_paths = {
        (a["file_path"], a["path"]) for a in anomalies if a["kind"] == "horizontal_idor_candidate"
    }
    assert ("app/orders_api.py", "/api/orders/{order_id}") in idor_paths
    assert ("src/main/java/com/acme/OrderController.java", "/api/v1/orders/{orderId}") in idor_paths
    assert ("web/accounts.ts", "/api/accounts/:accountId") in idor_paths
    # Negative controls MUST NOT be flagged.
    assert ("app/orders_api.py", "/api/orders/{order_id}/safe") not in idor_paths
    assert (
        "src/main/java/com/acme/OrderController.java",
        "/api/v1/orders/{orderId}/mine",
    ) not in idor_paths
    assert ("web/accounts.ts", "/api/accounts/:accountId/tenant") not in idor_paths

    workflow_paths = {
        (a["file_path"], a["path"]) for a in anomalies if a["kind"] == "workflow_guard_missing"
    }
    assert ("app/orders_api.py", "/api/orders/approve") in workflow_paths
    # Guarded workflow endpoints (admin role OR state-check guard OR @PreAuthorize) MUST NOT be flagged.
    assert ("app/orders_api.py", "/api/orders/refund") not in workflow_paths
    assert ("app/orders_api.py", "/api/orders/reject") not in workflow_paths
    assert (
        "src/main/java/com/acme/OrderController.java",
        "/api/v1/orders/export",
    ) not in workflow_paths

    for a in anomalies:
        if a["kind"] in {"horizontal_idor_candidate", "workflow_guard_missing"}:
            assert a["peer_protected_ratio"] is None


# ---------------------------------------------------------------------------
# 2. Reachable SCA Classifier
# ---------------------------------------------------------------------------


def test_reachable_sca_three_states_with_code_index_supergraph_and_fallback(tmp_path: Path):
    _write(
        tmp_path,
        "app/routes.py",
        "\n".join(
            [
                "from fastapi import APIRouter",
                "from app.parser import load_yaml_cfg",
                "router = APIRouter()",
                "",
                "@router.post('/api/config')",
                "def upload_cfg(raw: str):",
                "    return load_yaml_cfg(raw)",
            ]
        ),
    )
    _write(
        tmp_path,
        "app/parser.py",
        "\n".join(
            [
                "import yaml",
                "",
                "def load_yaml_cfg(raw: str):",
                "    return yaml.load(raw, Loader=yaml.FullLoader)",
            ]
        ),
    )
    _write(
        tmp_path,
        "app/unused_client.py",
        "\n".join(
            [
                "import requests",
                "from jinja2 import Template",
                "",
                "def noop(other):",
                "    # Unrelated method name collision must NOT mark jinja2/requests reachable.",
                "    return other.Template()",
            ]
        ),
    )
    # Test file importing urllib3 MUST NOT make urllib3 reachable/imported_only in production code.
    _write(
        tmp_path,
        "tests/test_http.py",
        "import urllib3\ndef test_pool():\n    return urllib3.PoolManager()\n",
    )

    cves = [
        {
            "id": "CVE-2020-14343",
            "ecosystem": "PyPI",
            "package": "pyyaml",
            "installed_version": "5.3.1",
            "severity": "critical",
            "cwe_ids": ["CWE-502"],
            "manifest_path": "requirements.txt",
            "summary": "Arbitrary code execution in PyYAML full_load/load",
        },
        {
            "id": "CVE-2023-32681",
            "ecosystem": "PyPI",
            "package": "requests",
            "installed_version": "2.28.0",
            "severity": "medium",
            "cwe_ids": ["CWE-200"],
            "manifest_path": "requirements.txt",
            "summary": "Proxy-Authorization header leak",
        },
        {
            "id": "CVE-2024-22195",
            "ecosystem": "PyPI",
            "package": "jinja2",
            "installed_version": "3.1.2",
            "severity": "medium",
            "cwe_ids": ["CWE-79"],
            "manifest_path": "requirements.txt",
            "summary": "XSS in xmlattr filter",
        },
        {
            "id": "CVE-2023-43804",
            "ecosystem": "PyPI",
            "package": "urllib3",
            "installed_version": "1.26.4",
            "severity": "high",
            "cwe_ids": ["CWE-200"],
            "manifest_path": "requirements.txt",
            "summary": "Cookie header leak across redirects",
        },
    ]
    cves_before = deepcopy(cves)

    # Mode A: with CodeIndex + CallSupergraph.
    with CodeIndex(tmp_path) as index:
        index.build()
        supergraph = CallSupergraph.from_code_index(index)
        res_indexed = classify_cve_reachability(
            tmp_path, cves, code_index=index, call_supergraph=supergraph
        )

    assert cves == cves_before  # Input list never mutated.
    by_pkg = {c["package"]: c for c in res_indexed}
    assert by_pkg["pyyaml"]["reachability"] == "reachable"
    assert any(
        ref.startswith("app/parser.py:4") for ref in by_pkg["pyyaml"]["reachability_evidence"]
    )
    assert "entrypoint-reachable" in by_pkg["pyyaml"]["reachability_reason"].lower()

    assert by_pkg["requests"]["reachability"] == "imported_only"
    assert by_pkg["requests"]["reachability_evidence"] == ["app/unused_client.py:1"]

    assert by_pkg["jinja2"]["reachability"] == "imported_only"
    assert by_pkg["jinja2"]["reachability_evidence"] == ["app/unused_client.py:2"]

    assert by_pkg["urllib3"]["reachability"] == "unreachable"
    assert by_pkg["urllib3"]["reachability_evidence"] == []
    _assert_no_host_path(res_indexed, tmp_path)

    # Mode B: fast regex fallback when CodeIndex is absent.
    res_fallback = classify_cve_reachability(tmp_path, cves, code_index=None, call_supergraph=None)
    by_pkg_fb = {c["package"]: c for c in res_fallback}
    assert by_pkg_fb["pyyaml"]["reachability"] == "reachable"
    assert by_pkg_fb["pyyaml"]["reachability_evidence"] == ["app/parser.py:4"]
    assert by_pkg_fb["requests"]["reachability"] == "imported_only"
    assert by_pkg_fb["jinja2"]["reachability"] == "imported_only"
    assert by_pkg_fb["urllib3"]["reachability"] == "unreachable"


def test_reachable_sca_multilang_package_mappings(tmp_path: Path):
    _write(
        tmp_path,
        "src/JsonSvc.java",
        "\n".join(
            [
                "import com.alibaba.fastjson.JSON;",
                "import org.yaml.snakeyaml.Yaml;",
                "public class JsonSvc {",
                "    public Object decode(String s) { return JSON.parseObject(s); }",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/xml.ts",
        "\n".join(
            [
                "import { DOMParser } from '@xmldom/xmldom';",
                "import _ from 'lodash';",
                "export function parse(xml: string) {",
                "    return new DOMParser().parseFromString(xml, 'text/xml');",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "cmd/server.go",
        "\n".join(
            [
                "package main",
                "import (",
                '    "gopkg.in/yaml.v3"',
                ")",
                "func decode(b []byte, out any) error { return yaml.Unmarshal(b, out) }",
            ]
        ),
    )
    _write(
        tmp_path,
        "php/cfg.php",
        "\n".join(
            [
                "<?php",
                "use Symfony\\Component\\Yaml\\Yaml;",
                "function parse_cfg($raw) { return Yaml::parse($raw); }",
            ]
        ),
    )
    _write(
        tmp_path,
        "rs/client.rs",
        "\n".join(
            [
                "use reqwest::Client;",
                "pub fn make_client() -> Client { Client::new() }",
            ]
        ),
    )

    cves = [
        {
            "id": "CVE-JAVA-1",
            "ecosystem": "Maven",
            "package": "com.alibaba:fastjson",
            "manifest_path": "pom.xml",
        },
        {
            "id": "CVE-JAVA-2",
            "ecosystem": "Maven",
            "package": "org.yaml:snakeyaml",
            "manifest_path": "pom.xml",
        },
        {
            "id": "CVE-JAVA-3",
            "ecosystem": "Maven",
            "package": "org.apache.logging.log4j:log4j-core",
            "manifest_path": "pom.xml",
        },
        {
            "id": "CVE-NPM-1",
            "ecosystem": "npm",
            "package": "@xmldom/xmldom",
            "manifest_path": "package-lock.json",
        },
        {
            "id": "CVE-NPM-2",
            "ecosystem": "npm",
            "package": "lodash",
            "manifest_path": "package-lock.json",
        },
        {
            "id": "CVE-GO-1",
            "ecosystem": "Go",
            "package": "gopkg.in/yaml.v3",
            "manifest_path": "go.mod",
        },
        {
            "id": "CVE-PHP-1",
            "ecosystem": "Packagist",
            "package": "symfony/yaml",
            "manifest_path": "composer.lock",
        },
        {
            "id": "CVE-RS-1",
            "ecosystem": "crates.io",
            "package": "reqwest",
            "manifest_path": "Cargo.lock",
        },
    ]

    result = classify_cve_reachability(tmp_path, cves)
    by_id = {c["id"]: c for c in result}
    assert by_id["CVE-JAVA-1"]["reachability"] == "reachable"
    assert by_id["CVE-JAVA-1"]["reachability_evidence"] == ["src/JsonSvc.java:4"]
    assert by_id["CVE-JAVA-2"]["reachability"] == "imported_only"
    assert by_id["CVE-JAVA-3"]["reachability"] == "unreachable"
    assert by_id["CVE-NPM-1"]["reachability"] == "reachable"
    assert by_id["CVE-NPM-2"]["reachability"] == "imported_only"
    assert by_id["CVE-GO-1"]["reachability"] == "reachable"
    assert by_id["CVE-PHP-1"]["reachability"] == "reachable"
    assert by_id["CVE-RS-1"]["reachability"] == "reachable"


# ---------------------------------------------------------------------------
# 3. recon_model.py Integration
# ---------------------------------------------------------------------------


def test_build_recon_model_wires_bizlogic_anomalies_and_reachable_sca(tmp_path: Path):
    _write(
        tmp_path,
        "app/auth.py",
        "def get_current_user():\n    return {'id': 1}\n\ndef require_admin():\n    return {'id': 1, 'role': 'admin'}\n",
    )
    _write(
        tmp_path,
        "app/parser.py",
        "import yaml\n\ndef parse_payload(raw: str):\n    return yaml.load(raw, Loader=yaml.FullLoader)\n",
    )
    _write(
        tmp_path,
        "app/unused.py",
        "import jinja2\n\ndef helper():\n    return 42\n",
    )
    _write(
        tmp_path,
        "app/orders.py",
        "\n".join(
            [
                "from fastapi import APIRouter, Depends, HTTPException",
                "from app.auth import get_current_user, require_admin",
                "from app.parser import parse_payload",
                "",
                "router = APIRouter()",
                "",
                "@router.get('/api/orders/{order_id}')",
                "def get_order(order_id: int, user=Depends(get_current_user)):",
                "    return {'id': order_id}",
                "",
                "@router.get('/api/orders/{order_id}/checked')",
                "def get_order_checked(order_id: int, current_user=Depends(get_current_user)):",
                "    if order_id != current_user['id']:",
                "        raise HTTPException(403)",
                "    return {'id': order_id}",
                "",
                "@router.post('/api/orders/approve')",
                "def approve_order(raw: str, user=Depends(get_current_user)):",
                "    return parse_payload(raw)",
                "",
                "@router.post('/api/orders/admin-purge')",
                "def admin_purge():",
                "    return {'ok': True}",
                "",
                "@router.delete('/api/orders/admin-delete')",
                "def admin_delete(admin=Depends(require_admin)):",
                "    return {'ok': True}",
            ]
        ),
    )
    _write(
        tmp_path,
        "requirements.txt",
        "pyyaml==5.3.1\njinja2==2.11.2\nurllib3==1.26.4\n",
    )

    with CodeIndex(tmp_path) as index:
        index.build()
        recon = build_recon_model(tmp_path, code_index=index)

    _assert_no_host_path(recon, tmp_path)
    assert "business_logic_anomalies" in recon
    kinds = {a["kind"] for a in recon["business_logic_anomalies"]}
    assert {"sibling_missing_authz", "horizontal_idor_candidate", "workflow_guard_missing"} <= kinds
    assert recon["summary"]["business_logic_anomalies_count"] == len(
        recon["business_logic_anomalies"]
    )

    cves_by_pkg = {c["package"].lower(): c for c in recon["dependency_cves"]}
    assert cves_by_pkg["pyyaml"]["reachability"] == "reachable"
    assert cves_by_pkg["pyyaml"]["reachability_evidence"]
    assert cves_by_pkg["jinja2"]["reachability"] == "imported_only"
    assert cves_by_pkg["urllib3"]["reachability"] == "unreachable"

    assert recon["summary"]["reachable_cves_count"] >= 1
    assert recon["summary"]["imported_only_cves_count"] >= 1
    assert recon["summary"]["unreachable_cves_count"] >= 1

    prompt_ctx = format_recon_prompt_context(recon, target_files=["app/orders.py"])
    assert "Business Logic & IDOR Anomalies" in prompt_ctx
    assert "[reachable]" in prompt_ctx


# ---------------------------------------------------------------------------
# 4. attack_chain_composer.py Reachable CVE & Business Logic Anomaly Linking
# ---------------------------------------------------------------------------


def _make_finding(**overrides) -> CandidateFinding:
    base = {
        "finding_id": "f-1",
        "author_agent_id": "hunter-1",
        "title": "Sample vulnerability",
        "vulnerability_type": "auth_bypass",
        "cwe_id": "CWE-287",
        "severity": "high",
        "file_path": "billing/routes.py",
        "line_start": 10,
        "line_end": 12,
        "symbol_name": "import_billing",
        "summary": "Unauthenticated access to /api/billing/import",
        "hard_gate_passed": True,
        "critic_verdict": "accepted",
        "verification_tier": "tier_c_static",
        "verification_status": "static_reviewed",
        "evidence_chain": [
            EvidenceStep(
                step=1,
                role="sink",
                file_path="billing/routes.py",
                line_start=10,
                line_end=12,
                symbol="import_billing",
                code_snippet="@router.post('/api/billing/import')",
                explanation="Missing auth on billing import route.",
            )
        ],
    }
    base.update(overrides)
    return CandidateFinding(**base)


def test_attack_chain_composer_links_reachable_high_critical_cves_and_skips_unreachable():
    auth_finding = _make_finding(finding_id="f-auth", severity="high")
    snapshot_before = deepcopy(auth_finding.model_dump())

    recon_model = {
        "entrypoints": [
            {
                "file_path": "billing/routes.py",
                "line": 10,
                "symbol": "POST /api/billing/import",
                "kind": "route",
            }
        ],
        "dependency_cves": [
            {
                "id": "CVE-2020-14343",
                "ecosystem": "PyPI",
                "package": "pyyaml",
                "severity": "critical",
                "cwe_ids": ["CWE-502"],
                "manifest_path": "requirements.txt",
                "summary": "Arbitrary deserialization via yaml.load",
                "reachability": "reachable",
                "reachability_evidence": ["billing/parser.py:14"],
                "reachability_reason": "Called from billing/parser.py:14",
            },
            {
                "id": "CVE-2021-44228",
                "ecosystem": "Maven",
                "package": "org.apache.logging.log4j:log4j-core",
                "severity": "critical",
                "cwe_ids": ["CWE-917"],
                "manifest_path": "pom.xml",
                "summary": "JNDI RCE",
                "reachability": "unreachable",
                "reachability_evidence": [],
                "reachability_reason": "Not imported",
            },
            {
                "id": "CVE-2022-25845",
                "ecosystem": "Maven",
                "package": "com.alibaba:fastjson",
                "severity": "high",
                "cwe_ids": ["CWE-502"],
                "manifest_path": "pom.xml",
                "summary": "Fastjson deserialization",
                "reachability": "imported_only",
                "reachability_evidence": ["billing/unused.java:2"],
                "reachability_reason": "Imported only",
            },
            {
                "id": "CVE-LOW-001",
                "ecosystem": "PyPI",
                "package": "pyyaml",
                "severity": "low",
                "cwe_ids": ["CWE-502"],
                "manifest_path": "requirements.txt",
                "summary": "Low severity advisory",
                "reachability": "reachable",
                "reachability_evidence": ["billing/parser.py:20"],
                "reachability_reason": "Low severity",
            },
        ],
        "business_logic_anomalies": [],
    }

    # Backward compatibility: without recon_model, single finding yields no chain.
    assert compose_attack_chains([auth_finding]) == []

    chains = compose_attack_chains([auth_finding], recon_model=recon_model, output_language="en-US")
    assert len(chains) == 1
    chain = chains[0]
    assert chain["finding_ids"] == ["f-auth", "sca:CVE-2020-14343"]
    assert chain["primitives"] == ["auth_bypass", "deserialization"]
    assert chain["chain_confidence"] == "supported"
    assert "billing" in chain["shared_assets"]
    assert chain["steps"][1]["source_kind"] == "recon_cve"
    assert chain["steps"][1]["evidence_refs"] == ["billing/parser.py:14"]
    # Input finding must never be mutated.
    assert auth_finding.model_dump() == snapshot_before
    assert auth_finding.severity == "high"


def test_attack_chain_composer_links_idor_and_sibling_authz_anomalies_honestly():
    sqli_finding = _make_finding(
        finding_id="f-sqli",
        title="SQLi in order lookup",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="orders/repo.py",
        line_start=30,
        line_end=34,
        symbol_name="find_order",
        summary="SQL injection in /api/orders lookup",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="orders/repo.py",
                line_start=32,
                line_end=32,
                symbol="find_order",
                code_snippet="cur.execute(f'SELECT * FROM orders WHERE id={oid}')",
                explanation="SQL injection sink.",
            )
        ],
    )
    snapshot_before = deepcopy(sqli_finding.model_dump())

    recon_model = {
        "dependency_cves": [
            {
                "id": "CVE-2020-14343",
                "ecosystem": "PyPI",
                "package": "pyyaml",
                "severity": "critical",
                "cwe_ids": ["CWE-502"],
                "manifest_path": "requirements.txt",
                "summary": "Unsafe YAML deserialization",
                "reachability": "reachable",
                "reachability_evidence": ["payments/loader.py:8"],
            }
        ],
        "business_logic_anomalies": [
            {
                "anomaly_id": "bla-001",
                "kind": "horizontal_idor_candidate",
                "severity": "medium",
                "method": "GET",
                "path": "/api/orders/{order_id}",
                "file_path": "orders/routes.py",
                "line": 12,
                "peer_protected_ratio": None,
                "evidence": "Missing ownership check on order_id",
                "cwe_id": "CWE-639",
            },
            {
                "anomaly_id": "bla-002",
                "kind": "sibling_missing_authz",
                "severity": "high",
                "method": "POST",
                "path": "/api/payments/import",
                "file_path": "payments/routes.py",
                "line": 18,
                "peer_protected_ratio": 0.75,
                "evidence": "3/4 siblings protected",
                "cwe_id": "CWE-862",
            },
            # Unrelated module anomaly -> MUST NOT fabricate unlinked chain to orders or payments.
            {
                "anomaly_id": "bla-003",
                "kind": "sibling_missing_authz",
                "severity": "high",
                "method": "POST",
                "path": "/api/inventory/sync",
                "file_path": "inventory/routes.py",
                "line": 5,
                "peer_protected_ratio": 0.8,
                "evidence": "4/5 siblings protected",
                "cwe_id": "CWE-862",
            },
        ],
    }

    chains = compose_attack_chains([sqli_finding], recon_model=recon_model, output_language="en-US")
    by_ids = {tuple(c["finding_ids"]): c for c in chains}

    # 1. IDOR anomaly + SQLi in shared `orders` module -> `candidate` with explicit unproven_assumptions.
    idor_chain = by_ids[("recon:bla-001", "f-sqli")]
    assert idor_chain["chain_confidence"] == "candidate"
    assert idor_chain["composite_severity"] == "high"  # Never inflated on candidate chain.
    assert "orders" in idor_chain["shared_assets"]
    assert len(idor_chain["unproven_assumptions"]) >= 1
    assert "horizontal_idor_candidate" in idor_chain["unproven_assumptions"][0]

    # 2. Sibling missing-authz + reachable critical CVE in shared `payments` module -> `candidate` (recon-only).
    payments_chain = by_ids[("recon:bla-002", "sca:CVE-2020-14343")]
    assert payments_chain["chain_confidence"] == "candidate"
    assert "payments" in payments_chain["shared_assets"]
    assert len(payments_chain["unproven_assumptions"]) >= 1

    # 3. Unrelated `inventory` anomaly must NEVER produce a spurious unlinked chain.
    assert all("recon:bla-003" not in c["finding_ids"] for c in chains)

    # Finding severity & object remain strictly untouched.
    assert sqli_finding.model_dump() == snapshot_before
