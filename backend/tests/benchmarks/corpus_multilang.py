"""Deterministic 40-scenario multi-language accuracy benchmark corpus.

Covers 4 languages (Python, TypeScript/JS, Go, Java) with 5 true positives and
5 hard-negative false-positive controls per language (20 TP + 20 FP).
All snippets are synthetic server/test code with zero real credentials or
exploit payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BenchmarkScenario:
    id: str
    title: str
    language: str
    vuln_class: str
    files: dict[str, str]
    finding: dict[str, Any]
    expected_is_fp: bool
    expected_grounded: bool
    expected_external_entrypoint: bool
    expected_line_start: int
    expected_line_end: int
    expected_defense_kinds: tuple[str, ...] = ()
    expected_fix_code: str | None = None
    hops: int = 1
    has_auth_guard_on_real_vuln: bool = False


def _line_span(source: str, snippet: str) -> tuple[int, int]:
    lines = source.replace("\r\n", "\n").splitlines()
    snip_lines = snippet.replace("\r\n", "\n").splitlines()
    width = len(snip_lines)
    for idx in range(len(lines) - width + 1):
        if lines[idx : idx + width] == snip_lines:
            return idx + 1, idx + width
    raise ValueError(f"Snippet not found in scenario source:\n{snippet}")


def _make_scenario(
    *,
    scenario_id: str,
    title: str,
    language: str,
    vuln_class: str,
    files: dict[str, str],
    file_path: str,
    snippet: str,
    symbol_name: str,
    severity: str,
    expected_is_fp: bool,
    expected_external_entrypoint: bool,
    line_drift: int = 0,
    expected_defense_kinds: tuple[str, ...] = (),
    expected_fix_code: str | None = None,
    hops: int = 1,
    has_auth_guard_on_real_vuln: bool = False,
) -> BenchmarkScenario:
    start, end = _line_span(files[file_path], snippet)
    reported_start = max(1, start + line_drift)
    reported_end = max(reported_start, end + line_drift)
    finding: dict[str, Any] = {
        "id": scenario_id,
        "title": title,
        "vulnerability_type": vuln_class,
        "severity": severity,
        "file_path": file_path,
        "line_start": reported_start,
        "line_end": reported_end,
        "code_snippet": snippet,
        "symbol_name": symbol_name,
    }
    return BenchmarkScenario(
        id=scenario_id,
        title=title,
        language=language,
        vuln_class=vuln_class,
        files=files,
        finding=finding,
        expected_is_fp=expected_is_fp,
        expected_grounded=True,
        expected_external_entrypoint=expected_external_entrypoint,
        expected_line_start=start,
        expected_line_end=end,
        expected_defense_kinds=expected_defense_kinds,
        expected_fix_code=expected_fix_code,
        hops=hops,
        has_auth_guard_on_real_vuln=has_auth_guard_on_real_vuln,
    )


def _python_scenarios() -> list[BenchmarkScenario]:
    scenarios: list[BenchmarkScenario] = []

    # 1. TP: 3-hop cross-file SQLi (route -> service -> repo)
    py_tp1_files = {
        "app/routes/orders.py": (
            "from fastapi import APIRouter\n"
            "from app.services.order_service import list_customer_orders\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/orders")\n'
            "def get_orders(customer: str):\n"
            "    return list_customer_orders(customer)\n"
        ),
        "app/services/order_service.py": (
            "from app.repos.order_repo import fetch_orders_by_customer\n"
            "\n"
            "def list_customer_orders(customer: str):\n"
            "    cleaned = customer.strip()\n"
            "    return fetch_orders_by_customer(cleaned)\n"
        ),
        "app/repos/order_repo.py": (
            "import sqlite3\n"
            "\n"
            "def _connect():\n"
            '    return sqlite3.connect(":memory:")\n'
            "\n"
            "def fetch_orders_by_customer(customer_name: str):\n"
            "    conn = _connect()\n"
            "    sql = f\"SELECT id, total FROM orders WHERE customer = '{customer_name}'\"\n"
            "    return conn.execute(sql).fetchall()\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_tp_01_sqli_3hop",
            title="3-hop cross-file SQL injection in order lookup",
            language="python",
            vuln_class="sql_injection",
            files=py_tp1_files,
            file_path="app/repos/order_repo.py",
            snippet=(
                "    sql = f\"SELECT id, total FROM orders WHERE customer = '{customer_name}'\"\n"
                "    return conn.execute(sql).fetchall()"
            ),
            symbol_name="fetch_orders_by_customer",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            line_drift=3,
            expected_fix_code=(
                '    sql = "SELECT id, total FROM orders WHERE customer = ?"\n'
                "    return conn.execute(sql, (customer_name,)).fetchall()"
            ),
            hops=3,
        )
    )

    # 2. TP: Real SQLi WITH FastAPI Depends(require_tenant) auth guard
    py_tp2_files = {
        "app/auth/deps.py": (
            "def require_tenant(tenant_header: str) -> str:\n"
            "    if not tenant_header:\n"
            '        raise PermissionError("missing tenant")\n'
            "    return tenant_header\n"
        ),
        "app/routes/invoices.py": (
            "from fastapi import APIRouter, Depends\n"
            "from app.auth.deps import require_tenant\n"
            "from app.repos.invoice_repo import find_invoice_by_code\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/invoices")\n'
            "def get_invoice(code: str, tenant_id: str = Depends(require_tenant)):\n"
            "    return find_invoice_by_code(tenant_id, code)\n"
        ),
        "app/repos/invoice_repo.py": (
            "import sqlite3\n"
            "\n"
            "def find_invoice_by_code(tenant_id: str, code: str):\n"
            '    conn = sqlite3.connect(":memory:")\n'
            "    query = f\"SELECT id, amount FROM invoices WHERE tenant = '{tenant_id}' AND code = '{code}'\"\n"
            "    return conn.execute(query).fetchall()\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_tp_02_sqli_with_auth",
            title="Authenticated route still reaches SQL injection sink",
            language="python",
            vuln_class="sql_injection",
            files=py_tp2_files,
            file_path="app/repos/invoice_repo.py",
            snippet=(
                "    query = f\"SELECT id, amount FROM invoices WHERE tenant = '{tenant_id}' AND code = '{code}'\"\n"
                "    return conn.execute(query).fetchall()"
            ),
            symbol_name="find_invoice_by_code",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            expected_fix_code=(
                '    query = "SELECT id, amount FROM invoices WHERE tenant = ? AND code = ?"\n'
                "    return conn.execute(query, (tenant_id, code)).fetchall()"
            ),
            hops=2,
            has_auth_guard_on_real_vuln=True,
        )
    )

    # 3. TP: Cross-file SSRF
    py_tp3_files = {
        "app/routes/webhooks.py": (
            "from fastapi import APIRouter\n"
            "from app.services.webhook_client import dispatch_preview\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.post("/webhooks/preview")\n'
            "def preview_webhook(target_url: str):\n"
            "    return dispatch_preview(target_url)\n"
        ),
        "app/services/webhook_client.py": (
            "import httpx\n"
            "\n"
            "def dispatch_preview(target_url: str) -> str:\n"
            "    resp = httpx.get(target_url, timeout=5.0)\n"
            "    return resp.text\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_tp_03_ssrf",
            title="Unvalidated outbound URL enables SSRF",
            language="python",
            vuln_class="ssrf",
            files=py_tp3_files,
            file_path="app/services/webhook_client.py",
            snippet="    resp = httpx.get(target_url, timeout=5.0)",
            symbol_name="dispatch_preview",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            expected_fix_code=(
                "    resp = httpx.get(validate_webhook_url(target_url), timeout=5.0, follow_redirects=False)"
            ),
            hops=2,
        )
    )

    # 4. TP: Cross-file Command Injection
    py_tp4_files = {
        "app/routes/exports.py": (
            "from fastapi import APIRouter\n"
            "from app.services.archive_service import bundle_folder\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.post("/exports/bundle")\n'
            "def export_bundle(folder: str):\n"
            "    return bundle_folder(folder)\n"
        ),
        "app/services/archive_service.py": (
            "import subprocess\n"
            "\n"
            "def bundle_folder(folder: str) -> int:\n"
            '    proc = subprocess.run(f"tar -czf /tmp/out.tgz {folder}", shell=True, check=True)\n'
            "    return proc.returncode\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_tp_04_cmdi",
            title="Shell command interpolation in archive exporter",
            language="python",
            vuln_class="command_injection",
            files=py_tp4_files,
            file_path="app/services/archive_service.py",
            snippet=(
                '    proc = subprocess.run(f"tar -czf /tmp/out.tgz {folder}", shell=True, check=True)'
            ),
            symbol_name="bundle_folder",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            expected_fix_code=(
                '    proc = subprocess.run(["tar", "-czf", "/tmp/out.tgz", "--", folder], shell=False, check=True)'
            ),
            hops=2,
        )
    )

    # 5. TP: Cross-file Path Traversal
    py_tp5_files = {
        "app/routes/reports.py": (
            "from fastapi import APIRouter\n"
            "from app.services.report_reader import read_report\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/reports/file")\n'
            "def get_report(filename: str):\n"
            "    return read_report(filename)\n"
        ),
        "app/services/report_reader.py": (
            "from pathlib import Path\n"
            "\n"
            'REPORT_ROOT = Path("/srv/reports")\n'
            "\n"
            "def read_report(filename: str) -> str:\n"
            "    target = REPORT_ROOT / filename\n"
            '    return target.read_text(encoding="utf-8")\n'
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_tp_05_path_traversal",
            title="Unconstrained file path join allows traversal",
            language="python",
            vuln_class="path_traversal",
            files=py_tp5_files,
            file_path="app/services/report_reader.py",
            snippet=(
                '    target = REPORT_ROOT / filename\n    return target.read_text(encoding="utf-8")'
            ),
            symbol_name="read_report",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            expected_fix_code=(
                "    target = _resolve_report_path(REPORT_ROOT, filename)\n"
                '    return target.read_text(encoding="utf-8")'
            ),
            hops=2,
        )
    )

    # 6. FP: Parameterized SQL wrapper in separate helper file
    py_fp1_files = {
        "app/db/query_exec.py": (
            "def execute_select(conn, sql: str, params: tuple):\n"
            "    return conn.execute(sql, params).fetchall()\n"
        ),
        "app/routes/users.py": (
            "from fastapi import APIRouter\n"
            "from app.repos.user_repo import lookup_user_email\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/users")\n'
            "def get_user(email: str):\n"
            "    return lookup_user_email(email)\n"
        ),
        "app/repos/user_repo.py": (
            "import sqlite3\n"
            "from app.db.query_exec import execute_select\n"
            "\n"
            "def lookup_user_email(email: str):\n"
            '    conn = sqlite3.connect(":memory:")\n'
            '    return execute_select(conn, "SELECT id, email FROM users WHERE email = ?", (email,))\n'
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_fp_01_parameterized_wrapper",
            title="False positive: parameterized SQL helper wrapper",
            language="python",
            vuln_class="sql_injection",
            files=py_fp1_files,
            file_path="app/repos/user_repo.py",
            snippet=(
                '    return execute_select(conn, "SELECT id, email FROM users WHERE email = ?", (email,))'
            ),
            symbol_name="lookup_user_email",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("parameterized_db", "parameterized_sql"),
            expected_fix_code=(
                '    return execute_select(conn, "SELECT id, email FROM users WHERE email = ?", (email,))'
            ),
            hops=2,
        )
    )

    # 7. FP: Upstream FastAPI Depends(require_tenant) for IDOR finding
    py_fp2_files = {
        "app/auth/tenant.py": (
            'def require_tenant(token: str) -> str:\n    return token.split(":")[0]\n'
        ),
        "app/routes/billing.py": (
            "from fastapi import APIRouter, Depends\n"
            "from app.auth.tenant import require_tenant\n"
            "from app.services.billing_service import fetch_billing_item\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/billing/{record_id}")\n'
            "def get_billing(record_id: str, tenant_id: str = Depends(require_tenant)):\n"
            "    return fetch_billing_item(record_id, tenant_id)\n"
        ),
        "app/services/billing_service.py": (
            "def fetch_billing_item(record_id: str, tenant_id: str) -> dict:\n"
            '    record = {"id": record_id, "tenant_id": tenant_id}\n'
            '    if record["tenant_id"] != tenant_id:\n'
            '        raise PermissionError("forbidden")\n'
            "    return record\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_fp_02_upstream_tenant_guard",
            title="False positive: IDOR guarded by upstream Depends(require_tenant)",
            language="python",
            vuln_class="idor",
            files=py_fp2_files,
            file_path="app/services/billing_service.py",
            snippet=(
                '    if record["tenant_id"] != tenant_id:\n'
                '        raise PermissionError("forbidden")'
            ),
            symbol_name="fetch_billing_item",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("auth", "upstream_auth_guard"),
            hops=2,
        )
    )

    # 8. FP: Path.resolve().is_relative_to containment
    py_fp3_files = {
        "app/routes/assets.py": (
            "from fastapi import APIRouter\n"
            "from app.services.asset_loader import load_asset\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/assets")\n'
            "def get_asset(name: str):\n"
            "    return load_asset(name)\n"
        ),
        "app/services/asset_loader.py": (
            "from pathlib import Path\n"
            "\n"
            'ASSET_ROOT = Path("/srv/assets")\n'
            "\n"
            "def load_asset(name: str) -> bytes:\n"
            "    base = ASSET_ROOT.resolve()\n"
            "    target = (base / name).resolve()\n"
            "    if not target.is_relative_to(base):\n"
            '        raise ValueError("path outside root")\n'
            "    return target.read_bytes()\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_fp_03_path_containment",
            title="False positive: Path.resolve().is_relative_to enforces root",
            language="python",
            vuln_class="path_traversal",
            files=py_fp3_files,
            file_path="app/services/asset_loader.py",
            snippet=(
                "    if not target.is_relative_to(base):\n"
                '        raise ValueError("path outside root")\n'
                "    return target.read_bytes()"
            ),
            symbol_name="load_asset",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("sanitization", "path_containment"),
            hops=2,
        )
    )

    # 9. FP: Safe subprocess list exec with shell=False
    py_fp4_files = {
        "app/routes/archives.py": (
            "from fastapi import APIRouter\n"
            "from app.services.inspect_service import list_archive_entries\n"
            "\n"
            "router = APIRouter()\n"
            "\n"
            '@router.get("/archives/list")\n'
            "def list_archive(archive_path: str):\n"
            "    return list_archive_entries(archive_path)\n"
        ),
        "app/services/inspect_service.py": (
            "import subprocess\n"
            "\n"
            "def list_archive_entries(archive_path: str) -> str:\n"
            '    proc = subprocess.run(["tar", "-tf", archive_path], shell=False, check=True, capture_output=True, text=True)\n'
            "    return proc.stdout\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_fp_04_safe_subprocess_list",
            title="False positive: subprocess.run with argv list and shell=False",
            language="python",
            vuln_class="command_injection",
            files=py_fp4_files,
            file_path="app/services/inspect_service.py",
            snippet=(
                '    proc = subprocess.run(["tar", "-tf", archive_path], shell=False, check=True, capture_output=True, text=True)'
            ),
            symbol_name="list_archive_entries",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("safe_subprocess_list",),
            hops=2,
        )
    )

    # 10. FP: Test-only helper with constant SQL literal
    py_fp5_files = {
        "tests/test_sql_fixture.py": (
            "def build_fixture_query() -> str:\n"
            '    return "SELECT id, status FROM orders WHERE active = 1"\n'
            "\n"
            "def test_fixture_sql():\n"
            '    assert "SELECT" in build_fixture_query()\n'
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="py_fp_05_test_only_helper",
            title="False positive: constant SQL literal inside test helper",
            language="python",
            vuln_class="sql_injection",
            files=py_fp5_files,
            file_path="tests/test_sql_fixture.py",
            snippet='    return "SELECT id, status FROM orders WHERE active = 1"',
            symbol_name="build_fixture_query",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=False,
            expected_defense_kinds=("constant_only_input",),
            hops=1,
        )
    )

    return scenarios


def _typescript_scenarios() -> list[BenchmarkScenario]:
    scenarios: list[BenchmarkScenario] = []

    # 11. TP: 3-hop cross-file SQLi
    ts_tp1_files = {
        "src/routes/accounts.ts": (
            'import express from "express";\n'
            'import { loadAccountSummary } from "../services/accountService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/accounts", async (req, res) => {\n'
            "  const name = String(req.query.name);\n"
            "  res.json(await loadAccountSummary(name));\n"
            "});\n"
        ),
        "src/services/accountService.ts": (
            'import { findAccountByName } from "../repos/accountRepo";\n'
            "\n"
            "export async function loadAccountSummary(name: string) {\n"
            "  return findAccountByName(name.trim());\n"
            "}\n"
        ),
        "src/repos/accountRepo.ts": (
            'import { pool } from "../db";\n'
            "\n"
            "export async function findAccountByName(accountName: string) {\n"
            "  const sql = `SELECT id, balance FROM accounts WHERE name = '${accountName}'`;\n"
            "  return pool.query(sql);\n"
            "}\n"
        ),
        "src/db.ts": "export const pool = { query: async (_sql: string, _params?: unknown[]) => [] };\n",
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_tp_01_sqli_3hop",
            title="3-hop cross-file SQL injection in TypeScript account repo",
            language="typescript",
            vuln_class="sql_injection",
            files=ts_tp1_files,
            file_path="src/repos/accountRepo.ts",
            snippet=(
                "  const sql = `SELECT id, balance FROM accounts WHERE name = '${accountName}'`;\n"
                "  return pool.query(sql);"
            ),
            symbol_name="findAccountByName",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            line_drift=2,
            hops=3,
        )
    )

    # 12. TP: Path traversal
    ts_tp2_files = {
        "src/routes/files.ts": (
            'import express from "express";\n'
            'import { readUploadedFile } from "../services/fileService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/files", (req, res) => {\n'
            "  res.send(readUploadedFile(String(req.query.name)));\n"
            "});\n"
        ),
        "src/services/fileService.ts": (
            'import fs from "fs";\n'
            'import path from "path";\n'
            "\n"
            "export function readUploadedFile(requestedName: string): string {\n"
            '  const target = path.join("/srv/uploads", requestedName);\n'
            '  return fs.readFileSync(target, "utf8");\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_tp_02_path_traversal",
            title="Unvalidated path.join enables file read traversal",
            language="typescript",
            vuln_class="path_traversal",
            files=ts_tp2_files,
            file_path="src/services/fileService.ts",
            snippet=(
                '  const target = path.join("/srv/uploads", requestedName);\n'
                '  return fs.readFileSync(target, "utf8");'
            ),
            symbol_name="readUploadedFile",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 13. TP: Reflected XSS
    ts_tp3_files = {
        "src/routes/profile.ts": (
            'import express from "express";\n'
            'import { renderProfileBanner } from "../views/profileRenderer";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/profile", (req, res) => {\n'
            "  res.send(renderProfileBanner(String(req.query.displayName)));\n"
            "});\n"
        ),
        "src/views/profileRenderer.ts": (
            "export function renderProfileBanner(displayName: string): string {\n"
            "  return `<section><h1>Welcome ${displayName}</h1></section>`;\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_tp_03_xss",
            title="Unsanitized HTML interpolation in profile renderer",
            language="typescript",
            vuln_class="xss",
            files=ts_tp3_files,
            file_path="src/views/profileRenderer.ts",
            snippet="  return `<section><h1>Welcome ${displayName}</h1></section>`;",
            symbol_name="renderProfileBanner",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 14. TP: Command injection
    ts_tp4_files = {
        "src/routes/media.ts": (
            'import express from "express";\n'
            'import { buildThumbnail } from "../services/thumbnailService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.post("/media/thumb", (req, res) => {\n'
            "  buildThumbnail(String(req.body.file));\n"
            "  res.status(202).json({ ok: true });\n"
            "});\n"
        ),
        "src/services/thumbnailService.ts": (
            'import { exec } from "child_process";\n'
            "\n"
            "export function buildThumbnail(filename: string): void {\n"
            "  exec(`convert ${filename} /tmp/thumb.png`);\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_tp_04_cmdi",
            title="child_process.exec interpolates untrusted filename",
            language="typescript",
            vuln_class="command_injection",
            files=ts_tp4_files,
            file_path="src/services/thumbnailService.ts",
            snippet="  exec(`convert ${filename} /tmp/thumb.png`);",
            symbol_name="buildThumbnail",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 15. TP: SSRF
    ts_tp5_files = {
        "src/routes/proxy.ts": (
            'import express from "express";\n'
            'import { fetchRemoteMetadata } from "../services/remoteClient";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/proxy", async (req, res) => {\n'
            "  res.send(await fetchRemoteMetadata(String(req.query.url)));\n"
            "});\n"
        ),
        "src/services/remoteClient.ts": (
            "export async function fetchRemoteMetadata(targetUrl: string): Promise<string> {\n"
            "  const response = await fetch(targetUrl);\n"
            "  return response.text();\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_tp_05_ssrf",
            title="Unvalidated fetch URL enables SSRF",
            language="typescript",
            vuln_class="ssrf",
            files=ts_tp5_files,
            file_path="src/services/remoteClient.ts",
            snippet="  const response = await fetch(targetUrl);",
            symbol_name="fetchRemoteMetadata",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 16. FP: Parameterized SQL wrapper in separate helper file
    ts_fp1_files = {
        "src/db/safeQuery.ts": (
            'import { pool } from "./pool";\n'
            "\n"
            "export function runParameterizedQuery(sql: string, params: unknown[]) {\n"
            "  return pool.query(sql, params);\n"
            "}\n"
        ),
        "src/db/pool.ts": "export const pool = { query: async (_sql: string, _params: unknown[]) => [] };\n",
        "src/routes/members.ts": (
            'import express from "express";\n'
            'import { findMemberByEmail } from "../repos/memberRepo";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/members", async (req, res) => {\n'
            "  res.json(await findMemberByEmail(String(req.query.email)));\n"
            "});\n"
        ),
        "src/repos/memberRepo.ts": (
            'import { runParameterizedQuery } from "../db/safeQuery";\n'
            "\n"
            "export function findMemberByEmail(email: string) {\n"
            '  return runParameterizedQuery("SELECT id, email FROM members WHERE email = $1", [email]);\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_fp_01_parameterized_wrapper",
            title="False positive: TypeScript parameterized query wrapper",
            language="typescript",
            vuln_class="sql_injection",
            files=ts_fp1_files,
            file_path="src/repos/memberRepo.ts",
            snippet=(
                '  return runParameterizedQuery("SELECT id, email FROM members WHERE email = $1", [email]);'
            ),
            symbol_name="findMemberByEmail",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("parameterized_db", "parameterized_sql"),
            hops=2,
        )
    )

    # 17. FP: Express auth middleware for IDOR
    ts_fp2_files = {
        "src/middleware/requireAuth.ts": (
            "export function requireAuth(req: any, res: any, next: () => void) {\n"
            '  if (!req.user?.id) return res.status(401).json({ error: "unauthorized" });\n'
            "  next();\n"
            "}\n"
        ),
        "src/routes/settings.ts": (
            'import express from "express";\n'
            'import { requireAuth } from "../middleware/requireAuth";\n'
            'import { getUserSettings } from "../services/settingsService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/settings", requireAuth, (req: any, res) => {\n'
            "  res.json(getUserSettings(req.user.id));\n"
            "});\n"
        ),
        "src/services/settingsService.ts": (
            "export function getUserSettings(ownerId: string) {\n"
            '  return { ownerId, theme: "light" };\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_fp_02_express_auth_middleware",
            title="False positive: Express requireAuth middleware protects settings",
            language="typescript",
            vuln_class="idor",
            files=ts_fp2_files,
            file_path="src/services/settingsService.ts",
            snippet='  return { ownerId, theme: "light" };',
            symbol_name="getUserSettings",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("auth", "upstream_auth_guard"),
            hops=2,
        )
    )

    # 18. FP: path.resolve + startsWith containment
    ts_fp3_files = {
        "src/routes/docs.ts": (
            'import express from "express";\n'
            'import { readDoc } from "../services/docService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/docs", (req, res) => {\n'
            "  res.send(readDoc(String(req.query.name)));\n"
            "});\n"
        ),
        "src/services/docService.ts": (
            'import fs from "fs";\n'
            'import path from "path";\n'
            "\n"
            'const DOC_ROOT = path.resolve("/srv/docs");\n'
            "\n"
            "export function readDoc(name: string): string {\n"
            "  const resolved = path.resolve(DOC_ROOT, name);\n"
            "  if (!resolved.startsWith(DOC_ROOT + path.sep)) {\n"
            '    throw new Error("forbidden path");\n'
            "  }\n"
            '  return fs.readFileSync(resolved, "utf8");\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_fp_03_path_resolve_startswith",
            title="False positive: path.resolve + startsWith containment",
            language="typescript",
            vuln_class="path_traversal",
            files=ts_fp3_files,
            file_path="src/services/docService.ts",
            snippet=(
                "  if (!resolved.startsWith(DOC_ROOT + path.sep)) {\n"
                '    throw new Error("forbidden path");\n'
                "  }\n"
                '  return fs.readFileSync(resolved, "utf8");'
            ),
            symbol_name="readDoc",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("path_containment",),
            hops=2,
        )
    )

    # 19. FP: execFile array form
    ts_fp4_files = {
        "src/routes/pdf.ts": (
            'import express from "express";\n'
            'import { extractPdfText } from "../services/pdfService";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.post("/pdf/text", (req, res) => {\n'
            "  extractPdfText(String(req.body.src), String(req.body.dst));\n"
            "  res.json({ ok: true });\n"
            "});\n"
        ),
        "src/services/pdfService.ts": (
            'import { execFile } from "child_process";\n'
            "\n"
            "export function extractPdfText(srcPath: string, dstPath: string): void {\n"
            '  execFile("pdftotext", [srcPath, dstPath]);\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_fp_04_exec_file_array",
            title="False positive: execFile with explicit argument array",
            language="typescript",
            vuln_class="command_injection",
            files=ts_fp4_files,
            file_path="src/services/pdfService.ts",
            snippet='  execFile("pdftotext", [srcPath, dstPath]);',
            symbol_name="extractPdfText",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("safe_subprocess_list",),
            hops=2,
        )
    )

    # 20. FP: Constant-only SQL literal
    ts_fp5_files = {
        "src/routes/metrics.ts": (
            'import express from "express";\n'
            'import { countActiveTenants } from "../repos/metricsRepo";\n'
            "export const router = express.Router();\n"
            "\n"
            'router.get("/metrics", async (_req, res) => {\n'
            "  res.json(await countActiveTenants());\n"
            "});\n"
        ),
        "src/repos/metricsRepo.ts": (
            'import { pool } from "../db";\n'
            "\n"
            "export async function countActiveTenants() {\n"
            '  return pool.query("SELECT COUNT(*) FROM tenants WHERE active = true");\n'
            "}\n"
        ),
        "src/db.ts": "export const pool = { query: async (_sql: string) => [] };\n",
    }
    scenarios.append(
        _make_scenario(
            scenario_id="ts_fp_05_constant_sql",
            title="False positive: constant-only SQL query literal",
            language="typescript",
            vuln_class="sql_injection",
            files=ts_fp5_files,
            file_path="src/repos/metricsRepo.ts",
            snippet='  return pool.query("SELECT COUNT(*) FROM tenants WHERE active = true");',
            symbol_name="countActiveTenants",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("constant_only_input",),
            hops=2,
        )
    )

    return scenarios


def _go_scenarios() -> list[BenchmarkScenario]:
    scenarios: list[BenchmarkScenario] = []

    # 21. TP: Real SQLi WITH chi AuthMiddleware
    go_tp1_files = {
        "internal/handlers/customer.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/middleware"\n'
            '\t"example.com/app/internal/repo"\n'
            ")\n"
            "\n"
            "func RegisterCustomerRoutes(r Router) {\n"
            "\tr.Use(middleware.AuthMiddleware)\n"
            '\tr.Get("/customers", HandleGetCustomer)\n'
            "}\n"
            "\n"
            "func HandleGetCustomer(w http.ResponseWriter, req *http.Request) {\n"
            '\tname := req.URL.Query().Get("name")\n'
            "\t_ = repo.FindCustomerByName(name)\n"
            "}\n"
        ),
        "internal/middleware/auth.go": (
            "package middleware\n"
            "\n"
            'import "net/http"\n'
            "\n"
            "func AuthMiddleware(next http.Handler) http.Handler {\n"
            "\treturn next\n"
            "}\n"
        ),
        "internal/repo/customer_repo.go": (
            "package repo\n"
            "\n"
            "import (\n"
            '\t"database/sql"\n'
            '\t"fmt"\n'
            ")\n"
            "\n"
            "var db *sql.DB\n"
            "\n"
            "func FindCustomerByName(name string) (*sql.Rows, error) {\n"
            "\tquery := fmt.Sprintf(\"SELECT id, name FROM customers WHERE name = '%s'\", name)\n"
            "\treturn db.Query(query)\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_tp_01_sqli_auth",
            title="Authenticated chi route still reaches Go SQL injection",
            language="go",
            vuln_class="sql_injection",
            files=go_tp1_files,
            file_path="internal/repo/customer_repo.go",
            snippet=(
                "\tquery := fmt.Sprintf(\"SELECT id, name FROM customers WHERE name = '%s'\", name)\n"
                "\treturn db.Query(query)"
            ),
            symbol_name="FindCustomerByName",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            line_drift=2,
            hops=2,
            has_auth_guard_on_real_vuln=True,
        )
    )

    # 22. TP: SSRF
    go_tp2_files = {
        "internal/handlers/preview.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/services"\n'
            ")\n"
            "\n"
            "func RegisterPreview() {\n"
            '\thttp.HandleFunc("/preview", HandlePreview)\n'
            "}\n"
            "\n"
            "func HandlePreview(w http.ResponseWriter, r *http.Request) {\n"
            '\ttarget := r.URL.Query().Get("url")\n'
            "\t_, _ = services.FetchPreview(target)\n"
            "}\n"
        ),
        "internal/services/fetcher.go": (
            "package services\n"
            "\n"
            'import "net/http"\n'
            "\n"
            "func FetchPreview(rawURL string) (*http.Response, error) {\n"
            "\treturn http.Get(rawURL)\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_tp_02_ssrf",
            title="Unvalidated http.Get URL enables SSRF in Go",
            language="go",
            vuln_class="ssrf",
            files=go_tp2_files,
            file_path="internal/services/fetcher.go",
            snippet="\treturn http.Get(rawURL)",
            symbol_name="FetchPreview",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 23. TP: Path traversal
    go_tp3_files = {
        "internal/handlers/download.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/storage"\n'
            ")\n"
            "\n"
            "func RegisterDownload() {\n"
            '\thttp.HandleFunc("/download", HandleDownload)\n'
            "}\n"
            "\n"
            "func HandleDownload(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = storage.ReadExport(r.URL.Query().Get("file"))\n'
            "}\n"
        ),
        "internal/storage/reader.go": (
            "package storage\n"
            "\n"
            "import (\n"
            '\t"os"\n'
            '\t"path/filepath"\n'
            ")\n"
            "\n"
            "func ReadExport(name string) ([]byte, error) {\n"
            '\tfull := filepath.Join("/var/data", name)\n'
            "\treturn os.ReadFile(full)\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_tp_03_path_traversal",
            title="Unchecked filepath.Join enables path traversal in Go",
            language="go",
            vuln_class="path_traversal",
            files=go_tp3_files,
            file_path="internal/storage/reader.go",
            snippet=('\tfull := filepath.Join("/var/data", name)\n\treturn os.ReadFile(full)'),
            symbol_name="ReadExport",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 24. TP: IDOR (missing tenant/auth check)
    go_tp4_files = {
        "internal/handlers/document.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/repo"\n'
            ")\n"
            "\n"
            "func RegisterDocuments() {\n"
            '\thttp.HandleFunc("/documents", HandleDocument)\n'
            "}\n"
            "\n"
            "func HandleDocument(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = repo.LoadDocumentByID(r.URL.Query().Get("id"))\n'
            "}\n"
        ),
        "internal/repo/document_repo.go": (
            "package repo\n"
            "\n"
            'import "database/sql"\n'
            "\n"
            "var docDB *sql.DB\n"
            "\n"
            "func LoadDocumentByID(docID string) (*sql.Rows, error) {\n"
            '\treturn docDB.Query("SELECT id, body FROM documents WHERE id = $1", docID)\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_tp_04_idor",
            title="Missing auth and tenant ownership check in document fetch",
            language="go",
            vuln_class="idor",
            files=go_tp4_files,
            file_path="internal/repo/document_repo.go",
            snippet=('\treturn docDB.Query("SELECT id, body FROM documents WHERE id = $1", docID)'),
            symbol_name="LoadDocumentByID",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 25. TP: Command injection via sh -c
    go_tp5_files = {
        "internal/handlers/diag.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/services"\n'
            ")\n"
            "\n"
            "func RegisterDiag() {\n"
            '\thttp.HandleFunc("/diag", HandleDiag)\n'
            "}\n"
            "\n"
            "func HandleDiag(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = services.RunHostCheck(r.URL.Query().Get("host"))\n'
            "}\n"
        ),
        "internal/services/diag.go": (
            "package services\n"
            "\n"
            'import "os/exec"\n'
            "\n"
            "func RunHostCheck(host string) ([]byte, error) {\n"
            '\treturn exec.Command("sh", "-c", "ping -c 1 "+host).Output()\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_tp_05_cmdi",
            title="Shell string concatenation in Go exec.Command",
            language="go",
            vuln_class="command_injection",
            files=go_tp5_files,
            file_path="internal/services/diag.go",
            snippet='\treturn exec.Command("sh", "-c", "ping -c 1 "+host).Output()',
            symbol_name="RunHostCheck",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 26. FP: Parameterized SQL wrapper in separate file
    go_fp1_files = {
        "internal/db/exec.go": (
            "package db\n"
            "\n"
            "import (\n"
            '\t"context"\n'
            '\t"database/sql"\n'
            ")\n"
            "\n"
            "func QuerySafe(ctx context.Context, conn *sql.DB, q string, args ...any) (*sql.Rows, error) {\n"
            "\treturn conn.QueryContext(ctx, q, args...)\n"
            "}\n"
        ),
        "internal/handlers/orders.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/repo"\n'
            ")\n"
            "\n"
            "func RegisterOrderRoutes() {\n"
            '\thttp.HandleFunc("/orders", HandleOrderLookup)\n'
            "}\n"
            "\n"
            "func HandleOrderLookup(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = repo.GetOrderByID(r.Context(), r.URL.Query().Get("id"))\n'
            "}\n"
        ),
        "internal/repo/order_repo.go": (
            "package repo\n"
            "\n"
            "import (\n"
            '\t"context"\n'
            '\t"database/sql"\n'
            '\t"example.com/app/internal/db"\n'
            ")\n"
            "\n"
            "var orderConn *sql.DB\n"
            "\n"
            "func GetOrderByID(ctx context.Context, id string) (*sql.Rows, error) {\n"
            '\treturn db.QuerySafe(ctx, orderConn, "SELECT id, total FROM orders WHERE id = $1", id)\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_fp_01_parameterized_wrapper",
            title="False positive: Go parameterized QueryContext wrapper",
            language="go",
            vuln_class="sql_injection",
            files=go_fp1_files,
            file_path="internal/repo/order_repo.go",
            snippet=(
                '\treturn db.QuerySafe(ctx, orderConn, "SELECT id, total FROM orders WHERE id = $1", id)'
            ),
            symbol_name="GetOrderByID",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("parameterized_db", "parameterized_sql"),
            hops=2,
        )
    )

    # 27. FP: chi AuthMiddleware for IDOR
    go_fp2_files = {
        "internal/middleware/auth.go": (
            "package middleware\n"
            "\n"
            'import "net/http"\n'
            "\n"
            "func AuthMiddleware(next http.Handler) http.Handler {\n"
            "\treturn next\n"
            "}\n"
        ),
        "internal/handlers/account.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/middleware"\n'
            '\t"example.com/app/internal/repo"\n'
            ")\n"
            "\n"
            "func RegisterProtectedRoutes(r Router) {\n"
            "\tr.Use(middleware.AuthMiddleware)\n"
            '\tr.Get("/account", HandleAccount)\n'
            "}\n"
            "\n"
            "func HandleAccount(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = repo.GetAccountScoped(r.Header.Get("X-Tenant"))\n'
            "}\n"
        ),
        "internal/repo/account_repo.go": (
            "package repo\n"
            "\n"
            "func GetAccountScoped(tenantID string) (string, error) {\n"
            "\treturn tenantID, nil\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_fp_02_chi_auth_middleware",
            title="False positive: chi AuthMiddleware guards account handler",
            language="go",
            vuln_class="idor",
            files=go_fp2_files,
            file_path="internal/repo/account_repo.go",
            snippet="\treturn tenantID, nil",
            symbol_name="GetAccountScoped",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("auth", "upstream_auth_guard"),
            hops=2,
        )
    )

    # 28. FP: filepath.Clean + strings.HasPrefix
    go_fp3_files = {
        "internal/handlers/static.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/storage"\n'
            ")\n"
            "\n"
            "func RegisterStatic() {\n"
            '\thttp.HandleFunc("/static", HandleStatic)\n'
            "}\n"
            "\n"
            "func HandleStatic(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = storage.ReadSafeFile(r.URL.Query().Get("name"))\n'
            "}\n"
        ),
        "internal/storage/safe_reader.go": (
            "package storage\n"
            "\n"
            "import (\n"
            '\t"errors"\n'
            '\t"os"\n'
            '\t"path/filepath"\n'
            '\t"strings"\n'
            ")\n"
            "\n"
            'const baseDir = "/var/static"\n'
            "\n"
            "func ReadSafeFile(name string) ([]byte, error) {\n"
            "\tclean := filepath.Clean(filepath.Join(baseDir, name))\n"
            '\tif !strings.HasPrefix(clean, baseDir+"/") {\n'
            '\t\treturn nil, errors.New("path outside root")\n'
            "\t}\n"
            "\treturn os.ReadFile(clean)\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_fp_03_filepath_clean_prefix",
            title="False positive: filepath.Clean + strings.HasPrefix containment",
            language="go",
            vuln_class="path_traversal",
            files=go_fp3_files,
            file_path="internal/storage/safe_reader.go",
            snippet=(
                '\tif !strings.HasPrefix(clean, baseDir+"/") {\n'
                '\t\treturn nil, errors.New("path outside root")\n'
                "\t}\n"
                "\treturn os.ReadFile(clean)"
            ),
            symbol_name="ReadSafeFile",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("path_containment",),
            hops=2,
        )
    )

    # 29. FP: SSRF host allowlist
    go_fp4_files = {
        "internal/handlers/feed.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/services"\n'
            ")\n"
            "\n"
            "func RegisterFeed() {\n"
            '\thttp.HandleFunc("/feed", HandleFeed)\n'
            "}\n"
            "\n"
            "func HandleFeed(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = services.FetchAllowedFeed(r.URL.Query().Get("url"))\n'
            "}\n"
        ),
        "internal/services/feed_client.go": (
            "package services\n"
            "\n"
            "import (\n"
            '\t"errors"\n'
            '\t"net/http"\n'
            '\t"net/url"\n'
            ")\n"
            "\n"
            'var allowedHosts = map[string]bool{"feeds.example.org": true}\n'
            "\n"
            "func FetchAllowedFeed(rawURL string) (*http.Response, error) {\n"
            "\tparsed, err := url.Parse(rawURL)\n"
            '\tif err != nil || parsed.Scheme != "https" || !allowedHosts[parsed.Hostname()] {\n'
            '\t\treturn nil, errors.New("disallowed host")\n'
            "\t}\n"
            "\treturn http.Get(parsed.String())\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_fp_04_ssrf_allowlist",
            title="False positive: SSRF mitigated by explicit host allowlist",
            language="go",
            vuln_class="ssrf",
            files=go_fp4_files,
            file_path="internal/services/feed_client.go",
            snippet=(
                '\tif err != nil || parsed.Scheme != "https" || !allowedHosts[parsed.Hostname()] {\n'
                '\t\treturn nil, errors.New("disallowed host")\n'
                "\t}\n"
                "\treturn http.Get(parsed.String())"
            ),
            symbol_name="FetchAllowedFeed",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("ssrf_allowlist",),
            hops=2,
        )
    )

    # 30. FP: exec.Command non-shell arg list
    go_fp5_files = {
        "internal/handlers/checksum.go": (
            "package handlers\n"
            "\n"
            "import (\n"
            '\t"net/http"\n'
            '\t"example.com/app/internal/services"\n'
            ")\n"
            "\n"
            "func RegisterChecksum() {\n"
            '\thttp.HandleFunc("/checksum", HandleChecksum)\n'
            "}\n"
            "\n"
            "func HandleChecksum(w http.ResponseWriter, r *http.Request) {\n"
            '\t_, _ = services.ListDirEntries(r.URL.Query().Get("dir"))\n'
            "}\n"
        ),
        "internal/services/fs_inspect.go": (
            "package services\n"
            "\n"
            'import "os/exec"\n'
            "\n"
            "func ListDirEntries(dir string) ([]byte, error) {\n"
            '\treturn exec.Command("ls", "-la", dir).Output()\n'
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="go_fp_05_exec_command_args",
            title="False positive: exec.Command with discrete argv arguments",
            language="go",
            vuln_class="command_injection",
            files=go_fp5_files,
            file_path="internal/services/fs_inspect.go",
            snippet='\treturn exec.Command("ls", "-la", dir).Output()',
            symbol_name="ListDirEntries",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("safe_subprocess_list",),
            hops=2,
        )
    )

    return scenarios


def _java_scenarios() -> list[BenchmarkScenario]:
    scenarios: list[BenchmarkScenario] = []

    # 31. TP: Real SQLi WITH Spring @PreAuthorize
    java_tp1_files = {
        "src/main/java/com/acme/controller/ReportController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.repo.ReportRepo;\n"
            "import org.springframework.security.access.prepost.PreAuthorize;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class ReportController {\n"
            "    private final ReportRepo reportRepo;\n"
            "\n"
            '    @PreAuthorize("isAuthenticated()")\n'
            '    @GetMapping("/reports")\n'
            "    public String getReport(String filter) {\n"
            "        return reportRepo.findByFilter(filter);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/repo/ReportRepo.java": (
            "package com.acme.repo;\n"
            "\n"
            "import java.sql.Statement;\n"
            "\n"
            "public class ReportRepo {\n"
            "    private Statement stmt;\n"
            "\n"
            "    public String findByFilter(String filter) {\n"
            '        String sql = "SELECT id FROM reports WHERE title = \'" + filter + "\'";\n'
            "        return stmt.executeQuery(sql).toString();\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_tp_01_sqli_preauth",
            title="Spring @PreAuthorize controller still reaches SQL injection",
            language="java",
            vuln_class="sql_injection",
            files=java_tp1_files,
            file_path="src/main/java/com/acme/repo/ReportRepo.java",
            snippet=(
                '        String sql = "SELECT id FROM reports WHERE title = \'" + filter + "\'";\n'
                "        return stmt.executeQuery(sql).toString();"
            ),
            symbol_name="findByFilter",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            line_drift=2,
            hops=2,
            has_auth_guard_on_real_vuln=True,
        )
    )

    # 32. TP: Unsafe deserialization
    java_tp2_files = {
        "src/main/java/com/acme/controller/ImportController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.PayloadDecoder;\n"
            "import java.io.InputStream;\n"
            "import org.springframework.web.bind.annotation.PostMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class ImportController {\n"
            "    private final PayloadDecoder payloadDecoder;\n"
            "\n"
            '    @PostMapping("/import")\n'
            "    public Object importPayload(InputStream body) throws Exception {\n"
            "        return payloadDecoder.decodeObject(body);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/PayloadDecoder.java": (
            "package com.acme.service;\n"
            "\n"
            "import java.io.InputStream;\n"
            "import java.io.ObjectInputStream;\n"
            "\n"
            "public class PayloadDecoder {\n"
            "    public Object decodeObject(InputStream stream) throws Exception {\n"
            "        ObjectInputStream ois = new ObjectInputStream(stream);\n"
            "        return ois.readObject();\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_tp_02_deserialization",
            title="Unsafe ObjectInputStream.readObject deserialization",
            language="java",
            vuln_class="unsafe_deserialization",
            files=java_tp2_files,
            file_path="src/main/java/com/acme/service/PayloadDecoder.java",
            snippet=(
                "        ObjectInputStream ois = new ObjectInputStream(stream);\n"
                "        return ois.readObject();"
            ),
            symbol_name="decodeObject",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 33. TP: SSTI
    java_tp3_files = {
        "src/main/java/com/acme/controller/TemplateController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.TemplateRenderer;\n"
            "import org.springframework.web.bind.annotation.PostMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class TemplateController {\n"
            "    private final TemplateRenderer renderer;\n"
            "\n"
            '    @PostMapping("/render")\n'
            "    public String render(String rawTemplate) throws Exception {\n"
            "        return renderer.renderDynamicTemplate(rawTemplate);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/TemplateRenderer.java": (
            "package com.acme.service;\n"
            "\n"
            "import java.io.StringReader;\n"
            "import java.io.StringWriter;\n"
            "import java.util.Map;\n"
            "\n"
            "public class TemplateRenderer {\n"
            "    public String renderDynamicTemplate(String rawTemplate) throws Exception {\n"
            "        freemarker.template.Template tpl = new freemarker.template.Template(\n"
            '            "inline", new StringReader(rawTemplate), null);\n'
            "        StringWriter out = new StringWriter();\n"
            "        tpl.process(Map.of(), out);\n"
            "        return out.toString();\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_tp_03_ssti",
            title="Server-side template injection from raw template input",
            language="java",
            vuln_class="ssti",
            files=java_tp3_files,
            file_path="src/main/java/com/acme/service/TemplateRenderer.java",
            snippet=(
                "        freemarker.template.Template tpl = new freemarker.template.Template(\n"
                '            "inline", new StringReader(rawTemplate), null);'
            ),
            symbol_name="renderDynamicTemplate",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 34. TP: Command injection
    java_tp4_files = {
        "src/main/java/com/acme/controller/DiagnosticsController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.PingService;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class DiagnosticsController {\n"
            "    private final PingService pingService;\n"
            "\n"
            '    @GetMapping("/ping")\n'
            "    public void ping(String host) throws Exception {\n"
            "        pingService.pingHost(host);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/PingService.java": (
            "package com.acme.service;\n"
            "\n"
            "public class PingService {\n"
            "    public Process pingHost(String host) throws Exception {\n"
            '        return Runtime.getRuntime().exec("sh -c ping " + host);\n'
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_tp_04_cmdi",
            title="Runtime.exec shell command concatenation in Java",
            language="java",
            vuln_class="command_injection",
            files=java_tp4_files,
            file_path="src/main/java/com/acme/service/PingService.java",
            snippet='        return Runtime.getRuntime().exec("sh -c ping " + host);',
            symbol_name="pingHost",
            severity="critical",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 35. TP: Path traversal
    java_tp5_files = {
        "src/main/java/com/acme/controller/ExportController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.ExportReader;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class ExportController {\n"
            "    private final ExportReader exportReader;\n"
            "\n"
            '    @GetMapping("/export")\n'
            "    public byte[] download(String fileName) throws Exception {\n"
            "        return exportReader.readExportBytes(fileName);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/ExportReader.java": (
            "package com.acme.service;\n"
            "\n"
            "import java.nio.file.Files;\n"
            "import java.nio.file.Path;\n"
            "\n"
            "public class ExportReader {\n"
            "    public byte[] readExportBytes(String fileName) throws Exception {\n"
            '        Path target = Path.of("/srv/exports").resolve(fileName);\n'
            "        return Files.readAllBytes(target);\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_tp_05_path_traversal",
            title="Unconstrained Path.resolve enables Java traversal",
            language="java",
            vuln_class="path_traversal",
            files=java_tp5_files,
            file_path="src/main/java/com/acme/service/ExportReader.java",
            snippet=(
                '        Path target = Path.of("/srv/exports").resolve(fileName);\n'
                "        return Files.readAllBytes(target);"
            ),
            symbol_name="readExportBytes",
            severity="high",
            expected_is_fp=False,
            expected_external_entrypoint=True,
            hops=2,
        )
    )

    # 36. FP: PreparedStatement wrapper helper
    java_fp1_files = {
        "src/main/java/com/acme/db/QueryHelper.java": (
            "package com.acme.db;\n"
            "\n"
            "import java.sql.Connection;\n"
            "import java.sql.PreparedStatement;\n"
            "import java.sql.ResultSet;\n"
            "\n"
            "public class QueryHelper {\n"
            "    public ResultSet queryByParam(Connection conn, String sql, String value) throws Exception {\n"
            "        PreparedStatement ps = conn.prepareStatement(sql);\n"
            "        ps.setString(1, value);\n"
            "        return ps.executeQuery();\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/controller/UserController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.repo.UserRepo;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class UserController {\n"
            "    private final UserRepo userRepo;\n"
            "\n"
            '    @GetMapping("/users")\n'
            "    public Object findUser(String username) throws Exception {\n"
            "        return userRepo.findByUsername(username);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/repo/UserRepo.java": (
            "package com.acme.repo;\n"
            "\n"
            "import com.acme.db.QueryHelper;\n"
            "import java.sql.Connection;\n"
            "\n"
            "public class UserRepo {\n"
            "    private final QueryHelper helper;\n"
            "    private Connection conn;\n"
            "\n"
            "    public Object findByUsername(String username) throws Exception {\n"
            '        return helper.queryByParam(conn, "SELECT id FROM users WHERE name = ?", username);\n'
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_fp_01_prepared_statement",
            title="False positive: Java PreparedStatement wrapper helper",
            language="java",
            vuln_class="sql_injection",
            files=java_fp1_files,
            file_path="src/main/java/com/acme/repo/UserRepo.java",
            snippet=(
                '        return helper.queryByParam(conn, "SELECT id FROM users WHERE name = ?", username);'
            ),
            symbol_name="findByUsername",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("parameterized_db", "parameterized_sql"),
            hops=2,
        )
    )

    # 37. FP: Spring @PreAuthorize for IDOR
    java_fp2_files = {
        "src/main/java/com/acme/controller/AdminAuditController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.AuditLogReader;\n"
            "import org.springframework.security.access.prepost.PreAuthorize;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class AdminAuditController {\n"
            "    private final AuditLogReader reader;\n"
            "\n"
            "    @PreAuthorize(\"hasRole('ADMIN')\")\n"
            '    @GetMapping("/admin/audit")\n'
            "    public String getAuditRecord(String id) {\n"
            "        return reader.fetchAuditRecord(id);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/AuditLogReader.java": (
            "package com.acme.service;\n"
            "\n"
            "public class AuditLogReader {\n"
            "    public String fetchAuditRecord(String id) {\n"
            '        return "record:" + id;\n'
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_fp_02_spring_preauthorize",
            title="False positive: Spring @PreAuthorize guards admin endpoint",
            language="java",
            vuln_class="idor",
            files=java_fp2_files,
            file_path="src/main/java/com/acme/service/AuditLogReader.java",
            snippet='        return "record:" + id;',
            symbol_name="fetchAuditRecord",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("auth", "upstream_auth_guard"),
            hops=2,
        )
    )

    # 38. FP: Path.normalize().startsWith containment
    java_fp3_files = {
        "src/main/java/com/acme/controller/BundleController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.SafeBundleReader;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class BundleController {\n"
            "    private final SafeBundleReader reader;\n"
            "\n"
            '    @GetMapping("/bundle")\n'
            "    public byte[] getBundle(String name) throws Exception {\n"
            "        return reader.readBundle(name);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/SafeBundleReader.java": (
            "package com.acme.service;\n"
            "\n"
            "import java.nio.file.Files;\n"
            "import java.nio.file.Path;\n"
            "\n"
            "public class SafeBundleReader {\n"
            '    private static final Path BASE = Path.of("/srv/bundles").normalize();\n'
            "\n"
            "    public byte[] readBundle(String name) throws Exception {\n"
            "        Path resolved = BASE.resolve(name).normalize();\n"
            "        if (!resolved.startsWith(BASE)) {\n"
            '            throw new SecurityException("outside root");\n'
            "        }\n"
            "        return Files.readAllBytes(resolved);\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_fp_03_path_normalize_startswith",
            title="False positive: Path.normalize().startsWith enforces root",
            language="java",
            vuln_class="path_traversal",
            files=java_fp3_files,
            file_path="src/main/java/com/acme/service/SafeBundleReader.java",
            snippet=(
                "        if (!resolved.startsWith(BASE)) {\n"
                '            throw new SecurityException("outside root");\n'
                "        }\n"
                "        return Files.readAllBytes(resolved);"
            ),
            symbol_name="readBundle",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("path_containment",),
            hops=2,
        )
    )

    # 39. FP: ProcessBuilder list form
    java_fp4_files = {
        "src/main/java/com/acme/controller/HashController.java": (
            "package com.acme.controller;\n"
            "\n"
            "import com.acme.service.HashService;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "\n"
            "@RestController\n"
            "public class HashController {\n"
            "    private final HashService hashService;\n"
            "\n"
            '    @GetMapping("/hash")\n'
            "    public Process hash(String fileName) throws Exception {\n"
            "        return hashService.computeChecksum(fileName);\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/acme/service/HashService.java": (
            "package com.acme.service;\n"
            "\n"
            "import java.util.List;\n"
            "\n"
            "public class HashService {\n"
            "    public Process computeChecksum(String fileName) throws Exception {\n"
            '        return new ProcessBuilder(List.of("sha256sum", fileName)).start();\n'
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_fp_04_process_builder_list",
            title="False positive: ProcessBuilder with argument list",
            language="java",
            vuln_class="command_injection",
            files=java_fp4_files,
            file_path="src/main/java/com/acme/service/HashService.java",
            snippet='        return new ProcessBuilder(List.of("sha256sum", fileName)).start();',
            symbol_name="computeChecksum",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=True,
            expected_defense_kinds=("safe_subprocess_list",),
            hops=2,
        )
    )

    # 40. FP: Test-only helper fixture
    java_fp5_files = {
        "src/test/java/com/acme/ReportFixtureTest.java": (
            "package com.acme;\n"
            "\n"
            "public class ReportFixtureTest {\n"
            "    public String sampleFixtureQuery() {\n"
            "        return \"SELECT id FROM reports WHERE status = 'ok'\";\n"
            "    }\n"
            "}\n"
        ),
    }
    scenarios.append(
        _make_scenario(
            scenario_id="java_fp_05_test_only_helper",
            title="False positive: constant SQL literal inside Java test class",
            language="java",
            vuln_class="sql_injection",
            files=java_fp5_files,
            file_path="src/test/java/com/acme/ReportFixtureTest.java",
            snippet="        return \"SELECT id FROM reports WHERE status = 'ok'\";",
            symbol_name="sampleFixtureQuery",
            severity="high",
            expected_is_fp=True,
            expected_external_entrypoint=False,
            expected_defense_kinds=("constant_only_input",),
            hops=1,
        )
    )

    return scenarios


MULTILANG_SCENARIOS: tuple[BenchmarkScenario, ...] = (
    *_python_scenarios(),
    *_typescript_scenarios(),
    *_go_scenarios(),
    *_java_scenarios(),
)

__all__ = ["BenchmarkScenario", "MULTILANG_SCENARIOS"]
