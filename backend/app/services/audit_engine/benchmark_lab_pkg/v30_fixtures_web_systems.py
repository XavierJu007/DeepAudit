"""Deterministic v30.0 golden benchmark fixtures for TypeScript, PHP, and Rust."""

from __future__ import annotations

from typing import Any

_V30_GOLDEN_FIXTURES_WEB_SYSTEMS: dict[str, dict[str, Any]] = {
    "ts_express_dom": {
        "language": "typescript",
        "framework": "express_dom",
        "files": {
            "package.json": (
                "{\"name\":\"v30-ts-fixture\",\"dependencies\":{\"express\":\"^4.19.0\",\"dompurify\":\"^3.1.0\"}}\n"
            ),
            "src/routes/proxy.ts": (
                "import { fetchProxyService, fetchAllowedHost, convertService } from '../services/proxyService';\n"
                "export function proxyRoute(targetUrl: string) {\n"
                "    return fetchProxyService(targetUrl);\n"
                "}\n"
                "export function convertRoute(filename: string) {\n"
                "    return convertService(filename);\n"
                "}\n"
                "export function proxySafeRoute(targetUrl: string) {\n"
                "    return fetchAllowedHost(targetUrl);\n"
                "}\n"
            ),
            "src/services/proxyService.ts": (
                "import { httpFetchUnsafe, execConvert } from '../clients/fetchClient';\n"
                "const ALLOWED_HOSTS = ['api.example.com'];\n"
                "export function fetchProxyService(targetUrl: string) {\n"
                "    return dispatchFetch(targetUrl);\n"
                "}\n"
                "export function dispatchFetch(targetUrl: string) {\n"
                "    return httpFetchUnsafe(targetUrl);\n"
                "}\n"
                "export function convertService(filename: string) {\n"
                "    return runConverter(filename);\n"
                "}\n"
                "export function runConverter(filename: string) {\n"
                "    return execConvert(filename);\n"
                "}\n"
                "export function fetchAllowedHost(rawUrl: string) {\n"
                "    const parsed = new URL(rawUrl);\n"
                "    if (!ALLOWED_HOSTS.includes(parsed.hostname)) {\n"
                "        throw new Error('blocked host');\n"
                "    }\n"
                "    return httpFetchUnsafe(parsed.toString());\n"
                "}\n"
            ),
            "src/clients/fetchClient.ts": (
                "import { exec } from 'child_process';\n"
                "export function httpFetchUnsafe(url: string) {\n"
                "    return fetch(url);\n"
                "}\n"
                "export function execConvert(filename: string) {\n"
                "    return exec('convert ' + filename);\n"
                "}\n"
            ),
            "public/render.ts": (
                "import DOMPurify from 'dompurify';\n"
                "export function renderUserBanner(bio: string, el: HTMLElement) {\n"
                "    return formatBanner(bio, el);\n"
                "}\n"
                "export function formatBanner(bio: string, el: HTMLElement) {\n"
                "    return mountBanner('<div>' + bio + '</div>', el);\n"
                "}\n"
                "export function mountBanner(html: string, el: HTMLElement) {\n"
                "    el.innerHTML = html;\n"
                "}\n"
                "export function renderSafeBanner(bio: string, el: HTMLElement) {\n"
                "    const safe = DOMPurify.sanitize(bio);\n"
                "    return mountSafeBanner(safe, el);\n"
                "}\n"
                "export function mountSafeBanner(safe: string, el: HTMLElement) {\n"
                "    el.innerHTML = encodeURIComponent(safe);\n"
                "}\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "ts_ssrf_4hop",
                "sink_kind": "ssrf",
                "entry_symbol": "proxyRoute",
                "sink_symbol": "httpFetchUnsafe",
                "min_hops": 4,
            },
            {
                "id": "ts_cmd_4hop",
                "sink_kind": "cmd_exec",
                "entry_symbol": "convertRoute",
                "sink_symbol": "execConvert",
                "min_hops": 4,
            },
            {
                "id": "ts_dom_xss_3hop",
                "sink_kind": "xss",
                "entry_symbol": "renderUserBanner",
                "sink_symbol": "mountBanner",
                "min_hops": 3,
            },
        ],
        "negative_controls": [
            {
                "id": "ts_dompurify_encode",
                "kind": "interproc_no_chain",
                "entry_symbol": "renderSafeBanner",
                "sink_symbol": "mountSafeBanner",
                "sink_kind": "xss",
            },
            {
                "id": "ts_ssrf_host_allowlist",
                "kind": "interproc_no_chain",
                "entry_symbol": "proxySafeRoute",
                "sink_symbol": "httpFetchUnsafe",
                "sink_kind": "ssrf",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "ts_weak_innerhtml_replace",
                "sink_kind": "xss",
                "lang": "typescript",
                "snippet": "el.innerHTML = bio.replace('<script>', '');",
                "expected_verdict": "bypassable",
            },
            {
                "id": "ts_weak_ssrf_prefix",
                "sink_kind": "ssrf",
                "lang": "typescript",
                "snippet": "const ok = (u: string) => u.startsWith('https://example.com');",
                "expected_verdict": "bypassable",
            },
            {
                "id": "ts_strong_dompurify",
                "sink_kind": "xss",
                "lang": "typescript",
                "snippet": "function clean(s: string) { return DOMPurify.sanitize(s); }",
                "expected_verdict": "sound",
            },
        ],
    },
    "php_laravel": {
        "language": "php",
        "framework": "laravel",
        "files": {
            "composer.json": "{\"name\":\"acme/v30-php\",\"require\":{\"laravel/framework\":\"^11.0\"}}\n",
            "app/Http/Controllers/InvoiceController.php": (
                "<?php\n"
                "namespace App\\Http\\Controllers;\n"
                "use App\\Services\\InvoiceService;\n"
                "class InvoiceController {\n"
                "    private InvoiceService $service;\n"
                "    public function search($term) {\n"
                "        return $this->service->findInvoices($term);\n"
                "    }\n"
                "    public function export($format) {\n"
                "        return $this->service->exportInvoices($format);\n"
                "    }\n"
                "    public function showSafe($id) {\n"
                "        return $this->service->getInvoiceSafe($id);\n"
                "    }\n"
                "}\n"
            ),
            "app/Services/InvoiceService.php": (
                "<?php\n"
                "namespace App\\Services;\n"
                "use App\\Repositories\\InvoiceRepository;\n"
                "class InvoiceService {\n"
                "    private InvoiceRepository $repo;\n"
                "    public function findInvoices($term) {\n"
                "        return $this->normalizeTerm($term);\n"
                "    }\n"
                "    public function normalizeTerm($term) {\n"
                "        return $this->repo->selectRawUnsafe($term);\n"
                "    }\n"
                "    public function exportInvoices($format) {\n"
                "        return $this->buildExport($format);\n"
                "    }\n"
                "    public function buildExport($format) {\n"
                "        return $this->repo->runExportShell($format);\n"
                "    }\n"
                "    public function getInvoiceSafe($id) {\n"
                "        return $this->repo->selectBoundSafe($id);\n"
                "    }\n"
                "}\n"
            ),
            "app/Repositories/InvoiceRepository.php": (
                "<?php\n"
                "namespace App\\Repositories;\n"
                "use Illuminate\\Support\\Facades\\DB;\n"
                "class InvoiceRepository {\n"
                "    public function selectRawUnsafe($term) {\n"
                "        return DB::select(\"SELECT * FROM invoices WHERE customer = '\" . $term . \"'\");\n"
                "    }\n"
                "    public function runExportShell($format) {\n"
                "        return shell_exec('pdfexport ' . $format);\n"
                "    }\n"
                "    public function selectBoundSafe($id) {\n"
                "        return DB::select('SELECT * FROM invoices WHERE id = ?', [$id]);\n"
                "    }\n"
                "}\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "php_sqli_4hop",
                "sink_kind": "sql_exec",
                "entry_symbol": "search",
                "sink_symbol": "selectRawUnsafe",
                "min_hops": 4,
            },
            {
                "id": "php_cmd_4hop",
                "sink_kind": "cmd_exec",
                "entry_symbol": "export",
                "sink_symbol": "runExportShell",
                "min_hops": 4,
            },
        ],
        "negative_controls": [
            {
                "id": "php_laravel_bound_select",
                "kind": "interproc_no_chain",
                "entry_symbol": "showSafe",
                "sink_symbol": "selectBoundSafe",
                "sink_kind": "sql_exec",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "php_weak_preg_dollar",
                "sink_kind": "regex_validation",
                "lang": "php",
                "snippet": "return preg_match('/^[a-z]+$/', $input) === 1;",
                "expected_verdict": "bypassable",
            },
            {
                "id": "php_weak_shell_exec_concat",
                "sink_kind": "command_injection",
                "lang": "php",
                "snippet": "$out = shell_exec('pdfexport ' . $format);",
                "expected_verdict": "bypassable",
            },
            {
                "id": "php_strong_escapeshellarg",
                "sink_kind": "command_injection",
                "lang": "php",
                "snippet": "$safe = escapeshellarg($format);",
                "expected_verdict": "sound",
            },
        ],
    },
    "rust_axum": {
        "language": "rust",
        "framework": "axum",
        "files": {
            "Cargo.toml": (
                "[package]\n"
                "name = \"v30-rust-fixture\"\n"
                "version = \"0.1.0\"\n"
                "edition = \"2021\"\n"
                "[dependencies]\n"
                "axum = \"0.7\"\n"
                "sqlx = \"0.8\"\n"
            ),
            "src/handlers.rs": (
                "use crate::services::{diag_service, ping_safe_service, search_items_service, get_item_safe_service};\n"
                "pub fn run_diag_handler(host: String) {\n"
                "    diag_service(host);\n"
                "}\n"
                "pub fn search_items_handler(term: String) {\n"
                "    search_items_service(term);\n"
                "}\n"
                "pub fn get_item_safe_handler(id: String) {\n"
                "    get_item_safe_service(id);\n"
                "}\n"
                "pub fn run_ping_safe_handler(host: String) {\n"
                "    ping_safe_service(host);\n"
                "}\n"
            ),
            "src/services.rs": (
                "use crate::repo::{build_item_query, exec_ping_safe, prepare_diag, query_item_safe};\n"
                "pub fn diag_service(host: String) {\n"
                "    prepare_diag(host);\n"
                "}\n"
                "pub fn search_items_service(term: String) {\n"
                "    build_item_query(term);\n"
                "}\n"
                "pub fn get_item_safe_service(id: String) {\n"
                "    query_item_safe(id);\n"
                "}\n"
                "pub fn ping_safe_service(host: String) {\n"
                "    exec_ping_safe(host);\n"
                "}\n"
            ),
            "src/repo.rs": (
                "use std::process::Command;\n"
                "pub fn prepare_diag(host: String) {\n"
                "    exec_diag_shell(host);\n"
                "}\n"
                "pub fn exec_diag_shell(host: String) {\n"
                "    let _ = Command::new(\"sh\").arg(\"-c\").arg(host).output();\n"
                "}\n"
                "pub fn build_item_query(term: String) {\n"
                "    query_items_raw(term);\n"
                "}\n"
                "pub fn query_items_raw(term: String) {\n"
                "    let q = format!(\"SELECT * FROM items WHERE name = '{}'\", term);\n"
                "    let _ = sqlx::query(&q);\n"
                "}\n"
                "pub fn query_item_safe(id: String) {\n"
                "    let _ = sqlx::query(\"SELECT id FROM items WHERE id = $1\").bind(id);\n"
                "}\n"
                "pub fn exec_ping_safe(host: String) {\n"
                "    let _ = Command::new(\"ping\").args([\"-c\", \"1\", &host]).output();\n"
                "}\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "rust_cmd_4hop",
                "sink_kind": "cmd_exec",
                "entry_symbol": "run_diag_handler",
                "sink_symbol": "exec_diag_shell",
                "min_hops": 4,
            },
            {
                "id": "rust_sqli_4hop",
                "sink_kind": "sql_exec",
                "entry_symbol": "search_items_handler",
                "sink_symbol": "query_items_raw",
                "min_hops": 4,
            },
        ],
        "negative_controls": [
            {
                "id": "rust_sqlx_bind",
                "kind": "interproc_no_chain",
                "entry_symbol": "get_item_safe_handler",
                "sink_symbol": "query_item_safe",
                "sink_kind": "sql_exec",
            },
            {
                "id": "rust_command_arg_array",
                "kind": "interproc_no_chain",
                "entry_symbol": "run_ping_safe_handler",
                "sink_symbol": "exec_ping_safe",
                "sink_kind": "cmd_exec",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "rust_weak_sql_format",
                "sink_kind": "sql_injection",
                "lang": "rust",
                "snippet": "let q = format!(\"SELECT * FROM items WHERE name = '{}'\", term);",
                "expected_verdict": "bypassable",
            },
            {
                "id": "rust_strong_sqlx_bind",
                "sink_kind": "sql_injection",
                "lang": "rust",
                "snippet": "sqlx::query(\"SELECT id FROM items WHERE id = $1\").bind(id)",
                "expected_verdict": "sound",
            },
        ],
    },
}

__all__ = ["_V30_GOLDEN_FIXTURES_WEB_SYSTEMS"]
