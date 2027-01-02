"""End-to-end integration test verifying all Wave 13 vuln_db rule packs execute live."""

from __future__ import annotations

import time
from pathlib import Path

from app.services.audit_engine.vuln_db import (
    OfflineVulnDbStore,
    scan_code_with_offline_db,
)
from app.services.audit_engine.vuln_db.iac_secrets import (
    _ENTROPY_ASSIGN_RE,
    scan_iac_and_secrets,
)
from app.services.audit_engine.vuln_db.rules_packs.memory_and_crypto import (
    _GO_MATH_RAND_IMPORT_RE,
)


def test_wave13_offline_vuln_db_e2e_fires_all_new_packs_with_zero_clean_fps(
    tmp_path: Path,
) -> None:
    vuln_repo = tmp_path / "vuln_repo"
    clean_repo = tmp_path / "clean_repo"

    files_vuln: dict[str, str] = {
        "app/api/orders.ts": (
            '"use server";\n'
            "export async function deleteOrder(orderId: string) {\n"
            "  await db.orders.delete({ where: { id: orderId } });\n"
            "}\n"
        ),
        "app/Http/UserController.cs": (
            "public class UserController : Controller {\n"
            "  public IActionResult Run(string name) {\n"
            "    return Content(db.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Name = '{name}'\").ToString());\n"
            "  }\n"
            "}\n"
        ),
        "app/models/legacy.rb": ("def load_profile(raw)\n  Marshal.load(raw)\nend\n"),
        "src/db.rs": (
            "pub async fn fetch(pool: &PgPool, q: &str) {\n"
            "  let sql = format!(\"SELECT * FROM items WHERE name = '{}'\", q);\n"
            "  let _ = sqlx::query(&sql).execute(pool).await;\n"
            "}\n"
        ),
        "native/copy.c": (
            "#include <string.h>\n"
            "void copy_user(char *src, size_t n) {\n"
            "  char dst[64];\n"
            "  memcpy(dst, src, n);\n"
            "}\n"
        ),
        ".github/workflows/ci.yml": (
            "name: ci\n"
            "on:\n"
            "  pull_request_target:\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@main\n"
            '      - run: echo "${{ github.event.issue.title }}"\n'
        ),
    }

    files_clean: dict[str, str] = {
        "app/api/health.ts": (
            "export async function getHealth(): Promise<{ ok: boolean }> {\n"
            "  return { ok: true };\n"
            "}\n"
        ),
        "app/Http/SafeController.cs": (
            "[ApiController]\n"
            "public class SafeController : ControllerBase {\n"
            "  [HttpGet]\n"
            "  public IActionResult Ping() => Ok(new { ok = true });\n"
            "}\n"
        ),
        "app/models/safe.rb": ("def load_profile(raw)\n  JSON.parse(raw)\nend\n"),
        "src/safe.rs": (
            "pub async fn fetch(pool: &PgPool, q: &str) {\n"
            '  let _ = sqlx::query("SELECT * FROM items WHERE name = $1").bind(q).execute(pool).await;\n'
            "}\n"
        ),
        "native/safe.c": (
            "#include <string.h>\n"
            "void copy_safe(char *src, size_t n) {\n"
            "  char dst[64];\n"
            "  if (n < sizeof(dst)) { memcpy(dst, src, n); }\n"
            "}\n"
        ),
        ".github/workflows/ci.yml": (
            "name: ci\n"
            "on:\n"
            "  pull_request:\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
            '      - run: echo "$TITLE"\n'
            "        env:\n"
            "          TITLE: ${{ github.event.issue.title }}\n"
        ),
    }

    for rel, content in files_vuln.items():
        path = vuln_repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    for rel, content in files_clean.items():
        path = clean_repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    store = OfflineVulnDbStore()
    assert len(store.all_patterns()) >= 380
    assert len(store.all_cves()) >= 390

    vuln_hits = scan_code_with_offline_db(vuln_repo, store=store)
    vuln_ids = {str(h.get("pattern_id") or "") for h in vuln_hits}
    assert any(pid.startswith("v34-fw-") for pid in vuln_ids), vuln_ids
    assert any(
        pid.startswith("ast-csharp-") or pid.startswith("v34-dotnet-") for pid in vuln_ids
    ), vuln_ids
    assert any(pid.startswith("ast-ruby-") or pid.startswith("v34-ruby-") for pid in vuln_ids), (
        vuln_ids
    )
    assert any(pid.startswith("v34-rust-") for pid in vuln_ids), vuln_ids
    assert any(pid.startswith("v34-mem-c-") for pid in vuln_ids), vuln_ids

    iac_hits, _ = scan_iac_and_secrets(vuln_repo, list(files_vuln.keys()))
    iac_ids = {str(h.get("rule_id") or "") for h in iac_hits}
    assert any(rid.startswith("v34-cicd-gha-") for rid in iac_ids), iac_ids

    clean_hits = scan_code_with_offline_db(clean_repo, store=store)
    clean_iac, clean_sec = scan_iac_and_secrets(clean_repo, list(files_clean.keys()))
    assert clean_hits == [], clean_hits
    assert clean_iac == [], clean_iac
    assert clean_sec == [], clean_sec


def test_wave13_preexisting_redos_regexes_fixed_under_50ms() -> None:
    p1 = "password" * 8192
    p2 = "openssl_encrypt(" + "a" * 65500
    t0 = time.perf_counter()
    assert _ENTROPY_ASSIGN_RE.search(p1) is None
    assert (time.perf_counter() - t0) * 1000 < 50.0
    t1 = time.perf_counter()
    assert _GO_MATH_RAND_IMPORT_RE.search(p2) is None
    assert (time.perf_counter() - t1) * 1000 < 50.0
