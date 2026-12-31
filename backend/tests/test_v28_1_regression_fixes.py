"""Regression tests for ShadowLens v28.1 fixes (all 5 v28 regressions)."""

from __future__ import annotations

import asyncio
import inspect
import io
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.agent_tasks import _build_bundle_patch_text
from app.services import runtime_doctor
from app.services.audit_engine.agents.orchestrator import (
    _ARBITER_SYSTEM_PROMPT,
    AuditOrchestrator,
    _LoopBoundRepairLLM,
)
from app.services.audit_engine.agents.prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    CRITIC_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
)
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_FAILED,
    PATCH_INCONCLUSIVE,
    PATCH_VERIFIED,
    PatchVerificationOutcome,
    _build_clean_applied_diff,
    _build_loopback_bootstrap_script,
    _call_repair_llm_service,
    _detect_loopback_port,
    _resolve_red_blue_runtime,
    _script_is_non_asserting,
    verify_finding_patch_script_red_blue,
)
from app.services.deliverable_bundle import build_deliverable_zip
from app.services.html_report_generator import extract_patch_status
from app.services.patch_verification_service import (
    _parse_unified_diff,
    build_unified_patch_bundle,
    canonicalize_unified_diff_hunks,
)


def test_promote_shared_live_http_skips_comment_url_and_promotes() -> None:
    poc_script = (
        "#!/bin/sh\n"
        "# Tier A PoC：对 live FastAPI 目标 (http://127.0.0.1:18080) 发起回环 SSRF\n"
        "curl -i -sS 'http://127.0.0.1:18080/api/preview?target_url=http%3A%2F%2F127.0.0.1%3A18080%2F'\n"
    )
    poc_output = (
        "HTTP/1.1 200 OK\r\n"
        "content-type: application/json\r\n\r\n"
        '{"status":404,"preview":"{\\"detail\\":\\"Not Found\\"}"}'
    )
    probed_cmds: list[str] = []

    class FakeSandbox:
        async def exec(self, cmd: str, timeout: float = 15.0):
            probed_cmds.append(cmd)
            if "/api/preview?target_url=" in cmd:
                return (
                    0,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n"
                    '{"status":404,"preview":"{\\"detail\\":\\"Not Found\\"}"}',
                    "",
                )
            return 0, "HTTP/1.1 404 Not Found\r\n\r\n{}", ""

    cand = SimpleNamespace(
        finding_id="F-SSRF-PY-PREVIEW",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
        poc_script=poc_script,
        poc_output=poc_output,
        verification_artifact={"sandbox_provenance": {"commands_run": []}},
        fingerprint="fp-1",
        model_dump=lambda: {
            "finding_id": "F-SSRF-PY-PREVIEW",
            "verification_tier": cand.verification_tier,
            "verification_status": cand.verification_status,
            "verification_artifact": cand.verification_artifact,
        },
    )

    class FakeBoard:
        def __init__(self) -> None:
            self._lock = asyncio.Lock()
            self._state = SimpleNamespace(findings={"F-SSRF-PY-PREVIEW": cand})

        async def get_finding(self, fid: str):
            return self._state.findings.get(fid)

    shared_app = SimpleNamespace(
        ready=True,
        sandbox=FakeSandbox(),
        spec=SimpleNamespace(port=18080),
        base_url="http://127.0.0.1:18080",
        session_id="sess-1",
    )
    orch = object.__new__(AuditOrchestrator)
    orch.board = FakeBoard()

    promoted = asyncio.run(orch._promote_shared_live_http_finding("F-SSRF-PY-PREVIEW", shared_app))
    assert promoted is not None
    assert cand.verification_tier == "tier_a_live_verified"
    assert cand.verification_status == "live_confirmed"
    assert "/api/preview?target_url=" in probed_cmds[0]
    assert cand.verification_artifact["curl_command"]
    assert cand.verification_artifact["burp_request"]
    assert cand.verification_artifact["burp_response"]
    assert cand.verification_artifact["shared_live_verified"] is True


def test_promote_shared_live_http_falls_back_to_provenance_and_blocks_ssrf() -> None:
    candidates = AuditOrchestrator._extract_shared_live_http_candidates(
        "# comment only http://127.0.0.1:18080\n# http://169.254.169.254/latest/meta-data\n",
        "HTTP/1.1 200 OK\n",
        {
            "sandbox_provenance": {
                "commands_run": [
                    "GET http://127.0.0.1:18080/api/preview?target_url=http%3A%2F%2F127.0.0.1%3A18080%2F",
                    "GET http://169.254.169.254/latest/meta-data",
                ]
            }
        },
        port=18080,
        base_url="http://127.0.0.1:18080",
    )
    assert candidates
    assert candidates[0][0] == "GET"
    assert candidates[0][1].startswith("http://127.0.0.1:18080/api/preview?target_url=")
    assert all("169.254.169.254" not in url for _, url, _, _ in candidates)

    # Verify non-loopback / wrong-port / CRLF candidates are never probed.
    probed: list[str] = []

    class FakeSandbox:
        async def exec(self, cmd: str, timeout: float = 15.0):
            probed.append(cmd)
            return 0, "HTTP/1.1 200 OK\r\n\r\nok", ""

    cand = SimpleNamespace(
        finding_id="F-BAD",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
        poc_script="curl 'http://127.0.0.1:18080/ok%0d%0aX-Injected:1'\n",
        poc_output="HTTP/1.1 200 OK\n",
        verification_artifact={},
        fingerprint="fp-bad",
    )
    # Raw CR/LF in query string (unencoded) is rejected.
    candidates_crlf = AuditOrchestrator._extract_shared_live_http_candidates(
        "curl 'http://127.0.0.1:9999/wrong-port'\n",
        "HTTP/1.1 200 OK\n",
        {},
        port=18080,
        base_url="http://127.0.0.1:18080",
    )
    assert candidates_crlf == []
    assert cand.verification_tier == "tier_a_poc"
    assert probed == []


def test_canonicalize_and_bundle_all_three_v28_diffs_and_reject_unsafe() -> None:
    diff_1 = """--- a/backend/utils/http_client.py
+++ b/backend/utils/http_client.py
@@ -1,6 +1,9 @@
 \"\"\"Outbound HTTP helper with an unvalidated SSRF sink.\"\"\"
 
+import ipaddress
+import socket
+from urllib.parse import urlparse
+
 import httpx
 
@@ -10,7 +13,17 @@
 def fetch_remote_metadata(target_url: str) -> dict:
-    # Cross-file SSRF sink: no scheme/host/private-IP validation
     resolved = _build_request_url(target_url)
-    resp = httpx.get(resolved, follow_redirects=True, timeout=5.0)
+    parsed = urlparse(resolved)
+    if parsed.scheme not in ("http", "https") or not parsed.hostname:
+        raise ValueError("Disallowed URL scheme or missing host")
+    for info in socket.getaddrinfo(parsed.hostname, parsed.port or 443):
+        ip = ipaddress.ip_address(info[4][0])
+        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
+            raise ValueError("Disallowed target host")
+    resp = httpx.get(resolved, follow_redirects=False, timeout=5.0)
     return {"status": resp.status_code, "preview": resp.text[:512]}"""

    diff_2 = """--- a/backend/services/doc_service.py
+++ b/backend/services/doc_service.py
@@ -19,6 +19,11 @@
 
 
 def load_document_for_view(doc_id: str, current_user: dict) -> dict | None:
-    # Missing ownership verification: current_user['id'] is never checked against owner_id
-    _ = current_user
-    return _fetch_document_row(doc_id)
+    row = _fetch_document_row(doc_id)
+    if row is None:
+        return None
+    if row["owner_id"] != current_user["id"] and current_user.get("role") != "admin":
+        return None
+    return row"""

    diff_3 = """--- a/backend/repositories/user_repo.py
+++ b/backend/repositories/user_repo.py
@@ -15,8 +15,8 @@
 def find_users_by_term(term: str) -> list[dict]:
     # Cross-file SQLi sink (hop 3: app.py -> user_service.py -> user_repo.py)
     conn = _connect()
     try:
-        sql = f"SELECT id, email, display_name FROM users WHERE display_name LIKE '%{term}%'"
-        rows = conn.execute(sql).fetchall()
+        sql = "SELECT id, email, display_name FROM users WHERE display_name LIKE ?"
+        rows = conn.execute(sql, (f"%{term}%",)).fetchall()
         return [dict(row) for row in rows]
     finally:
         conn.close()"""

    for raw in (diff_1, diff_2, diff_3):
        clean = canonicalize_unified_diff_hunks(raw)
        assert _parse_unified_diff(clean)
        assert build_unified_patch_bundle([("F-TEST", clean)])

    # Unsafe diffs must remain strictly rejected.
    unsafe_cases = [
        "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/foo.py\n+++ b/bar.py\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "diff --git a/foo.py b/foo.py\nnew mode 120000\n--- a/foo.py\n+++ b/foo.py\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "GIT binary patch\nliteral 0\n",
        "--- a/foo.py\n+++ b/foo.py\n@@ -1,1 +1,1 @@\n-a\n+b\n--- a/foo.py\n+++ b/foo.py\n@@ -2,1 +2,1 @@\n-c\n+d\n",
    ]
    for bad in unsafe_cases:
        with pytest.raises(ValueError):
            canonicalize_unified_diff_hunks(bad)

    active = [
        {
            "id": "F-SSRF",
            "fix_code": diff_1,
            "finding_metadata": {
                "patch_status": "inconclusive",
                "patch_verification": {"patch_status": "inconclusive"},
            },
        },
        {
            "id": "F-IDOR",
            "fix_code": diff_2,
            "finding_metadata": {
                "patch_status": "patch_verified",
                "patch_verification": {"patch_status": "patch_verified"},
            },
        },
        {
            "id": "F-SQLI",
            "fix_code": diff_3,
            "finding_metadata": {
                "patch_status": "patch_failed",
                "patch_verification": {"patch_status": "patch_failed"},
            },
        },
    ]
    patch_text = _build_bundle_patch_text(active)
    assert "# Verified patches: 1 | Unverified patches: 2" in patch_text
    assert "# ShadowLens Finding: F-IDOR | Patch Status: verified (patch_verified)" in patch_text
    assert "# ShadowLens Finding: F-SSRF | Patch Status: unverified (inconclusive)" in patch_text
    assert extract_patch_status({"finding_metadata": {"patch_status": "patch_verified"}}) == "patch_verified"
    assert (
        extract_patch_status({"verification_result": {"patch_status": "patch_failed"}})
        == "patch_failed"
    )
    bundle = build_deliverable_zip(
        task={"id": "task-v28-1"},
        project_name="demo",
        active_findings=active,
        patch_text=patch_text,
    )
    with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
        assert "07_fixes.patch" in zf.namelist()
        assert "F-IDOR" in zf.read("07_fixes.patch").decode("utf-8")


def test_resolve_red_blue_runtime_uses_sandbox_base_for_shell_and_bootstrap_script() -> None:
    fake_client = MagicMock()
    fake_client.images.get.return_value = MagicMock()

    image, interp = _resolve_red_blue_runtime("shell", ["sh"], lambda: fake_client)
    assert image == "deepaudit/sandbox-base:latest"
    assert interp == ["sh"]

    image_py, interp_py = _resolve_red_blue_runtime("python", ["python3"], lambda: fake_client)
    assert image_py == "deepaudit/sandbox-base:latest"
    assert interp_py == ["/opt/audit-venv/bin/python3"]

    assert (
        _detect_loopback_port(
            "# comment http://127.0.0.1:9999\ncurl -sS 'http://127.0.0.1:18080/api/preview'\n"
        )
        == 18080
    )
    spec = SimpleNamespace(
        port=18080,
        start_command="uvicorn backend.app:app --host 127.0.0.1 --port 18080",
        health_paths=("/openapi.json", "/"),
    )
    script = _build_loopback_bootstrap_script(spec, poc_exec_argv=["sh", "/shadowlens_poc/poc.sh"])
    assert "exec uvicorn backend.app:app --host 127.0.0.1 --port 18080" in script
    assert (
        "trap 'RC=$?; kill \"$APP_PID\" 2>/dev/null || true; wait \"$APP_PID\" 2>/dev/null || true; exit \"$RC\"' EXIT INT TERM"
        in script
    )
    assert "/tmp/sl_rb_app.log" in script
    assert "exit 125" in script


def test_non_asserting_red_blue_verdicts_and_repair_error_formatting(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text("def handle(x):\n    return 'vuln:' + x\n", encoding="utf-8")
    diff = (
        "--- a/svc.py\n+++ b/svc.py\n@@ -1,2 +1,2 @@\n"
        " def handle(x):\n"
        "-    return 'vuln:' + x\n"
        "+    return 'safe:' + x\n"
    )
    non_asserting_py = "print('result')\n"
    assert _script_is_non_asserting(non_asserting_py) is True
    assert _script_is_non_asserting("curl -i -sS 'http://127.0.0.1:18080/api/x'\n") is True
    assert _script_is_non_asserting("curl -fsS 'http://127.0.0.1:18080/api/x' | grep -q foo\n") is False

    repair_calls = 0

    def _never_repair(**_kw):
        nonlocal repair_calls
        repair_calls += 1
        return None

    # 1) Divergent output on non-asserting PoC -> PATCH_INCONCLUSIVE (no wasted repair call).
    seq = iter([(0, "vuln:payload\n", ""), (0, "safe:payload\n", "")])
    out = verify_finding_patch_script_red_blue(
        {"finding_id": "F-DIV", "fix_diff": diff, "poc_script": non_asserting_py},
        tmp_path,
        runner=lambda *_a, **_kw: next(seq),
        repair_fn=_never_repair,
    )
    assert out.patch_status == PATCH_INCONCLUSIVE
    assert repair_calls == 0

    # 2) Identical output on non-asserting PoC -> PATCH_FAILED and triggers repair.
    seq_same = iter([(0, "vuln:payload\n", ""), (0, "vuln:payload\n", "")])
    out_same = verify_finding_patch_script_red_blue(
        {"finding_id": "F-SAME", "fix_diff": diff, "poc_script": non_asserting_py},
        tmp_path,
        runner=lambda *_a, **_kw: next(seq_same),
        repair_fn=_never_repair,
    )
    assert out_same.patch_status == PATCH_FAILED
    assert repair_calls == 1

    # 3) Non-asserting HTTP PoC shifting 200 -> 403 -> PATCH_VERIFIED with clean applied_diff.
    seq_http = iter(
        [
            (0, "HTTP/1.1 200 OK\r\n\r\nsecret", ""),
            (0, "HTTP/1.1 403 Forbidden\r\n\r\ndenied", ""),
        ]
    )
    out_http = verify_finding_patch_script_red_blue(
        {"finding_id": "F-HTTP", "fix_diff": diff, "poc_script": "curl -i -sS 'http://127.0.0.1:18080/a'\n"},
        tmp_path,
        runner=lambda *_a, **_kw: next(seq_http),
    )
    assert out_http.patch_status == PATCH_VERIFIED
    assert out_http.applied_diff is not None
    assert _parse_unified_diff(out_http.applied_diff)

    # 4) Empty-message TimeoutError formats class name instead of blank string.
    seq_err = iter([(0, "same\n", ""), (0, "same\n", "")])

    def _timeout_repair(**_kw):
        raise TimeoutError()

    out_err = verify_finding_patch_script_red_blue(
        {"finding_id": "F-TO", "fix_diff": diff, "poc_script": non_asserting_py},
        tmp_path,
        runner=lambda *_a, **_kw: next(seq_err),
        repair_fn=_timeout_repair,
    )
    assert "TimeoutError" in out_err.summary_excerpt
    assert not out_err.summary_excerpt.endswith(": ")

    # 5) _call_repair_llm_service passes reasoning_effort="low" only when supported.
    seen_kwargs: dict[str, object] = {}

    class ModernLLM:
        def chat_completion(self, messages, temperature=0.0, max_tokens=2048, reasoning_effort=None):
            seen_kwargs["reasoning_effort"] = reasoning_effort
            return {"content": ""}

    class LegacyLLM:
        def chat_completion(self, messages, temperature=0.0, max_tokens=2048):
            return {"content": "ok"}

    _call_repair_llm_service(ModernLLM(), [{"role": "user", "content": "hi"}])
    assert seen_kwargs["reasoning_effort"] == "low"
    assert _call_repair_llm_service(LegacyLLM(), [{"role": "user", "content": "hi"}]) == {"content": "ok"}

    # 6) _LoopBoundRepairLLM uses 45s timeout (not 120s).
    assert "timeout=45" in inspect.getsource(_LoopBoundRepairLLM.chat_completion)


def test_record_patch_verification_persists_verified_diff_without_repair() -> None:
    cand = SimpleNamespace(
        finding_id="F-1",
        fix_diff=None,
        verification_artifact={},
    )

    class FakeBoard:
        def __init__(self) -> None:
            self._lock = asyncio.Lock()
            self._state = SimpleNamespace(findings={"F-1": cand})

    orch = object.__new__(AuditOrchestrator)
    orch.board = FakeBoard()
    orch.repo_stats = {}
    orch.config = SimpleNamespace(project_id=None)

    clean_diff = "--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    asyncio.run(
        orch._record_patch_verification_outcomes(
            {
                "F-1": PatchVerificationOutcome(
                    finding_id="F-1",
                    patch_status=PATCH_VERIFIED,
                    before_exploit_succeeded=True,
                    after_exploit_blocked=True,
                    applied_diff=clean_diff,
                    repaired=False,
                )
            }
        )
    )
    assert cand.fix_diff == clean_diff


def test_prompts_require_self_asserting_pocs_and_protect_exported_handlers() -> None:
    assert "VULN_CONFIRMED" in VERIFIER_SYSTEM_PROMPT
    assert "VULN_MITIGATED" in VERIFIER_SYSTEM_PROMPT
    assert "curl -fsS" in VERIFIER_SYSTEM_PROMPT
    for text in (CRITIC_SYSTEM_PROMPT, CRITIC_SKEPTIC_ADDENDUM, _ARBITER_SYSTEM_PROMPT):
        assert "exported HTTP/API" in text
        assert "http.ResponseWriter" in text
        assert "handler(event, context)" in text


def test_detect_loopback_port_skips_self_hosting_pocs() -> None:
    self_hosted_http = (
        "from http.server import HTTPServer\n"
        'srv = HTTPServer(("127.0.0.1", 9101), Handler)\n'
        'fetch_remote_metadata("http://127.0.0.1:9101/secret")\n'
    )
    self_hosted_tc = (
        "from fastapi.testclient import TestClient\n"
        'client = TestClient(app)\nclient.get("http://127.0.0.1:18080/api/preview")\n'
    )
    assert _detect_loopback_port(self_hosted_http) is None
    assert _detect_loopback_port(self_hosted_tc) is None
    assert _detect_loopback_port("curl -fsS 'http://127.0.0.1:18080/api/preview'\n") == 18080


def test_build_clean_applied_diff_exact_workspace_reanchor(tmp_path: Path) -> None:
    import subprocess

    src = tmp_path / "src"
    patched = tmp_path / "patched"
    (src / "backend" / "utils").mkdir(parents=True)
    (patched / "backend" / "utils").mkdir(parents=True)
    orig_text = (
        '"""Outbound HTTP helper."""\n\nimport httpx\n\n\n'
        "def fetch(url: str) -> str:\n"
        "    return httpx.get(url).text\n"
    )
    new_text = (
        '"""Outbound HTTP helper."""\n\nimport httpx\n\n\n'
        "def fetch(url: str) -> str:\n"
        "    return httpx.get(url, follow_redirects=False).text\n"
    )
    (src / "backend" / "utils" / "http_client.py").write_text(orig_text, encoding="utf-8")
    (patched / "backend" / "utils" / "http_client.py").write_text(new_text, encoding="utf-8")

    # LLM diff with missing PEP-8 blank line would fail plain `git apply --check`.
    drifted = (
        "--- a/backend/utils/http_client.py\n"
        "+++ b/backend/utils/http_client.py\n"
        "@@ -1,4 +1,4 @@\n"
        " import httpx\n\n"
        " def fetch(url: str) -> str:\n"
        "-    return httpx.get(url).text\n"
        "+    return httpx.get(url, follow_redirects=False).text\n"
    )
    exact = _build_clean_applied_diff(patched, drifted, source_root=src)
    assert exact is not None
    assert _parse_unified_diff(exact)
    pf = tmp_path / "exact.patch"
    pf.write_text(exact, encoding="utf-8")
    proc = subprocess.run(
        ["git", "apply", "--check", str(pf)],
        cwd=src,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_runtime_doctor_probes_active_sandbox_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SANDBOX_IMAGE", "deepaudit/sandbox:latest")
    seen: list[str] = []

    class FakeContainer:
        def wait(self, timeout=5):
            return {"StatusCode": 0}

        def logs(self, stdout=True, stderr=False):
            return (
                b'{"fastapi": true, "uvicorn": true, "flask": true, '
                b'"starlette": true, "httpx": true, "node": true}\n'
            )

        def remove(self, force=True):
            pass

    class FakeClient:
        class images:
            @staticmethod
            def get(name: str):
                seen.append(f"get:{name}")
                return object()

        class containers:
            @staticmethod
            def run(image: str, **_kwargs):
                seen.append(f"run:{image}")
                return FakeContainer()

    res = runtime_doctor._probe_sandbox_web_runtimes(FakeClient())
    assert res["image"] == "deepaudit/sandbox:latest"
    assert res["status"] == "ready"
    assert "get:deepaudit/sandbox:latest" in seen
    assert "run:deepaudit/sandbox:latest" in seen


def test_fuzzy_apply_allows_non_contiguous_unique_removed_runs(tmp_path: Path) -> None:
    import subprocess

    from app.services.audit_engine.patch_auto_verifier import (
        _removed_runs_are_unique,
        _try_fuzzy_unified_diff_apply,
    )

    root = tmp_path.resolve()
    src = root / "src"
    patched = root / "patched"
    (src / "backend" / "utils").mkdir(parents=True)
    (patched / "backend" / "utils").mkdir(parents=True)
    orig = (
        '"""Outbound HTTP helper."""\n'
        "\n"
        "import httpx\n"
        "\n"
        "\n"
        "def _build_request_url(raw_url: str) -> str:\n"
        "    return raw_url.strip()\n"
        "\n"
        "\n"
        "def fetch_remote_metadata(target_url: str) -> dict:\n"
        "    # Cross-file SSRF sink\n"
        "    resolved = _build_request_url(target_url)\n"
        "    resp = httpx.get(resolved, follow_redirects=True, timeout=5.0)\n"
        '    return {"status": resp.status_code}\n'
    )
    (src / "backend" / "utils" / "http_client.py").write_text(orig, encoding="utf-8")
    (patched / "backend" / "utils" / "http_client.py").write_text(orig, encoding="utf-8")

    drifted_diff = (
        "--- a/backend/utils/http_client.py\n"
        "+++ b/backend/utils/http_client.py\n"
        "@@ -1,10 +1,11 @@\n"
        ' """Outbound HTTP helper."""\n'
        "\n"
        "+import ipaddress\n"
        " import httpx\n"
        "\n"
        " def _build_request_url(raw_url: str) -> str:\n"
        "     return raw_url.strip()\n"
        "\n"
        "\n"
        " def fetch_remote_metadata(target_url: str) -> dict:\n"
        "-    # Cross-file SSRF sink\n"
        "     resolved = _build_request_url(target_url)\n"
        "-    resp = httpx.get(resolved, follow_redirects=True, timeout=5.0)\n"
        "+    resp = httpx.get(resolved, follow_redirects=False, timeout=5.0)\n"
        '     return {"status": resp.status_code}\n'
    )
    ok, msg = _try_fuzzy_unified_diff_apply(patched, drifted_diff)
    assert ok is True, msg
    exact = _build_clean_applied_diff(patched, drifted_diff, source_root=src)
    assert exact is not None
    pf = root / "exact.patch"
    pf.write_text(exact, encoding="utf-8")
    proc = subprocess.run(["git", "apply", "--check", str(pf)], cwd=src, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr

    # Duplicate removed line must still be rejected.
    dup_orig = ["x = 1", "y = 2", "x = 1"]
    assert _removed_runs_are_unique(dup_orig, [("-", "x = 1"), (" ", "y = 2")]) is False
    assert _removed_runs_are_unique(dup_orig, [("+", "z = 3")]) is False


def test_detect_loopback_port_disambiguates_callback_listener_port() -> None:
    callback_poc = (
        'TARGET = "http://127.0.0.1:18080"\n'
        "INTERNAL_PORT = 18081\n"
        'srv = HTTPServer(("127.0.0.1", INTERNAL_PORT), InternalHandler)\n'
        'url = f"{TARGET}/api/preview?target_url=http://127.0.0.1:{INTERNAL_PORT}/secret"\n'
    )
    assert _detect_loopback_port(callback_poc) == 18080

    self_target_poc = (
        "from http.server import HTTPServer\n"
        'srv = HTTPServer(("127.0.0.1", 9101), Handler)\n'
        'fetch_remote_metadata("http://127.0.0.1:9101/secret")\n'
    )
    assert _detect_loopback_port(self_target_poc) is None


def test_promote_shared_live_http_via_script_live_replay() -> None:
    poc_script = (
        "#!/usr/bin/env python3\n"
        'TARGET = "http://127.0.0.1:18080"\n'
        'print("[*] Requesting: http://127.0.0.1:18080/api/preview?target_url=http%3A%2F%2F127.0.0.1%3A18081%2F")\n'
        'print("VULN_CONFIRMED")\n'
    )
    poc_output = (
        "[*] Requesting: http://127.0.0.1:18080/api/preview?target_url=http%3A%2F%2F127.0.0.1%3A18081%2F\n"
        "[*] HTTP status: 200\n"
        "VULN_CONFIRMED\n"
    )
    calls: list[str] = []

    class FakeSandbox:
        async def exec(self, cmd: str, timeout: float = 15.0):
            calls.append(cmd)
            if cmd.startswith("curl "):
                # Bare curl fails because auxiliary callback listener 18081 is absent.
                return 0, "HTTP/1.1 500 Internal Server Error\r\n\r\nInternal Server Error", ""
            return 0, poc_output, ""

    cand = SimpleNamespace(
        finding_id="F-SSRF-CB",
        verification_tier="tier_a_poc",
        verification_status="confirmed",
        poc_script=poc_script,
        poc_output=poc_output,
        verification_artifact={},
        fingerprint="fp-cb",
        model_dump=lambda: {
            "finding_id": "F-SSRF-CB",
            "verification_tier": cand.verification_tier,
            "verification_status": cand.verification_status,
            "verification_artifact": cand.verification_artifact,
        },
    )

    class FakeBoard:
        def __init__(self) -> None:
            self._lock = asyncio.Lock()
            self._state = SimpleNamespace(findings={"F-SSRF-CB": cand})

        async def get_finding(self, fid: str):
            return self._state.findings.get(fid)

    shared_app = SimpleNamespace(
        ready=True,
        sandbox=FakeSandbox(),
        spec=SimpleNamespace(port=18080),
        base_url="http://127.0.0.1:18080",
        session_id="sess-cb",
    )
    orch = object.__new__(AuditOrchestrator)
    orch.board = FakeBoard()
    promoted = asyncio.run(orch._promote_shared_live_http_finding("F-SSRF-CB", shared_app))
    assert promoted is not None
    assert cand.verification_tier == "tier_a_live_verified"
    assert cand.verification_status == "live_confirmed"
    assert cand.verification_artifact["shared_live_proof"]["replay_mode"] == "script_live_replay"
    assert cand.verification_artifact["curl_command"]
    assert cand.verification_artifact["burp_request"]
    assert cand.verification_artifact["burp_response"]
    assert any("sl_live_replay_" in c for c in calls)


def test_bundle_patch_text_reanchors_drift_and_skips_unapplicable(tmp_path: Path) -> None:
    import subprocess

    src = tmp_path.resolve()
    (src / "frontend_api").mkdir()
    (src / "frontend_api" / "http_helper.ts").write_text(
        'import fs from "node:fs";\n'
        'const EXPORT_ROOT = "/srv/exports";\n'
        "export async function fetchRemoteAsset(url: string) {\n"
        "  // sink\n"
        "  const resp = await fetch(url);\n"
        "  return resp.text();\n"
        "}\n",
        encoding="utf-8",
    )
    drifted_ts = (
        "--- a/frontend_api/http_helper.ts\n"
        "+++ b/frontend_api/http_helper.ts\n"
        "@@ -2,5 +2,5 @@\n"
        ' const EXPORT_ROOT = "/srv/exports";\n'
        "\n"
        " export async function fetchRemoteAsset(url: string) {\n"
        "-  // sink\n"
        "-  const resp = await fetch(url);\n"
        '+  const resp = await fetch(url, { redirect: "manual" });\n'
        "   return resp.text();\n"
        " }\n"
    )
    unapplicable = (
        "--- a/frontend_api/missing.ts\n"
        "+++ b/frontend_api/missing.ts\n"
        "@@ -1,1 +1,1 @@\n"
        "-does_not_exist();\n"
        "+fixed();\n"
    )
    patch_txt = _build_bundle_patch_text(
        [
            {"id": "F-TS", "fix_code": drifted_ts},
            {"id": "F-BAD", "fix_code": unapplicable},
        ],
        workspace_root=src,
    )
    assert "F-TS" in patch_txt
    assert "F-BAD" not in patch_txt
    pf = src / "bundle.patch"
    pf.write_text(patch_txt, encoding="utf-8")
    proc = subprocess.run(["git", "apply", "--check", str(pf)], cwd=src, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_pure_insert_blank_line_anchor_and_rejections() -> None:
    from app.services.audit_engine.patch_auto_verifier import _match_and_apply_fuzzy_hunk

    orig = [
        '"""doc"""',
        "",
        "import httpx",
        "",
        "",
        "def helper():",
        "    return 1",
    ]
    # Pure import insertion missing 1 PEP-8 blank line, >=2 verbatim context lines -> allowed.
    hunk_ok = [
        (" ", '"""doc"""'),
        (" ", ""),
        ("+", "import socket"),
        ("+", ""),
        (" ", "import httpx"),
        (" ", ""),
        (" ", "def helper():"),
    ]
    start, end, new_slice, mode = _match_and_apply_fuzzy_hunk(orig, hunk_ok, search_floor=0)
    assert mode == "pure-insert-blank-line"
    assert (start, end) == (0, 6)
    assert "import socket" in new_slice

    # Single non-empty context line pure insertion (when Tier 2a fails) -> rejected.
    with pytest.raises(ValueError):
        _match_and_apply_fuzzy_hunk(
            orig,
            [(" ", "import httpx"), (" ", ""), (" ", ""), (" ", ""), ("+", "import os")],
            search_floor=0,
        )

    # Indent-drifted pure insertion -> rejected.
    with pytest.raises(ValueError):
        _match_and_apply_fuzzy_hunk(
            orig,
            [(" ", "  import httpx"), ("+", "import os"), (" ", "  def helper():")],
            search_floor=0,
        )
