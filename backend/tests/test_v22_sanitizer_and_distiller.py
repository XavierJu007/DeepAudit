"""Tests for Wave 2 Pillar 4: sanitizer semantics, taint hooks, and repro lesson distillation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.audit_engine.rule_distiller import (
    distill_repro_failure_lessons,
    load_repro_lessons,
)
from app.services.audit_engine.sanitizer_semantics import assess_sanitizer
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint


class TestSanitizerSemantics:
    @pytest.mark.parametrize(
        ("snippet", "sink_kind", "lang"),
        [
            ('p = name.replace("../", "")', "path_io", "python"),
            (r'p = name.replaceAll("\\.\\./", "")', "path_io", "java"),
            ("if not target.startswith(base):", "path_io", "python"),
            ("if !strings.HasPrefix(p, base) {", "path_io", "go"),
            ("target = os.path.abspath(user_path)", "path_io", "python"),
            ("if not os.path.abspath(target).startswith(base):", "path_io", "python"),
            ("q = user_id.replace(\"'\", \"\")", "sql_exec", "python"),
            ("$q = addslashes($_GET['id']);", "sql_exec", "php"),
            ('q = re.sub("SELECT|UNION|--", "", q)', "sql_exec", "python"),
            ('out = raw.replace("<", "")', "xss", "python"),
            ('out = raw.replace("<script>", "")', "xss", "javascript"),
            ('el.innerHTML = raw.replace(/<script>/g, "")', "xss", "javascript"),
            ("safe = html.escape(raw, quote=False)", "xss", "python"),
            ('if "127.0.0.1" in url:', "ssrf", "python"),
            ('if not url.startswith("http://169"):', "ssrf", "python"),
            ('if url.startswith("http://169.254.169.254"):', "ssrf", "python"),
            ('if host in ("127.0.0.1", "localhost"):', "ssrf", "python"),
            ('if not url.startswith("https://allowed.com"):', "ssrf", "python"),
            ('cmd = host.replace(";", "")', "cmd_exec", "python"),
            ('if "&&" in cmd or "|" in cmd:', "cmd_exec", "python"),
            ('if re.search(r"^[a-z0-9]+", name):', "path_io", "python"),
            ('if re.match(r"^[a-z0-9]+$", name):', "path_io", "python"),
            ('if re.match(r"^[a-z0-9]+\\Z", name, re.MULTILINE):', "path_io", "python"),
            ('if re.fullmatch(r".*", name):', None, "python"),
            ("if received_hmac == expected_hmac:", "auth", "python"),
            ("if (api_token === stored_token)", "auth", "javascript"),
            ("if (signature.equals(expectedSig))", "auth", "java"),
        ],
    )
    def test_weak_bypassable_guards(self, snippet: str, sink_kind: str | None, lang: str):
        res = assess_sanitizer(snippet, sink_kind=sink_kind, lang=lang)
        assert res.classification == "weak_bypassable", (snippet, res)
        assert res.kills_taint is False
        assert res.bypass_reason
        assert res.recommended_fix
        assert res.matched_pattern

    @pytest.mark.parametrize(
        ("snippet", "sink_kind", "lang"),
        [
            ("if os.path.commonpath([base, os.path.realpath(p)]) == base:", "path_io", "python"),
            ("if Path(p).resolve().is_relative_to(base):", "path_io", "python"),
            ('clean := filepath.Clean(p); if !strings.HasPrefix(clean, base + "/") {', "path_io", "go"),
            ("root, err := os.OpenRoot(base)", "path_io", "go"),
            ("if not target.startswith(base + os.sep):", "path_io", "python"),
            ('cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))', "sql_exec", "python"),
            ("ps = conn.prepareStatement(sql); ps.setString(1, uid);", "sql_exec", "java"),
            ("safe = html.escape(raw, quote=True)", "xss", "python"),
            ("safe = markupsafe.escape(raw)", "xss", "python"),
            ("safe = DOMPurify.sanitize(raw)", "xss", "javascript"),
            ("quoted = shlex.quote(arg)", "cmd_exec", "python"),
            ("if hmac.compare_digest(received_hmac, expected_hmac):", "auth", "python"),
            ("if crypto.timingSafeEqual(bufA, bufB):", "auth", "javascript"),
            ("if MessageDigest.isEqual(a, b):", "auth", "java"),
            ('if re.fullmatch(r"[a-z0-9_-]+", name):', "path_io", "python"),
            ('if re.match(r"\\A[a-z0-9]+\\Z", name):', "path_io", "python"),
            ("if ipaddress.ip_address(ip).is_private:", "ssrf", "python"),
        ],
    )
    def test_strong_defenses(self, snippet: str, sink_kind: str | None, lang: str):
        res = assess_sanitizer(snippet, sink_kind=sink_kind, lang=lang)
        assert res.classification == "strong", (snippet, res)
        assert res.kills_taint is True
        assert res.matched_pattern

    @pytest.mark.parametrize(
        "snippet",
        [
            "",
            "# if not target.startswith(base):",
            'label = title.replace(" ", "_")',
            "if token_count == max_count:",
            "if user_id == owner_id:",
            "if api_token is None:",
        ],
    )
    def test_unknown_and_negative_controls(self, snippet: str):
        res = assess_sanitizer(snippet, lang="python")
        assert res.classification == "unknown", (snippet, res)
        assert res.kills_taint is False


class TestTaintFlowSanitizerHooks:
    def test_weak_startswith_without_sep_keeps_taint_alive_and_annotates(self):
        src = """
def read_doc(name):
    target = os.path.realpath(os.path.join("/srv/data", name))
    if not target.startswith("/srv/data"):
        raise ValueError("blocked")
    return open(target).read()
"""
        res = analyze_function_taint("python", src, ["name"])
        assert "name" in res.tainted_params_to_sink
        assert any("open" in s for s in res.tainted_params_to_sink["name"])
        assert len(res.bypassable_guards) == 1
        assert res.bypassable_guards[0]["matched_pattern"] == "prefix_check_no_trailing_sep"

    def test_weak_abspath_startswith_keeps_taint_alive(self):
        src = """
def read_doc(name):
    target = os.path.abspath(os.path.join("/srv/data", name))
    if not target.startswith("/srv/data"):
        raise ValueError("blocked")
    return open(target).read()
"""
        res = analyze_function_taint("python", src, ["name"])
        assert "name" in res.tainted_params_to_sink
        assert res.bypassable_guards
        assert res.bypassable_guards[0]["matched_pattern"] == "prefix_check_no_trailing_sep"

        inline_src = """
def read_doc(name):
    target = os.path.join("/srv/data", name)
    if not os.path.abspath(target).startswith("/srv/data"):
        raise ValueError("blocked")
    return open(target).read()
"""
        inline_res = analyze_function_taint("python", inline_src, ["name"])
        assert "name" in inline_res.tainted_params_to_sink
        assert inline_res.bypassable_guards[0]["matched_pattern"] == "abspath_startswith_no_sep"

    def test_strong_realpath_commonpath_kills_taint(self):
        src = """
def read_doc(name):
    base = os.path.realpath("/srv/data")
    target = os.path.realpath(os.path.join(base, name))
    if os.path.commonpath([base, target]) != base:
        raise ValueError("blocked")
    return open(target).read()
"""
        res = analyze_function_taint("python", src, ["name"])
        assert "name" not in res.tainted_params_to_sink
        assert not res.bypassable_guards
        assert "realpath/commonpath" in res.sanitizers

    def test_strong_realpath_startswith_trailing_sep_kills_taint(self):
        src = """
def read_doc(name):
    base = "/srv/data"
    target = os.path.realpath(os.path.join(base, name))
    if not target.startswith(base + os.sep):
        raise ValueError("blocked")
    return open(target).read()
"""
        res = analyze_function_taint("python", src, ["name"])
        assert "name" not in res.tainted_params_to_sink
        assert not res.bypassable_guards

    def test_go_hasprefix_without_trailing_slash_keeps_taint_alive(self):
        src = """
func ReadDoc(name string) ([]byte, error) {
    clean := filepath.Clean(filepath.Join("/srv/docs", name))
    if !strings.HasPrefix(clean, "/srv/docs") {
        return nil, fmt.Errorf("denied")
    }
    return os.ReadFile(clean)
}
"""
        res = analyze_function_taint("go", src, ["name"])
        assert "name" in res.tainted_params_to_sink
        assert res.bypassable_guards
        assert res.bypassable_guards[0]["matched_pattern"] == "prefix_check_no_trailing_sep"

    def test_go_hasprefix_with_trailing_slash_kills_taint(self):
        src = """
func ReadDoc(name string) ([]byte, error) {
    clean := filepath.Clean(filepath.Join("/srv/docs", name))
    if !strings.HasPrefix(clean, "/srv/docs/") {
        return nil, fmt.Errorf("denied")
    }
    return os.ReadFile(clean)
}
"""
        res = analyze_function_taint("go", src, ["name"])
        assert "name" not in res.tainted_params_to_sink
        assert not res.bypassable_guards
        assert "filepath.Clean" in res.sanitizers
        assert "realpath/commonpath" in res.sanitizers

    def test_java_normalized_path_startswith_stays_strong(self):
        src = """
Path readDoc(String name) {
    Path resolved = BASE.resolve(name).normalize();
    if (!resolved.startsWith(BASE)) {
        throw new SecurityException("denied");
    }
    return Files.writeString(resolved, "ok");
}
"""
        res = analyze_function_taint("java", src, ["name"])
        assert "name" not in res.tainted_params_to_sink
        assert not res.bypassable_guards

        unguarded_src = """
Path readDoc(String name) {
    Path resolved = BASE.resolve(name).normalize();
    return Files.writeString(resolved, "ok");
}
"""
        u_res = analyze_function_taint("java", unguarded_src, ["name"])
        assert "name" in u_res.tainted_params_to_sink

    def test_single_replace_and_ssrf_denylist_record_bypassable_guards(self):
        path_src = """
def load(name):
    safe = name.replace("../", "")
    return open(safe).read()
"""
        p_res = analyze_function_taint("python", path_src, ["name"])
        assert "name" in p_res.tainted_params_to_sink
        assert p_res.bypassable_guards[0]["matched_pattern"] == "single_pass_dotdot_replace"

        ssrf_src = """
def fetch(host):
    if host in ("127.0.0.1", "localhost"):
        raise ValueError("blocked")
    return requests.get("http://" + host)
"""
        s_res = analyze_function_taint("python", ssrf_src, ["host"])
        assert "host" in s_res.tainted_params_to_sink
        assert s_res.bypassable_guards[0]["matched_pattern"] == "ssrf_denylist_no_dns_ip_check"

    def test_unanchored_match_vs_fullmatch(self):
        weak_src = """
def load(name):
    if not re.match(r"^[a-z0-9]+$", name):
        raise ValueError("bad")
    return open("/data/" + name).read()
"""
        w_res = analyze_function_taint("python", weak_src, ["name"])
        assert "name" in w_res.tainted_params_to_sink
        assert w_res.bypassable_guards[0]["matched_pattern"] == "regex_match_dollar_newline_bypass"

        strong_src = """
def load(name):
    if not re.fullmatch(r"[a-z0-9]+", name):
        raise ValueError("bad")
    return open("/data/" + name).read()
"""
        st_res = analyze_function_taint("python", strong_src, ["name"])
        assert "name" not in st_res.tainted_params_to_sink
        assert not st_res.bypassable_guards


class TestReproFailureLessonDistiller:
    def test_classifies_all_failure_categories_and_skips_passing(self, tmp_path: Path):
        store = tmp_path / "lessons.json"
        records = [
            {
                "verdict": "live_reproduced",
                "cwe_id": "CWE-89",
                "evidence_summary": "confirmed",
            },
            {
                "verdict": "skipped",
                "cwe_id": "CWE-79",
            },
            {
                "verdict": "env_error",
                "cwe_id": "CWE-89",
                "error": "502 Bad Gateway from upstream",
            },
            {
                "verdict": "report_incomplete",
                "vulnerability_type": "idor",
                "missing_info": ["Missing session cookie for user_b"],
                "http_transcript": [
                    {
                        "request": {
                            "headers": {
                                "Cookie": "sessionid=supersecretcookievalue123",
                                "Content-Type": "application/json; charset=utf-8",
                                "X-CSRF-Token": "csrftokensecret999",
                            },
                            "body": {"order_id": 42, "api_key": "sk-neverleakthissecret"},
                        },
                        "response": {"status_code": 401},
                    }
                ],
            },
            {
                "verdict": "unreproducible_likely_fp",
                "vulnerability_type": "csrf",
                "evidence_summary": "Missing X-CSRF-Token header: X-CSRF-Token: secretcsrfval42",
                "status_code": 403,
            },
            {
                "verdict": "unreproducible_likely_fp",
                "vulnerability_type": "sqli",
                "evidence_summary": "415 Unsupported Media Type; WAF ModSecurity blocked payload",
                "status_code": 415,
            },
            {
                "verdict": "unreproducible_likely_fp",
                "vulnerability_type": "ssrf",
                "evidence_summary": "404 Not Found on /users/export due to route prefix mismatch",
                "status_code": 404,
            },
            {
                "verdict": "report_incomplete",
                "vulnerability_type": "xss",
                "downgrade_reason": "Downgraded: evidence_summary does not match concrete observable content in any HTTP response",
            },
            {
                "verdict": "unreproducible_likely_fp",
                "vulnerability_type": "path_traversal",
                "evidence_summary": "Request rejected by path guard traversal detected",
                "status_code": 403,
            },
            {
                "verdict": "unreproducible_likely_fp",
                "vulnerability_type": "ssrf",
                "evidence_summary": "OAST canary callback received no hit from target",
            },
            {
                "vulnerability_type": "rce",
                "patch_error": "git apply failed: hunk #1 context mismatch",
            },
        ]

        out = distill_repro_failure_lessons(records, storage_path=store)
        assert out["processed_failures"] == 9
        assert out["added"] == 9
        assert out["updated"] == 0
        assert store.is_file()

        categories = {row["failure_category"] for row in out["lessons"]}
        assert categories == {
            "env_error_502",
            "missing_session_cookie",
            "csrf_token_required",
            "payload_waf_or_content_type",
            "route_prefix_mismatch",
            "report_incomplete",
            "guard_blocked_fake_or_real",
            "canary_no_hit",
            "patch_apply_error",
        }

        raw_disk = store.read_text(encoding="utf-8")
        for secret in (
            "supersecretcookievalue123",
            "csrftokensecret999",
            "sk-neverleakthissecret",
            "secretcsrfval42",
        ):
            assert secret not in raw_disk

        cookie_lesson = next(
            row for row in out["lessons"] if row["failure_category"] == "missing_session_cookie"
        )
        assert cookie_lesson["static_prechecks"]
        assert "Content-Type: application/json" in cookie_lesson["poc_template_hints"]
        assert "Cookie: <SESSION_COOKIE>" in cookie_lesson["poc_template_hints"]
        assert "Header: X-CSRF-Token: <REDACTED>" in cookie_lesson["poc_template_hints"]
        assert "JSON wrapper keys: api_key, order_id" in cookie_lesson["poc_template_hints"]

    def test_deduplicates_with_hit_count_and_atomic_persistence(self, tmp_path: Path):
        store = tmp_path / "lessons.json"
        rec = {
            "verdict": "env_error",
            "vulnerability_type": "sqli",
            "error": "502 Bad Gateway on port 18080",
        }
        first = distill_repro_failure_lessons([rec], storage_path=store)
        assert first["added"] == 1
        assert first["updated"] == 0
        assert first["lessons"][0]["hit_count"] == 1

        second = distill_repro_failure_lessons(
            [{**rec, "error": "502 Bad Gateway on port 19090"}],
            storage_path=store,
        )
        assert second["added"] == 0
        assert second["updated"] == 1
        assert second["total_lessons"] == 1
        loaded = load_repro_lessons(store)
        assert len(loaded) == 1
        assert loaded[0]["hit_count"] == 2
        parsed = json.loads(store.read_text(encoding="utf-8"))
        assert parsed["version"] == 1

    def test_load_missing_and_rejects_symlink(self, tmp_path: Path):
        assert load_repro_lessons(tmp_path / "does_not_exist.json") == []
        real = tmp_path / "real.json"
        real.write_text("{}", encoding="utf-8")
        link = tmp_path / "link.json"
        link.symlink_to(real)
        with pytest.raises(ValueError, match="symlink"):
            load_repro_lessons(link)
        with pytest.raises(ValueError, match="symlink"):
            distill_repro_failure_lessons([{"verdict": "env_error", "error": "502"}], storage_path=link)
