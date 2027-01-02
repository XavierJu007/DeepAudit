"""High-signal unit coverage tests for vuln_db, reachable_sca import_scanner, pack_loader, and SAST."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self

import pytest

from app.core import config as app_config
from app.services.audit_engine.extensions import pack_loader as pl
from app.services.audit_engine.extensions.pack_loader import (
    EXTERNAL_PROMPT_PLACEHOLDER,
    ExternalPack,
    ExternalPackError,
    ExternalRuleFile,
    PackSettings,
    external_vuln_cves,
    external_vuln_patterns,
    load_external_pack,
    redact_checkpoint_history,
)
from app.services.audit_engine.reachable_sca_pkg import import_scanner as iscan
from app.services.audit_engine.reachable_sca_pkg.constants_and_models import _ImportHit
from app.services.audit_engine.sandbox import ExecResult
from app.services.audit_engine.sast import local_fallback as lf
from app.services.audit_engine.sast import runner as sr
from app.services.audit_engine.sast.normalizer import make_signal
from app.services.audit_engine.vuln_db import scanner as vscan
from app.services.audit_engine.vuln_db import store as vstore


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _make_zip(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def _exec_res(
    stdout: str = "",
    *,
    exit_code: int = 0,
    stderr: str = "",
    timed_out: bool = False,
    truncated: bool = False,
) -> ExecResult:
    return ExecResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=1,
        timed_out=timed_out,
        truncated=truncated,
    )


class _FakePopenProc:
    def __init__(self, stdout_bytes: bytes, stderr_bytes: bytes = b"", rc: int = 0) -> None:
        self.pid = 424242
        self.stdout = io.BytesIO(stdout_bytes)
        self.stderr = io.BytesIO(stderr_bytes)
        self._rc = rc

    def wait(self, timeout: float | None = None) -> int:
        _ = timeout
        return self._rc


class _MockSandbox:
    def __init__(
        self,
        handler: Callable[[list[str], dict[str, str], dict[str, Any]], Awaitable[ExecResult]],
    ) -> None:
        self.work_files: dict[str, str] = {}
        self.commands: list[list[str]] = []
        self._handler = handler

    async def start(self, project_root: Path) -> None:
        _ = project_root

    async def close(self) -> None:
        return None

    async def write_work_file(self, rel_path: str, content: str | bytes) -> None:
        self.work_files[rel_path] = (
            content.decode("utf-8") if isinstance(content, bytes) else content
        )

    async def read_work_file(self, rel_path: str) -> bytes:
        return self.work_files[rel_path].encode("utf-8")

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        _ = exc

    async def exec(
        self,
        cmd: list[str] | str,
        workdir: str = "/workspace",
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
        max_output_bytes: int = 512_000,
    ) -> ExecResult:
        argv = [cmd] if isinstance(cmd, str) else list(cmd)
        self.commands.append(argv)
        return await self._handler(
            argv,
            self.work_files,
            {
                "workdir": workdir,
                "timeout": timeout,
                "env": env,
                "max_output_bytes": max_output_bytes,
            },
        )


# ---------------------------------------------------------------------------
# 1. vuln_db/scanner.py
# ---------------------------------------------------------------------------


def test_vuln_db_scanner_versions_and_ranges() -> None:
    assert vscan._parse_extra_segments("") == ()
    assert vscan._parse_extra_segments("1..beta2foo1") == (
        (0, 1),
        (1, "beta"),
        (0, 2),
        (1, "foo"),
        (0, 1),
    )

    assert vscan._parse_version("   ") is None
    assert vscan._parse_version("not-a-version") is None
    assert vscan._parse_version("2.13.4.Final") is not None
    assert vscan._parse_version("1.0-GA") is not None
    assert vscan.compare_versions("bad", "1.0.0") is None
    assert vscan.compare_versions("1.0.0", "bad") is None
    assert vscan.compare_versions("1!1.0.0", "2!1.0.0") == -1
    assert vscan.compare_versions("2.0.0", "1.0.0") == 1
    assert vscan.compare_versions("1.0.0", "1.0.0.1") == -1
    assert vscan.compare_versions("1.0.0.dev1", "1.0.0-alpha.1") == -1
    assert vscan.compare_versions("1.0.0-post1", "1.0.0-post2") == -1
    assert vscan.compare_versions("1.0.0-post1-rc2", "1.0.0-post1") == -1
    assert vscan.compare_versions("1.0.0-custom1", "1.0.0-custom2") == -1

    assert vscan.is_version_affected("1.0.0", []) is False
    assert vscan.is_version_affected("bad-ver", [{"introduced": "0", "fixed": "2.0.0"}]) is False
    assert (
        vscan.is_version_affected(
            "1.5.0",
            ["ignore-non-dict", {"introduced": "2.0.0", "fixed": "3.0.0"}],
        )
        is False
    )
    assert vscan.is_version_affected("1.5.0", [{"introduced": "1.0.0", "last_affected": "1.5.0"}])
    assert (
        vscan.is_version_affected("1.6.0", [{"introduced": "1.0.0", "last_affected": "1.5.0"}])
        is False
    )
    assert vscan.is_version_affected("9.9.9", [{"introduced": "1.0.0"}]) is True


def test_vuln_db_scanner_file_iteration_comments_and_symlinks(tmp_path: Path) -> None:
    assert vscan._is_test_path("") is False
    assert vscan._is_single_line_comment("python", "   ") is True
    assert vscan._is_single_line_comment("php", "# php comment") is True
    assert vscan._is_single_line_comment("jinja", "{# template comment #}") is True
    assert vscan._is_single_line_comment("html", "<!-- html comment -->") is True
    assert vscan._is_single_line_comment("go", "x := 1") is False

    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(outside, "ext.py", "eval(x)\n")
    _write(root, "src/ok.py", "x = 1\n")
    _write(root, "src/skip_me.py", "x = 2\n")
    _write(root, "src/notes.txt", "plain text\n")
    _write(root, "src/README", "no extension\n")
    _write(root, "tests/test_a.py", "eval(x)\n")
    _write(root, "excl_dir/a.py", "eval(x)\n")
    (root / "dir_in_targets").mkdir()
    (root / "src/in_link.py").symlink_to(root / "src/ok.py")
    (root / "src/esc_link.py").symlink_to(outside / "ext.py")
    (root / "src/broken_link.py").symlink_to(root / "src/missing.py")
    (root / "link_dir").symlink_to(outside)

    walked = vscan._iter_source_files(
        root,
        exclude_patterns=["excl_dir", "*skip_me.py"],
        target_files=None,
        max_files=50,
    )
    walked_rels = [rel for rel, _, _ in walked]
    assert "src/ok.py" in walked_rels
    assert "src/in_link.py" in walked_rels
    assert "src/esc_link.py" not in walked_rels
    assert "src/broken_link.py" not in walked_rels
    assert "src/skip_me.py" not in walked_rels
    assert "excl_dir/a.py" not in walked_rels

    capped_walk = vscan._iter_source_files(
        root, exclude_patterns=None, target_files=None, max_files=1
    )
    assert len(capped_walk) == 1

    targeted = vscan._iter_source_files(
        root,
        exclude_patterns=["*skip_me.py"],
        target_files=[
            "",
            "../outside/ext.py",
            "bad\x00.py",
            "node_modules/a.py",
            "tests/test_a.py",
            "src/esc_link.py",
            "src/broken_link.py",
            "src/missing.py",
            "dir_in_targets",
            "src/notes.txt",
            "src/skip_me.py",
            "src/in_link.py",
            "src/ok.py",
        ],
        max_files=1,
    )
    assert [rel for rel, _, _ in targeted] == ["src/in_link.py"]


def test_vuln_db_scanner_templates_headless_cache_and_io_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Exercise compiled pattern cache eviction and invalid regex skipping.
    vscan._COMPILED_PATTERNS_CACHE.clear()
    for idx in range(10):
        compiled = vscan._get_compiled_patterns_by_lang(
            [
                {
                    "id": f"k-{idx}",
                    "knowledge_only": True,
                    "sinks": ["foo"],
                    "languages": ["python"],
                },
                {
                    "id": f"bad-only-{idx}",
                    "sinks": ["[invalid("],
                    "languages": ["python"],
                },
                {
                    "id": f"good-{idx}",
                    "title": "Demo",
                    "cwe_id": "CWE-94",
                    "severity": "high",
                    "sinks": ["[invalid(", rf"custom_sink_{idx}\("],
                    "languages": ["python"],
                },
            ]
        )
        assert len(compiled["python"]) == 1
    assert len(vscan._COMPILED_PATTERNS_CACHE) <= vscan._MAX_COMPILED_CACHE_ENTRIES

    file_not_dir = _write(tmp_path, "single.py", "eval(x)\n")
    assert vscan.scan_code_with_offline_db(file_not_dir) == []

    proj = tmp_path / "proj"
    proj.mkdir()
    _write(
        proj,
        "templates/view.html",
        "\n".join(
            [
                "<!-- {{ ignored_comment | safe }} -->",
                "{# {{ ignored_jinja | safe }} #}",
                "",
                "<div>{{ user_name | safe }}</div>",
                "<div>{{ Markup(user_html) }}</div>",
                "<a href={{ dynamic_url }}>go</a>",
                '<a href="{{ safe_quoted }}">ok</a>',
            ]
        ),
    )
    _write(
        proj,
        "browser/nav.py",
        "\n".join(
            [
                "def fetch_page(target):",
                '    return page.goto("https://example.com/health")',
                "",
                "def bad_denylist(url):",
                '    if url.startswith("file://"):',
                '        raise ValueError("blocked")',
                "    return page.goto(url)",
                "",
                "def guarded(url):",
                '    allowed_schemes = {"http", "https"}',
                "    return page.goto(url)",
                "",
                "def unguarded(url):",
                "    return page.goto(url)",
            ]
        ),
    )
    _write(
        proj,
        "app/hits.py",
        "\n".join(
            [
                "import jwt, pickle",
                "def bad(cursor, uid, raw, tok):",
                '    cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
                "    jwt.decode(tok, 'k', options={'verify_signature': False})",
                "    return pickle.loads(raw)",
            ]
        ),
    )
    _write(proj, "app/huge.py", "eval(x)\n" + ("# " * 300_000))
    (proj / "app/bin.py").write_bytes(b"eval(x)\x00\x01\x02")
    _write(proj, "app/unreadable.py", "eval(x)\n")

    orig_read_bytes = Path.read_bytes

    def guarded_read_bytes(self: Path) -> bytes:
        if self.name == "unreadable.py":
            raise OSError("permission denied")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", guarded_read_bytes)

    builtin_dir = tmp_path / "builtin"
    builtin_dir.mkdir()
    (builtin_dir / "code_patterns.yaml").write_text(
        "patterns:\n"
        "  - id: custom-eval\n"
        "    title: Custom eval\n"
        "    cwe_id: CWE-94\n"
        "    severity: high\n"
        "    languages: [python]\n"
        "    sinks: ['eval\\(']\n",
        encoding="utf-8",
    )
    (builtin_dir / "cve_seed.json").write_text("[]", encoding="utf-8")
    store = vstore.OfflineVulnDbStore(data_dir=tmp_path / "store", builtin_dir=builtin_dir)

    hits = vscan.scan_code_with_offline_db(proj, store=store)
    by_pid = [h["pattern_id"] for h in hits]
    assert "template-xss-safe-filter" in by_pid
    assert "template-xss-markup-call" in by_pid
    assert "template-xss-unquoted-macro-attr" in by_pid
    assert "incomplete-file-uri-denylist" in by_pid
    assert "headless-browser-unvalidated-url-scheme" in by_pid
    # Commented/guarded/static lines must not fire.
    assert not any(h["file_path"] == "templates/view.html" and h["line"] in {1, 2, 7} for h in hits)
    assert not any(h["file_path"] == "browser/nav.py" and h["line"] in {1, 2, 11} for h in hits)
    assert any(h["file_path"] == "app/hits.py" and h["engine"] == "tree_sitter_ast" for h in hits)
    assert any(h["file_path"] == "app/hits.py" and h["engine"] == "semantic" for h in hits)
    assert not any(
        h["file_path"] in {"app/huge.py", "app/bin.py", "app/unreadable.py"} for h in hits
    )


def test_vuln_db_scanner_manifest_parsers_and_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert vscan._parse_requirements_txt(
        "-r base.txt\n# c\npkg[sec]==1.2.3 ; python_version>'3'\n"
    ) == [("PyPI", "pkg", "1.2.3")]
    assert vscan._parse_pyproject_toml("not valid toml [[[") == []
    assert vscan._parse_pyproject_toml(
        """
[project]
dependencies = ["Django==4.2.0 ; sys_platform == 'linux'"]
[project.optional-dependencies]
dev = ["PyYAML==5.3.1"]
[tool.poetry.dependencies]
python = "^3.11"
requests = "==2.30.0"
click = "=8.1.0"
urllib3 = { version = "==1.26.4" }
loose = ">=1.0.0"
"""
    ) == [
        ("PyPI", "Django", "4.2.0"),
        ("PyPI", "PyYAML", "5.3.1"),
        ("PyPI", "requests", "2.30.0"),
        ("PyPI", "click", "8.1.0"),
        ("PyPI", "urllib3", "1.26.4"),
    ]

    assert vscan._parse_package_lock_json("{bad") == []
    assert vscan._parse_package_lock_json("[]") == []
    assert vscan._parse_package_lock_json(
        json.dumps(
            {
                "packages": {
                    "": {"version": "1.0.0"},
                    "bad_key": {"version": "1.0.0"},
                    "node_modules/emptyver": {"version": ""},
                    "node_modules/a/node_modules/lodash": {"version": "4.17.20"},
                }
            }
        )
    ) == [("npm", "lodash", "4.17.20")]
    assert vscan._parse_package_lock_json(
        json.dumps(
            {
                "dependencies": {
                    "local": {"version": "file:../local"},
                    "minimist": {
                        "version": "1.2.5",
                        "dependencies": {"ansi-regex": {"version": "4.1.0"}},
                    },
                }
            }
        )
    ) == [("npm", "minimist", "1.2.5"), ("npm", "ansi-regex", "4.1.0")]

    assert vscan._parse_pnpm_lock_yaml("packages: [unclosed") == []
    assert vscan._parse_pnpm_lock_yaml("- list") == []
    assert vscan._parse_pnpm_lock_yaml("no_packages: true") == []
    assert vscan._parse_pnpm_lock_yaml(
        "packages:\n  123: {}\n  /@scope/pkg@1.2.3(react@18): {}\n"
    ) == [("npm", "@scope/pkg", "1.2.3")]
    assert vscan._parse_yarn_lock(
        '# comment\n\n"@scope/ui@npm:^1.0.0":\n  version: 1.4.2\n"minimist@^1.2.0":\n  version "1.2.5"\n'
    ) == [("npm", "@scope/ui", "1.4.2"), ("npm", "minimist", "1.2.5")]
    assert vscan._parse_go_mod(
        "// comment\nrequire example.com/single v1.0.0\nrequire (\n\texample.com/a v1.2.3 // indirect\n)\n"
    ) == [("Go", "example.com/single", "v1.0.0"), ("Go", "example.com/a", "v1.2.3")]
    assert vscan._parse_pom_xml("<broken") == []
    assert (
        vscan._parse_pom_xml(
            "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
            "<version>${missing.prop}</version></dependency></dependencies></project>"
        )
        == []
    )
    assert vscan._parse_cargo_lock("bad [[[") == []
    assert vscan._parse_cargo_lock('package = ["bad", {name = "hyper", version = "0.14.9"}]') == [
        ("crates.io", "hyper", "0.14.9")
    ]
    assert vscan._parse_composer_lock("{bad") == []
    assert vscan._parse_composer_lock("[]") == []
    assert vscan._parse_composer_lock(
        json.dumps({"packages-dev": ["bad", {"name": "twig/twig", "version": "3.13.0"}]})
    ) == [("Packagist", "twig/twig", "3.13.0")]

    # scan_dependencies_offline file-root, symlinks, >8MB, OSError, and duplicate CVE lines
    not_dir = _write(tmp_path, "not_dir.txt", "x")
    assert vscan.scan_dependencies_offline(not_dir) == []

    proj = tmp_path / "deps_proj"
    proj.mkdir()
    outside = tmp_path / "outside_deps"
    outside.mkdir()
    _write(outside, "requirements.txt", "PyYAML==5.3.1\n")
    _write(proj, "real_reqs.txt", "PyYAML==5.3.1\nPyYAML==5.3.1\n")
    (proj / "requirements.txt").symlink_to(proj / "real_reqs.txt")
    (proj / "sub").mkdir()
    (proj / "sub/requirements.txt").symlink_to(outside / "requirements.txt")
    (proj / "broken").mkdir()
    (proj / "broken/requirements.txt").symlink_to(proj / "nonexistent.txt")
    (proj / "big").mkdir()
    (proj / "big/package-lock.json").write_text(" " * (vscan._MAX_MANIFEST_BYTES + 8), "utf-8")
    (proj / "err").mkdir()
    _write(proj, "err/go.mod", "module x\nrequire golang.org/x/net v0.16.0\n")

    orig_read_text = Path.read_text

    def failing_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name == "go.mod" and self.parent.name == "err":
            raise OSError("cannot read")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", failing_read_text)
    dep_hits = vscan.scan_dependencies_offline(proj)
    assert any(
        h["package"] == "PyYAML" and h["manifest_path"] == "requirements.txt" for h in dep_hits
    )
    assert not any(h["manifest_path"] == "sub/requirements.txt" for h in dep_hits)
    assert not any(h["manifest_path"] == "err/go.mod" for h in dep_hits)


# ---------------------------------------------------------------------------
# 2. vuln_db/store.py
# ---------------------------------------------------------------------------


def test_vuln_db_store_normalization_ranges_and_payload_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SHADOWLENS_VULN_DB_DIR", raising=False)
    assert vstore.default_vuln_db_dir() == Path.home() / ".cache" / "shadowlens" / "vuln-db"
    monkeypatch.setenv("SHADOWLENS_VULN_DB_DIR", str(tmp_path / "custom_db"))
    assert vstore.default_vuln_db_dir() == tmp_path / "custom_db"

    assert vstore._normalize_severity("moderate") == "medium"
    assert vstore._normalize_severity("important") == "high"
    assert vstore._normalize_severity(123) == "medium"
    assert vstore._extract_cvss({"cvss": True}) is None
    assert vstore._extract_cvss({"cvss": 10.5}) is None
    assert vstore._extract_cvss({"cvss": 7.56}) == 7.6
    assert vstore._extract_cwe_ids(
        {"cwe_ids": "CWE-79", "database_specific": {"cwe_ids": ["CWE-79", "CWE-89"]}}
    ) == ["CWE-79", "CWE-89"]

    for bad_name in ("", ".", "..", "a\x00b"):
        with pytest.raises(ValueError):
            vstore._safe_bundle_filename(bad_name)
    assert len(vstore._safe_bundle_filename("dir\\" + ("x" * 200) + ".json")) == 128

    for bad_member in ("", "a\x00b", "a\\b", "/abs.json", "C:drive.json", "a/../b.json"):
        with pytest.raises(ValueError):
            vstore._validate_zip_member_name(bad_member)

    assert vstore._parse_osv_ranges("bad") == ([], "")
    parsed_ranges, fixed_ver = vstore._parse_osv_ranges(
        [
            "skip-me",
            {
                "events": [
                    "skip-ev",
                    {"introduced": "1.0.0"},
                    {"last_affected": "1.2.0"},
                    {"introduced": "2.0.0"},
                ]
            },
            {"introduced": "0.1.0", "fixed": "0.2.0"},
        ]
    )
    assert fixed_ver == "0.2.0"
    assert len(parsed_ranges) == 3
    assert parsed_ranges[0].last_affected == "1.2.0"
    assert parsed_ranges[1].introduced == "2.0.0"

    assert vstore.normalize_advisory_entry("bad", source="builtin") == ([], 1)
    assert vstore.normalize_advisory_entry({"id": ""}, source="builtin") == ([], 1)
    assert vstore.normalize_advisory_entry(
        {"id": "X" * 129, "ecosystem": "PyPI", "package": "pkg"}, source="builtin"
    ) == ([], 1)
    assert vstore.normalize_advisory_entry({"id": "OSV-1", "affected": []}, source="builtin") == (
        [],
        1,
    )
    osv_recs, osv_skip = vstore.normalize_advisory_entry(
        {
            "id": "OSV-2",
            "affected": [
                "non-dict",
                {"package": "non-dict"},
                {"package": {"ecosystem": "", "name": "x"}},
                {"package": {"ecosystem": "PyPI", "name": "p" * 260}},
                {
                    "package": {"ecosystem": "PyPI", "name": "demo"},
                    "ecosystem_specific": {"severity": "important"},
                    "versions": ["1.0.0", "1.0.1"],
                },
            ],
        },
        source="imported",
    )
    assert osv_skip == 4
    assert len(osv_recs) == 1
    assert osv_recs[0]["severity"] == "high"
    assert len(osv_recs[0]["affected_ranges"]) == 2

    assert len(vstore._extract_raw_advisories_from_json({"vulns": [{"id": "V1"}]})) == 1
    assert len(vstore._extract_raw_advisories_from_json({"items": [{"id": "I1"}]})) == 1
    with pytest.raises(ValueError):
        vstore._extract_raw_advisories_from_json("bad")

    loaded_patterns = vstore._load_pattern_list(
        [
            "not-dict",
            {"id": "bad-schema", "title": "", "cwe_id": "CWE-1"},
            {"id": "all-bad-regex", "title": "t", "cwe_id": "CWE-1", "sinks": ["[unclosed"]},
            {
                "id": "partial-bad-regex",
                "title": "t",
                "cwe_id": "CWE-1",
                "sinks": ["[unclosed", r"ok_sink\("],
            },
        ],
        source="builtin",
    )
    assert [p["id"] for p in loaded_patterns] == ["partial-bad-regex"]
    assert loaded_patterns[0]["sinks"] == [r"ok_sink\("]

    # _parse_bundle_payload validation failures
    with pytest.raises(ValueError, match="empty"):
        vstore._parse_bundle_payload(b"", "a.json")
    with pytest.raises(ValueError, match="64MB"):
        monkeypatch.setattr(vstore, "MAX_BUNDLE_BYTES", 4)
        vstore._parse_bundle_payload(b"12345", "a.json")
    monkeypatch.setattr(vstore, "MAX_BUNDLE_BYTES", 64 * 1024 * 1024)

    with pytest.raises(ValueError, match="valid ZIP"):
        vstore._parse_bundle_payload(b"not-a-zip", "a.zip")

    with pytest.raises(ValueError, match="maximum entry count"):
        monkeypatch.setattr(vstore, "MAX_ZIP_ENTRIES", 1)
        vstore._parse_bundle_payload(
            _make_zip([("a.json", b"{}", None), ("b.json", b"{}", None)]), "many.zip"
        )
    monkeypatch.setattr(vstore, "MAX_ZIP_ENTRIES", 10_000)

    with pytest.raises(ValueError, match="maximum file size"):
        monkeypatch.setattr(vstore, "MAX_ZIP_ENTRY_BYTES", 10)
        vstore._parse_bundle_payload(_make_zip([("a.json", b"01234567890", None)]), "big.zip")
    monkeypatch.setattr(vstore, "MAX_ZIP_ENTRY_BYTES", 16 * 1024 * 1024)

    bomb_zip = _make_zip([("bomb.json", b"0" * 1_000_000, None)])
    with pytest.raises(ValueError, match="compression ratio"):
        vstore._parse_bundle_payload(bomb_zip, "bomb.zip")

    with pytest.raises(ValueError, match="total decompressed"):
        monkeypatch.setattr(vstore, "MAX_ZIP_TOTAL_BYTES", 10)
        vstore._parse_bundle_payload(_make_zip([("a.json", b'{"id": "123456"}', None)]), "tot.zip")
    monkeypatch.setattr(vstore, "MAX_ZIP_TOTAL_BYTES", 128 * 1024 * 1024)

    with pytest.raises(ValueError, match="malformed JSON"):
        vstore._parse_bundle_payload(_make_zip([("bad.json", b"\xff\xfe", None)]), "badjson.zip")

    with pytest.raises(ValueError, match="no JSON advisory"):
        vstore._parse_bundle_payload(
            _make_zip(
                [
                    ("sub/", b"", None),
                    ("__MACOSX/._a.json", b"{}", None),
                    ("notes.txt", b"hi", None),
                ]
            ),
            "empty.zip",
        )

    with pytest.raises(ValueError, match="symbolic links"):
        vstore._parse_bundle_payload(_make_zip([("sym.json", b"/etc/passwd", 0o120777)]), "sym.zip")
    with pytest.raises(ValueError, match="UTF-8 JSON"):
        vstore._parse_bundle_payload(b"\xff\xfe", "badutf8.json")
    with pytest.raises(ValueError, match="No valid OSV/CVE"):
        vstore._parse_bundle_payload(b'[{"id": ""}]', "empty_items.json")


def test_vuln_db_store_reload_rollback_delete_and_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builtin_dir = tmp_path / "broken_builtin"
    builtin_dir.mkdir()
    (builtin_dir / "code_patterns.yaml").write_text("patterns: [\n", encoding="utf-8")
    (builtin_dir / "cve_seed.json").write_text("{invalid", encoding="utf-8")

    data_dir = tmp_path / "data"
    (data_dir / "bundles").mkdir(parents=True)
    # Create corrupt/invalid bundle entries inside bundles_dir
    (data_dir / "bundles" / "bad..id").mkdir()
    (data_dir / "bundles" / "b-missing").mkdir()
    (data_dir / "bundles" / "b-badtypes").mkdir()
    (data_dir / "bundles" / "b-badtypes" / "manifest.json").write_text("[]", encoding="utf-8")
    (data_dir / "bundles" / "b-badtypes" / "advisories.json").write_text("{}", encoding="utf-8")
    outside_b = tmp_path / "outside_bundle"
    outside_b.mkdir()
    (data_dir / "bundles" / "b-symlink").symlink_to(outside_b)

    store = vstore.OfflineVulnDbStore(data_dir=data_dir, builtin_dir=builtin_dir)
    assert store.all_patterns() == []
    assert store.all_cves() == []

    # Import valid bundle twice (triggers backup_dir swap & cleanup), then test rollback
    payload = json.dumps(
        [
            {
                "id": "CVE-2099-0010",
                "aliases": ["GHSA-demo-10"],
                "ecosystem": "golang",
                "package": "example.com/lib",
                "fixed_version": "2.0.0",
                "severity": "high",
                "cwe_ids": ["CWE-89"],
                "summary": "SQL injection in demo lib",
            }
        ]
    ).encode("utf-8")
    res1 = store.import_osv_bundle(payload, "feed.json")
    bid = res1["bundle"]["id"]
    res2 = store.import_osv_bundle(payload, "feed.json")
    assert res2["bundle"]["id"] == bid

    orig_replace = os.replace

    def failing_replace(src: Any, dst: Any) -> None:
        if ".tmp-" in str(src):
            raise OSError("disk full")
        orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError, match="disk full"):
        store.import_osv_bundle(payload, "feed.json")
    monkeypatch.setattr(os, "replace", orig_replace)
    assert (data_dir / "bundles" / bid / "manifest.json").is_file()

    # Search CVEs including alias query, ecosystem canonicalization, severity, and misses
    assert (
        store.search_cves(q="GHSA-demo-10", ecosystem="Go", package="lib", severity="high")["total"]
        == 1
    )
    assert store.search_cves(q="not-found")["total"] == 0
    assert store.search_cves(package="other")["total"] == 0
    assert store.search_cves(severity="low")["total"] == 0

    # Delete edge cases
    assert store.delete_bundle("b-symlink") is False
    assert store.delete_bundle(bid) is True
    assert store.delete_bundle(bid) is False
    no_bundles_store = vstore.OfflineVulnDbStore(
        data_dir=tmp_path / "missing_bundles_data", builtin_dir=builtin_dir
    )
    assert no_bundles_store.delete_bundle(bid) is False
    (tmp_path / "missing_bundles_data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "missing_bundles_data" / "bundles").symlink_to(outside_b)
    assert no_bundles_store.delete_bundle(bid) is False

    # Search patterns and match_knowledge_cards on real built-in store
    real_store = vstore.OfflineVulnDbStore(data_dir=tmp_path / "real_data")
    assert real_store.match_knowledge_cards() == []
    assert (
        real_store.search_patterns(
            q="no-such-pattern-xyz",
            language="python",
            cwe="CWE-89",
            severity="high",
            category="sqli",
        )["total"]
        == 0
    )
    assert (
        real_store.search_patterns(severity="critical", category="sqli", limit=0, offset=-5)[
            "items"
        ]
        != []
    )
    cards = real_store.match_knowledge_cards(languages=["csharp"], limit=3)
    assert len(cards) <= 3 and cards
    assert real_store.search_patterns(q="SQL", language="python")["total"] >= 1
    assert real_store.stats()["total_patterns"] >= 200

    pack_dir = tmp_path / "overlay_pack"
    _write(
        pack_dir,
        "pack.yaml",
        'pack_id: ov\nversion: "1.0"\nvuln_db:\n  patterns: p.yaml\n  cves: c.json\n',
    )
    _write(
        pack_dir,
        "p.yaml",
        "patterns:\n  - id: ov-pat\n    title: Overlay\n    cwe_id: CWE-94\n    severity: high\n    languages: [python]\n    sinks: ['ov_sink\\(']\n",
    )
    _write(
        pack_dir,
        "c.json",
        json.dumps(
            [{"id": "OV-CVE-1", "ecosystem": "PyPI", "package": "ov-pkg", "fixed_version": "1.2.0"}]
        ),
    )
    ov_pack = load_external_pack(PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir)))
    ov_store = vstore.OfflineVulnDbStore(
        data_dir=tmp_path / "ov_data", builtin_dir=builtin_dir, pack=ov_pack
    )
    assert ov_store.stats()["pack_patterns"] == 1
    assert ov_store.search_cves(q="OV-CVE-1")["total"] == 1


# ---------------------------------------------------------------------------
# 3. reachable_sca_pkg/import_scanner.py
# ---------------------------------------------------------------------------


def test_import_scanner_ecosystem_and_prefixes() -> None:
    assert iscan._infer_ecosystem({"ecosystem": "python"}) == "pypi"
    assert iscan._infer_ecosystem({"ecosystem": "node"}) == "npm"
    assert iscan._infer_ecosystem({"ecosystem": "gradle"}) == "maven"
    assert iscan._infer_ecosystem({"ecosystem": "golang"}) == "go"
    assert iscan._infer_ecosystem({"ecosystem": "composer"}) == "packagist"
    assert iscan._infer_ecosystem({"ecosystem": "cargo"}) == "crates.io"

    assert iscan._infer_ecosystem({"manifest_path": "sub/poetry.lock"}) == "pypi"
    assert iscan._infer_ecosystem({"manifest_path": "web/yarn.lock"}) == "npm"
    assert iscan._infer_ecosystem({"manifest_path": "svc/build.gradle.kts"}) == "maven"
    assert iscan._infer_ecosystem({"manifest_path": "go.sum"}) == "go"
    assert iscan._infer_ecosystem({"manifest_path": "composer.json"}) == "packagist"
    assert iscan._infer_ecosystem({"manifest_path": "Cargo.toml"}) == "crates.io"

    assert iscan._infer_ecosystem({"package": "com.acme:lib"}) == "maven"
    assert iscan._infer_ecosystem({"package": "github.com/gin-gonic/gin"}) == "go"
    assert iscan._infer_ecosystem({"package": "@babel/core"}) == "npm"
    assert iscan._infer_ecosystem({"package": "requests"}) == "pypi"

    assert iscan._package_import_prefixes("pypi", "") == ()
    assert iscan._package_import_prefixes("pypi", "zope.interface") == (
        "zope_interface",
        "zope.interface",
    )
    assert iscan._package_import_prefixes("maven", "org.springframework:spring-aop") == (
        "org.springframework.aop",
        "org.springframework.spring.aop",
    )
    assert iscan._package_import_prefixes("maven", "com.foo.bar:bar-baz") == (
        "com.foo.bar",
        "com.foo.bar.baz",
    )
    assert iscan._package_import_prefixes("maven", "com.acme.pkg:other-lib") == (
        "com.acme.pkg.other.lib",
        "com.acme.pkg",
    )
    assert iscan._package_import_prefixes("maven", "com.acme") == ("com.acme",)
    assert iscan._package_import_prefixes("packagist", "monolog/monolog") == (
        "Monolog\\Monolog",
        "Monolog",
    )
    assert iscan._package_import_prefixes("packagist", "barepkg") == ("barepkg",)
    assert iscan._package_import_prefixes("crates.io", "serde-json") == ("serde_json",)
    assert iscan._package_import_prefixes("unknown", "foo") == ("foo",)


def test_import_scanner_matching_go_idents_and_regex() -> None:
    assert iscan._import_matches_prefix("pypi", "", ("a",)) is False
    assert iscan._import_matches_prefix("pypi", "yaml.loader", ("yaml",)) is True
    assert iscan._import_matches_prefix("pypi", "other", ("yaml",)) is False
    assert iscan._import_matches_prefix("maven", "com.acme.foo.*", ("com.acme.foo",)) is True
    assert iscan._import_matches_prefix("maven", "org.other", ("com.acme",)) is False
    assert iscan._import_matches_prefix("npm", "lodash/merge", ("lodash",)) is True
    assert iscan._import_matches_prefix("npm", "ramda", ("lodash",)) is False
    assert iscan._import_matches_prefix("go", "github.com/a/b/sub", ("github.com/a/b",)) is True
    assert iscan._import_matches_prefix("go", "github.com/x/y", ("github.com/a/b",)) is False
    assert iscan._import_matches_prefix("packagist", "\\Foo\\Bar\\Baz", ("Foo\\Bar",)) is True
    assert iscan._import_matches_prefix("packagist", "Other\\Cls", ("Foo\\Bar",)) is False
    assert iscan._import_matches_prefix("crates.io", "::serde::de", ("serde",)) is True
    assert iscan._import_matches_prefix("crates.io", "tokio", ("serde",)) is False
    assert iscan._import_matches_prefix("unknown", "foo", ("foo",)) is False

    assert iscan._go_default_ident("/") == []
    assert iscan._go_default_ident("github.com/go-redis/redis/v9") == ["redis"]
    assert iscan._go_default_ident("github.com/acme/go-http-client") == [
        "client",
        "http",
    ]

    assert iscan._local_identifiers_for_import(
        _ImportHit("a.go", "go", "pkg/x", None, "_", 1), "go"
    ) == ([], False)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.go", "go", "pkg/x", None, ".", 1), "go"
    ) == ([], True)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.go", "go", "pkg/x", None, "myx", 1), "go"
    ) == (["myx"], False)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.py", "python", "yaml", "*", None, 1), "pypi"
    ) == ([], True)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.py", "python", "yaml.loader", None, None, 1), "pypi"
    ) == (["yaml"], False)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.rs", "rust", "serde::*", None, None, 1), "crates.io"
    ) == ([], True)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.rs", "rust", "serde::Deserialize", None, None, 1), "crates.io"
    ) == (["Deserialize"], False)
    assert iscan._local_identifiers_for_import(
        _ImportHit("a.js", "javascript", "pkg", None, None, 1), "npm"
    ) == ([], False)

    py_hits = iscan._extract_imports_regex(
        "a.py",
        "python",
        [
            "# comment",
            "from pkg import *",
            "from pkg import (a, b as c,)",
            "import mod1, mod2.sub as m2",
        ],
    )
    assert any(h.imported_name == "*" for h in py_hits)
    assert any(h.imported_name == "b" and h.alias == "c" for h in py_hits)
    assert any(h.imported_module == "mod2.sub" and h.alias == "m2" for h in py_hits)

    js_hits = iscan._extract_imports_regex(
        "a.ts",
        "typescript",
        [
            "import * as ns from 'pkg1';",
            "import defA, { x, y as z } from 'pkg2';",
            "import defOnly from 'pkg3';",
            "import { onlyNamed } from 'pkg4';",
            "import 'side-effect';",
            "const { a: b, c } = require('pkg5');",
            "const p6 = require('pkg6');",
            "require('pkg7');",
            "const p8 = await import('pkg8');",
        ],
    )
    assert {h.imported_module for h in js_hits} == {
        "pkg1",
        "pkg2",
        "pkg3",
        "pkg4",
        "side-effect",
        "pkg5",
        "pkg6",
        "pkg7",
        "pkg8",
    }

    java_hits = iscan._extract_imports_regex(
        "A.java", "java", ["import com.acme.*;", "import static com.acme.Util.fn;"]
    )
    assert [(h.imported_module, h.imported_name) for h in java_hits] == [
        ("com.acme.*", "*"),
        ("com.acme.Util.fn", "fn"),
    ]

    go_hits = iscan._extract_imports_regex(
        "a.go",
        "go",
        ['import "fmt"', "import (", '    alias "example.com/a"', ")"],
    )
    assert [(h.imported_module, h.alias) for h in go_hits] == [
        ("fmt", None),
        ("example.com/a", "alias"),
    ]

    php_hits = iscan._extract_imports_regex("a.php", "php", ["use Foo\\Bar as Baz;"])
    assert php_hits[0].alias == "Baz"

    rust_hits = iscan._extract_imports_regex(
        "lib.rs",
        "rust",
        [
            "extern crate serde as sd;",
            "use std::{io, fs as myfs};",
            "use reqwest::Client as C;",
        ],
    )
    assert len(rust_hits) == 4


def test_import_scanner_code_index_and_disk_scan(tmp_path: Path) -> None:
    assert (
        iscan._load_imports_and_calls_from_code_index(SimpleNamespace(_db=None), tmp_path) is None
    )
    assert (
        iscan._load_imports_and_calls_from_code_index(
            SimpleNamespace(_db=sqlite3.connect(":memory:")), tmp_path
        )
        is None
    )

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE files (file_path TEXT, language TEXT, is_test INTEGER);
        CREATE TABLE imports (file_path TEXT, imported_module TEXT, imported_name TEXT, alias TEXT, line INTEGER);
        CREATE TABLE call_edges (caller_file TEXT, callee_name TEXT, callee_qualifier TEXT, line INTEGER, caller_symbol_id TEXT);
        INSERT INTO files VALUES ('app.py', 'python', 0), ('../esc.py', 'python', 0), ('tests/t.py', 'python', 1);
        INSERT INTO imports VALUES
            ('app.py', 'yaml', 'load', NULL, 1),
            ('app.py', '', NULL, NULL, 2),
            ('../esc.py', 'os', NULL, NULL, 1),
            ('tests/t.py', 'pytest', NULL, NULL, 1);
        INSERT INTO call_edges VALUES
            ('app.py', 'load', 'yaml', 5, 'sym1'),
            ('app.py', '', 'x', 6, NULL),
            ('../esc.py', 'system', 'os', 2, NULL);
        """
    )
    loaded = iscan._load_imports_and_calls_from_code_index(SimpleNamespace(_db=conn), tmp_path)
    conn.close()
    assert loaded is not None
    imports, calls = loaded
    assert len(imports) == 1 and imports[0].imported_module == "yaml"
    assert list(calls.keys()) == ["app.py"] and calls["app.py"][0].callee_name == "load"

    missing_dir = tmp_path / "missing"
    assert iscan._scan_imports_from_disk(missing_dir, missing_dir, {"python"}, {}) == []

    repo = tmp_path / "disk_repo"
    outside = tmp_path / "outside_disk"
    repo.mkdir()
    outside.mkdir()
    _write(outside, "ext.py", "import os\n")
    _write(repo, "src/main.py", "import yaml\n")
    _write(repo, "src/notes.txt", "ignored\n")
    _write(repo, "tests/test_x.py", "import pytest\n")
    _write(repo, "src/big.py", "import json\n" + ("#x\n" * 200_000))
    (repo / "src/esc.py").symlink_to(outside / "ext.py")
    (repo / "ext_dir").symlink_to(outside)

    disk_hits = iscan._scan_imports_from_disk(repo, repo.resolve(), {"python"}, {})
    assert [(h.file_path, h.imported_module) for h in disk_hits] == [("src/main.py", "yaml")]


# ---------------------------------------------------------------------------
# 4. extensions/pack_loader.py
# ---------------------------------------------------------------------------


def test_pack_loader_core_version_constraints_and_compat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert pl._parse_version_tuple("bad") is None
    assert pl._parse_version_parts("bad") is None
    assert pl._parse_version_parts("2") == (2, None, None)

    monkeypatch.setattr(app_config.settings, "SHADOWLENS_CORE_VERSION", "1.2.3-shadowlens")
    assert pl._current_core_version() == "1.2.3-shadowlens"

    assert pl._check_core_version_constraint("*", "1.2.3") is True
    assert pl._check_core_version_constraint(">=1.0.0, <2.0.0, !=1.2.0", "1.2.3") is True
    assert pl._check_core_version_constraint("<=1.2.3, >1.0.0, =1.2.3, ==1.2.3", "1.2.3") is True
    assert pl._check_core_version_constraint("^1.0.0", "1.9.0") is True
    assert pl._check_core_version_constraint("^0.2.0", "0.2.5") is True
    assert pl._check_core_version_constraint("^0.0.3", "0.0.3") is True
    assert pl._check_core_version_constraint("^0.0", "0.0.9") is True
    assert pl._check_core_version_constraint("^0", "0.9.9") is True
    assert pl._check_core_version_constraint("~1", "1.9.0") is True
    assert pl._check_core_version_constraint("~1.2", "1.2.9") is True
    assert pl._check_core_version_constraint("1.x", "1.2.3") is True
    assert pl._check_core_version_constraint("2.*", "1.2.3") is False
    assert pl._check_core_version_constraint("1.9.x", "1.2.3") is False
    assert pl._check_core_version_constraint("1.2.3", "1.2.3") is True

    for bad_core, bad_constraint in (
        ("not-a-ver", "1.0.0"),
        ("1.0.0", ""),
        ("1.0.0", "1.0.0, "),
        ("1.0.0", ">=bad"),
        ("1.0.0", "1.x.3"),
        ("1.0.0", "not-exact"),
    ):
        with pytest.raises(ExternalPackError):
            pl._check_core_version_constraint(bad_constraint, bad_core)

    pack_dir = tmp_path / "ver_pack"
    pack_dir.mkdir()
    (pack_dir / "pack.yaml").write_text(
        'pack_id: vpack\nversion: "1.0"\ncore_version: ">=99.0.0"\n',
        encoding="utf-8",
    )
    incompat_open = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=False)
    )
    assert incompat_open.loaded is False
    assert incompat_open.compatible is False
    assert incompat_open.warnings

    with pytest.raises(ExternalPackError, match="incompatible"):
        load_external_pack(
            PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
        )


def test_pack_loader_strict_validation_vuln_db_and_redaction(tmp_path: Path) -> None:
    inert = ExternalPack.inert()
    assert inert.external_vuln_patterns() == []
    assert inert.external_vuln_cves() == []
    assert inert.external_rules("semgrep") == []
    assert external_vuln_patterns(pack=inert) == []
    assert external_vuln_cves(pack=inert) == []

    # Direct convenience wrappers & status summary & escaping symlinks
    outside_pack_file = _write(tmp_path, "outside_pack.md", "OUTSIDE_SECRET")
    esc_pack = tmp_path / "esc_pack"
    esc_pack.mkdir()
    (esc_pack / "link.md").symlink_to(outside_pack_file)
    with pytest.raises(ExternalPackError, match="escapes"):
        pl._resolve_confined_path(esc_pack, "link.md")

    esc_rule_dir = esc_pack / "rdir"
    esc_rule_dir.mkdir()
    (esc_rule_dir / "esc.yml").symlink_to(outside_pack_file)
    with pytest.raises(ExternalPackError, match="escapes"):
        pl._iter_confined_yaml_files(esc_pack, esc_rule_dir)

    disabled_pack = tmp_path / "disabled_pack"
    _write(disabled_pack, "pack.yaml", 'pack_id: dis\nversion: "1.0"\nenabled: false\n')
    assert load_external_pack(PackSettings(SHADOWLENS_PACK_DIR=str(disabled_pack))).loaded is False
    assert load_external_pack(PackSettings(SHADOWLENS_PACK_DIR="")).loaded is False
    assert (
        load_external_pack(
            PackSettings(SHADOWLENS_PACK_DIR=str(esc_pack), SHADOWLENS_PACK_FAIL_CLOSED=False)
        ).loaded
        is False
    )

    with pytest.raises(ExternalPackError):
        pl._resolve_confined_path(tmp_path, "   ")
    with pytest.raises(ExternalPackError):
        pl._resolve_confined_path(tmp_path, "a\\b.yml")
    with pytest.raises(ExternalPackError):
        pl._resolve_confined_path(tmp_path, "missing.yml")

    regular_file = _write(tmp_path, "file.txt", "hello")
    with pytest.raises(ExternalPackError, match="Expected directory"):
        pl._resolve_confined_path(tmp_path, "file.txt", expect_dir=True)
    sub_dir = tmp_path / "subdir"
    sub_dir.mkdir()
    with pytest.raises(ExternalPackError, match="Expected regular file"):
        pl._resolve_confined_path(tmp_path, "subdir", expect_dir=False)

    # _iter_confined_yaml_files nested dir + dangling symlink error
    nested = sub_dir / "deep"
    nested.mkdir()
    _write(nested, "a.yaml", "id: r1\nlanguage: Python\nrule:\n  pattern: x()\n")
    _write(nested, "ignore.txt", "ignored")
    assert len(pl._iter_confined_yaml_files(tmp_path, sub_dir)) == 1
    (nested / "dangling.yml").symlink_to(tmp_path / "no_such_file.yml")
    with pytest.raises(ExternalPackError, match="Unresolvable"):
        pl._iter_confined_yaml_files(tmp_path, sub_dir)

    # _validate_rule_yaml failure branches
    for bad_sg in ("- a list", "rules: []", "rules:\n  - pattern: x()\n"):
        with pytest.raises(ExternalPackError):
            pl._validate_rule_yaml("semgrep", bad_sg)
    for bad_ag in ("id: [", "---\n", "- list", "id: only_id\n"):
        with pytest.raises(ExternalPackError):
            pl._validate_rule_yaml("ast_grep", bad_ag)

    # _load_pack_strict manifest error cases
    with pytest.raises(ExternalPackError):
        pl._load_pack_strict(str(tmp_path / "does_not_exist"))
    with pytest.raises(ExternalPackError):
        pl._load_pack_strict(str(regular_file))

    bad_manifests = [
        ("not-a-dict", {}),
        ("pack_id: ' '\nversion: '1.0'\n", {}),
        ("pack_id: p\nversion: true\n", {}),
        ("pack_id: p\nversion: '   '\n", {}),
        ("pack_id: p\nversion: '1.0'\nenabled: 'yes'\n", {}),
        ("pack_id: p\nversion: '1.0'\ncore_version: ' '\n", {}),
        ("pack_id: p\nversion: '1.0'\nprompts: []\n", {}),
        ("pack_id: p\nversion: '1.0'\nprompts:\n  unknown_role:\n    file: p.md\n", {}),
        ("pack_id: p\nversion: '1.0'\nprompts:\n  architect: bad\n", {}),
        ("pack_id: p\nversion: '1.0'\nprompts:\n  architect:\n    file: 123\n", {}),
        (
            "pack_id: p\nversion: '1.0'\nprompts:\n  architect:\n    file: p.md\n    mode: bad\n",
            {"p.md": "x"},
        ),
        (
            "pack_id: p\nversion: '1.0'\nprompts:\n  architect:\n    file: p.md\n    mode: append\n",
            {"p.md": "   \n"},
        ),
        ("pack_id: p\nversion: '1.0'\nrules: []\n", {}),
        ("pack_id: p\nversion: '1.0'\nrules:\n  mask_rule_ids: 'yes'\n", {}),
        ("pack_id: p\nversion: '1.0'\nrules:\n  semgrep_dirs: bad\n", {}),
        ("pack_id: p\nversion: '1.0'\nvuln_db: []\n", {}),
    ]
    for idx, (manifest_txt, extra_files) in enumerate(bad_manifests):
        pdir = tmp_path / f"bad_m_{idx}"
        pdir.mkdir()
        (pdir / "pack.yaml").write_text(manifest_txt, encoding="utf-8")
        for rel, body in extra_files.items():
            _write(pdir, rel, body)
        with pytest.raises(ExternalPackError):
            pl._load_pack_strict(str(pdir))

    # Non-UTF8 prompt & duplicate rule SHA256 dedup & append to empty builtin
    ok_dir = tmp_path / "ok_pack"
    dup_sg = "rules:\n  - id: r1\n    languages: [python]\n    message: m\n    severity: INFO\n    pattern: eval($X)\n"
    _write(ok_dir, "prompts/arch.md", "APPENDED")
    _write(ok_dir, "sg1/a.yml", dup_sg)
    _write(ok_dir, "sg2/b.yml", dup_sg)
    _write(ok_dir, "kb/patterns.yaml", "- id: p1\n  title: P1\n  cwe_id: CWE-89\n")
    _write(ok_dir, "kb/cves.json", json.dumps({"vulns": [{"id": "CVE-1"}]}))
    (ok_dir / "pack.yaml").write_text(
        """
pack_id: ok
version: "1.0"
prompts:
  architect:
    file: prompts/arch.md
    mode: append
rules:
  semgrep_dirs: [sg1, sg2]
vuln_db:
  patterns: [kb/patterns.yaml]
  cves: kb/cves.json
""",
        encoding="utf-8",
    )
    loaded = pl._load_pack_strict(str(ok_dir))
    assert len(loaded.external_rules("semgrep")) == 1
    assert len(loaded.external_rules()) == 1
    assert loaded.resolve_prompt("architect", "").content == "APPENDED"
    assert loaded.resolve_prompt("architect", "BASE").content == "BASE\n\nAPPENDED"
    assert loaded.resolve_prompt("verifier", "BASE").is_external is False
    assert "ExternalPack(" in repr(loaded)
    assert pl.status_summary(pack=loaded)["pack_loaded"] is True
    assert pl.resolve_prompt("architect", "BASE", pack=loaded).is_external is True
    assert len(pl.external_rules("semgrep", pack=loaded)) == 1
    pats = external_vuln_patterns(pack=loaded)
    pats[0]["id"] = "mutated"
    assert external_vuln_patterns(pack=loaded)[0]["id"] == "p1"
    cves = external_vuln_cves(pack=loaded)
    assert cves[0]["id"] == "CVE-1"

    # Non-UTF8 prompt file & rule file
    non_utf = tmp_path / "non_utf_p"
    (non_utf / "prompts").mkdir(parents=True)
    (non_utf / "prompts/arch.md").write_bytes(b"\xff\xfe")
    (non_utf / "pack.yaml").write_text(
        'pack_id: u\nversion: "1.0"\nprompts:\n  architect:\n    file: prompts/arch.md\n',
        encoding="utf-8",
    )
    with pytest.raises(ExternalPackError, match="UTF-8"):
        pl._load_pack_strict(str(non_utf))

    non_utf_r = tmp_path / "non_utf_r"
    (non_utf_r / "sg").mkdir(parents=True)
    (non_utf_r / "sg/bad.yml").write_bytes(b"\xff\xfe")
    (non_utf_r / "pack.yaml").write_text(
        'pack_id: u\nversion: "1.0"\nrules:\n  semgrep_dirs: [sg]\n',
        encoding="utf-8",
    )
    with pytest.raises(ExternalPackError, match="UTF-8"):
        pl._load_pack_strict(str(non_utf_r))

    # _load_vuln_patterns / _load_vuln_cves validation branches
    with pytest.raises(ExternalPackError):
        pl._normalize_vuln_db_paths(123, "patterns")
    _write(tmp_path, "kb_bad.txt", "not yaml")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_patterns(tmp_path, "kb_bad.txt")
    _write(tmp_path, "kb_bad.yaml", "patterns: [\n")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_patterns(tmp_path, "kb_bad.yaml")
    _write(tmp_path, "kb_no_list.yaml", "patterns: bad\n")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_patterns(tmp_path, "kb_no_list.yaml")
    _write(tmp_path, "kb_no_id.yaml", "- title: missing id\n")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_patterns(tmp_path, "kb_no_id.yaml")

    _write(tmp_path, "cves_bad.txt", "{}")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_cves(tmp_path, "cves_bad.txt")
    _write(tmp_path, "cves_bad.json", "{")
    with pytest.raises(ExternalPackError):
        pl._load_vuln_cves(tmp_path, "cves_bad.json")
    _write(tmp_path, "cves_shape.json", '{"foo": 1}')
    with pytest.raises(ExternalPackError):
        pl._load_vuln_cves(tmp_path, "cves_shape.json")
    _write(tmp_path, "cves_single.json", '{"id": "CVE-99"}')
    assert pl._load_vuln_cves(tmp_path, "cves_single.json") == [{"id": "CVE-99"}]
    _write(tmp_path, "cves_no_id.json", '[{"summary": "missing"}]')
    with pytest.raises(ExternalPackError):
        pl._load_vuln_cves(tmp_path, "cves_no_id.json")

    # redact_checkpoint_history with idx==0 content-only message, context, state, and is_external=False
    ckpt = {
        "system_prompt": "SECRET_TOP",
        "messages": [{"content": "SECRET_SYS"}, {"role": "user", "content": "ok"}],
        "context": {
            "system_prompt": "SECRET_CTX",
            "history": [{"role": "system", "content": "SECRET_HIST"}],
        },
        "state": {"system_prompt": "SECRET_STATE"},
    }
    assert redact_checkpoint_history(ckpt, is_external=False) is ckpt
    red = redact_checkpoint_history(ckpt, is_external=True)
    assert red["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert red["messages"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert red["messages"][1]["content"] == "ok"
    assert red["context"]["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert red["context"]["history"][0]["content"] == EXTERNAL_PROMPT_PLACEHOLDER
    assert red["state"]["system_prompt"] == EXTERNAL_PROMPT_PLACEHOLDER


# ---------------------------------------------------------------------------
# 5. sast/local_fallback.py
# ---------------------------------------------------------------------------


def test_local_fallback_helpers_probe_and_confinement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert lf.is_host_sast_fallback_enabled({}) is False
    assert lf.is_host_sast_fallback_enabled({lf.HOST_SAST_FALLBACK_ENV: "yes"}) is True

    probed = lf.probe_host_scanners(
        which=lambda name: "/usr/bin/sg" if name == "sg" else ("   " if name == "bandit" else None)
    )
    assert probed == {"ast-grep": "/usr/bin/sg"}

    assert lf._matches_exclude("src/vendor/x.py", ("", "src/vendor")) is True
    assert lf._matches_exclude("src/vendor/x.py", ("src/other",)) is False

    file_root = _write(tmp_path, "not_a_dir.py", "x = 1\n")
    with pytest.raises(NotADirectoryError):
        lf._collect_safe_workspace(file_root)

    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    _write(outside, "sec.py", "os.system('x')\n")
    _write(repo, "src/app.py", "x = 1\n")
    _write(repo, "src/bundle.min.js", "eval(x)\n")
    _write(repo, "excl/a.py", "x = 1\n")
    (repo / "in_dir").mkdir()
    (repo / "link_in_dir").symlink_to(repo / "in_dir")
    (repo / "link_out_dir").symlink_to(outside)
    (repo / "src/link_in.py").symlink_to(repo / "src/app.py")
    (repo / "src/dangling.py").symlink_to(repo / "src/missing.py")
    assert lf._symlink_escapes_root(repo / "src/dangling.py", repo.resolve()) is True

    ws = lf._collect_safe_workspace(repo, exclude_patterns=("excl",))
    assert "src/app.py" in ws.files
    assert "src/link_in.py" in ws.files
    assert "src/bundle.min.js" not in ws.files
    assert "excl/a.py" not in ws.files
    assert "link_out_dir" in ws.escaped_paths
    assert "src/dangling.py" in ws.escaped_paths

    assert lf._confine_signal_path("", ws) is None
    assert lf._confine_signal_path(".", ws) is None
    assert lf._confine_signal_path("../outside/sec.py", ws) is None
    assert lf._confine_signal_path("src/dangling.py", ws) is None
    assert lf._confine_signal_path(str(outside / "sec.py"), ws) is None
    assert (
        lf._confine_signal_path(f"file://{(ws.root / 'src/app.py').as_posix()}", ws) == "src/app.py"
    )
    assert lf._confine_signal_path("link_out_dir/sec.py", ws) is None

    for bad_argv, timeout, limit in (
        ([], 1.0, 10),
        (["ok", "bad\x00arg"], 1.0, 10),
        (["ok"], 0.0, 10),
        (["ok"], 1.0, -1),
    ):
        with pytest.raises(ValueError):
            lf._exec_readonly_argv(bad_argv, cwd=repo, timeout=timeout, max_output_bytes=limit)

    res = lf._exec_readonly_argv(
        [sys.executable, "-c", "import os; print(os.environ['SL_TEST_ENV'])"],
        cwd=repo,
        timeout=5.0,
        max_output_bytes=1024,
        env={"SL_TEST_ENV": "ok_env"},
    )
    assert res.exit_code == 0 and res.stdout.strip() == "ok_env"

    # Deterministic mocked Popen timeout path (no sleep)
    class _TimeoutProc:
        def __init__(self) -> None:
            self.pid = 999999
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")
            self._calls = 0

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            self._calls += 1
            if self._calls == 1:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=1.0)
            return -9

    def fake_timeout_popen(*args: Any, **kwargs: Any) -> _TimeoutProc:
        _ = (args, kwargs)
        return _TimeoutProc()

    def fake_killpg(pid: int, sig: int) -> None:
        _ = (pid, sig)

    with monkeypatch.context() as mp:
        mp.setattr(subprocess, "Popen", fake_timeout_popen)
        mp.setattr(os, "killpg", fake_killpg)
        timed = lf._exec_readonly_argv(["fake"], cwd=repo, timeout=1.0, max_output_bytes=1024)
    assert timed.timed_out is True and timed.exit_code == 124

    # Rule discovery branches
    sg_flat = tmp_path / "sg_flat"
    _write(sg_flat, "custom.yml", "rules: []\n")
    assert lf._discover_semgrep_configs({"python"}, {lf.HOST_SEMGREP_RULES_ENV: str(sg_flat)}) == [
        str(sg_flat / "custom.yml")
    ]
    assert (
        lf._discover_semgrep_configs({"python"}, {lf.HOST_SEMGREP_RULES_ENV: str(tmp_path / "no")})
        == []
    )

    ag_single = _write(tmp_path, "ag_single.yml", "id: r1\n")
    ag_dir = tmp_path / "ag_dir"
    _write(ag_dir, "r1.yaml", "id: r1\n")
    assert lf._discover_ast_grep_rules({}) == []
    assert lf._discover_ast_grep_rules({lf.HOST_AST_GREP_RULES_ENV: str(ag_single)}) == [ag_single]
    assert lf._discover_ast_grep_rules({lf.HOST_AST_GREP_RULES_ENV: str(ag_dir)}) == [
        ag_dir / "r1.yaml"
    ]
    assert lf._discover_ast_grep_rules({lf.HOST_AST_GREP_RULES_ENV: str(tmp_path / "none")}) == []


async def test_local_fallback_scanners_external_rules_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(repo, "app.js", "eval(user_input);\n")

    # Disabled fallback short-circuits immediately
    disabled = await lf.run_host_static_fallback(repo, env={})
    assert lf.HOST_STATIC_FALLBACK_SOURCE in disabled.tools_skipped

    # External Semgrep + local & external ast-grep + bandit no python + gitleaks oversize
    ag_local = _write(
        tmp_path, "ag_local.yml", "id: local-eval\nlanguage: Js\nrule:\n  pattern: eval($X)\n"
    )
    ext_sg = ExternalRuleFile(
        engine="semgrep",
        content_sha256="a" * 64,
        content="rules:\n  - id: ext-sg\n    languages: [javascript]\n    message: m\n    severity: ERROR\n    pattern: eval($X)\n",
        mask_rule_ids=True,
    )
    ext_ag = ExternalRuleFile(
        engine="ast_grep",
        content_sha256="b" * 64,
        content="id: ext-ag\nlanguage: Js\nrule:\n  pattern: eval($X)\n",
        mask_rule_ids=False,
    )

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakePopenProc:
        _ = kwargs
        exe = Path(argv[0]).name
        if exe == "gitleaks":
            report_path = Path(argv[argv.index("--report-path") + 1])
            report_path.write_text("[" + (" " * 1000) + "]", encoding="utf-8")
            return _FakePopenProc(b"", rc=0)
        if exe == "semgrep":
            return _FakePopenProc(
                json.dumps(
                    {
                        "results": [
                            {
                                "check_id": "ext-sg",
                                "path": "app.js",
                                "start": {"line": 1},
                                "end": {"line": 1},
                                "extra": {
                                    "message": "hit /work/.ext-rules/a.yml",
                                    "severity": "ERROR",
                                    "lines": "eval(user_input);",
                                },
                            }
                        ],
                        "errors": [{"message": "warn"}],
                    }
                ).encode(),
                rc=0,
            )
        if exe == "ast-grep":
            rule_arg = argv[argv.index("--rule") + 1]
            if rule_arg == str(ag_local):
                event = {
                    "ruleId": "local-eval",
                    "message": "Local ast hit",
                    "severity": "warning",
                    "file": "app.js",
                    "text": "eval(user_input);",
                    "range": {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 16}},
                }
                return _FakePopenProc((json.dumps(event) + "\n").encode(), rc=0)
            return _FakePopenProc(b"", stderr_bytes=b"ast-grep rule failure", rc=1)
        raise AssertionError(f"Unexpected tool {argv}")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    gitleaks_oversize = await lf.run_host_static_fallback(
        repo,
        max_output_bytes=128,
        env={lf.HOST_SAST_FALLBACK_ENV: "true"},
        which=lambda name: "/usr/bin/gitleaks" if name == "gitleaks" else None,
    )
    assert "gitleaks" in gitleaks_oversize.tools_executed
    assert any("gitleaks report exceeded" in e for e in gitleaks_oversize.errors)

    sg_local_dir = tmp_path / "sg_local"
    _write(sg_local_dir, "local.yml", "rules: []\n")

    report = await lf.run_host_static_fallback(
        repo,
        languages=["tsx"],
        external_rules=[ext_sg, ext_ag],
        max_output_bytes=65_536,
        env={
            lf.HOST_SAST_FALLBACK_ENV: "true",
            lf.HOST_SEMGREP_RULES_ENV: str(sg_local_dir),
            lf.HOST_AST_GREP_RULES_ENV: str(ag_local),
        },
        which=lambda name: (
            f"/usr/bin/{name}" if name in {"bandit", "semgrep", "ast-grep"} else None
        ),
    )
    assert report.tools_skipped["bandit"] == "No python source files"
    assert any(
        "semgrep: external_semgrep: scanner reported rule diagnostics" in e for e in report.errors
    )
    assert any(
        "ast-grep: external_ast_grep: external ast_grep scan failed" in e for e in report.errors
    )
    assert len(report.signals) == 3
    assert any(s.rule_id.startswith("ext:semgrep:") for s in report.signals)
    assert any(s.rule_id == "local-eval" for s in report.signals)

    # Bandit > 200 files uses `-r . -x ...` and external semgrep failure path
    many_repo = tmp_path / "many_py"
    many_repo.mkdir()
    for idx in range(205):
        _write(many_repo, f"m_{idx}.py", "x = 1\n")

    bandit_cmds: list[list[str]] = []

    def fake_popen_many(argv: list[str], **kwargs: Any) -> _FakePopenProc:
        _ = kwargs
        exe = Path(argv[0]).name
        if exe == "bandit":
            bandit_cmds.append(argv)
            return _FakePopenProc(b'{"results": []}', rc=0)
        if exe == "semgrep":
            return _FakePopenProc(b"", stderr_bytes=b"semgrep boom", rc=2)
        if exe == "ast-grep":
            return _FakePopenProc(
                (
                    json.dumps(
                        {
                            "ruleId": "ext-ag",
                            "message": "External ast hit",
                            "severity": "warning",
                            "file": "m_0.py",
                            "text": "x = 1",
                            "range": {
                                "start": {"line": 0, "column": 0},
                                "end": {"line": 0, "column": 5},
                            },
                        }
                    )
                    + "\n"
                ).encode(),
                rc=0,
            )
        raise AssertionError(argv)

    monkeypatch.setattr(subprocess, "Popen", fake_popen_many)
    report2 = await lf.run_host_static_fallback(
        many_repo,
        external_rules=[ext_sg, ext_ag],
        env={lf.HOST_SAST_FALLBACK_ENV: "true"},
        which=lambda name: (
            f"/usr/bin/{name}" if name in {"bandit", "semgrep", "ast-grep"} else None
        ),
    )
    assert "-r" in bandit_cmds[0] and "-x" in bandit_cmds[0]
    assert any(
        "semgrep: external_semgrep: external semgrep scan failed" in e for e in report2.errors
    )
    assert any(s.rule_id == "ext-ag" for s in report2.signals)


# ---------------------------------------------------------------------------
# 6. sast/runner.py
# ---------------------------------------------------------------------------


def test_sast_runner_helpers_diagnostics_and_sanitization() -> None:
    sig_keep = make_signal("bandit", "B608", "src/app.py", 10, 10, "msg", "medium")
    sig_skip = make_signal("bandit", "B608", "src/tests/app.py", 10, 10, "msg", "medium")
    assert sr.filter_baseline_signals([sig_keep, sig_skip]) == [sig_keep]

    assert sr._diagnostics(
        {
            "errors": [
                {"message": "m1"},
                {"long_msg": "m2"},
                {"reason": "m3"},
                {"other": 4},
                "raw",
            ]
        }
    ) == ["m1", "m2", "m3", "{'other': 4}", "raw"]

    assert sr._gosec_first_golang_error({}) is None
    assert sr._gosec_first_golang_error({"Golang errors": {"a": [{}]}}) is None
    assert sr._gosec_first_golang_error({"Golang errors": {"a": ["str err"]}}) == "str err"
    assert sr._gosec_first_golang_error({"Golang errors": {"a": "scalar err"}}) == "scalar err"

    with pytest.raises(RuntimeError, match="timed out"):
        sr.check_result("bandit", _exec_res(timed_out=True))
    with pytest.raises(RuntimeError, match="output limit"):
        sr.check_result("bandit", _exec_res(truncated=True))
    with pytest.raises(RuntimeError, match="semgrep diag"):
        sr.check_result(
            "semgrep",
            _exec_res(json.dumps({"errors": [{"message": "semgrep diag"}]}), exit_code=2),
        )
    with pytest.raises(RuntimeError, match="stderr fallback"):
        sr.check_result("semgrep", _exec_res("not-json", exit_code=2, stderr="stderr fallback"))
    with pytest.raises(RuntimeError, match="panic: boom"):
        sr.check_result(
            "osv-scanner",
            _exec_res(
                exit_code=2,
                stderr="panic: boom\ngoroutine 1 [running]:\n/usr/local/go/src/x.go:10\nnext line\n",
            ),
        )
    with pytest.raises(RuntimeError, match="exited with code 7"):
        sr.check_result("bandit", _exec_res(exit_code=7, stderr=""))

    assert (
        sr._sanitize_external_message(
            None, raw_rule_id="r1", effective_rule_id="ext:r1", mask_rule_ids=True
        )
        == "ext:r1"
    )
    assert "timed out" in sr._sanitize_external_error("semgrep", TimeoutError("timeout"))
    assert "output limit" in sr._sanitize_external_error(
        "semgrep", RuntimeError("exceeded output limit")
    )


async def test_sast_runner_all_scanners_fallbacks_and_cancellation() -> None:
    # run_semgrep retry without --experimental when baseline=True fails
    calls: list[list[str]] = []

    async def semgrep_retry_handler(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (work_files, kwargs)
        calls.append(argv)
        if "--experimental" in argv:
            return _exec_res(exit_code=2, stderr="experimental unsupported")
        return _exec_res('{"results": [], "errors": []}')

    sb_retry = _MockSandbox(semgrep_retry_handler)
    res = await sr.run_semgrep(sb_retry, ["/opt/rules/semgrep/python"], baseline=True)
    assert res.exit_code == 0 and len(calls) == 2

    # Full BaselineSastRunner exercising phpstan, cppcheck, osv-scanner pnpm retry, gosec skip, semgrep skip
    osv_attempts: list[list[str]] = []

    async def multi_handler(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (work_files, kwargs)
        if argv[0] == "rg":
            return _exec_res(
                "app/main.py\0app/index.php\0native/util.c\0cmd/app.go\0tests/test_skip.py\0"
                "pnpm-lock.yaml\0requirements.txt\0"
            )
        if argv[0] == "find":
            return _exec_res("/opt/rules/semgrep/ruby\n")
        if argv[0] == "sh":
            return _exec_res(exit_code=0)
        if argv[0] == "gitleaks":
            return _exec_res()
        if argv[0] == "bandit":
            return _exec_res('{"results": []}')
        if argv[0] == "gosec":
            return _exec_res(exit_code=2, stderr="missing go.sum\nmore details")
        if argv[0] == "osv-scanner":
            osv_attempts.append(argv)
            if any("pnpm-lock.yaml" in a for a in argv):
                return _exec_res(
                    exit_code=2,
                    stderr="panic: pnpm parse error\ngoroutine 1 [running]:\n/go/src/x.go:1\n",
                )
            return _exec_res('{"results": []}')
        if argv[0] == "phpstan":
            return _exec_res(
                json.dumps(
                    {
                        "files": {
                            "/workspace/app/index.php": {
                                "messages": [
                                    {"identifier": "php.vuln", "line": 3, "message": "unsafe"}
                                ]
                            }
                        }
                    }
                ),
                exit_code=1,
            )
        if argv[0] == "cppcheck":
            return _exec_res(
                stderr=(
                    "<results><errors>"
                    '<error id="memleak" severity="warning" msg="leak" cwe="401">'
                    '<location file="/workspace/native/util.c" line="8"/></error>'
                    "</errors></results>"
                ),
                exit_code=0,
            )
        raise AssertionError(f"Unexpected cmd: {argv}")

    sb_multi = _MockSandbox(multi_handler)
    report = await sr.BaselineSastRunner(sb_multi).run()
    assert len(osv_attempts) == 2
    assert "semgrep" in report.tools_skipped
    assert "gosec" in report.tools_skipped
    assert {"bandit", "cppcheck", "gitleaks", "osv-scanner", "phpstan"} == set(
        report.tools_executed
    )
    assert {s.tool_name for s in report.signals} == {"phpstan", "cppcheck"}

    # Inventory error + tsx + osv all-pnpm panic skip + osv db unavailable + external diagnostics/ast-grep fail + tool exception
    async def edge_handler(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (work_files, kwargs)
        if argv[0] == "rg":
            return _exec_res(exit_code=2, stderr="rg failed")
        if argv[0] == "find":
            return _exec_res(exit_code=1)
        if argv[0] == "sh":
            return _exec_res(exit_code=1)
        if argv[0] == "gitleaks":
            raise RuntimeError("gitleaks crashed")
        if argv[0] == "semgrep":
            return _exec_res(json.dumps({"results": [], "errors": [{"message": "warn"}]}))
        if argv[0] == "ast-grep":
            return _exec_res(exit_code=1, stdout="", stderr="ast-grep parse failed")
        raise AssertionError(f"Unexpected cmd: {argv}")

    ext_sg = ExternalRuleFile(
        engine="semgrep",
        content_sha256="c" * 64,
        content="rules:\n  - id: r\n    languages: [ts]\n    message: m\n    severity: INFO\n    pattern: eval($X)\n",
    )
    ext_ag = ExternalRuleFile(
        engine="ast_grep",
        content_sha256="d" * 64,
        content="id: r\nlanguage: Ts\nrule:\n  pattern: eval($X)\n",
    )
    sb_edge = _MockSandbox(edge_handler)
    edge_report = await sr.BaselineSastRunner(sb_edge, external_rules=[ext_sg, ext_ag]).run(
        languages=["tsx"]
    )
    assert any("workspace inventory:" in e for e in edge_report.errors)
    assert any("gitleaks: gitleaks crashed" in e for e in edge_report.errors)
    assert any(
        "external_semgrep: scanner reported rule diagnostics" in e for e in edge_report.errors
    )
    assert any("external_ast_grep: external ast_grep scan failed" in e for e in edge_report.errors)

    # osv-scanner: no lockfiles -> skip, pnpm-only panic -> skip, missing offline db -> skip
    runner_osv = sr.BaselineSastRunner(_MockSandbox(edge_handler))
    with pytest.raises(sr._Skip, match="No supported dependency"):
        await runner_osv._scan("osv-scanner", set(), [])

    async def osv_pnpm_only(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (argv, work_files, kwargs)
        return _exec_res(exit_code=2, stderr="panic: bad\ngoroutine 1:\n")

    with pytest.raises(sr._Skip, match="pnpm-lock.yaml"):
        await sr.BaselineSastRunner(_MockSandbox(osv_pnpm_only))._scan(
            "osv-scanner", set(), ["pnpm-lock.yaml"]
        )

    async def osv_no_db(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (argv, work_files, kwargs)
        return _exec_res(exit_code=127, stderr="Could not load db")

    with pytest.raises(sr._Skip, match="Offline OSV"):
        await sr.BaselineSastRunner(_MockSandbox(osv_no_db))._scan(
            "osv-scanner", set(), ["requirements.txt"]
        )

    async def gosec_json_err_handler(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (argv, work_files, kwargs)
        return _exec_res(
            json.dumps(
                {
                    "Golang errors": {".": [{"error": "packages.Load failed"}]},
                    "Issues": [],
                    "Stats": {"files": 0},
                }
            )
        )

    with pytest.raises(sr._Skip, match="packages.Load failed"):
        await sr.BaselineSastRunner(_MockSandbox(gosec_json_err_handler))._scan("gosec", {"go"}, [])

    # _run_external_semgrep exception path & _run_external_ast_grep success signal path
    async def ext_mix_handler(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (work_files, kwargs)
        if argv[0] == "semgrep":
            return _exec_res(exit_code=2, stderr="bad external rule")
        if argv[0] == "ast-grep":
            return _exec_res(
                json.dumps(
                    {
                        "ruleId": "r-ag",
                        "message": "hit",
                        "severity": "warning",
                        "file": "/workspace/app.py",
                        "text": "eval(x)",
                        "range": {
                            "start": {"line": 0, "column": 0},
                            "end": {"line": 0, "column": 7},
                        },
                    }
                )
                + "\n"
            )
        raise AssertionError(argv)

    mix_report = sr.BaselineScanReport()
    mix_runner = sr.BaselineSastRunner(_MockSandbox(ext_mix_handler))
    await mix_runner._run_external_semgrep([ext_sg], mix_report)
    await mix_runner._run_external_ast_grep([ext_ag], mix_report)
    assert any("external_semgrep: external semgrep scan failed" in e for e in mix_report.errors)
    assert len(mix_report.signals) == 1
    assert mix_report.signals[0].tool_name == "ast_grep"

    # _cleanup_external_rules swallows error & handles CancelledError
    async def rm_fail(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (argv, work_files, kwargs)
        raise RuntimeError("rm failed")

    await sr.BaselineSastRunner(_MockSandbox(rm_fail))._cleanup_external_rules()

    async def rm_slow(
        argv: list[str], work_files: dict[str, str], kwargs: dict[str, Any]
    ) -> ExecResult:
        _ = (argv, work_files, kwargs)
        await asyncio.sleep(0)
        raise RuntimeError("ignored after cancel")

    cleanup_runner = sr.BaselineSastRunner(_MockSandbox(rm_slow))
    task = asyncio.create_task(cleanup_runner._cleanup_external_rules())
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
