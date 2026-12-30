"""Unit tests for v17 deterministic truth signals, Jinja/file-URI scanner rules, and slicer support."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard.models import AuditSlice, SastSignal
from app.services.audit_engine.framework_truth import (
    FrameworkTruthTable,
    emit_truth_sast_signals,
    extract_framework_truth,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db


def _write(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_emit_truth_sast_signals_permissive_cors_and_controls(tmp_path: Path) -> None:
    assert emit_truth_sast_signals(None) == []
    assert emit_truth_sast_signals(FrameworkTruthTable()) == []

    # Echo default middleware.CORS() extracted by extract_framework_truth
    _write(
        tmp_path,
        "server/server.go",
        """package server
import (
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func NewServer() *echo.Echo {
    e := echo.New()
    e.Use(middleware.CORS())
    return e
}
""",
    )
    table = extract_framework_truth(tmp_path)
    # Also exercise gin, express, custom enabled flag, disabled flag, missing file_path, and non-CORS flag
    table.feature_flags["gin.cors.permissive_default"] = {
        "enabled": True,
        "kind": "feature",
        "file_path": "api/router.go",
        "line_start": 18,
        "framework": "gin",
        "detail": "cors.Default() enables AllowAllOrigins=true",
    }
    table.feature_flags["express.cors.permissive_default"] = {
        "enabled": True,
        "kind": "feature",
        "file_path": "src\\app.js",
        "line_start": 0,
        "framework": "express",
    }
    table.feature_flags["custom.cors.permissive_default"] = {
        "enabled": False,
        "kind": "feature",
        "file_path": "src/disabled.py",
        "line_start": 5,
        "framework": "custom",
    }
    table.feature_flags["nofile.cors.permissive_default"] = {
        "enabled": True,
        "kind": "feature",
        "file_path": "",
        "line_start": 7,
        "framework": "nofile",
    }
    table.feature_flags["express.cors"] = {
        "enabled": True,
        "kind": "defense",
        "file_path": "src/safe.js",
        "line_start": 3,
        "framework": "express",
    }

    signals = emit_truth_sast_signals(table)
    assert len(signals) == 3
    by_rule = {sig.rule_id: sig for sig in signals}
    assert set(by_rule) == {
        "truth-echo.cors.permissive_default",
        "truth-gin.cors.permissive_default",
        "truth-express.cors.permissive_default",
    }

    echo_sig = by_rule["truth-echo.cors.permissive_default"]
    assert isinstance(echo_sig, SastSignal)
    assert echo_sig.tool_name == "framework_truth"
    assert echo_sig.cwe_id == "CWE-942"
    assert echo_sig.severity == "high"
    assert echo_sig.file_path == "server/server.go"
    assert echo_sig.line_start == 8
    assert echo_sig.line_end == 8
    assert "AllowOrigins=['*']" in echo_sig.message
    assert "wildcard cors" in echo_sig.message.lower()
    assert echo_sig.cluster_key == "CWE-942:server/server.go"

    # Normalized path and clamped line_start when source line_start is 0
    express_sig = by_rule["truth-express.cors.permissive_default"]
    assert express_sig.file_path == "src/app.js"
    assert express_sig.line_start == 1
    assert express_sig.line_end == 1

    # Deterministic signal_id across calls
    assert [s.signal_id for s in emit_truth_sast_signals(table)] == [s.signal_id for s in signals]


def test_scanner_jinja_safe_and_incomplete_file_uri_denylist_controls(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "templates/_helpers.jinja",
        "{{ field(**kwargs)|safe }}\n{{ field.label }}\n",
    )
    _write(
        tmp_path,
        "templates/card.jinja2",
        "<div>{{ content | safe }}</div>\n",
    )
    _write(
        tmp_path,
        "templates/widget.j2",
        "<span>{{ value | safe }}</span>\n",
    )
    _write(
        tmp_path,
        "processors/fetcher.py",
        "\n".join(
            [
                "import re",
                "def run(url):",
                "    # re.search(r'^file://', url, re.IGNORECASE)",
                "    if re.search(r'^file://', url.strip(), re.IGNORECASE):",
                "        raise ValueError('file:// type access is denied')",
                "    if re.match(r'^\\s*file://', url, re.I):",
                "        raise ValueError('blocked')",
                "    if url.lower().startswith('file://'):",
                "        raise ValueError('blocked')",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path,
        "web/guard.js",
        "\n".join(
            [
                "export function check(u) {",
                "  if (/^file:\\/\\//i.test(u)) throw new Error('blocked');",
                "  if (u.startsWith('file://')) throw new Error('blocked');",
                "}",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path,
        "pkg/guard.go",
        "\n".join(
            [
                "package pkg",
                'import ("regexp"; "strings")',
                "func check(u string) bool {",
                '    if ok, _ := regexp.MatchString("^file://", u); ok { return false }',
                '    return !strings.HasPrefix(strings.TrimSpace(u), "file://")',
                "}",
            ]
        )
        + "\n",
    )
    # Negative controls: strict http/https scheme allowlists must NOT trigger CWE-22.
    _write(
        tmp_path,
        "processors/safe_allowlist.py",
        "\n".join(
            [
                "import re",
                "from urllib.parse import urlparse",
                "ALLOWED_SCHEMES = {'http', 'https'}",
                "def check_strict(url):",
                "    parsed = urlparse(url.strip())",
                "    if parsed.scheme not in ('http', 'https'):",
                "        raise ValueError('Only http/https allowed')",
                "    if not url.startswith(('http://', 'https://')):",
                "        raise ValueError('Only http/https allowed')",
                "    if not re.match(r'^https?://', url, re.IGNORECASE):",
                "        raise ValueError('Only http/https allowed')",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path,
        "web/safe_allowlist.js",
        "\n".join(
            [
                "export function safeCheck(raw) {",
                "  const parsed = new URL(raw);",
                "  if (!['http:', 'https:'].includes(parsed.protocol)) {",
                "    throw new Error('Only http/https allowed');",
                "  }",
                "}",
            ]
        )
        + "\n",
    )
    _write(
        tmp_path,
        "pkg/safe_allowlist.go",
        "\n".join(
            [
                "package pkg",
                'import "net/url"',
                "func safeCheck(raw string) bool {",
                "    u, err := url.Parse(raw)",
                '    return err == nil && (u.Scheme == "http" || u.Scheme == "https")',
                "}",
            ]
        )
        + "\n",
    )

    hits = scan_code_with_offline_db(tmp_path)
    by_key = {(h["file_path"], h["line"], h["cwe_id"]): h for h in hits}

    for tpl_path in ("templates/_helpers.jinja", "templates/card.jinja2", "templates/widget.j2"):
        hit = by_key[(tpl_path, 1, "CWE-79")]
        assert hit["pattern_id"] == "template-xss-safe-filter"
        assert hit["severity"] in {"medium", "high"}
    assert ("templates/_helpers.jinja", 2, "CWE-79") not in by_key

    # Positive incomplete file:// denylist hits
    for path, line in (
        ("processors/fetcher.py", 4),
        ("processors/fetcher.py", 6),
        ("processors/fetcher.py", 8),
        ("web/guard.js", 2),
        ("web/guard.js", 3),
        ("pkg/guard.go", 4),
        ("pkg/guard.go", 5),
    ):
        hit = by_key[(path, line, "CWE-22")]
        assert hit["pattern_id"] == "incomplete-file-uri-denylist"
        assert hit["severity"] == "high"

    # Commented line and error literal must not hit
    assert ("processors/fetcher.py", 3, "CWE-22") not in by_key
    assert ("processors/fetcher.py", 5, "CWE-22") not in by_key

    # Negative controls: zero CWE-22 hits on strict allowlist files
    safe_hits = [
        h
        for h in hits
        if h["file_path"]
        in {
            "processors/safe_allowlist.py",
            "web/safe_allowlist.js",
            "pkg/safe_allowlist.go",
        }
    ]
    assert safe_hits == []


@pytest.mark.parametrize("profile", ["deep", "standard", "quick"])
def test_slicer_preserves_template_and_truth_cors_signals(tmp_path: Path, profile: str) -> None:
    _write(tmp_path, "app/main.py", "def handle():\n    return 'ok'\n")
    _write(tmp_path, "templates/_helpers.jinja", "{{ field(**kwargs)|safe }}\n")
    _write(tmp_path, "views/low_note.j2", "{{ raw }}\n")
    _write(
        tmp_path,
        "server/server.go",
        """package server
import (
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func NewServer() *echo.Echo {
    e := echo.New()
    e.Use(middleware.CORS())
    return e
}
""",
    )

    truth_sigs = emit_truth_sast_signals(extract_framework_truth(tmp_path))
    assert len(truth_sigs) == 1

    signals = [
        *truth_sigs,
        SastSignal(
            signal_id="sig-jinja-low",
            tool_name="offline_vuln_db",
            rule_id="template-note",
            cwe_id="CWE-79",
            severity="low",
            file_path="views/low_note.j2",
            line_start=1,
            line_end=1,
            message="Low template note",
            cluster_key="CWE-79:views/low_note.j2",
        ),
        SastSignal(
            signal_id="sig-jinja-high",
            tool_name="offline_vuln_db",
            rule_id="template-xss-safe-filter",
            cwe_id="CWE-79",
            severity="high",
            file_path="templates/_helpers.jinja",
            line_start=1,
            line_end=1,
            message="Unescaped |safe output",
            cluster_key="CWE-79:templates/_helpers.jinja",
        ),
    ]
    proposals = [
        AuditSlice(
            slice_id="prop-cors",
            slice_type="entrypoint_module",
            title="Server setup",
            priority="P2",
            target_files=["server/server.go"],
        ),
        AuditSlice(
            slice_id="prop-jinja",
            slice_type="entrypoint_module",
            title="Template helpers",
            priority="P2",
            target_files=["templates/_helpers.jinja"],
        ),
    ]
    recon_model = {
        "entrypoints": [{"file_path": "app/main.py", "line": 1, "symbol": "handle"}],
        "route_anomalies": [],
        "candidate_paths": [],
        "offline_hits": [],
    }

    with CodeIndex(tmp_path, tmp_path / "index.sqlite") as index:
        index.build()
        slices = RiskWeightedSlicer(profile).plan(
            index,
            signals,
            proposals,
            recon_model=recon_model,
        )

    def _slice_for(target: str) -> AuditSlice:
        matches = [sl for sl in slices if target in sl.target_files]
        assert matches, f"No slice found for {target}: {slices}"
        return matches[0]

    cors_slice = _slice_for("server/server.go")
    assert cors_slice.status == "pending"
    assert cors_slice.priority in {"P0", "P1"}
    assert truth_sigs[0].signal_id in cors_slice.signal_ids

    jinja_high_slice = _slice_for("templates/_helpers.jinja")
    assert jinja_high_slice.status == "pending"
    assert jinja_high_slice.priority in {"P0", "P1"}
    assert "sig-jinja-high" in jinja_high_slice.signal_ids

    jinja_low_slice = _slice_for("views/low_note.j2")
    assert jinja_low_slice.status == "pending"
    assert jinja_low_slice.priority in {"P0", "P1"}
    assert "sig-jinja-low" in jinja_low_slice.signal_ids
