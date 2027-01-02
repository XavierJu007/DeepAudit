"""Wave 20a Shard 4 deterministic adversarial fuzz & hardening tests for 6 decomposed engines."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import marshal
import random
import re
import stat
import struct
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from tree_sitter_language_pack import get_parser

from app.services.audit_engine import artifact_auditor
from app.services.audit_engine.artifact_auditor import audit_compiled_artifacts
from app.services.audit_engine.artifact_auditor_pkg.common import _read_zip_entry
from app.services.audit_engine.artifact_auditor_pkg.dockerfile_scanner import (
    _scan_dockerfile as _aa_scan_dockerfile,
)
from app.services.audit_engine.artifact_auditor_pkg.jvm_scanner import _parse_jvm_classfile
from app.services.audit_engine.artifact_auditor_pkg.python_scanner import _scan_pyc_bytes
from app.services.audit_engine.artifact_auditor_pkg.wasm_scanner import _parse_wasm_binary
from app.services.audit_engine.attack_chain_composer import (
    classify_capability_primitive,
    compose_attack_chains,
    extract_shared_assets,
)
from app.services.audit_engine.interproc_dispatch import (
    _CS_CLASS_DECL_RE,
    _CS_FIELD_DECL_RE,
    _GO_FIELD_RE,
    _GO_IFACE_METHOD_RE,
    _JAVA_CLASS_DECL_RE,
    _JAVA_FIELD_DECL_RE,
    _JAVA_METHOD_RE,
    _PHP_CLASS_DECL_RE,
    _PY_CLASS_DECL_RE,
    _PY_DEF_RE,
    _PY_FASTAPI_DEPENDS_RE,
    _TS_CLASS_DECL_RE,
    _TS_CTOR_PARAM_RE,
    _TS_PROP_DECL_RE,
    DispatchResolver,
    access_paths_match,
    canonicalize_access_path,
    extract_closure_hops,
    parse_access_path,
)
from app.services.audit_engine.interproc_dispatch_pkg.type_syntax import _strip_generic
from app.services.audit_engine.protocol_probes import (
    _MAX_GQL_RESPONSE_BYTES,
    _MAX_WS_FRAME_BYTES,
    _build_same_origin_url,
    _build_ws_frame,
    _decode_reflection_services,
    _decode_varint,
    _parse_jsonrpc_lines,
    _parse_ws_url,
    _read_ws_frame,
    _redact_obj,
    _validate_entry_cmd,
    probe_graphql_live,
    probe_grpc_reflection_live,
    probe_mcp_sandbox_live,
    probe_websocket_live,
)
from app.services.audit_engine.vuln_db.ast_rules import (
    AST_SUPPORTED_LANGUAGES,
    scan_file_with_ast_rules,
)
from app.services.audit_engine.vuln_db.iac_secrets import (
    _DOCKER_CHMOD_777_RE,
    redact_secret_text,
    scan_iac_and_secrets,
)
from app.services.audit_engine.vuln_db.iac_secrets_pkg.ci_and_terraform import (
    _scan_gha,
    _scan_terraform,
)
from app.services.audit_engine.vuln_db.iac_secrets_pkg.containers_and_env import (
    _scan_compose,
    _scan_dotenv,
    _scan_helm_values,
)
from app.services.audit_engine.vuln_db.iac_secrets_pkg.containers_and_env import (
    _scan_dockerfile as _iac_scan_dockerfile,
)
from app.services.audit_engine.vuln_db.iac_secrets_pkg.k8s import _scan_k8s

SEED = 20270102
_SURROGATE_BLOB = "prefix_\ud800\udfff\x00_中文_🔥"


def _seeded_noise(seed: int, length: int = 65_536) -> str:
    rng = random.Random(seed)
    alphabet = "abcXYZ0123456789 \t\n()[]{}<>\"'`;:,./\\@#$%^&*-+=|!?\x00"
    return "".join(rng.choice(alphabet) for _ in range(length))


# ===========================================================================
# 1. ast_rules_pkg: 64KB malformed inputs, deep ASTs, ReDoS, surrogates
# ===========================================================================


def test_ast_rules_deep_asts_and_64kb_malformed_zero_recursion_or_redos() -> None:
    """Deeply nested ASTs and 64KB pathological inputs must not crash or hang."""
    deep_cases: list[tuple[str, str, str]] = [
        ("a.py", "eval(" + "(" * 1500 + "'x'" + ")" * 1500 + ")", "python"),
        ("a.py", "eval(" + "1 + " * 1500 + "1)", "python"),
        ("a.py", "eval(" + "[" * 1200 + "1" + "]" * 1200 + ")", "python"),
        ("a.js", "eval(" + "(" * 1500 + "'x'" + ")" * 1500 + ");", "javascript"),
        ("a.ts", "eval(" + "(" * 1500 + "'x'" + ")" * 1500 + ");", "typescript"),
        (
            "a.tsx",
            "<div dangerouslySetInnerHTML={{__html: " + "(" * 1000 + "'x'" + ")" * 1000 + "}} />",
            "typescript",
        ),
        ("A.cs", "Process.Start(" + "(" * 1500 + '"ls"' + ")" * 1500 + ");", "csharp"),
        ("A.java", "Runtime.getRuntime().exec(" + "(" * 1500 + '"ls"' + ")" * 1500 + ");", "java"),
        ("A.kt", "Runtime.getRuntime().exec(" + "(" * 1500 + '"ls"' + ")" * 1500 + ")", "kotlin"),
        ("a.rb", "eval(" + "(" * 1200 + "'x'" + ")" * 1200 + ")", "ruby"),
        ("a.rs", "fn main() { " + "unsafe { " * 1500 + "*p;" + " }" * 1500 + " }", "rust"),
    ]
    for fname, code, lang in deep_cases:
        t0 = time.perf_counter()
        hits = scan_file_with_ast_rules(fname, code, lang)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert isinstance(hits, list)
        assert dt_ms < 250.0, f"Deep AST slow ({dt_ms:.1f}ms) on {lang}:{fname}"

    # 64KB newlines ReDoS regression (_PY_JINJA2_IMPORT_RE) + C# 1800 XmlTextReader O(N^2) regression
    t0 = time.perf_counter()
    assert scan_file_with_ast_rules("empty.py", "\n" * 65_536, "python") == []
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    cs_1800 = "\n".join(f"var x{i} = new XmlTextReader(s);" for i in range(1800))
    t0 = time.perf_counter()
    cs_hits = scan_file_with_ast_rules("ManyXml.cs", cs_1800, "csharp")
    dt_cs = (time.perf_counter() - t0) * 1000.0
    assert len(cs_hits) == 1800
    assert dt_cs < 250.0, f"C# XmlTextReader scan too slow: {dt_cs:.1f}ms"


def test_ast_rules_seeded_64kb_noise_surrogates_and_null_bytes() -> None:
    """All 12 supported languages tolerate 64KB noise, surrogates, null bytes, and bad paths."""
    lang_files = {
        "python": "fuzz.py",
        "javascript": "fuzz.js",
        "typescript": "fuzz.ts",
        "java": "Fuzz.java",
        "kotlin": "Fuzz.kt",
        "go": "fuzz.go",
        "php": "fuzz.php",
        "c": "fuzz.c",
        "cpp": "fuzz.cpp",
        "rust": "fuzz.rs",
        "csharp": "Fuzz.cs",
        "ruby": "fuzz.rb",
    }
    assert set(lang_files) == set(AST_SUPPORTED_LANGUAGES)

    noise = _seeded_noise(SEED, 65_536)
    surrogate_payload = f"{_SURROGATE_BLOB}\n" * 512
    for lang, fname in sorted(lang_files.items()):
        for label, payload in (("noise", noise), ("surrogate", surrogate_payload)):
            t0 = time.perf_counter()
            res = scan_file_with_ast_rules(fname, payload, lang)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert isinstance(res, list)
            assert dt_ms < 1000.0, f"64KB {label} fuzz slow ({dt_ms:.1f}ms) for {lang}"

        assert scan_file_with_ast_rules(f"../{fname}", "eval(x)", lang) == []
        assert scan_file_with_ast_rules(f"bad\x00{fname}", "eval(x)", lang) == []
        assert scan_file_with_ast_rules(f"C:\\{fname}", "eval(x)", lang) == []


# ===========================================================================
# 2. iac_secrets_pkg: 64KB ReDoS, malformed IaC, symlink & surrogate guards
# ===========================================================================


def test_iac_secrets_64kb_redos_malformed_and_surrogates(tmp_path: Path) -> None:
    """64KB Dockerfile/K8s/GHA/TF/Compose/dotenv/Helm and surrogate paths stay fast and crash-free."""
    chmod_64k = "RUN chmod " + "-R " * 20_000 + "xyz"
    best_chmod_ms = min(_time_ms(lambda: _DOCKER_CHMOD_777_RE.search(chmod_64k)) for _ in range(3))
    assert best_chmod_ms < 50.0, f"_DOCKER_CHMOD_777_RE exceeded 50ms: {best_chmod_ms:.2f}ms"

    cases: list[tuple[str, Any, list[str]]] = [
        ("dockerfile_chmod", _iac_scan_dockerfile, [chmod_64k, "RUN " + "chmod " * 10_000]),
        ("dockerfile_env", _iac_scan_dockerfile, ["ENV SECRET_KEY='" + "a" * 65_536]),
        ("compose_64k", _scan_compose, ["privileged: true " + "a" * 65_536]),
        ("k8s_64k", _scan_k8s, ["kind: Pod", "resources: [" + "'x', " * 10_000, _SURROGATE_BLOB]),
        ("gha_64k", _scan_gha, ["run: echo ${{ github.event.issue." + "a." * 20_000]),
        (
            "tf_64k",
            _scan_terraform,
            ['resource "aws_iam_policy" "p" {', "actions = [" + "'a', " * 10_000],
        ),
        ("dotenv_64k", _scan_dotenv, ["SECRET=" + "a" * 65_536, _SURROGATE_BLOB]),
        ("helm_64k", _scan_helm_values, ["secret_key: " + "a" * 65_536, _SURROGATE_BLOB]),
    ]
    for label, fn, lines in cases:
        t0 = time.perf_counter()
        out: list[dict[str, Any]] = []
        fn("fuzz.cfg", lines, out, set())
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert dt_ms < 100.0, f"{label} exceeded 100ms: {dt_ms:.2f}ms"

    assert isinstance(redact_secret_text("TOKEN=" + _SURROGATE_BLOB + "A" * 65_536), str)

    # End-to-end scan with symlink escape, surrogate paths, null-byte paths, and max_findings<=0
    outside = tmp_path / "outside.env"
    outside.write_text("AWS_SECRET=AKIA1234567890ABCDEF\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text(
        chmod_64k + "\nENV API_KEY=sk-proj-Qm9rLp2wNx8vCz4jHf6tGy1s\n", encoding="utf-8"
    )
    (repo / "escape.env").symlink_to(outside)

    t0 = time.perf_counter()
    iac_hits, sec_hits = scan_iac_and_secrets(
        repo,
        ["Dockerfile", "escape.env", "../outside.env", "bad\x00.env", "bad\ud800.env"],
        max_findings=0,
    )
    assert (time.perf_counter() - t0) * 1000.0 < 100.0
    assert all("AKIA1234567890ABCDEF" not in json.dumps(h) for h in iac_hits + sec_hits)
    assert scan_iac_and_secrets(Path("/tmp/nonexistent_\ud800"), ["a.env"]) == ([], [])


# ===========================================================================
# 3. artifact_auditor_pkg: zip bombs, symlinks, corrupt ELF/JVM/PYC/WASM/Dockerfile
# ===========================================================================


def test_artifact_auditor_zip_bombs_symlinks_and_corrupt_binaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject spoofed zip bombs, symlinks, zip-slip, bad compression, and corrupt binaries."""
    # Pre-load cp437 codec before blocking marshal.loads so zipfile does not fail importing encodings.cp437.
    b"x".decode("cp437")
    monkeypatch.setattr(
        marshal, "loads", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("no marshal"))
    )

    # 1. Header-spoofed ZIP bomb & remaining_budget enforcement
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("bomb.class", b"\x00" * (2 * 1024 * 1024))
    raw_bomb = buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw_bomb), "r") as zf:
        info = zf.infolist()[0]
        assert _read_zip_entry(zf, info, 1024) is None
        info.file_size = 100
        with pytest.raises(zipfile.BadZipFile):
            _read_zip_entry(zf, info, 4 * 1024 * 1024)

    # 2. Repo tree with symlinks, corrupt ELF/class/pyc/wasm/jar/whl, and 64KB malformed Dockerfile
    outside = tmp_path / "outside.wasm"
    outside.write_bytes(b"\x00asm\x01\x00\x00\x00")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.wasm").symlink_to(outside)

    # Tampered-header bomb JAR (central dir claims small uncompressed size, triggering BadZipFile in scan)
    spoof_jar = repo / "spoof_bomb.jar"
    spoof_bytes = bytearray(raw_bomb)
    # Replace uncompressed size 0x00200000 (2MB LE = \x00\x00\x20\x00) with 100 (\x64\x00\x00\x00)
    size_le = struct.pack("<I", 2 * 1024 * 1024)
    spoof_le = struct.pack("<I", 100)
    spoof_jar.write_bytes(bytes(spoof_bytes).replace(size_le, spoof_le))

    elf_magic = b"\x7fELF\x02\x01\x01\x00" + b"\xff" * 4096
    (repo / "elf.class").write_bytes(elf_magic)
    (repo / "elf.pyc").write_bytes(elf_magic)
    (repo / "elf.wasm").write_bytes(elf_magic)
    (repo / "elf.jar").write_bytes(elf_magic)
    (repo / "elf.whl").write_bytes(elf_magic)

    # Corrupt JVM classfile with cp_count=65535 and truncated body + tag 255
    (repo / "bad_cp.class").write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x37\xff\xff\xff\x00\x05")
    assert _parse_jvm_classfile(b"\xca\xfe\xba\xbe\x00\x00\x00\x37\xff\xff\x01\x00\x05") is None

    # Corrupt WASM with invalid LEB128 (>5 bytes), huge section lengths, unknown import kind
    assert _parse_wasm_binary(b"\x00asm\x01\x00\x00\x00\x02\x80\x80\x80\x80\x80\x01") is None
    assert _parse_wasm_binary(b"\x00asm\x01\x00\x00\x00\x02\x10\xff\xff\xff\xff\x0f") is None
    (repo / "bad.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00\x02\x08\x01\x01a\x01b\x99\x00")

    # Corrupt PYC (valid magic, null/binary garbage, truncated)
    magic_hdr = importlib.util.MAGIC_NUMBER + b"\x00" * 12
    assert _scan_pyc_bytes(magic_hdr[:10], artifact_path="x.pyc", entry_label="x.pyc") == []
    (repo / "corrupt.pyc").write_bytes(magic_hdr + b"\xff\x00" * 8192)

    # Corrupt compression method 99 + zip-slip + symlink member in JAR
    bad_jar = repo / "corrupt_method.jar"
    with zipfile.ZipFile(bad_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../escape.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x37\x00\x01")
        sym_info = zipfile.ZipInfo("sym.class")
        sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym_info, b"/etc/passwd")
        zf.writestr("A.class", b"hello world")
    raw_jar = bytearray(bad_jar.read_bytes())
    idx = raw_jar.find(b"\x08\x00")
    while idx != -1:
        raw_jar[idx : idx + 2] = b"\x63\x00"
        idx = raw_jar.find(b"\x08\x00", idx + 2)
    bad_jar.write_bytes(bytes(raw_jar))

    # Truncated wheel archive
    (repo / "broken.whl").write_bytes(buf.getvalue()[:-30] + b"\x00" * 8)

    # 64KB Dockerfile with unclosed quotes, backslashes, null bytes
    df_payload = ("ENV A='" + "x" * 65_536 + "\n" + "RUN \\\n" * 2000 + "\x00").encode("utf-8")
    t0 = time.perf_counter()
    assert isinstance(_aa_scan_dockerfile(df_payload, artifact_path="Dockerfile"), list)
    assert (time.perf_counter() - t0) * 1000.0 < 150.0
    (repo / "Dockerfile").write_bytes(df_payload)

    t0 = time.perf_counter()
    report = audit_compiled_artifacts(repo)
    assert (time.perf_counter() - t0) * 1000.0 < 500.0
    assert "link.wasm" not in report["artifacts_scanned"]
    assert report["summary"]["skipped_safety"] >= 2
    assert (
        audit_compiled_artifacts(Path("/tmp/nonexistent_\ud800"))["summary"]["artifacts_scanned"]
        == 0
    )
    assert (
        artifact_auditor.audit_compiled_artifacts(repo, max_artifacts=0)["summary"][
            "artifacts_scanned"
        ]
        == 0
    )


# ===========================================================================
# 4. attack_chain_pkg: cyclic graphs, dense N=140, malformed line/route types
# ===========================================================================


def test_attack_chain_cyclic_dense_and_malformed_inputs() -> None:
    """Cyclic primitive graphs, N=140 scale, non-int line fields, and surrogates never crash."""
    # Malformed line_start/line_end/line, Unicode superscript digit "²", bool, NaN, bad route_matrix
    malformed = [
        {
            "finding_id": "f1",
            "cwe_id": "CWE-287",
            "title": _SURROGATE_BLOB,
            "file_path": "mod/auth.py",
            "line_start": "bad",
            "line_end": "12\x00",
            "summary": "UPDATE sys_job " + _SURROGATE_BLOB,
            "hard_gate_passed": True,
            "evidence_chain": [{"file_path": "mod/auth.py", "line_start": "²"}],
        },
        {
            "finding_id": "f2",
            "cwe_id": "CWE-918",
            "title": "SSRF " + "A" * 65_536,
            "file_path": "mod/ssrf.py",
            "line_start": True,
            "line_end": float("nan"),
            "summary": "FROM sys_job",
            "hard_gate_passed": True,
        },
        {
            "finding_id": "f3",
            "cwe_id": "CWE-200",
            "title": "Info leak",
            "file_path": "mod/leak.py",
            "line_start": 30,
            "summary": "sys_job",
            "hard_gate_passed": True,
        },
    ]
    chains = compose_attack_chains(
        malformed,
        route_matrix=[
            None,
            "invalid",
            {"file_path": "mod/auth.py", "line": "bad", "path": "/api/x"},
        ],
        recon_model={
            "entrypoints": [
                {"kind": "route", "file_path": "mod/auth.py", "line": "bad", "symbol": "GET /api/x"}
            ],
            "business_logic_anomalies": [
                {
                    "kind": "sibling_missing_authz",
                    "file_path": "mod/auth.py",
                    "line": "²",
                    "path": "/api/y",
                }
            ],
            "dependency_cves": [
                {
                    "id": "CVE-2026-0001",
                    "package": "pyyaml",
                    "severity": "critical",
                    "reachability": "reachable",
                    "reachability_evidence": ["mod/auth.py:²", "mod/ssrf.py:10"],
                }
            ],
        },
    )
    assert len(chains) >= 1
    for c in chains:
        # Strict 2-to-3-hop acyclic primitive paths (never repeats primitive)
        assert 2 <= len(c["primitives"]) <= 3
        assert len(set(c["primitives"])) == len(c["primitives"])

    assert compose_attack_chains(malformed, max_chains=0) == []
    assert isinstance(classify_capability_primitive({"title": "A" * 65_536}), (str, type(None)))
    assert isinstance(
        extract_shared_assets({"title": _SURROGATE_BLOB, "summary": "FROM " + "a_" * 20_000}), set
    )

    # Dense cyclic 140-finding graph must stay fast and strictly capped at max_chains=12
    cwes = ["CWE-287", "CWE-918", "CWE-200", "CWE-89", "CWE-434", "CWE-502", "CWE-78"]
    dense = [
        {
            "finding_id": f"f-{i:03d}",
            "cwe_id": cwes[i % len(cwes)],
            "severity": "high",
            "file_path": f"mod/f_{i}.py",
            "line_start": i + 1,
            "summary": "UPDATE sys_job",
            "hard_gate_passed": True,
        }
        for i in range(140)
    ]
    t0 = time.perf_counter()
    dense_chains = compose_attack_chains(dense)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert len(dense_chains) == 12
    assert dt_ms < 500.0, f"Dense N=140 compose_attack_chains too slow: {dt_ms:.1f}ms"


# ===========================================================================
# 5. interproc_dispatch_pkg: ReDoS 64KB, deep closures, parens, generics
# ===========================================================================


def test_interproc_dispatch_64kb_redos_deep_closures_and_cyclic_sources() -> None:
    """All dispatch regexes, access-path parsers, generics, and closure walkers run fast on 64KB."""
    n = 65_536
    adv_inputs = [
        " " * n,
        "\n" * n,
        "@A() " * 12_000,
        "public " * 9000,
        "private readonly " * 3500,
        "a" * n,
        "class Foo extends A " * 3200,
        "class Foo extends " + "A, " * 20_000,
    ]
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("_CS_CLASS_DECL_RE", _CS_CLASS_DECL_RE),
        ("_CS_FIELD_DECL_RE", _CS_FIELD_DECL_RE),
        ("_TS_PROP_DECL_RE", _TS_PROP_DECL_RE),
        ("_JAVA_CLASS_DECL_RE", _JAVA_CLASS_DECL_RE),
        ("_JAVA_FIELD_DECL_RE", _JAVA_FIELD_DECL_RE),
        ("_JAVA_METHOD_RE", _JAVA_METHOD_RE),
        ("_TS_CLASS_DECL_RE", _TS_CLASS_DECL_RE),
        ("_TS_CTOR_PARAM_RE", _TS_CTOR_PARAM_RE),
        ("_PY_CLASS_DECL_RE", _PY_CLASS_DECL_RE),
        ("_PY_FASTAPI_DEPENDS_RE", _PY_FASTAPI_DEPENDS_RE),
        ("_PY_DEF_RE", _PY_DEF_RE),
        ("_GO_FIELD_RE", _GO_FIELD_RE),
        ("_GO_IFACE_METHOD_RE", _GO_IFACE_METHOD_RE),
        ("_PHP_CLASS_DECL_RE", _PHP_CLASS_DECL_RE),
    )
    for name, pat in patterns:
        for payload in adv_inputs:
            best_ms = min(_time_ms(lambda p=pat, s=payload: list(p.finditer(s))) for _ in range(2))
            assert best_ms < 50.0, f"{name} exceeded 50ms on 64KB payload: {best_ms:.2f}ms"

    # 64KB balanced parens & generic angle brackets
    t0 = time.perf_counter()
    ap = parse_access_path("(" * 32_000 + "dto.user" + ")" * 32_000)
    assert ap is not None and ap.canonical == "dto.user"
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    t0 = time.perf_counter()
    assert _strip_generic("<" * n) == "<" * n
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    assert canonicalize_access_path(_SURROGATE_BLOB) is None
    assert access_paths_match("a\x00", "a") is False

    # Deep AST closure extraction without RecursionError
    parser = get_parser("python")
    tree = parser.parse(("def f(x):\n    return " + "(" * 1500 + "x" + ")" * 1500).encode("utf-8"))
    t0 = time.perf_counter()
    hops = extract_closure_hops(
        "python",
        tree.root_node,
        rel_path="a.py",
        line_start=1,
        line_offset=0,
        enclosing_symbol="f",
        param_names=["x"],
    )
    assert len(hops) == 1
    assert (time.perf_counter() - t0) * 1000.0 < 50.0

    # Cyclic inheritance/DI + malformed 64KB files across languages
    t0 = time.perf_counter()
    resolver = DispatchResolver.build(
        symbols={},
        node_ids=set(),
        sym_rel_paths={},
        sym_langs={},
        file_lines_cache={
            "Cycle.java": [
                "class A extends B {}",
                "class B extends A {}",
                " " * 65_536,
                "@A() " * 12_000,
            ],
            "Cycle.cs": ["class A : B {}", "class B : A {}", "public sealed partial " * 2800],
            "Cycle.ts": [
                "class A extends B {}",
                "class B extends A {}",
                "private readonly " * 3500,
            ],
            "Many.py": [f"def f_{i}(x):\n    return x" for i in range(2500)],
        },
    )
    assert (time.perf_counter() - t0) * 1000.0 < 500.0
    assert "A" in resolver.impls_by_interface.get("B", [])


# ===========================================================================
# 6. protocol_probes_pkg: malformed URLs, frames, varints, jsonrpc, surrogates
# ===========================================================================


@pytest.mark.asyncio
async def test_protocol_probes_malformed_inputs_and_edge_cases(tmp_path: Path) -> None:
    """Protocol probes reject malformed URLs/ports/surrogates and survive corrupt wire data."""
    for bad_base, bad_ep in [
        ("http://host:99999", "/gql"),
        ("http://[::1", "/gql"),
        ("http://localhost:8080", "/\ud800"),
        ("http://user:pass@localhost:8080", "/gql"),
        ("http://localhost:8080", "http://evil.example/gql"),
        ("ftp://localhost:8080", "/gql"),
    ]:
        with pytest.raises(ValueError):
            _build_same_origin_url(bad_base, bad_ep)

    for bad_ws in [
        "ws://host:99999/ws",
        "ws://[::1/ws",
        "ws://localhost:8080/\ud800",
        "ws://localhost:8080/\r\nX-Test: 1",
        "http://localhost:8080/ws",
    ]:
        with pytest.raises(ValueError):
            _parse_ws_url(bad_ws)

    for bad_cmd in [
        "cmd",
        [],
        ["python", "a\x00b.py"],
        ["docker", "run"],
        ["bash", "-c", "id"],
    ]:
        with pytest.raises(ValueError):
            _validate_entry_cmd(bad_cmd)

    # Protobuf varint / reflection decoder fuzz
    with pytest.raises(ValueError):
        _decode_varint(b"\x80" * 10, 0)
    with pytest.raises(ValueError):
        _decode_varint(b"\x80", 0)
    with pytest.raises(ValueError):
        _decode_reflection_services(b"\xff" * 10)
    assert _decode_reflection_services(b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01") == []
    assert _decode_reflection_services(b"\x32\xff\xff\xff\xff\x07abc") == []

    # JSON-RPC bool-id collision & deep nesting
    parsed_rpc = _parse_jsonrpc_lines(
        '{"id": true, "result": {"wrong": 1}}\n'
        '{"id": 1, "result": {"ok": 1}}\n'
        '{"id": 2, "x": ' + "[" * 2000 + "1" + "]" * 2000 + "}\n"
        "{broken json\n"
    )
    assert parsed_rpc[1] == {"id": 1, "result": {"ok": 1}}
    assert all(not isinstance(k, bool) for k in parsed_rpc)

    # _redact_obj cyclic/deep truncation + surrogates
    red = _redact_obj({"k\ud800": "Bearer sk-secret1234567890", "nested": [[[[[[[["deep"]]]]]]]]})
    assert "[TRUNCATED]" in json.dumps(red)
    assert "sk-secret1234567890" not in json.dumps(red)

    # GraphQL oversized response & malformed JSON
    async def giant_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{" + b"x" * (_MAX_GQL_RESPONSE_BYTES + 128))

    gql_res = await probe_graphql_live(
        "http://app.local:8080", transport=httpx.MockTransport(giant_handler)
    )
    assert gql_res["error"] is not None

    # WebSocket oversized frame rejection & malformed HTTP response from real localhost socket
    oversized_hdr = struct.pack("!BBQ", 0x81, 127, _MAX_WS_FRAME_BYTES + 1)
    reader = asyncio.StreamReader()
    reader.feed_data(oversized_hdr)
    reader.feed_eof()
    with pytest.raises(ValueError, match="too large"):
        await _read_ws_frame(reader)
    assert len(_build_ws_frame(b"hi")) > 2

    srv = await asyncio.start_server(
        lambda _r, w: (w.write(b"HTTP/1.1 \xb2\xb2 BAD\r\n\r\n"), w.close()),
        "127.0.0.1",
        0,
    )
    ws_port = srv.sockets[0].getsockname()[1]
    try:
        ws_res = await probe_websocket_live(
            f"ws://127.0.0.1:{ws_port}/ws",
            evil_origin="https://evil.example/中文",
            probe_message="msg_" + _SURROGATE_BLOB,
            timeout_s=2.0,
        )
        assert ws_res["cswsh_vulnerable"] is False
    finally:
        srv.close()
        await srv.wait_closed()

    # gRPC bad host / bool port guards
    with pytest.raises(ValueError):
        await probe_grpc_reflection_live("127.0.0.1", True)
    with pytest.raises(ValueError):
        await probe_grpc_reflection_live("bad\ud800host", 50051)

    # MCP sandbox probe with bool id / non-int dict key / surrogate root
    mcp_bad_root = await probe_mcp_sandbox_live(
        Path("/tmp/nonexistent_\ud800"), ["python3", "srv.py"], allow_docker=False
    )
    assert mcp_bad_root["error"] == "project_root is not an existing directory"

    (tmp_path / "srv.py").write_text("print(1)\n", encoding="utf-8")
    mcp_res = await probe_mcp_sandbox_live(
        tmp_path,
        ["python3", "srv.py"],
        runner=lambda _r, _c, _m: {
            "true": {"result": {}},
            "bad": {"result": {}},
            "1": {"result": {"serverInfo": {"name": "ok"}}},
        },
    )
    assert mcp_res["initialized"] is True
    assert mcp_res["server_info"]["name"] == "ok"


def _time_ms(fn: Any) -> float:
    t0 = time.perf_counter()
    fn()
    return (time.perf_counter() - t0) * 1000.0
