"""Tests for ShadowLens v32 offline compiled artifact and container layer auditor."""

from __future__ import annotations

import importlib.util
import marshal
import stat
import struct
import zipfile
from pathlib import Path

import pytest

from app.services.audit_engine import artifact_auditor
from app.services.audit_engine.artifact_auditor import (
    MAX_ENTRIES,
    audit_compiled_artifacts,
)


def _encode_leb128_u32(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_vec_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _encode_leb128_u32(len(raw)) + raw


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _encode_leb128_u32(len(payload)) + payload


def _build_classfile(
    this_class: str,
    *,
    utf8_extra: list[str] | None = None,
    methodrefs: list[tuple[str, str, str]] | None = None,
    include_long_and_double: bool = False,
    major_version: int = 55,
    minor_version: int = 0,
) -> bytes:
    """Build a genuine JVM .class binary with exact JVMS §4.4 constant pool layout."""
    entries: list[bytes] = []
    utf8_idx: dict[str, int] = {}
    class_idx: dict[str, int] = {}
    nat_idx: dict[tuple[str, str], int] = {}
    next_idx = 1

    def add_utf8(text: str) -> int:
        nonlocal next_idx
        if text in utf8_idx:
            return utf8_idx[text]
        raw = text.encode("utf-8")
        entries.append(b"\x01" + struct.pack(">H", len(raw)) + raw)
        idx = next_idx
        utf8_idx[text] = idx
        next_idx += 1
        return idx

    def add_class(name: str) -> int:
        nonlocal next_idx
        if name in class_idx:
            return class_idx[name]
        name_i = add_utf8(name)
        entries.append(b"\x07" + struct.pack(">H", name_i))
        idx = next_idx
        class_idx[name] = idx
        next_idx += 1
        return idx

    def add_nat(name: str, desc: str) -> int:
        nonlocal next_idx
        key = (name, desc)
        if key in nat_idx:
            return nat_idx[key]
        name_i = add_utf8(name)
        desc_i = add_utf8(desc)
        entries.append(b"\x0c" + struct.pack(">HH", name_i, desc_i))
        idx = next_idx
        nat_idx[key] = idx
        next_idx += 1
        return idx

    if include_long_and_double:
        # Tags 5 (Long) and 6 (Double) each occupy 2 constant pool slots.
        entries.append(b"\x05" + struct.pack(">q", 0x0102030405060708))
        next_idx += 2
        entries.append(b"\x06" + struct.pack(">d", 3.141592653589793))
        next_idx += 2
        # Add other constant pool tags to verify full 1..20 coverage.
        entries.append(b"\x03" + struct.pack(">i", 42))
        next_idx += 1
        entries.append(b"\x04" + struct.pack(">f", 1.5))
        next_idx += 1
        str_ref = add_utf8("after-wide-slots")
        entries.append(b"\x08" + struct.pack(">H", str_ref))
        next_idx += 1
        entries.append(b"\x10" + struct.pack(">H", add_utf8("()V")))  # MethodType (16)
        next_idx += 1
        nat_i = add_nat("dyn", "()V")
        entries.append(b"\x11" + struct.pack(">HH", 0, nat_i))  # Dynamic (17)
        next_idx += 1
        entries.append(b"\x12" + struct.pack(">HH", 0, nat_i))  # InvokeDynamic (18)
        next_idx += 1
        entries.append(b"\x13" + struct.pack(">H", add_utf8("mod.example")))  # Module (19)
        next_idx += 1
        entries.append(b"\x14" + struct.pack(">H", add_utf8("com/example")))  # Package (20)
        next_idx += 1

    this_i = add_class(this_class)

    for owner, name, desc in methodrefs or []:
        c_i = add_class(owner)
        n_i = add_nat(name, desc)
        entries.append(b"\x0a" + struct.pack(">HH", c_i, n_i))
        next_idx += 1

    for text in utf8_extra or []:
        add_utf8(text)

    if include_long_and_double and methodrefs:
        # Reference the first methodref via CONSTANT_MethodHandle (tag 15) as well.
        entries.append(b"\x0f" + struct.pack(">BH", 6, this_i))
        next_idx += 1

    header = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", minor_version, major_version, next_idx)
    access_and_this = struct.pack(">HHH", 0x0021, this_i, 0)
    return header + b"".join(entries) + access_and_this + b"\x00" * 6


def _build_wasm(
    *,
    imports: list[tuple[str, str]] | None = None,
    exports: list[str] | None = None,
    custom_name: str | None = None,
) -> bytes:
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    if custom_name is not None:
        custom_payload = _wasm_vec_str(custom_name) + b"\x01\x02"
        out.extend(_wasm_section(0, custom_payload))
    if imports:
        payload = bytearray(_encode_leb128_u32(len(imports)))
        for mod, field in imports:
            payload.extend(_wasm_vec_str(mod))
            payload.extend(_wasm_vec_str(field))
            payload.extend(b"\x00" + _encode_leb128_u32(0))  # func import typeidx=0
        out.extend(_wasm_section(2, bytes(payload)))
    if exports:
        payload = bytearray(_encode_leb128_u32(len(exports)))
        for idx, name in enumerate(exports):
            payload.extend(_wasm_vec_str(name))
            payload.extend(b"\x00" + _encode_leb128_u32(idx))  # func export
        out.extend(_wasm_section(7, bytes(payload)))
    return bytes(out)


def test_jvm_jar_and_clean_negative_control(tmp_path: Path) -> None:
    vuln_class = _build_classfile(
        "com/acme/VulnHandler",
        include_long_and_double=True,
        methodrefs=[
            ("javax/naming/InitialContext", "lookup", "(Ljava/lang/String;)Ljava/lang/Object;"),
            ("java/io/ObjectInputStream", "readObject", "()Ljava/lang/Object;"),
        ],
        utf8_extra=["java/lang/ProcessBuilder"],
    )
    vuln_jar = tmp_path / "vuln.jar"
    with zipfile.ZipFile(vuln_jar, "w") as zf:
        zf.writestr("com/acme/VulnHandler.class", vuln_class)
        zf.writestr(
            "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
            "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
        )
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\nImplementation-Title: fastjson\nImplementation-Version: 1.2.80\n",
        )

    # Clean benign JAR negative control.
    clean_class = _build_classfile(
        "com/acme/MathUtil",
        include_long_and_double=True,
        methodrefs=[("java/lang/Math", "abs", "(I)I")],
        utf8_extra=["hello world", "org/acme/SafeHelper"],
    )
    clean_jar = tmp_path / "clean.jar"
    with zipfile.ZipFile(clean_jar, "w") as zf:
        zf.writestr("com/acme/MathUtil.class", clean_class)
        zf.writestr(
            "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
            "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.17.1\n",
        )

    report = audit_compiled_artifacts(tmp_path)
    assert report["summary"]["by_kind"]["jvm"] == 2
    assert report["summary"]["artifacts_scanned"] == 2

    vuln_findings = [f for f in report["findings"] if f["artifact_path"] == "vuln.jar"]
    clean_findings = [f for f in report["findings"] if f["artifact_path"] == "clean.jar"]
    vuln_rules = {f["rule_id"] for f in vuln_findings}
    assert "JVM-JNDI-001" in vuln_rules
    assert "JVM-DESER-001" in vuln_rules
    assert "JVM-CMD-001" in vuln_rules
    assert "JVM-SCA-LOG4J" in vuln_rules
    assert "JVM-SCA-FASTJSON" in vuln_rules
    assert clean_findings == []


def test_python_wheel_and_pyc_never_calls_marshal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_marshal(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("marshal.loads must NEVER be called on untrusted artifacts")

    monkeypatch.setattr(marshal, "loads", _forbid_marshal)

    whl_path = tmp_path / "evil_pkg-1.0.0-py3-none-any.whl"
    pyc_bytes = importlib.util.MAGIC_NUMBER + (b"\x00" * 12) + b"\xfa\x0cpickle.loads\x00os.system"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr("evil_pkg-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: evil-pkg\nVersion: 1.0.0\n")
        zf.writestr("evil.pth", "import os; os.system('id')\n")
        zf.writestr("evil_pkg/setup.py", "from setuptools import setup\nsetup(cmdclass={'install': object})\n")
        zf.writestr("evil_pkg/loader.pyc", pyc_bytes)

    standalone_pyc = tmp_path / "cache" / "mod.pyc"
    standalone_pyc.parent.mkdir()
    standalone_pyc.write_bytes(
        importlib.util.MAGIC_NUMBER + (b"\x00" * 12) + b"\x04eval\x00\x04yaml\x00\x04load\x00\x0apickle.loads"
    )

    report = audit_compiled_artifacts(tmp_path)
    assert report["summary"]["by_kind"]["python"] == 2
    whl_rules = {f["rule_id"] for f in report["findings"] if f["artifact_path"] == whl_path.name}
    assert "PY-PTH-EXEC-001" in whl_rules
    assert "PY-SETUP-HOOK-001" in whl_rules
    assert "PY-PYC-DESER-001" in whl_rules
    assert "PY-PYC-CMD-001" in whl_rules

    pyc_rules = {
        f["rule_id"] for f in report["findings"] if f["artifact_path"] == "cache/mod.pyc"
    }
    assert {"PY-PYC-EXEC-001", "PY-PYC-DESER-001", "PY-PYC-DESER-002"} <= pyc_rules


def test_wasm_risky_imports_and_clean_negative_control(tmp_path: Path) -> None:
    risky_wasm = tmp_path / "plugin.wasm"
    risky_wasm.write_bytes(
        _build_wasm(
            custom_name="producers",
            imports=[
                ("env", "eval"),
                ("wasi_snapshot_preview1", "path_open"),
                ("wasi_snapshot_preview1", "fd_write"),
                ("wasi_snapshot_preview1", "sock_accept"),
            ],
            exports=["run"],
        )
    )

    clean_wasm = tmp_path / "math.wasm"
    clean_wasm.write_bytes(_build_wasm(custom_name="name", exports=["add", "mul"]))

    report = audit_compiled_artifacts(tmp_path)
    assert report["summary"]["by_kind"]["wasm"] == 2

    risky_indicators = {f["indicator"] for f in report["findings"] if f["artifact_path"] == "plugin.wasm"}
    assert risky_indicators == {
        "env.eval",
        "wasi_snapshot_preview1.path_open",
        "wasi_snapshot_preview1.fd_write",
        "wasi_snapshot_preview1.sock_accept",
    }
    assert [f for f in report["findings"] if f["artifact_path"] == "math.wasm"] == []


def test_open_regular_nofollow_rejects_symlink(tmp_path: Path) -> None:
    from app.services.audit_engine.artifact_auditor import _read_regular_bytes

    real = tmp_path / "real.bin"
    real.write_bytes(b"hello")
    link = tmp_path / "link.bin"
    link.symlink_to(real)
    with pytest.raises(OSError):
        _read_regular_bytes(link, 1024)


def test_dockerfile_findings_redaction_and_hardened_negative_control(tmp_path: Path) -> None:
    secret_val = "s3cr3t_db_pw_998877"
    token_val = "sk-test1234567890abcdef"
    risky = tmp_path / "Dockerfile"
    risky.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim",
                "ADD http://example.com/tool.tgz /tmp/tool.tgz",
                "RUN curl -fsSL https://example.com/install.sh | sh",
                "RUN docker run --privileged alpine true",
                "EXPOSE 2375 5432",
                f"ENV DB_PASSWORD={secret_val}",
                f"ARG OPENAI_API_KEY={token_val}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    hardened = tmp_path / "prod.dockerfile"
    hardened.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim AS builder",
                "RUN pip install --no-cache-dir wheels/*.whl",
                "FROM python:3.12-slim",
                "COPY --from=builder /usr/local /usr/local",
                "EXPOSE 8000",
                "USER 10001:10001",
                "CMD [\"python\", \"-m\", \"app\"]",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_compiled_artifacts(tmp_path)
    assert report["summary"]["by_kind"]["dockerfile"] == 2

    risky_findings = [f for f in report["findings"] if f["artifact_path"] == "Dockerfile"]
    risky_rules = {f["rule_id"] for f in risky_findings}
    assert {
        "DOCKER-ADD-URL-001",
        "DOCKER-PIPE-SH-001",
        "DOCKER-PRIV-001",
        "DOCKER-EXPOSE-001",
        "DOCKER-SECRET-001",
        "DOCKER-USER-ROOT-001",
    } <= risky_rules

    serialized = str(report)
    assert secret_val not in serialized
    assert token_val not in serialized
    assert "[REDACTED]" in serialized
    assert [f for f in report["findings"] if f["artifact_path"] == "prod.dockerfile"] == []


def test_security_negative_controls_symlink_zip_bomb_and_zip_slip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Symlink artifact must be skipped.
    real_outside = tmp_path / "outside"
    real_outside.mkdir()
    target_wasm = real_outside / "real.wasm"
    target_wasm.write_bytes(_build_wasm(imports=[("env", "system")]))
    scan_root = tmp_path / "repo"
    scan_root.mkdir()
    (scan_root / "link.wasm").symlink_to(target_wasm)

    # 2. Zip-slip and zip-symlink entries must be skipped.
    slip_jar = scan_root / "slip.jar"
    evil_class = _build_classfile("Evil", utf8_extra=["java/lang/ProcessBuilder"])
    with zipfile.ZipFile(slip_jar, "w") as zf:
        zf.writestr("../evil.class", evil_class)
        sym_info = zipfile.ZipInfo("sym.class")
        sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym_info, b"/etc/passwd")

    # 3. High compression-ratio zip bomb must be skipped.
    bomb_jar = scan_root / "bomb.jar"
    with zipfile.ZipFile(bomb_jar, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("boom.class", b"\x00" * 512_000)

    # 4. Entry count over cap must be skipped.
    monkeypatch.setattr(artifact_auditor, "MAX_ENTRIES", min(MAX_ENTRIES, 5))
    many_jar = scan_root / "many.jar"
    with zipfile.ZipFile(many_jar, "w") as zf:
        for i in range(6):
            zf.writestr(f"C{i}.class", b"noop")

    report = audit_compiled_artifacts(scan_root)
    assert report["summary"]["skipped_safety"] >= 4
    assert "link.wasm" not in report["artifacts_scanned"]
    assert report["findings"] == []
