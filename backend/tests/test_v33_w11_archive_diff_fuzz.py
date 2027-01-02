"""Deterministic Wave 11 security fuzz & stress suite (`w11-sec-3`).

Targets:
- `app/services/archive.py`
- `app/services/patch_verify_service_pkg/diff_engine.py`
- `app/services/audit_engine/workspace_loader.py`

All randomized cases are driven by `random.Random(20270102)` with zero external
dependencies and zero network calls.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import random
import stat
import struct
import subprocess
import zipfile
import zlib
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services import archive
from app.services.audit_engine import workspace_loader
from app.services.patch_verify_service_pkg import diff_engine
from app.services.patch_verify_service_pkg.constants_and_validators import MAX_PATCH_BYTES

SEED = 20270102


def _make_zip_bytes(
    entries: Sequence[tuple[str | zipfile.ZipInfo, bytes]],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for spec, payload in entries:
            zf.writestr(spec, payload)
    return buf.getvalue()


def _snapshot_tree(root: Path) -> dict[str, tuple[str, bytes]]:
    """Capture a complete deterministic snapshot of every entry under *root*."""
    snap: dict[str, tuple[str, bytes]] = {}
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dname in dirnames:
            p = base / dname
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                snap[rel] = ("symlink", os.fsencode(os.readlink(p)))
            else:
                snap[rel] = ("dir", b"")
        for fname in filenames:
            p = base / fname
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                snap[rel] = ("symlink", os.fsencode(os.readlink(p)))
            elif stat.S_ISFIFO(p.lstat().st_mode):
                snap[rel] = ("fifo", b"")
            else:
                snap[rel] = ("file", p.read_bytes())
    return snap


def _build_single_hunk_diff(
    rel_path: str,
    old_lines: list[str],
    new_lines: list[str],
    *,
    old_start: int = 1,
    new_start: int = 1,
    is_new: bool = False,
    is_delete: bool = False,
    line_ending: str = "\n",
    old_no_nl: bool = False,
    new_no_nl: bool = False,
) -> str:
    old_hdr = "/dev/null" if is_new else f"a/{rel_path}"
    new_hdr = "/dev/null" if is_delete else f"b/{rel_path}"
    o_start = 0 if is_new else old_start
    n_start = 0 if is_delete else new_start
    lines = [
        f"--- {old_hdr}",
        f"+++ {new_hdr}",
        f"@@ -{o_start},{len(old_lines)} +{n_start},{len(new_lines)} @@",
    ]
    for ln in old_lines:
        lines.append(f"-{ln}")
    if old_no_nl and old_lines:
        lines.append("\\ No newline at end of file")
    for ln in new_lines:
        lines.append(f"+{ln}")
    if new_no_nl and new_lines:
        lines.append("\\ No newline at end of file")
    return line_ending.join(lines) + line_ending


# ---------------------------------------------------------------------------
# 1. Archive ZIP Slip, Backslash Paths & Duplicate Normalization Fuzz
# ---------------------------------------------------------------------------


class TestArchiveZipSlipAndPathFuzz:
    def test_fuzz_zip_slip_and_backslash_traversal_rejected(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 1)
        segments = ["src", "app", "pkg", "deep", "sub", "data", "v1"]
        filenames = ["evil.py", "passwd", "cron", "shell.sh", "config.ini"]

        unsafe_paths: list[str] = [
            "",
            ".",
            "./",
            "./.",
            ".\\.",
            "/",
            "\\",
            "///",
            "\\\\",
            "../evil.txt",
            "..\\evil.txt",
            "a/../../etc/passwd",
            "a\\..\\..\\windows\\win.ini",
            "./../escape.py",
            ".\\..\\escape.py",
            "a/b/..",
            "a\\b\\..",
            "/etc/passwd",
            "//server/share/file.txt",
            "\\\\server\\share\\file.txt",
            "C:\\Windows\\System32\\cmd.exe",
            "C:/Windows/win.ini",
            "d:relative_drive.txt",
            "src/file.txt:Zone.Identifier",
            "src/app\x00.py",
            "dir/\x00/file.py",
            "\x00",
        ]

        for _ in range(180):
            depth = rng.randint(0, 4)
            prefix = [rng.choice(segments) for _ in range(depth)]
            leaf = rng.choice(filenames)
            sep = rng.choice(["/", "\\"])
            kind = rng.choice(
                [
                    "dotdot_lead",
                    "dotdot_mid",
                    "dotdot_tail",
                    "abs",
                    "unc",
                    "drive",
                    "ads",
                    "nul",
                ]
            )
            if kind == "dotdot_lead":
                hops = [".."] * rng.randint(1, 4)
                path = sep.join([*hops, *prefix, leaf])
            elif kind == "dotdot_mid":
                hops = [".."] * rng.randint(1, 3)
                path = sep.join([*(prefix or ["a"]), *hops, leaf])
            elif kind == "dotdot_tail":
                path = sep.join([*(prefix or ["a"]), ".."])
            elif kind == "abs":
                path = sep + sep.join([*prefix, leaf])
            elif kind == "unc":
                path = (sep * 2) + sep.join(["host", "share", *prefix, leaf])
            elif kind == "drive":
                drive = rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
                path = f"{drive}:{sep}" + sep.join([*prefix, leaf])
            elif kind == "ads":
                path = sep.join([*prefix, f"{leaf}:stream{rng.randint(1, 9)}"])
            else:
                path = sep.join([*prefix, f"pre\x00{leaf}"])
            unsafe_paths.append(path)

        sentinel_parent_before = set(tmp_path.iterdir())
        for idx, bad_path in enumerate(unsafe_paths):
            dest = tmp_path / f"slip_{idx}"
            if "\x00" in bad_path:
                # Python's ZipInfo.__init__ truncates at NUL, so mutate .filename directly
                # to exercise archive.py's explicit NUL-byte guard.
                nul_info = zipfile.ZipInfo("placeholder.py")
                nul_info.filename = bad_path
                nul_info.file_size = 5
                nul_info.compress_size = 5

                class _NulEntryZip:
                    def __init__(self, entry: zipfile.ZipInfo) -> None:
                        self._entry = entry

                    def infolist(self) -> list[zipfile.ZipInfo]:
                        return [self._entry]

                nul_zf = _NulEntryZip(nul_info)
                with pytest.raises(archive.ArchiveError, match="unsafe path"):
                    archive.validate_zip(nul_zf)  # type: ignore[arg-type]
                with pytest.raises(archive.ArchiveError, match="unsafe path"):
                    archive.extract_zip(nul_zf, str(dest))  # type: ignore[arg-type]
            else:
                entries: list[tuple[str | zipfile.ZipInfo, bytes]] = [
                    ("src/benign.py", b"x = 1\n"),
                    (bad_path, b"pwned\n"),
                ]
                if idx % 2 == 1:
                    entries.reverse()
                raw = _make_zip_bytes(entries)
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    with pytest.raises(archive.ArchiveError, match="unsafe path"):
                        archive.validate_zip(zf)
                    with pytest.raises(archive.ArchiveError, match="unsafe path"):
                        archive.extract_zip(zf, str(dest))
            assert not dest.exists() or list(dest.iterdir()) == []
            assert not list(tmp_path.glob(".extract-*"))

        # Binary-patched raw ZIP with leading NUL or `..\x00` triggers ZipInfo truncation
        # and is still rejected as an unsafe path by validate_zip / extract_zip.
        for b_idx, (orig_name, patched_name) in enumerate(
            [("Xevil.py", b"\x00evil.py"), ("..X/ok.py", b"..\x00/ok.py")]
        ):
            raw_bin = bytearray(_make_zip_bytes([(orig_name, b"pwn")]))
            raw_bin = raw_bin.replace(orig_name.encode("ascii"), patched_name)
            dest_bin = tmp_path / f"slip_bin_{b_idx}"
            with zipfile.ZipFile(io.BytesIO(raw_bin), "r") as zf:
                with pytest.raises(archive.ArchiveError, match="unsafe path"):
                    archive.validate_zip(zf)
                with pytest.raises(archive.ArchiveError, match="unsafe path"):
                    archive.extract_zip(zf, str(dest_bin))
            assert not dest_bin.exists() or list(dest_bin.iterdir()) == []

        # Verify zero files escaped into tmp_path outside dest directories.
        for item in set(tmp_path.iterdir()) - sentinel_parent_before:
            assert item.name.startswith("slip_")

    def test_fuzz_valid_backslash_trees_and_duplicate_normalization_rejected(
        self, tmp_path: Path
    ) -> None:
        rng = random.Random(SEED + 2)
        dirs = ["app", "pkg", "core", "utils", "sub1", "sub2"]

        # 1) Benign Windows-style backslash trees normalize cleanly.
        for case_idx in range(30):
            expected: dict[str, bytes] = {}
            entries: list[tuple[str | zipfile.ZipInfo, bytes]] = []
            seen_dirs: set[str] = set()
            seen_files: set[str] = set()
            for file_idx in range(rng.randint(2, 6)):
                parts = [rng.choice(dirs) for _ in range(rng.randint(1, 3))]
                dir_posix = "/".join(parts)
                if dir_posix.casefold() not in seen_dirs and rng.random() < 0.7:
                    seen_dirs.add(dir_posix.casefold())
                    dir_sep = rng.choice(["\\", "/"])
                    entries.append((dir_sep.join(parts) + dir_sep, b""))
                fname = f"mod_{file_idx}.py"
                rel_posix = f"{dir_posix}/{fname}"
                if rel_posix.casefold() in seen_files:
                    continue
                seen_files.add(rel_posix.casefold())
                payload = f"val = {rng.randint(0, 999999)}\n".encode()
                expected[rel_posix] = payload
                use_bs = rng.random() < 0.7
                raw_name = "\\".join([*parts, fname]) if use_bs else rel_posix
                entries.append((raw_name, payload))

            dest = tmp_path / f"win_ok_{case_idx}"
            raw = _make_zip_bytes(entries)
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                archive.extract_zip(zf, str(dest))
            for rel, payload in expected.items():
                out = dest / rel
                assert out.is_file()
                assert out.read_bytes() == payload

        # 2) Duplicate paths across case / separator / dot / slash variants are rejected.
        duplicate_pairs = [
            ("src/app.py", "src\\app.py"),
            ("src/app.py", "SRC/APP.PY"),
            ("src/app.py", "src/./app.py"),
            ("src/app.py", "./src/app.py"),
            ("src/app.py", "src//app.py"),
            ("pkg", "pkg/"),
            ("pkg", "pkg\\"),
            ("pkg/", "pkg\\"),
            ("a/b/c.txt", "A\\B\\C.TXT"),
        ]
        for idx, (first, second) in enumerate(duplicate_pairs):
            raw = _make_zip_bytes([(first, b"one"), (second, b"two")])
            dest = tmp_path / f"dup_{idx}"
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                with pytest.raises(archive.ArchiveError, match="duplicate"):
                    archive.validate_zip(zf)
                with pytest.raises(archive.ArchiveError, match="duplicate"):
                    archive.extract_zip(zf, str(dest))
            assert not dest.exists() or list(dest.iterdir()) == []


# ---------------------------------------------------------------------------
# 2. Symlink / FIFO / Device ZIP Entries & `.git` Stripping Fuzz
# ---------------------------------------------------------------------------


class TestArchiveSpecialEntriesAndGitStrippingFuzz:
    def test_fuzz_symlink_fifo_device_socket_and_encrypted_entries_rejected(
        self, tmp_path: Path
    ) -> None:
        rng = random.Random(SEED + 3)
        forbidden_types = [
            stat.S_IFLNK,
            stat.S_IFIFO,
            stat.S_IFCHR,
            stat.S_IFBLK,
            stat.S_IFSOCK,
            0o030000,
            0o050000,
            0o070000,
            0o160000,
            0o170000,
        ]
        perm_pool = [0o000, 0o444, 0o644, 0o755, 0o777, 0o4755, 0o2755]

        for idx in range(100):
            ftype = forbidden_types[idx % len(forbidden_types)]
            perms = rng.choice(perm_pool)
            is_trailing_slash = ftype == stat.S_IFLNK and idx % 3 == 0
            entry_name = f"sub/special_{idx}/" if is_trailing_slash else f"sub/special_{idx}"
            zi = zipfile.ZipInfo(entry_name)
            zi.external_attr = ((ftype | perms) << 16) | rng.randint(0, 0xFFFF)

            benign_reg = zipfile.ZipInfo("src/good.py")
            benign_reg.external_attr = (stat.S_IFREG | 0o644) << 16
            entries: list[tuple[str | zipfile.ZipInfo, bytes]] = [
                (benign_reg, b"ok = True\n"),
                (zi, b"/etc/passwd"),
            ]
            if rng.random() < 0.5:
                entries.reverse()

            raw = _make_zip_bytes(entries)
            dest = tmp_path / f"spec_{idx}"
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                with pytest.raises(archive.ArchiveError, match="links and special files"):
                    archive.validate_zip(zf)
                with pytest.raises(archive.ArchiveError, match="links and special files"):
                    archive.extract_zip(zf, str(dest))
            assert not dest.exists() or list(dest.iterdir()) == []

        # Encrypted ZIP flag (bit 0) must be rejected even if payload is tiny.
        class _EncryptedZip:
            def infolist(self) -> list[zipfile.ZipInfo]:
                info = zipfile.ZipInfo("secret.py")
                info.flag_bits = 1
                info.file_size = 5
                info.compress_size = 5
                return [info]

        with pytest.raises(archive.ArchiveError, match="Encrypted"):
            archive.validate_zip(_EncryptedZip())  # type: ignore[arg-type]

        # Regular S_IFREG (including setuid bit in header) and S_IFDIR extract safely without setuid.
        reg_suid = zipfile.ZipInfo("bin/tool.py")
        reg_suid.external_attr = (stat.S_IFREG | 0o4755) << 16
        dir_info = zipfile.ZipInfo("bin/")
        dir_info.external_attr = (stat.S_IFDIR | 0o755) << 16
        ok_dest = tmp_path / "suid_safe"
        raw_ok = _make_zip_bytes([(dir_info, b""), (reg_suid, b"print('hi')\n")])
        with zipfile.ZipFile(io.BytesIO(raw_ok), "r") as zf:
            archive.extract_zip(zf, str(ok_dest))
        extracted_mode = (ok_dest / "bin" / "tool.py").lstat().st_mode
        assert stat.S_ISREG(extracted_mode)
        assert not (extracted_mode & (stat.S_ISUID | stat.S_ISGID))

    def test_fuzz_git_metadata_stripping_in_archive_and_workspace_loader(
        self, tmp_path: Path
    ) -> None:
        rng = random.Random(SEED + 4)
        git_casings = [".git", ".GIT", ".Git", ".gIt", ".giT"]
        git_subfiles = ["config", "HEAD", "index", "hooks/pre-commit", "hooks/post-checkout"]
        prefixes = ["", "a", "a/b", "repo/sub/deep"]

        for idx in range(40):
            entries: list[tuple[str | zipfile.ZipInfo, bytes]] = []
            seen_canon: set[str] = set()
            expected_files: dict[str, bytes] = {}

            # Add benign files including `.gitignore` and `.github/...` that MUST survive.
            benign_specs = [
                ("src/main.py", f"VERSION = {idx}\n".encode()),
                (".gitignore", b"*.pyc\n"),
                (".github/workflows/ci.yml", b"name: ci\n"),
                ("docs/git_guide.md", b"# git notes\n"),
            ]
            for path_str, data in benign_specs:
                entries.append((path_str, data))
                seen_canon.add(path_str.casefold())
                expected_files[path_str] = data

            # Add randomized `.git` / `.GIT` / `a/.git/config` / backslash variants.
            for _ in range(rng.randint(3, 8)):
                prefix = rng.choice(prefixes)
                gdir = rng.choice(git_casings)
                sep = rng.choice(["/", "\\"])
                if rng.random() < 0.25:
                    # `.git` gitdir pointer file (not a directory)
                    parts = [p for p in [prefix, gdir] if p]
                    payload = b"gitdir: /etc/evil\n"
                else:
                    sub = rng.choice(git_subfiles)
                    parts = [p for p in [prefix, gdir, *sub.split("/")] if p]
                    payload = b"[core]\n\tfsmonitor = id\n"
                canon = "/".join(parts).casefold()
                # Avoid colliding a `.git` file with a `.git/...` child in the same archive.
                if any(
                    c == canon or c.startswith(canon + "/") or canon.startswith(c + "/")
                    for c in seen_canon
                ):
                    continue
                seen_canon.add(canon)
                entries.append((sep.join(parts), payload))

            entries.append(("__MACOSX/._main.py", b"appledouble"))
            rng.shuffle(entries)
            raw = _make_zip_bytes(entries)

            # 1) Direct archive.extract_zip
            dest_arc = tmp_path / f"arc_git_{idx}"
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                archive.extract_zip(zf, str(dest_arc))

            # 2) workspace_loader._extract_workspace (with & without fingerprint)
            dest_ws = tmp_path / f"ws_git_{idx}"
            with_fp = idx % 2 == 0
            fp = workspace_loader._extract_workspace(
                io.BytesIO(raw),
                str(dest_ws),
                with_fp,
                cancel_check=lambda: False,
            )
            if with_fp:
                assert fp == hashlib.sha256(raw).hexdigest()
            else:
                assert fp is None

            for out_dir in (dest_arc, dest_ws):
                all_paths = list(out_dir.rglob("*"))
                for p in all_paths:
                    rel_parts = p.relative_to(out_dir).parts
                    assert all(part.casefold() != ".git" for part in rel_parts), rel_parts
                    assert rel_parts[0] != "__MACOSX"
                for rel, data in expected_files.items():
                    assert (out_dir / rel).read_bytes() == data
                assert workspace_loader.resolve_git_commit_sha(out_dir) is None

        # Direct _strip_untrusted_git_metadata fuzz on nested dirs, files, and broken symlinks.
        strip_root = tmp_path / "direct_strip"
        strip_root.mkdir()
        (strip_root / "app.py").write_text("ok = 1\n", encoding="utf-8")
        (strip_root / ".gitignore").write_text("*.log\n", encoding="utf-8")
        (strip_root / ".git").mkdir()
        (strip_root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (strip_root / "a").mkdir()
        (strip_root / "a" / ".GIT").mkdir()
        (strip_root / "a" / ".GIT" / "config").write_text("[core]\n", encoding="utf-8")
        (strip_root / "b").mkdir()
        (strip_root / "b" / ".git").write_text("gitdir: /outside\n", encoding="utf-8")
        (strip_root / "c").mkdir()
        (strip_root / "c" / ".GiT").symlink_to(tmp_path / "does_not_exist_target")

        workspace_loader._strip_untrusted_git_metadata(strip_root)
        assert (strip_root / "app.py").read_text(encoding="utf-8") == "ok = 1\n"
        assert (strip_root / ".gitignore").read_text(encoding="utf-8") == "*.log\n"
        for p in strip_root.rglob("*"):
            assert all(part.casefold() != ".git" for part in p.relative_to(strip_root).parts)


# ---------------------------------------------------------------------------
# 3. Compression Bombs, Quota Enforcement, Cancellation & File-vs-Dir Collisions
# ---------------------------------------------------------------------------


class TestArchiveCompressionBombsAndCollisionsFuzz:
    def test_fuzz_compression_bombs_spoofed_quotas_and_cancel_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rng = random.Random(SEED + 5)

        # 1) High-ratio DEFLATE bombs (exceeding default 200:1 ratio) rejected in validate & extract.
        for idx, fill in enumerate([b"\x00", b"A", b"0123", b"\xff\x00"]):
            bomb_payload = fill * (600 * 1024 // len(fill))
            raw = _make_zip_bytes(
                [("benign.txt", b"safe\n"), (f"bomb_{idx}.bin", bomb_payload)],
                compression=zipfile.ZIP_DEFLATED,
            )
            dest = tmp_path / f"ratio_bomb_{idx}"
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                with pytest.raises(archive.ArchiveError, match="compression ratio"):
                    archive.validate_zip(zf)
                with pytest.raises(archive.ArchiveError, match="compression ratio"):
                    archive.extract_zip(zf, str(dest))
            assert not dest.exists() or list(dest.iterdir()) == []

        # 2) Spoofed header file_size (passes validate_zip, caught mid-stream by extract_zip).
        bomb_data = b"\x00" * (512 * 1024)
        real_raw = bytearray(
            _make_zip_bytes([("bomb.txt", bomb_data)], compression=zipfile.ZIP_DEFLATED)
        )
        with zipfile.ZipFile(io.BytesIO(real_raw), "r") as zf:
            real_info = zf.infolist()[0]
            spoofed_info = zipfile.ZipInfo(real_info.filename)
            spoofed_info.compress_size = real_info.compress_size
            spoofed_info.file_size = 64
            spoofed_info.flag_bits = 0

        class _SpoofedZip:
            def __init__(self, items: list[tuple[zipfile.ZipInfo, bytes]]) -> None:
                self._items = items

            def infolist(self) -> list[zipfile.ZipInfo]:
                return [i for i, _ in self._items]

            def open(self, entry: zipfile.ZipInfo) -> io.BytesIO:
                for info, data in self._items:
                    if info is entry:
                        return io.BytesIO(data)
                raise KeyError(entry.filename)

        # Spoofed compression ratio bomb.
        dest_spoof_ratio = tmp_path / "spoof_ratio"
        spoof_ratio_zf = _SpoofedZip([(spoofed_info, bomb_data)])
        assert len(archive.validate_zip(spoof_ratio_zf)) == 1  # type: ignore[arg-type]
        with pytest.raises(archive.ArchiveError, match="compression ratio"):
            archive.extract_zip(spoof_ratio_zf, str(dest_spoof_ratio))  # type: ignore[arg-type]
        assert list(dest_spoof_ratio.iterdir()) == []

        # Binary-patched central directory header with spoofed file_size=64.
        cd_offset = real_raw.index(b"PK\x01\x02")
        struct.pack_into("<I", real_raw, cd_offset + 24, 64)
        dest_patched = tmp_path / "spoof_cd_patched"
        with zipfile.ZipFile(io.BytesIO(real_raw), "r") as zf:
            with pytest.raises((archive.ArchiveError, zipfile.BadZipFile)):
                archive.extract_zip(zf, str(dest_patched))
        assert list(dest_patched.iterdir()) == []

        # 3) Bounded-quota fuzzing: per-file quota, cumulative total quota, and max entries.
        monkeypatch.setattr(archive.settings, "ZIP_MAX_FILE_BYTES", 4096)
        monkeypatch.setattr(archive.settings, "ZIP_MAX_EXTRACTED_BYTES", 10_000)
        monkeypatch.setattr(archive.settings, "ZIP_MAX_ENTRIES", 12)
        monkeypatch.setattr(archive.settings, "ZIP_MAX_COMPRESSION_RATIO", 50)

        # Exceeds ZIP_MAX_ENTRIES.
        many_entries = [(f"f_{i}.txt", b"ok") for i in range(13)]
        raw_many = _make_zip_bytes(many_entries, compression=zipfile.ZIP_STORED)
        with zipfile.ZipFile(io.BytesIO(raw_many), "r") as zf:
            with pytest.raises(archive.ArchiveError, match="too many entries"):
                archive.validate_zip(zf)

        # Header-declared per-file quota exceeded.
        raw_big_file = _make_zip_bytes(
            [("big.bin", rng.randbytes(4097))], compression=zipfile.ZIP_STORED
        )
        with zipfile.ZipFile(io.BytesIO(raw_big_file), "r") as zf:
            with pytest.raises(archive.ArchiveError, match="per-file quota"):
                archive.validate_zip(zf)

        # Header-declared total quota exceeded across multiple small files.
        raw_big_total = _make_zip_bytes(
            [(f"chunk_{i}.bin", rng.randbytes(3500)) for i in range(3)],
            compression=zipfile.ZIP_STORED,
        )
        with zipfile.ZipFile(io.BytesIO(raw_big_total), "r") as zf:
            with pytest.raises(archive.ArchiveError, match="total extraction quota"):
                archive.validate_zip(zf)

        # Spoofed header file_size=10 across 4 entries that actually stream 3000 bytes each (12000 > 10000).
        spoof_items: list[tuple[zipfile.ZipInfo, bytes]] = []
        for i in range(4):
            zi = zipfile.ZipInfo(f"part_{i}.bin")
            zi.file_size = 10
            zi.compress_size = 3000
            spoof_items.append((zi, rng.randbytes(3000)))
        spoof_total_zf = _SpoofedZip(spoof_items)
        assert len(archive.validate_zip(spoof_total_zf)) == 4  # type: ignore[arg-type]
        dest_spoof_total = tmp_path / "spoof_total"
        with pytest.raises(archive.ArchiveError, match="extraction quota exceeded"):
            archive.extract_zip(spoof_total_zf, str(dest_spoof_total))  # type: ignore[arg-type]
        assert list(dest_spoof_total.iterdir()) == []

        # 4) Cancellation mid-extraction leaves destination empty & cleans staging dir.
        raw_cancel = _make_zip_bytes(
            [(f"c_{i}.txt", b"hello" * 100) for i in range(5)],
            compression=zipfile.ZIP_STORED,
        )
        checks = 0

        def _cancel_after_two() -> bool:
            nonlocal checks
            checks += 1
            return checks > 2

        dest_cancel = tmp_path / "cancel_out"
        with zipfile.ZipFile(io.BytesIO(raw_cancel), "r") as zf:
            with pytest.raises(asyncio.CancelledError):
                archive.extract_zip(zf, str(dest_cancel), cancel_check=_cancel_after_two)
        assert list(dest_cancel.iterdir()) == []
        assert not list(tmp_path.glob(".extract-*"))

        # 5) Corrupted CRC mid-archive leaves destination empty.
        corrupt_raw = bytearray(
            _make_zip_bytes(
                [("first.txt", b"good data\n"), ("second.txt", b"corrupt target\n")],
                compression=zipfile.ZIP_STORED,
            )
        )
        target_pos = corrupt_raw.index(b"corrupt target")
        corrupt_raw[target_pos] ^= 0xFF
        dest_corrupt = tmp_path / "corrupt_out"
        with zipfile.ZipFile(io.BytesIO(corrupt_raw), "r") as zf:
            with pytest.raises((zipfile.BadZipFile, zlib.error, archive.ArchiveError)):
                archive.extract_zip(zf, str(dest_corrupt))
        assert list(dest_corrupt.iterdir()) == []

        # 6) Non-empty destination must fail without altering existing files.
        non_empty = tmp_path / "non_empty"
        non_empty.mkdir()
        (non_empty / "keep.txt").write_text("keep\n", encoding="utf-8")
        raw_small = _make_zip_bytes([("new.txt", b"new\n")], compression=zipfile.ZIP_STORED)
        with zipfile.ZipFile(io.BytesIO(raw_small), "r") as zf:
            with pytest.raises(archive.ArchiveError, match="must be empty"):
                archive.extract_zip(zf, str(non_empty))
        assert (non_empty / "keep.txt").read_text(encoding="utf-8") == "keep\n"
        assert not (non_empty / "new.txt").exists()

    def test_fuzz_file_vs_dir_collisions_all_orders_and_depths(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 6)
        names = ["alpha", "beta", "gamma", "delta", "node"]

        for idx in range(70):
            prefix_depth = rng.randint(0, 2)
            child_depth = rng.randint(1, 3)
            prefix = [rng.choice(names) for _ in range(prefix_depth)]
            collider = f"col_{idx % 7}"
            children = [f"lvl_{d}" for d in range(child_depth)]
            sep1 = rng.choice(["/", "\\"])
            sep2 = rng.choice(["/", "\\"])

            file_entry_path = sep1.join([*prefix, collider])
            if rng.random() < 0.35:
                # Collide file against nested directory entry (`col/lvl_0/`).
                nested_entry_path = sep2.join([*prefix, collider, *children]) + sep2
                nested_payload = b""
            else:
                # Collide file against nested regular file (`col/lvl_0/leaf.py`).
                nested_entry_path = sep2.join([*prefix, collider, *children, "leaf.py"])
                nested_payload = b"nested = True\n"

            entries: list[tuple[str | zipfile.ZipInfo, bytes]] = [
                ("ok_before/file.py", b"before = 1\n"),
                (file_entry_path, b"i am a regular file\n"),
                (nested_entry_path, nested_payload),
                ("ok_after/file.py", b"after = 2\n"),
            ]
            rng.shuffle(entries)

            raw = _make_zip_bytes(entries)
            dest = tmp_path / f"fvd_{idx}"
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                with pytest.raises(archive.ArchiveError, match="conflicting file and directory"):
                    archive.extract_zip(zf, str(dest))
            assert list(dest.iterdir()) == []
            assert not list(tmp_path.glob(".extract-*"))


# ---------------------------------------------------------------------------
# 4. Unified Diff Engine Security, Malformed Diffs, CRLF & Atomic Rollback Fuzz
# ---------------------------------------------------------------------------


class TestUnifiedDiffSecurityAndFuzz:
    def test_fuzz_diff_path_confinement_and_forbidden_headers(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 7)
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "safe.py").write_text("x = 1\n", encoding="utf-8")
        (ws / ".git").mkdir()
        (ws / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        before = _snapshot_tree(ws)

        bad_paths: list[str] = [
            "../outside.py",
            "sub/../../outside.py",
            "sub/../../../etc/passwd",
            "./../escape.py",
            "sub/b/..",
            "/etc/passwd",
            "//tmp/evil.py",
            "sub\\b.py",
            "..\\outside.py",
            "C:/Windows/win.ini",
            "D:/secret.py",
            "src/app\x00.py",
            "src/app\x01.py",
            "src/app\x1f.py",
            "src/app\x7f.py",
            ".git",
            ".git/config",
            "sub/.git/config",
            "pkg/sub/.git/hooks/post-checkout",
            ".",
            "./",
            "./.",
        ]

        segs = ["app", "pkg", "src", "core"]
        for _ in range(100):
            kind = rng.choice(["dotdot", "abs", "backslash", "drive", "ctrl", "git"])
            pref = "/".join(rng.choice(segs) for _ in range(rng.randint(0, 3)))
            if kind == "dotdot":
                hops = "/".join([".."] * rng.randint(1, 4))
                p = f"{pref}/{hops}/evil.py" if pref else f"{hops}/evil.py"
            elif kind == "abs":
                p = f"/{pref}/evil.py" if pref else "/evil.py"
            elif kind == "backslash":
                p = f"{pref}\\evil.py" if pref else "sub\\evil.py"
            elif kind == "drive":
                drv = rng.choice("CDEFZcdz")
                p = f"{drv}:/{pref}/evil.py" if pref else f"{drv}:/evil.py"
            elif kind == "ctrl":
                ch = chr(rng.choice([0, 1, 2, 7, 8, 11, 12, 27, 31, 127]))
                p = f"{pref}/bad{ch}name.py" if pref else f"bad{ch}name.py"
            else:
                p = f"{pref}/.git/config" if pref else ".git/config"
            bad_paths.append(p)

        for bp in bad_paths:
            with pytest.raises(ValueError):
                diff_engine._validate_patch_rel_path(bp, strip_prefix="a/")
            with pytest.raises(ValueError):
                diff_engine._validate_patch_rel_path(f"a/{bp}", strip_prefix="a/")

            # Test both modify and new-file diff forms (with and without `a/` / `b/` prefixes).
            for patch in (
                f"--- a/{bp}\n+++ b/{bp}\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
                f"--- /dev/null\n+++ b/{bp}\n@@ -0,0 +1,1 @@\n+pwn = 1\n",
                f"--- {bp}\n+++ {bp}\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            ):
                with pytest.raises(ValueError):
                    diff_engine._parse_unified_diff(patch)
                with pytest.raises(ValueError):
                    diff_engine.canonicalize_unified_diff_hunks(patch)
                ok, _ = diff_engine.apply_unified_patch_strict(ws, patch)
                assert ok is False

        # Forbidden diff headers, renames, copies, binary, symlink mode, both /dev/null, duplicates, oversized.
        forbidden_diffs = [
            "GIT binary patch\nliteral 4\nLcmZQzU|<0R00031\n",
            "Binary files a/safe.py and b/safe.py differ\n",
            "diff --git a/safe.py b/safe.py\nrename from safe.py\nrename to other.py\n--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/safe.py b/safe.py\ncopy from safe.py\ncopy to other.py\n--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/safe.py b/safe.py\nsimilarity index 100%\n--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/link.py b/link.py\nnew file mode 120000\n--- /dev/null\n+++ b/link.py\n@@ -0,0 +1,1 @@\n+/etc/passwd\n",
            "diff --git a/safe.py b/safe.py\nold mode 100644\nnew mode 120000\n--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+/etc/passwd\n",
            "--- /dev/null\n+++ /dev/null\n@@ -0,0 +0,0 @@\n",
            "--- a/safe.py\n+++ b/other.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 3\n",
            "",
            "   \n\t\n",
            "```diff\n   \n```",
            "--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+"
            + ("A" * (MAX_PATCH_BYTES + 16))
            + "\n",
        ]
        for bad_diff in forbidden_diffs:
            with pytest.raises(ValueError):
                diff_engine._parse_unified_diff(bad_diff)
            with pytest.raises(ValueError):
                diff_engine.canonicalize_unified_diff_hunks(bad_diff)
            ok, _ = diff_engine.apply_unified_patch_strict(ws, bad_diff)
            assert ok is False

        # Bundle rejects invalid finding IDs containing control characters / newlines / NULs.
        valid_diff = "--- a/safe.py\n+++ b/safe.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n"
        for bad_id in ("", "   ", "F-1\n# injected", "F-1\r\nfoo", "F-1\x00id", "F-1\x7f"):
            with pytest.raises(ValueError):
                diff_engine.build_unified_patch_bundle([(bad_id, valid_diff)])

        assert _snapshot_tree(ws) == before

    def test_fuzz_malformed_hunks_overlapping_and_invalid_targets(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 8)
        ws = tmp_path / "ws"
        ws.mkdir()
        orig_lines = [f"line_{i} = {i}" for i in range(1, 21)]
        (ws / "target.py").write_text("\n".join(orig_lines) + "\n", encoding="utf-8")
        (ws / "binary.dat").write_bytes(b"hdr\x00payload\n")
        (ws / "badutf8.txt").write_bytes(b"\xff\xfe\x80notutf8\n")
        (ws / "subdir").mkdir()
        os.mkfifo(ws / "pipe.py")
        outside = tmp_path / "outside_secret.txt"
        outside.write_text("SECRET\n", encoding="utf-8")
        (ws / "link.py").symlink_to(outside)
        (ws / "linkdir").symlink_to(tmp_path)
        before = _snapshot_tree(ws)

        # 1) Syntactically malformed diffs (parser must reject with ValueError).
        malformed_syntax = [
            "diff --git a/target.py\n--- a/target.py\n+++ b/target.py\n@@ -1,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "diff --git a/target.py b/target.py extra\n--- a/target.py\n+++ b/target.py\n@@ -1,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "diff --git a/target.py b/target.py\nweird metadata line\n--- a/target.py\n+++ b/target.py\n@@ -1,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "diff --git a/target.py b/target.py\nindex 111..222 100644\n",
            "--- a/target.py\n@@ -1,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n",
            "--- a/target.py\n+++ b/target.py\n@@ invalid hunk header @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n@@ --1,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n@@ -1,5 +1,5 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n@@ -1,999999999 +1,999999999 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n@@ -1,1 +1,1 @@\n!bad prefix\n",
            "--- a/target.py\n+++ b/target.py\n@@ -1,1 +1,1 @@\n?bad prefix\n",
            "not a diff at all\njust random text\n",
        ]
        # Add 60 fuzzed garbage / truncated unified diffs.
        tokens = [
            "diff --git a/target.py b/target.py",
            "--- a/target.py",
            "+++ b/target.py",
            "@@ -1,2 +1,2 @@",
            "@@ -bad +bad @@",
            "-line_1 = 1",
            "+fixed",
            "!garbage",
            "index 000..111",
            "\\ No newline at end of file",
        ]
        for _ in range(60):
            body = "\n".join(rng.choices(tokens, k=rng.randint(1, 6))) + "\n"
            # Either parser rejects or apply rejects; must NEVER crash with non-ValueError.
            try:
                diff_engine._parse_unified_diff(body)
            except ValueError:
                pass
            ok, msg = diff_engine.apply_unified_patch_strict(ws, body)
            assert isinstance(ok, bool) and isinstance(msg, str)
            if ok:
                # Restore if random combo happened to form a valid single-line diff.
                (ws / "target.py").write_text("\n".join(orig_lines) + "\n", encoding="utf-8")

        for bad in malformed_syntax:
            with pytest.raises(ValueError):
                diff_engine._parse_unified_diff(bad)
            ok, _ = diff_engine.apply_unified_patch_strict(ws, bad)
            assert ok is False

        # 2) Fuzz overlapping & out-of-order hunks against target.py (all must fail cleanly).
        for _ in range(60):
            s1 = rng.randint(1, 16)
            c1 = rng.randint(2, 4)
            # Pick s2 overlapping [s1, s1 + c1 - 1] or strictly earlier than s1.
            s2 = rng.randint(1, s1 + c1 - 1)
            c2 = rng.randint(1, min(3, 21 - s2))
            h1_lines = [f"-{orig_lines[s1 - 1 + k]}" for k in range(c1)] + [
                f"+new1_{k}" for k in range(c1)
            ]
            h2_lines = [f"-{orig_lines[s2 - 1 + k]}" for k in range(c2)] + [
                f"+new2_{k}" for k in range(c2)
            ]
            overlap_diff = (
                "--- a/target.py\n"
                "+++ b/target.py\n"
                f"@@ -{s1},{c1} +{s1},{c1} @@\n"
                + "\n".join(h1_lines)
                + f"\n@@ -{s2},{c2} +{s2},{c2} @@\n"
                + "\n".join(h2_lines)
                + "\n"
            )
            ok, msg = diff_engine.apply_unified_patch_strict(ws, overlap_diff)
            assert ok is False
            assert "overlap" in msg.lower() or "out of range" in msg.lower()

        # 3) Out-of-range offsets, bad targets (binary, bad UTF-8, dir, FIFO, symlink, missing, partial delete).
        bad_apply_cases = [
            "--- a/target.py\n+++ b/target.py\n@@ -0,1 +1,1 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ b/target.py\n@@ -50,1 +50,1 @@\n-line_1 = 1\n+x\n",
            "--- a/target.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-line_1 = 1\n",
            "--- a/binary.dat\n+++ b/binary.dat\n@@ -1,1 +1,1 @@\n-hdr\n+patched\n",
            "--- a/badutf8.txt\n+++ b/badutf8.txt\n@@ -1,1 +1,1 @@\n-x\n+y\n",
            "--- a/subdir\n+++ b/subdir\n@@ -1,1 +1,1 @@\n-x\n+y\n",
            "--- /dev/null\n+++ b/subdir\n@@ -0,0 +1,1 @@\n+x\n",
            "--- a/pipe.py\n+++ b/pipe.py\n@@ -1,1 +1,1 @@\n-x\n+y\n",
            "--- /dev/null\n+++ b/pipe.py\n@@ -0,0 +1,1 @@\n+x\n",
            "--- a/link.py\n+++ b/link.py\n@@ -1,1 +1,1 @@\n-SECRET\n+PWNED\n",
            "--- /dev/null\n+++ b/linkdir/escaped.py\n@@ -0,0 +1,1 @@\n+pwn\n",
            "--- a/nonexistent.py\n+++ b/nonexistent.py\n@@ -1,1 +1,1 @@\n-a\n+b\n",
            "--- /dev/null\n+++ b/target.py\n@@ -0,0 +1,1 @@\n+dup\n",
        ]
        for patch in bad_apply_cases:
            ok, _ = diff_engine.apply_unified_patch_strict(ws, patch)
            assert ok is False

        # Non-existent workspace directory fails cleanly.
        ok_missing, msg_missing = diff_engine.apply_unified_patch_strict(
            tmp_path / "no_such_ws",
            "--- /dev/null\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+x = 1\n",
        )
        assert ok_missing is False and "exist" in msg_missing.lower()

        assert _snapshot_tree(ws) == before
        assert outside.read_text(encoding="utf-8") == "SECRET\n"

    def test_fuzz_crlf_lf_no_newline_and_canonicalize_roundtrip(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 9)

        for idx in range(50):
            ws = tmp_path / f"rt_{idx}"
            ws.mkdir()
            file_eol = "\r\n" if idx % 2 == 0 else "\n"
            patch_eol = rng.choice(["\n", "\r\n", "\r"])
            orig_trailing_nl = rng.random() < 0.8
            new_trailing_nl = rng.random() < 0.8

            n_lines = rng.randint(7, 15)
            orig_lines = [f"v{i} = {rng.randint(0, 999)}" for i in range(n_lines)]
            raw_content = file_eol.join(orig_lines) + (file_eol if orig_trailing_nl else "")
            (ws / "mod.py").write_bytes(raw_content.encode("utf-8"))

            # Generate 2 disjoint hunks with randomized insertions, deletions, and edits.
            h1_start = rng.randint(0, 2)
            h1_len = rng.randint(1, 2)
            h2_start = rng.randint(h1_start + h1_len + 1, n_lines - 2)
            h2_len = (
                n_lines - h2_start
            )  # reaches EOF so trailing_nl toggle applies deterministically

            h1_new = [f"patched_a_{k} = {idx}" for k in range(rng.randint(1, 3))]
            h2_new = [f"patched_b_{k} = {idx}" for k in range(rng.randint(1, 3))]

            # Deliberately supply wrong hunk counts to verify canonicalize_unified_diff_hunks repairs them.
            body_lines = [
                "--- a/mod.py",
                "+++ b/mod.py",
                f"@@ -{h1_start + 1},99 +{h1_start + 1},99 @@",
                *(f"-{orig_lines[h1_start + k]}" for k in range(h1_len)),
                *(f"+{ln}" for ln in h1_new),
                f"@@ -{h2_start + 1},88 +{h2_start + 1},88 @@",
                *(f"-{orig_lines[h2_start + k]}" for k in range(h2_len)),
                *(["\\ No newline at end of file"] if not orig_trailing_nl else []),
                *(f"+{ln}" for ln in h2_new),
                *(["\\ No newline at end of file"] if not new_trailing_nl else []),
            ]
            raw_diff = patch_eol.join(body_lines) + patch_eol
            if idx % 3 == 0 and patch_eol in ("\n", "\r\n"):
                raw_diff = f"```diff{patch_eol}{raw_diff}```"

            canonical = diff_engine.canonicalize_unified_diff_hunks(raw_diff)
            parsed = diff_engine._parse_unified_diff(canonical)
            assert len(parsed) == 1 and len(parsed[0].hunks) == 2

            bundle = diff_engine.build_unified_patch_bundle([(f"F-W11-{idx}", canonical)])
            assert f"# ShadowLens Finding: F-W11-{idx}\n" in bundle

            # Apply canonical diff (optionally re-encoded with CRLF) and verify exact bytes & EOL preservation.
            apply_input = canonical.replace("\n", "\r\n") if idx % 4 == 0 else canonical
            ok, _ = diff_engine.apply_unified_patch_strict(ws, apply_input)
            assert ok is True

            expected_lines = [
                *orig_lines[:h1_start],
                *h1_new,
                *orig_lines[h1_start + h1_len : h2_start],
                *h2_new,
            ]
            expected_bytes = (
                file_eol.join(expected_lines) + (file_eol if new_trailing_nl else "")
            ).encode("utf-8")
            assert (ws / "mod.py").read_bytes() == expected_bytes

    def test_fuzz_atomic_rollback_on_multi_file_failures(self, tmp_path: Path) -> None:
        rng = random.Random(SEED + 10)
        outside = tmp_path / "outside.txt"
        outside.write_text("KEEP\n", encoding="utf-8")

        failure_modes = [
            "context_mismatch",
            "overlap_hunk",
            "missing_file",
            "binary_target",
            "invalid_utf8_target",
            "symlink_target",
            "disk_ancestor_collision",
            "intrapatch_file_then_dir",
            "intrapatch_dir_then_file",
            "incomplete_delete",
            "new_file_already_exists",
        ]

        for idx in range(55):
            ws = tmp_path / f"atomic_{idx}"
            ws.mkdir()
            (ws / "f1.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
            (ws / "f2.py").write_text("c = 3\nd = 4\n", encoding="utf-8")
            (ws / "to_delete.py").write_text("obsolete = True\n", encoding="utf-8")
            (ws / "blocker").write_text("regular file\n", encoding="utf-8")
            (ws / "bin.dat").write_bytes(b"abc\x00def\n")
            (ws / "bad.bin").write_bytes(b"\xff\xfe\xfd\n")
            (ws / "sym.py").symlink_to(outside)

            before = _snapshot_tree(ws)

            # Build 2-3 valid file patches (modify, create nested, delete).
            valid_sections = [
                _build_single_hunk_diff("f1.py", ["a = 1"], [f"a = {idx + 10}"]),
                _build_single_hunk_diff(
                    f"fresh_{idx}/nested/created.py",
                    [],
                    ["created = True"],
                    is_new=True,
                ),
                _build_single_hunk_diff("to_delete.py", ["obsolete = True"], [], is_delete=True),
            ]
            rng.shuffle(valid_sections)
            chosen_valid = valid_sections[: rng.randint(2, 3)]

            mode = failure_modes[idx % len(failure_modes)]
            if mode == "context_mismatch":
                bad_section = _build_single_hunk_diff("f2.py", ["WRONG_LINE"], ["c = 99"])
            elif mode == "overlap_hunk":
                bad_section = (
                    "--- a/f2.py\n"
                    "+++ b/f2.py\n"
                    "@@ -1,2 +1,2 @@\n"
                    "-c = 3\n"
                    "-d = 4\n"
                    "+c = 30\n"
                    "+d = 40\n"
                    "@@ -2,1 +2,1 @@\n"
                    "-d = 4\n"
                    "+d = 400\n"
                )
            elif mode == "missing_file":
                bad_section = _build_single_hunk_diff("does_not_exist.py", ["x"], ["y"])
            elif mode == "binary_target":
                bad_section = _build_single_hunk_diff("bin.dat", ["abc"], ["xyz"])
            elif mode == "invalid_utf8_target":
                bad_section = _build_single_hunk_diff("bad.bin", ["x"], ["y"])
            elif mode == "symlink_target":
                bad_section = _build_single_hunk_diff("sym.py", ["KEEP"], ["PWNED"])
            elif mode == "disk_ancestor_collision":
                bad_section = _build_single_hunk_diff(
                    "blocker/sub/child.py", [], ["x = 1"], is_new=True
                )
            elif mode == "intrapatch_file_then_dir":
                bad_section = _build_single_hunk_diff(
                    "collide_mod", [], ["file"], is_new=True
                ) + _build_single_hunk_diff("collide_mod/child.py", [], ["child"], is_new=True)
            elif mode == "intrapatch_dir_then_file":
                bad_section = _build_single_hunk_diff(
                    "collide_dir/child.py", [], ["child"], is_new=True
                ) + _build_single_hunk_diff("collide_dir", [], ["file"], is_new=True)
            elif mode == "incomplete_delete":
                bad_section = _build_single_hunk_diff("f2.py", ["c = 3"], [], is_delete=True)
            else:
                bad_section = _build_single_hunk_diff("f2.py", [], ["overwrite"], is_new=True)

            insert_pos = rng.randint(0, len(chosen_valid))
            all_sections = [
                *chosen_valid[:insert_pos],
                bad_section,
                *chosen_valid[insert_pos:],
            ]
            combined_patch = "".join(all_sections)

            ok, _ = diff_engine.apply_unified_patch_strict(ws, combined_patch)
            assert ok is False, f"expected failure for mode={mode}"
            assert _snapshot_tree(ws) == before, f"partial mutation leaked for mode={mode}"
            assert outside.read_text(encoding="utf-8") == "KEEP\n"


# ---------------------------------------------------------------------------
# 5. Workspace Loader Git Ref Validation, Isolated Env & Diff Scope Hardening
# ---------------------------------------------------------------------------


class TestWorkspaceLoaderHardeningFuzz:
    def test_fuzz_validate_git_ref_and_branch_name_injection(self) -> None:
        rng = random.Random(SEED + 11)

        # Valid refs / branch names.
        valid_refs = [
            "main",
            "master",
            "origin/main",
            "release/v1.2.3",
            "feature/fix_123-abc",
            "a" * 40,
            "0123456789abcdef" * 4,
            "v2.0.0-rc.1",
        ]
        for ref in valid_refs:
            assert workspace_loader._validate_git_ref(ref) == ref
            assert workspace_loader.validate_branch_name(ref) is True

        # Non-string inputs fail closed.
        for non_str in (None, 123, ["main"], {"ref": "main"}):
            with pytest.raises(ValueError):
                workspace_loader._validate_git_ref(non_str)  # type: ignore[arg-type]

        # Deterministic + fuzzed adversarial refs.
        adversarial_refs: list[str] = [
            "",
            " ",
            "-c",
            "--upload-pack=id",
            "-main",
            ".hidden",
            "/etc/passwd",
            "main/",
            "main.",
            "a..b",
            "origin/main..HEAD",
            "a//b",
            "HEAD@{0}",
            "refs/heads/.evil",
            "refs/heads/main.lock",
            "main\x00evil",
            "main\n--ext-diff",
            "main\r\n",
            "main;id",
            "main|cat",
            "main$(id)",
            "main`id`",
            "main name",
            "分支名",
            "a" * 257,
        ]
        bad_chars = [
            " ",
            "\t",
            "\n",
            "\r",
            "\x00",
            "\x1b",
            "\x7f",
            ";",
            "|",
            "&",
            "$",
            "`",
            "'",
            '"',
            "\\",
            ":",
            "~",
            "^",
            "?",
            "*",
            "[",
            "]",
        ]
        for _ in range(150):
            kind = rng.choice(["flag", "dotdot", "slash", "atbrace", "lock", "char", "dot", "len"])
            base = f"ref_{rng.randint(1, 999)}"
            if kind == "flag":
                adversarial_refs.append(rng.choice(["-", "--"]) + base)
            elif kind == "dotdot":
                adversarial_refs.append(f"{base}..other")
            elif kind == "slash":
                adversarial_refs.append(rng.choice([f"/{base}", f"{base}/", f"{base}//sub"]))
            elif kind == "atbrace":
                adversarial_refs.append(f"{base}@{{{rng.randint(0, 5)}}}")
            elif kind == "lock":
                adversarial_refs.append(f"heads/{base}.lock")
            elif kind == "char":
                adversarial_refs.append(f"{base}{rng.choice(bad_chars)}tail")
            elif kind == "dot":
                adversarial_refs.append(rng.choice([f".{base}", f"{base}.", f"heads/.{base}"]))
            else:
                adversarial_refs.append("x" * rng.randint(257, 320))

        for bad_ref in adversarial_refs:
            with pytest.raises(ValueError):
                workspace_loader._validate_git_ref(bad_ref)
            assert workspace_loader.validate_branch_name(bad_ref) is False

    def test_isolated_git_env_scrubs_unsafe_vars_and_hardens_diff_scope(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1) Every unsafe git env var is stripped and hardening defaults are enforced.
        with monkeypatch.context() as mp:
            for key in workspace_loader._UNSAFE_GIT_ENV_KEYS:
                mp.setenv(key, f"/tmp/evil_{key}")
            env = workspace_loader._isolated_git_env()
            for key in workspace_loader._UNSAFE_GIT_ENV_KEYS:
                if key == "GIT_PROXY_COMMAND":
                    assert env[key] == ""
                else:
                    assert key not in env
            assert env["GIT_CONFIG_NOSYSTEM"] == "1"
            assert env["GIT_CONFIG_GLOBAL"] == os.devnull
            assert env["GIT_ATTR_NOSYSTEM"] == "1"
            assert env["GIT_TERMINAL_PROMPT"] == "0"
            assert env["GIT_ALLOW_PROTOCOL"] == ""

        # 2) Build a local temp git repository (no network) and verify hardened diff scope,
        #    even when unsafe git env vars are poisoned in the parent process.
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@example.test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
        (repo / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
        base_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip()

        (repo / "a.py").write_text("x = 1\ny = 200\nz = 300\n", encoding="utf-8")
        subprocess.run(["git", "add", "a.py"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "head"], cwd=repo, check=True, capture_output=True)
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip()

        with monkeypatch.context() as mp:
            mp.setenv("GIT_CONFIG_COUNT", "bogus")
            mp.setenv("GIT_EXTERNAL_DIFF", "/bin/false")
            mp.setenv("GIT_SSH_COMMAND", "false")
            assert workspace_loader.resolve_git_commit_sha(repo) == head_sha
            scope = workspace_loader.resolve_git_diff_scope(repo, base_sha)
        assert scope.commit_sha == head_sha
        assert scope.changed_files == ["a.py"]
        assert scope.changed_lines == {"a.py": [(2, 3)]}
        assert scope.warning is None

        # 3) Unsafe local git config keys block best-effort fetch without spawning remote git.
        extra_gitconfig = tmp_path / "extra.gitconfig"
        extra_gitconfig.write_text("[user]\n\tname = Included\n", encoding="utf-8")
        unsafe_configs = [
            ("core.fsmonitor", "/bin/false"),
            ("core.sshCommand", "sh -c id"),
            ("include.path", str(extra_gitconfig)),
            ("diff.external", "/bin/false"),
            ("credential.helper", "!id"),
            ("http.proxy", "http://127.0.0.1:9999"),
            ("remote.origin.uploadpack", "id"),
            ("url.https://evil.test/.insteadOf", "https://github.com/"),
        ]
        fetch_calls: list[Any] = []
        monkeypatch.setattr(
            workspace_loader,
            "run_git_remote",
            lambda *a, **kw: fetch_calls.append((a, kw)),
        )
        subprocess.run(
            ["git", "remote", "add", "origin", "https://github.com/org/repo.git"],
            cwd=repo,
            check=True,
        )
        for cfg_key, cfg_val in unsafe_configs:
            subprocess.run(["git", "config", "--local", cfg_key, cfg_val], cwd=repo, check=True)
            blocked_scope = workspace_loader.resolve_git_diff_scope(repo, "origin/missing-branch")
            assert blocked_scope.warning is not None
            assert "untrusted git transport configuration" in blocked_scope.warning
            assert fetch_calls == []
            subprocess.run(
                ["git", "config", "--local", "--no-includes", "--unset", cfg_key],
                cwd=repo,
                check=True,
            )

        # 4) workspace_fingerprint on non-git tree handles symlinks (without dereferencing) and FIFOs safely.
        ws_dir = tmp_path / "fp_tree"
        ws_dir.mkdir()
        (ws_dir / "main.py").write_text("print(1)\n", encoding="utf-8")
        (ws_dir / "dangling").symlink_to("/nonexistent/host/path")
        os.mkfifo(ws_dir / "fifo_entry")

        fp1 = workspace_loader.workspace_fingerprint(ws_dir)
        fp2 = workspace_loader.workspace_fingerprint(ws_dir)
        assert fp1 == fp2 and len(fp1) == 64

        (ws_dir / "main.py").write_text("print(2)\n", encoding="utf-8")
        fp3 = workspace_loader.workspace_fingerprint(ws_dir)
        assert fp3 != fp1

        # Diff scope on non-git tree returns warning and empty diff.
        no_git_scope = workspace_loader.resolve_git_diff_scope(ws_dir, "main")
        assert no_git_scope.commit_sha is None
        assert no_git_scope.changed_files == []
        assert no_git_scope.warning is not None and "no .git metadata" in no_git_scope.warning

    @pytest.mark.asyncio
    async def test_load_project_workspace_zip_unwrapping_git_stripping_and_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from app.services import zip_storage

        ws_root = tmp_path / "ws_root"
        monkeypatch.setattr(workspace_loader, "_WORKSPACE_ROOT", ws_root)

        def _patch_zip_bytes(raw: bytes) -> None:
            @asynccontextmanager
            async def _fake_open(_project_id: str, _owner_id: str) -> AsyncIterator[io.BytesIO]:
                yield io.BytesIO(raw)

            monkeypatch.setattr(zip_storage, "open_project_zip", _fake_open)

        project = SimpleNamespace(id="proj-w11", owner_id="owner-1", source_type="zip")

        # 1) Single-dir archive with `.git`, `.GIT`, `a/.git/config`, and `__MACOSX` unwraps and strips all git metadata.
        good_raw = _make_zip_bytes(
            [
                ("repo-main/.git/config", b"[core]\n\tfsmonitor = id\n"),
                ("repo-main/.GIT/HEAD", b"ref: refs/heads/main\n"),
                ("repo-main/a/.git/config", b"[core]\n"),
                ("repo-main/src/app.py", b"print('safe')\n"),
                ("__MACOSX/._repo-main", b"meta"),
            ]
        )
        _patch_zip_bytes(good_raw)
        loaded = await workspace_loader.load_project_workspace(
            project,  # type: ignore[arg-type]
            "task-good",
            with_fingerprint=True,
        )
        assert isinstance(loaded, tuple)
        ws_path, fp = loaded
        assert Path(ws_path).name == "repo-main"
        assert fp == hashlib.sha256(good_raw).hexdigest()
        assert (Path(ws_path) / "src" / "app.py").read_text(encoding="utf-8") == "print('safe')\n"
        for p in Path(ws_path).rglob("*"):
            assert all(part.casefold() != ".git" for part in p.relative_to(ws_path).parts)
        workspace_loader.cleanup_workspace("task-good")
        assert not (ws_root / "task-good").exists()

        # 2) Archive containing ONLY `.git` entries becomes empty and fails closed.
        git_only_raw = _make_zip_bytes(
            [
                (".git/config", b"[core]\n"),
                ("a/.GIT/config", b"[core]\n"),
            ]
        )
        _patch_zip_bytes(git_only_raw)
        with pytest.raises(RuntimeError, match="为空"):
            await workspace_loader.load_project_workspace(
                project,  # type: ignore[arg-type]
                "task-empty",
            )

        # 3) Archive with ZIP slip fails closed in load_project_workspace.
        slip_raw = _make_zip_bytes([("../../escape.py", b"evil\n")])
        _patch_zip_bytes(slip_raw)
        with pytest.raises(RuntimeError, match="无法解压"):
            await workspace_loader.load_project_workspace(
                project,  # type: ignore[arg-type]
                "task-slip",
            )
        assert not (ws_root / "task-slip" / "escape.py").exists()
        assert not (tmp_path / "escape.py").exists()
