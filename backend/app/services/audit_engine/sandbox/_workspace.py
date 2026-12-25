import os
import stat
import tarfile
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from fnmatch import fnmatchcase
from pathlib import Path
from typing import BinaryIO

_SKIP = {".git", ".venv", "node_modules", "__pycache__", ".audit_artifacts"}
_BINARY_SUFFIXES = {".bin", ".zip", ".jar", ".gz", ".so", ".dll", ".exe", ".pdf"}
MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_FILES = 50_000


@contextmanager
def project_archive(
    root: Path,
    exclude_patterns: Sequence[str],
    *,
    max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES,
    max_files: int = MAX_ARCHIVE_FILES,
) -> Iterator[BinaryIO]:
    """Build a disk-backed tar of regular files, with daemon-owned source permissions."""
    if max_total_bytes <= 0 or max_files <= 0:
        raise ValueError("Archive safety bounds must be positive integers")

    def include(path: Path) -> bool:
        return path.name not in _SKIP and not any(
            fnmatchcase(path.as_posix(), pattern) or fnmatchcase(path.name, pattern)
            for pattern in exclude_patterns
        )

    def raise_walk_error(error: OSError) -> None:
        raise error

    total_bytes = 0
    entry_count = 0

    with tempfile.TemporaryFile() as file:
        with tarfile.open(fileobj=file, mode="w") as archive:
            for folder, dirs, files, dir_fd in os.fwalk(
                root, onerror=raise_walk_error, follow_symlinks=False
            ):
                relative = Path(folder).relative_to(root)
                if relative != Path("."):
                    entry_count += 1
                    if entry_count > max_files:
                        raise ValueError(
                            f"Workspace archive exceeds maximum file count ({max_files})"
                        )
                info = tarfile.TarInfo(relative.as_posix())
                info.type = tarfile.DIRTYPE
                info.mode = 0o555
                archive.addfile(info)
                kept_dirs: list[str] = []
                for name in dirs:
                    if not include(relative / name):
                        continue
                    dmeta = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    if stat.S_ISDIR(dmeta.st_mode):
                        kept_dirs.append(name)
                dirs[:] = kept_dirs
                for name in files:
                    path = relative / name
                    meta = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    if not include(path) or not stat.S_ISREG(meta.st_mode):
                        continue
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                    with os.fdopen(fd, "rb") as source:
                        meta = os.fstat(fd)
                        if not stat.S_ISREG(meta.st_mode):
                            continue
                        if meta.st_size > 8 * 1024 * 1024:
                            if path.suffix.lower() in _BINARY_SUFFIXES or b"\0" in source.read(
                                8192
                            ):
                                continue
                            source.seek(0)
                        entry_count += 1
                        if entry_count > max_files:
                            raise ValueError(
                                f"Workspace archive exceeds maximum file count ({max_files})"
                            )
                        total_bytes += meta.st_size
                        if total_bytes > max_total_bytes:
                            raise ValueError(
                                f"Workspace archive exceeds maximum total size ({max_total_bytes} bytes)"
                            )
                        info = tarfile.TarInfo(path.as_posix())
                        info.size = meta.st_size
                        info.mode = 0o555 if meta.st_mode & 0o111 else 0o444
                        archive.addfile(info, source)
        file.seek(0)
        yield file
