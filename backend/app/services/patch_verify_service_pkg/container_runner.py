"""Hardened temporary workspace copying and isolated Docker container execution."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

import docker
import docker.errors
import requests.exceptions
from docker.types import Ulimit

from app.utils.redaction import redact_secrets

from . import _pvs_attr
from .constants_and_validators import (
    _PATCH_VERIFY_MAX_FSIZE_BYTES,
    _PATCH_VERIFY_MAX_NOFILE,
    MAX_LOG_BYTES,
    MAX_RAW_LOG_READ_BYTES,
    OUTCOME_NO_TEST_PROFILE,
    OUTCOME_PATCH_APPLIED_NO_TESTS,
    OUTCOME_PATCH_NOT_APPLICABLE,
    OUTCOME_REGRESSION_DETECTED,
    OUTCOME_SANDBOX_UNAVAILABLE,
    OUTCOME_TESTS_PASSED,
    OUTCOME_TIMED_OUT,
    TRUNCATION_SUFFIX,
    _has_control_chars,
    validate_docker_image,
)
from .diff_engine import _safe_resolve_under_root, apply_unified_patch_strict

logger = logging.getLogger("app.services.patch_verification_service")

_MAX_VERIFICATION_ARCHIVE_BYTES = 512 * 1024 * 1024
_MAX_VERIFICATION_ARCHIVE_FILES = 50_000


def _verification_ulimits() -> list[Ulimit]:
    return [
        Ulimit(name="core", soft=0, hard=0),
        Ulimit(name="nofile", soft=_PATCH_VERIFY_MAX_NOFILE, hard=_PATCH_VERIFY_MAX_NOFILE),
        Ulimit(name="fsize", soft=_PATCH_VERIFY_MAX_FSIZE_BYTES, hard=_PATCH_VERIFY_MAX_FSIZE_BYTES),
    ]


def _iter_safe_regular_tree(root: Path) -> Iterator[tuple[Path, int, list[str]]]:
    """Walk regular directories under root safely (no symlinks, skipping .git)."""
    for folder, dirs, files, dir_fd in os.fwalk(root, follow_symlinks=False):
        rel = Path(folder).relative_to(root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            if dirname == ".git":
                continue
            try:
                if stat.S_ISDIR(os.stat(dirname, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                    kept_dirs.append(dirname)
            except OSError:
                continue
        dirs[:] = kept_dirs
        yield rel, dir_fd, sorted(files)


def _open_regular_file(dir_fd: int, filename: str) -> tuple[BinaryIO, os.stat_result] | None:
    if filename == ".git":
        return None
    try:
        if not stat.S_ISREG(os.stat(filename, dir_fd=dir_fd, follow_symlinks=False).st_mode):
            return None
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError:
        return None
    src = os.fdopen(fd, "rb")
    fmeta = os.fstat(fd)
    if not stat.S_ISREG(fmeta.st_mode):
        src.close()
        return None
    return src, fmeta


def _copy_workspace(source_root: Path, dest_dir: Path) -> None:
    """Copy regular files and directories only, skipping .git, symlinks, FIFOs, sockets, and devices."""
    root = Path(source_root).resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel, dir_fd, files in _iter_safe_regular_tree(root):
        target_dir = dest_dir if rel == Path(".") else dest_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for filename in files:
            opened = _open_regular_file(dir_fd, filename)
            if opened is None:
                continue
            src, fmeta = opened
            with src:
                dst_path = target_dir / filename
                with dst_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                exec_bits = 0o111 if (stat.S_IMODE(fmeta.st_mode) & 0o100) else 0
                os.chmod(dst_path, 0o644 | exec_bits)


def _chmod_workspace_copy(workspace_copy: Path) -> None:
    """Restrict an isolated temp workspace copy to owner access before archiving into a container."""
    for dirpath, dirnames, filenames in os.walk(workspace_copy, followlinks=False):
        current = Path(dirpath)
        if not current.is_symlink():
            os.chmod(current, 0o700)
        for dirname in list(dirnames):
            child = current / dirname
            if child.is_symlink():
                dirnames.remove(dirname)
        for filename in filenames:
            fpath = current / filename
            if fpath.is_symlink():
                continue
            try:
                mode = stat.S_IMODE(fpath.stat().st_mode)
                exec_bit = 0o100 if (mode & 0o100) else 0
                os.chmod(fpath, 0o600 | exec_bit)
            except OSError:
                continue


def _truncate_and_redact_log(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        text = raw[:MAX_RAW_LOG_READ_BYTES].decode("utf-8", errors="replace")
    else:
        text = raw[:MAX_RAW_LOG_READ_BYTES]
    cleaned = redact_secrets(text)
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= MAX_LOG_BYTES:
        return cleaned
    budget = MAX_LOG_BYTES - len(TRUNCATION_SUFFIX.encode("utf-8"))
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return f"{clipped}{TRUNCATION_SUFFIX}"


def _combine_excerpts(stdout: str, stderr: str) -> str:
    parts = [part for part in (stdout, stderr) if part]
    if not parts:
        return ""
    return _pvs_attr("_truncate_and_redact_log", _truncate_and_redact_log)("\n".join(parts))


def _is_wait_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, requests.exceptions.Timeout)):
        return True
    if isinstance(exc, requests.exceptions.ConnectionError):
        msg = str(exc).lower()
        return "timed out" in msg or "timeout" in msg
    return False


def _remove_verification_container(container: Any, container_name: str, kind: str) -> None:
    try:
        try:
            container.remove(force=True, v=True)
        except TypeError:
            container.remove(force=True)
    except Exception as exc:
        logger.warning(
            "Failed to remove %s container %s: %s", kind, container_name, redact_secrets(str(exc))
        )


def _ephemeral_volume_labels(purpose: str, project_id: str | None = None) -> dict[str, str]:
    labels = {
        "shadowlens.managed": "true",
        "deepaudit.managed": "true",
        "deepaudit.ephemeral": "true",
        "shadowlens.ephemeral": "true",
        "shadowlens.purpose": purpose,
    }
    if project_id:
        labels["shadowlens.project_id"] = project_id
    return labels


def _create_ephemeral_volume(client: Any, volume_name: str, labels: dict[str, str]) -> Any | None:
    volumes_api = getattr(client, "volumes", None)
    if isinstance(client, docker.DockerClient) or (
        volumes_api is not None and callable(getattr(volumes_api, "create", None))
    ):
        return client.volumes.create(name=volume_name, labels=labels)
    return None


def _remove_ephemeral_volumes(
    client: Any, created_volumes: Sequence[tuple[str, Any]], kind: str
) -> None:
    for volume_name, vol_obj in reversed(created_volumes):
        try:
            if vol_obj is not None and callable(getattr(vol_obj, "remove", None)):
                try:
                    vol_obj.remove(force=True)
                except TypeError:
                    vol_obj.remove()
            elif client is not None:
                volumes_api = getattr(client, "volumes", None)
                if volumes_api is not None and callable(getattr(volumes_api, "get", None)):
                    volumes_api.get(volume_name).remove(force=True)
        except docker.errors.NotFound:
            continue
        except Exception as exc:
            logger.warning(
                "Failed to remove %s volume %s: %s", kind, volume_name, redact_secrets(str(exc))
            )


@contextmanager
def _build_directory_tar(
    source_dir: Path,
    *,
    writable: bool,
    max_total_bytes: int = _MAX_VERIFICATION_ARCHIVE_BYTES,
    max_files: int = _MAX_VERIFICATION_ARCHIVE_FILES,
) -> Iterator[BinaryIO]:
    """Build a disk-backed tar of regular files and dirs only, skipping .git, symlinks, and specials."""
    root = Path(source_dir).resolve(strict=True)
    uid = gid = 65534 if writable else 0
    dir_mode = 0o755 if writable else 0o555
    file_base_mode = 0o644 if writable else 0o444
    total_bytes = entry_count = 0

    with tempfile.TemporaryFile() as fh:
        with tarfile.open(fileobj=fh, mode="w") as archive:
            for rel, dir_fd, files in _iter_safe_regular_tree(root):
                if rel != Path("."):
                    entry_count += 1
                    if entry_count > max_files:
                        raise ValueError(f"Verification archive exceeds file limit ({max_files})")
                dir_info = tarfile.TarInfo(rel.as_posix())
                dir_info.type, dir_info.mode = tarfile.DIRTYPE, dir_mode
                dir_info.uid, dir_info.gid, dir_info.uname, dir_info.gname = uid, gid, "", ""
                archive.addfile(dir_info)
                for filename in files:
                    opened = _open_regular_file(dir_fd, filename)
                    if opened is None:
                        continue
                    src, fmeta = opened
                    with src:
                        entry_count += 1
                        total_bytes += fmeta.st_size
                        if entry_count > max_files:
                            raise ValueError(
                                f"Verification archive exceeds file limit ({max_files})"
                            )
                        if total_bytes > max_total_bytes:
                            raise ValueError(
                                f"Verification archive exceeds size limit ({max_total_bytes} bytes)"
                            )
                        exec_bits = 0o111 if (stat.S_IMODE(fmeta.st_mode) & 0o100) else 0
                        finfo = tarfile.TarInfo((rel / filename).as_posix())
                        finfo.size, finfo.mode = fmeta.st_size, file_base_mode | exec_bits
                        finfo.uid, finfo.gid, finfo.uname, finfo.gname = uid, gid, "", ""
                        archive.addfile(finfo, src)
        fh.seek(0)
        yield fh


def _upload_verification_archives(
    container: Any,
    archive_uploads: Sequence[tuple[str, Path, bool]],
    *,
    require_put_archive: bool,
) -> None:
    put_archive = getattr(container, "put_archive", None)
    if not callable(put_archive):
        if require_put_archive:
            raise docker.errors.DockerException("Container does not support put_archive")
        return
    for dest_path, source_dir, writable in archive_uploads:
        with _build_directory_tar(source_dir, writable=writable) as tar_stream:
            if not put_archive(dest_path, tar_stream):
                raise docker.errors.DockerException(f"Failed to upload archive to {dest_path}")


def _start_local_verification_container(
    client: Any,
    run_kwargs: dict[str, Any],
    *,
    archive_uploads: Sequence[tuple[str, Path, bool]] | None = None,
) -> Any:
    """Verify the allowlisted image exists locally, populate volumes, and start without auto-pull."""
    images_api = getattr(client, "images", None)
    if images_api is not None and callable(getattr(images_api, "get", None)):
        images_api.get(run_kwargs["image"])
    containers_api = getattr(client, "containers", None)
    use_create = isinstance(client, docker.DockerClient) or not callable(
        getattr(containers_api, "run", None)
    )
    container = (
        client.containers.create(**run_kwargs) if use_create else client.containers.run(**run_kwargs)
    )
    try:
        if archive_uploads:
            _upload_verification_archives(container, archive_uploads, require_put_archive=use_create)
        if use_create:
            container.start()
    except Exception:
        _pvs_attr("_remove_verification_container", _remove_verification_container)(
            container, str(run_kwargs.get("name") or ""), "patch verification"
        )
        raise
    return container


def _safe_container_logs(container: Any, *, stdout: bool) -> bytes:
    try:
        data = container.logs(stdout=stdout, stderr=not stdout, tail=2000)
        return data if isinstance(data, bytes) else str(data).encode("utf-8", errors="replace")
    except Exception:
        return b""


def _validate_extra_ro_volumes(
    extra_ro_volumes: Mapping[str, str] | None,
    existing_volumes: Mapping[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Validate optional read-only extra volume mounts without colliding with sandbox mounts."""
    if not extra_ro_volumes:
        return {}
    reserved_targets = ("/workspace", "/tmp", "/shadowlens_poc")
    seen_targets = {spec["bind"] for spec in existing_volumes.values()}
    validated: dict[str, dict[str, str]] = {}
    for source_spec, bind_target in extra_ro_volumes.items():
        if (
            not isinstance(source_spec, str)
            or not source_spec
            or _has_control_chars(source_spec)
            or ":" in source_spec
        ):
            raise ValueError("Invalid read-only volume source")
        if source_spec in existing_volumes or source_spec in validated:
            raise ValueError(f"Duplicate volume source: {source_spec}")
        if (
            not isinstance(bind_target, str)
            or not bind_target
            or _has_control_chars(bind_target)
            or ":" in bind_target
            or not bind_target.startswith("/")
        ):
            raise ValueError("Read-only volume bind target must be a safe absolute path")
        posix = PurePosixPath(bind_target)
        if not posix.is_absolute() or ".." in posix.parts:
            raise ValueError("Read-only volume bind target must not traverse directories")
        norm_target = posix.as_posix()
        if norm_target == "/":
            raise ValueError("Read-only volume bind target must not be '/'")
        if any(
            norm_target == reserved or norm_target.startswith(f"{reserved}/")
            for reserved in reserved_targets
        ):
            raise ValueError(
                f"Read-only volume bind target collides with reserved path: {norm_target}"
            )
        if norm_target in seen_targets:
            raise ValueError(f"Duplicate volume bind target: {norm_target}")
        seen_targets.add(norm_target)
        validated[source_spec] = {"bind": norm_target, "mode": "ro"}
    return validated


def _build_hardened_run_kwargs(
    *,
    image: str,
    command_argv: list[str],
    container_name: str,
    working_dir: str,
    volumes: dict[str, dict[str, str]],
    tmpfs: dict[str, str],
    environment: dict[str, str],
    labels: dict[str, str],
) -> dict[str, Any]:
    ulimits_fn = _pvs_attr("_verification_ulimits", _verification_ulimits)
    return {
        "image": image,
        "entrypoint": [""],
        "command": command_argv,
        "name": container_name,
        "detach": True,
        "init": True,
        "read_only": True,
        "ipc_mode": "private",
        "privileged": False,
        "devices": [],
        "network_mode": "none",
        "user": "65534:65534",
        "mem_limit": "1g",
        "memswap_limit": "1g",
        "nano_cpus": 2_000_000_000,
        "pids_limit": 256,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "ulimits": ulimits_fn(),
        "working_dir": working_dir,
        "volumes": volumes,
        "tmpfs": tmpfs,
        "environment": environment,
        "labels": dict(labels),
    }


def _run_ephemeral_container(
    *,
    docker_client_factory: Callable[[], Any],
    run_kwargs: dict[str, Any],
    ephemeral_volumes: Sequence[tuple[str, dict[str, str]]],
    archive_uploads: Sequence[tuple[str, Path, bool]],
    timeout_seconds: int,
    started: float,
    kind: str,
) -> tuple[str, int | None, int, str, str, str]:
    """Create ephemeral named volumes, upload archives, run container, and always clean up."""
    start_container = _pvs_attr(
        "_start_local_verification_container", _start_local_verification_container
    )
    safe_logs = _pvs_attr("_safe_container_logs", _safe_container_logs)
    truncate_log = _pvs_attr("_truncate_and_redact_log", _truncate_and_redact_log)
    is_timeout = _pvs_attr("_is_wait_timeout_error", _is_wait_timeout_error)
    remove_container = _pvs_attr("_remove_verification_container", _remove_verification_container)

    container_name = str(run_kwargs.get("name") or "")
    client: Any = None
    container: Any = None
    created_volumes: list[tuple[str, Any]] = []
    try:
        try:
            client = docker_client_factory()
            for vol_name, vol_labels in ephemeral_volumes:
                vol_obj = _create_ephemeral_volume(client, vol_name, dict(vol_labels))
                if vol_obj is not None:
                    created_volumes.append((vol_name, vol_obj))
            if start_container is _start_local_verification_container:
                container = start_container(client, run_kwargs, archive_uploads=archive_uploads)
            else:
                container = start_container(client, run_kwargs)
        except (
            docker.errors.ImageNotFound,
            docker.errors.DockerException,
            requests.exceptions.RequestException,
            OSError,
        ) as exc:
            ms = int((time.monotonic() - started) * 1000)
            return "unavailable", None, ms, f"Docker sandbox unavailable: {redact_secrets(str(exc))[:200]}", "", ""

        try:
            wait_result = container.wait(timeout=timeout_seconds)
        except Exception as exc:
            stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
            stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
            ms = int((time.monotonic() - started) * 1000)
            if is_timeout(exc):
                return "timed_out", None, ms, f"Verification timed out after {timeout_seconds}s", stdout_excerpt, stderr_excerpt
            return "unavailable", None, ms, f"Docker sandbox error while waiting: {redact_secrets(str(exc))[:200]}", stdout_excerpt, stderr_excerpt

        exit_code = int(wait_result.get("StatusCode", -1)) if isinstance(wait_result, dict) else -1
        stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
        stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
        return "ok", exit_code, int((time.monotonic() - started) * 1000), "", stdout_excerpt, stderr_excerpt
    finally:
        if container is not None:
            remove_container(container, container_name, kind)
        if created_volumes:
            _remove_ephemeral_volumes(client, created_volumes, kind)
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _resolve_container_workdir(
    copy_root: Path,
    working_subdir: str,
    mount_path: str,
    safe_resolve: Callable[[Path, str], Path],
) -> tuple[str | None, str | None]:
    if working_subdir == ".":
        return mount_path, None
    try:
        host_workdir = safe_resolve(copy_root, working_subdir)
    except ValueError as exc:
        return None, f"Invalid working directory: {redact_secrets(str(exc))}"
    if not host_workdir.is_dir():
        return None, "Configured working_subdir does not exist in workspace"
    return f"{mount_path}/{working_subdir}", None


def _execute_in_temp_workspace(
    *,
    project_id: str,
    source_root: Path,
    patch_text: str,
    docker_image: str | None,
    command_argv: list[str] | None,
    working_subdir: str,
    timeout_seconds: int,
    network_disabled: bool,
    has_profile_or_preset: bool,
    docker_client_factory: Callable[[], Any],
) -> tuple[str, int | None, int, str, str, str]:
    """Copy source to an isolated tempdir, apply patch, and execute allowlisted command in Docker."""
    started = time.monotonic()
    copy_workspace = _pvs_attr("_copy_workspace", _copy_workspace)
    apply_patch = _pvs_attr("apply_unified_patch_strict", apply_unified_patch_strict)
    validate_image = _pvs_attr("validate_docker_image", validate_docker_image)
    safe_resolve = _pvs_attr("_safe_resolve_under_root", _safe_resolve_under_root)
    chmod_copy = _pvs_attr("_chmod_workspace_copy", _chmod_workspace_copy)

    with tempfile.TemporaryDirectory(prefix="shadowlens-pv-") as tmp_root:
        workspace_copy = Path(tmp_root) / "workspace"
        copy_workspace(source_root, workspace_copy)

        applied, patch_msg = apply_patch(workspace_copy, patch_text)
        ms = int((time.monotonic() - started) * 1000)
        if not applied:
            return OUTCOME_PATCH_NOT_APPLICABLE, None, ms, f"Patch could not be applied: {patch_msg}", "", ""
        if not has_profile_or_preset:
            return OUTCOME_NO_TEST_PROFILE, None, ms, "Patch applied cleanly, but no enabled test profile or preset is configured", "", ""
        if not command_argv:
            return OUTCOME_PATCH_APPLIED_NO_TESTS, None, ms, "Patch applied cleanly, but profile defines no test command", "", ""

        assert docker_image is not None
        docker_image = validate_image(docker_image)
        copy_root = workspace_copy.resolve(strict=True)
        container_workdir, workdir_err = _resolve_container_workdir(
            copy_root, working_subdir, "/workspace", safe_resolve
        )
        if container_workdir is None:
            return OUTCOME_REGRESSION_DETECTED, None, int((time.monotonic() - started) * 1000), workdir_err or "Invalid working directory", "", ""

        chmod_copy(workspace_copy)
        del network_disabled  # Networking is unconditionally disabled for verification containers.

        run_hex = uuid.uuid4().hex[:16]
        ws_volume_name = f"shadowlens-pv-{run_hex}"
        managed_labels = _ephemeral_volume_labels("patch-verify", project_id)
        run_kwargs = _build_hardened_run_kwargs(
            image=docker_image,
            command_argv=command_argv,
            container_name=f"shadowlens-patch-verify-{run_hex}",
            working_dir=container_workdir,
            volumes={ws_volume_name: {"bind": "/workspace", "mode": "rw"}},
            tmpfs={"/tmp": "size=128m,rw,nosuid,nodev,mode=1777"},
            environment={"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", "XDG_CACHE_HOME": "/tmp"},
            labels=managed_labels,
        )
        status, exit_code, ms, msg, stdout_excerpt, stderr_excerpt = _run_ephemeral_container(
            docker_client_factory=docker_client_factory,
            run_kwargs=run_kwargs,
            ephemeral_volumes=[(ws_volume_name, managed_labels)],
            archive_uploads=[("/workspace", copy_root, True)],
            timeout_seconds=timeout_seconds,
            started=started,
            kind="patch verification",
        )
        if status == "timed_out":
            return OUTCOME_TIMED_OUT, None, ms, msg, stdout_excerpt, stderr_excerpt
        if status != "ok":
            return OUTCOME_SANDBOX_UNAVAILABLE, None, ms, msg, stdout_excerpt, stderr_excerpt
        if exit_code == 0:
            return OUTCOME_TESTS_PASSED, exit_code, ms, "Patch applied and test suite exited 0", stdout_excerpt, stderr_excerpt
        return OUTCOME_REGRESSION_DETECTED, exit_code, ms, f"Test suite exited with status {exit_code}", stdout_excerpt, stderr_excerpt


def _run_isolated_container(
    *,
    image: str,
    command_argv: list[str],
    workspace_copy: Path,
    working_subdir: str,
    timeout_seconds: int,
    docker_client_factory: Callable[[], Any],
    purpose: str,
    project_id: str | None = None,
    poc_dir: Path | None = None,
    extra_ro_volumes: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    workspace_mount_path: str = "/workspace",
    mount_work_tmpfs: bool = False,
) -> tuple[str, int | None, int, str, str, str]:
    """Execute command_argv in a strictly isolated container with networking unconditionally off."""
    started = time.monotonic()
    validate_image = _pvs_attr("validate_docker_image", validate_docker_image)
    safe_resolve = _pvs_attr("_safe_resolve_under_root", _safe_resolve_under_root)
    validate_ro = _pvs_attr("_validate_extra_ro_volumes", _validate_extra_ro_volumes)

    image = validate_image(image)
    if workspace_mount_path not in {"/workspace", "/work"}:
        raise ValueError(f"Unsupported workspace_mount_path: {workspace_mount_path!r}")
    copy_root = workspace_copy.resolve(strict=True)
    container_workdir, workdir_err = _resolve_container_workdir(
        copy_root, working_subdir, workspace_mount_path, safe_resolve
    )
    if container_workdir is None:
        return "error", None, int((time.monotonic() - started) * 1000), workdir_err or "Invalid working directory", "", ""

    run_hex = uuid.uuid4().hex[:16]
    ws_volume_name = f"shadowlens-dp-{run_hex}"
    labels = _ephemeral_volume_labels(purpose, project_id)
    volumes: dict[str, dict[str, str]] = {
        ws_volume_name: {"bind": workspace_mount_path, "mode": "rw"}
    }
    ephemeral_volumes: list[tuple[str, dict[str, str]]] = [(ws_volume_name, labels)]
    archive_uploads: list[tuple[str, Path, bool]] = [(workspace_mount_path, copy_root, True)]
    if poc_dir is not None:
        poc_root = poc_dir.resolve(strict=True)
        poc_volume_name = f"shadowlens-dp-poc-{run_hex}"
        volumes[poc_volume_name] = {"bind": "/shadowlens_poc", "mode": "rw"}
        ephemeral_volumes.append((poc_volume_name, labels))
        archive_uploads.append(("/shadowlens_poc", poc_root, False))
    volumes.update(validate_ro(extra_ro_volumes, volumes))

    environment: dict[str, str] = {
        "HOME": "/tmp",
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_CACHE_HOME": "/tmp",
        "GOPATH": "/tmp/gopath",
        "GOMODCACHE": "/tmp/gomodcache",
        "GOCACHE": "/tmp/gocache",
        "GOTOOLCHAIN": "local",
    }
    if extra_env:
        environment.update(
            {
                key: val
                for key, val in extra_env.items()
                if (
                    isinstance(key, str)
                    and key
                    and not _has_control_chars(key)
                    and isinstance(val, str)
                    and not _has_control_chars(val)
                )
            }
        )

    tmpfs = {"/tmp": "size=512m,rw,nosuid,nodev,mode=1777"}
    if mount_work_tmpfs and workspace_mount_path == "/workspace":
        tmpfs["/work"] = "size=256m,rw,nosuid,nodev,mode=1777"

    run_kwargs = _build_hardened_run_kwargs(
        image=image,
        command_argv=command_argv,
        container_name=f"shadowlens-dual-proof-{run_hex}",
        working_dir=container_workdir,
        volumes=volumes,
        tmpfs=tmpfs,
        environment=environment,
        labels=labels,
    )
    return _run_ephemeral_container(
        docker_client_factory=docker_client_factory,
        run_kwargs=run_kwargs,
        ephemeral_volumes=ephemeral_volumes,
        archive_uploads=archive_uploads,
        timeout_seconds=timeout_seconds,
        started=started,
        kind="dual-proof",
    )
