"""Hardened temporary workspace copying and isolated Docker container execution."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import docker  # type: ignore[import-untyped]
import docker.errors  # type: ignore[import-untyped]
import requests.exceptions  # type: ignore[import-untyped]
from docker.types import Ulimit  # type: ignore[import-untyped]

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


def _verification_ulimits() -> list[Ulimit]:
    return [
        Ulimit(name="core", soft=0, hard=0),
        Ulimit(name="nofile", soft=_PATCH_VERIFY_MAX_NOFILE, hard=_PATCH_VERIFY_MAX_NOFILE),
        Ulimit(
            name="fsize",
            soft=_PATCH_VERIFY_MAX_FSIZE_BYTES,
            hard=_PATCH_VERIFY_MAX_FSIZE_BYTES,
        ),
    ]


def _copy_workspace(source_root: Path, dest_dir: Path) -> None:
    """Copy regular files and directories only, skipping .git, symlinks, FIFOs, sockets, and devices."""
    root = Path(source_root).resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for folder, dirs, files, dir_fd in os.fwalk(root, follow_symlinks=False):
        rel = Path(folder).relative_to(root)
        target_dir = dest_dir if rel == Path(".") else dest_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        kept_dirs: list[str] = []
        for dirname in dirs:
            if dirname == ".git":
                continue
            try:
                dmeta = os.stat(dirname, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(dmeta.st_mode):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs
        for filename in files:
            if filename == ".git":
                continue
            try:
                meta = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(meta.st_mode):
                continue
            try:
                fd = os.open(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=dir_fd,
                )
            except OSError:
                continue
            with os.fdopen(fd, "rb") as src:
                fmeta = os.fstat(fd)
                if not stat.S_ISREG(fmeta.st_mode):
                    continue
                dst_path = target_dir / filename
                with dst_path.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                mode = stat.S_IMODE(fmeta.st_mode)
                exec_bits = 0o111 if (mode & 0o100) else 0
                os.chmod(dst_path, 0o644 | exec_bits)


def _chmod_workspace_copy(workspace_copy: Path) -> None:
    """Make an isolated temp workspace copy readable/writable by container uid 65534."""
    for dirpath, dirnames, filenames in os.walk(workspace_copy, followlinks=False):
        current = Path(dirpath)
        if not current.is_symlink():
            os.chmod(current, 0o777)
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
                exec_bits = 0o111 if (mode & 0o100) else 0
                os.chmod(fpath, 0o666 | exec_bits)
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
            "Failed to remove %s container %s: %s",
            kind,
            container_name,
            redact_secrets(str(exc)),
        )


def _start_local_verification_container(client: Any, run_kwargs: dict[str, Any]) -> Any:
    """Verify the allowlisted image exists locally and start the container without auto-pull."""
    image = run_kwargs["image"]
    images_api = getattr(client, "images", None)
    if images_api is not None and callable(getattr(images_api, "get", None)):
        images_api.get(image)
    if isinstance(client, docker.DockerClient):
        container = client.containers.create(**run_kwargs)
        try:
            container.start()
        except Exception:
            _pvs_attr("_remove_verification_container", _remove_verification_container)(
                container, str(run_kwargs.get("name") or ""), "patch verification"
            )
            raise
        return container
    return client.containers.run(**run_kwargs)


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
    ulimits_fn = _pvs_attr("_verification_ulimits", _verification_ulimits)
    start_container = _pvs_attr(
        "_start_local_verification_container", _start_local_verification_container
    )
    safe_logs = _pvs_attr("_safe_container_logs", _safe_container_logs)
    truncate_log = _pvs_attr("_truncate_and_redact_log", _truncate_and_redact_log)
    is_timeout = _pvs_attr("_is_wait_timeout_error", _is_wait_timeout_error)
    remove_container = _pvs_attr("_remove_verification_container", _remove_verification_container)

    with tempfile.TemporaryDirectory(prefix="shadowlens-pv-") as tmp_root:
        workspace_copy = Path(tmp_root) / "workspace"
        copy_workspace(source_root, workspace_copy)

        applied, patch_msg = apply_patch(workspace_copy, patch_text)
        duration_ms = int((time.monotonic() - started) * 1000)
        if not applied:
            return (
                OUTCOME_PATCH_NOT_APPLICABLE,
                None,
                duration_ms,
                f"Patch could not be applied: {patch_msg}",
                "",
                "",
            )

        if not has_profile_or_preset:
            return (
                OUTCOME_NO_TEST_PROFILE,
                None,
                duration_ms,
                "Patch applied cleanly, but no enabled test profile or preset is configured",
                "",
                "",
            )

        if not command_argv:
            return (
                OUTCOME_PATCH_APPLIED_NO_TESTS,
                None,
                duration_ms,
                "Patch applied cleanly, but profile defines no test command",
                "",
                "",
            )

        assert docker_image is not None
        docker_image = validate_image(docker_image)
        copy_root = workspace_copy.resolve(strict=True)
        if working_subdir == ".":
            container_workdir = "/workspace"
        else:
            try:
                host_workdir = safe_resolve(copy_root, working_subdir)
            except ValueError as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_REGRESSION_DETECTED,
                    None,
                    duration_ms,
                    f"Invalid working directory: {redact_secrets(str(exc))}",
                    "",
                    "",
                )
            if not host_workdir.is_dir():
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_REGRESSION_DETECTED,
                    None,
                    duration_ms,
                    "Configured working_subdir does not exist in workspace",
                    "",
                    "",
                )
            container_workdir = f"/workspace/{working_subdir}"

        chmod_copy(workspace_copy)

        client: Any = None
        container: Any = None
        container_name = f"shadowlens-patch-verify-{uuid.uuid4().hex[:16]}"
        del network_disabled  # Networking is unconditionally disabled for verification containers.
        run_kwargs: dict[str, Any] = {
            "image": docker_image,
            "entrypoint": [],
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
            "working_dir": container_workdir,
            "volumes": {str(copy_root): {"bind": "/workspace", "mode": "rw"}},
            "tmpfs": {"/tmp": "size=128m,rw,nosuid,nodev,mode=1777"},
            "environment": {
                "HOME": "/tmp",
                "PYTHONDONTWRITEBYTECODE": "1",
                "XDG_CACHE_HOME": "/tmp",
            },
            "labels": {
                "shadowlens.managed": "true",
                "shadowlens.purpose": "patch-verify",
                "shadowlens.project_id": project_id,
            },
        }

        try:
            try:
                client = docker_client_factory()
                container = start_container(client, run_kwargs)
            except (
                docker.errors.ImageNotFound,
                docker.errors.DockerException,
                requests.exceptions.RequestException,
                OSError,
            ) as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                return (
                    OUTCOME_SANDBOX_UNAVAILABLE,
                    None,
                    duration_ms,
                    f"Docker sandbox unavailable: {redact_secrets(str(exc))[:200]}",
                    "",
                    "",
                )

            try:
                wait_result = container.wait(timeout=timeout_seconds)
            except Exception as exc:
                stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
                stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
                duration_ms = int((time.monotonic() - started) * 1000)
                if is_timeout(exc):
                    return (
                        OUTCOME_TIMED_OUT,
                        None,
                        duration_ms,
                        f"Verification timed out after {timeout_seconds}s",
                        stdout_excerpt,
                        stderr_excerpt,
                    )
                return (
                    OUTCOME_SANDBOX_UNAVAILABLE,
                    None,
                    duration_ms,
                    f"Docker sandbox error while waiting: {redact_secrets(str(exc))[:200]}",
                    stdout_excerpt,
                    stderr_excerpt,
                )

            exit_code = (
                int(wait_result.get("StatusCode", -1)) if isinstance(wait_result, dict) else -1
            )
            stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
            stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
            duration_ms = int((time.monotonic() - started) * 1000)

            if exit_code == 0:
                return (
                    OUTCOME_TESTS_PASSED,
                    exit_code,
                    duration_ms,
                    "Patch applied and test suite exited 0",
                    stdout_excerpt,
                    stderr_excerpt,
                )
            return (
                OUTCOME_REGRESSION_DETECTED,
                exit_code,
                duration_ms,
                f"Test suite exited with status {exit_code}",
                stdout_excerpt,
                stderr_excerpt,
            )
        finally:
            if container is not None:
                remove_container(container, container_name, "patch verification")
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass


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
    ulimits_fn = _pvs_attr("_verification_ulimits", _verification_ulimits)
    start_container = _pvs_attr(
        "_start_local_verification_container", _start_local_verification_container
    )
    safe_logs = _pvs_attr("_safe_container_logs", _safe_container_logs)
    truncate_log = _pvs_attr("_truncate_and_redact_log", _truncate_and_redact_log)
    is_timeout = _pvs_attr("_is_wait_timeout_error", _is_wait_timeout_error)
    remove_container = _pvs_attr("_remove_verification_container", _remove_verification_container)

    image = validate_image(image)
    if workspace_mount_path not in {"/workspace", "/work"}:
        raise ValueError(f"Unsupported workspace_mount_path: {workspace_mount_path!r}")
    copy_root = workspace_copy.resolve(strict=True)
    if working_subdir == ".":
        container_workdir = workspace_mount_path
    else:
        try:
            host_workdir = safe_resolve(copy_root, working_subdir)
        except ValueError as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "error",
                None,
                duration_ms,
                f"Invalid working directory: {redact_secrets(str(exc))}",
                "",
                "",
            )
        if not host_workdir.is_dir():
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "error",
                None,
                duration_ms,
                "Configured working_subdir does not exist in workspace",
                "",
                "",
            )
        container_workdir = f"{workspace_mount_path}/{working_subdir}"

    volumes: dict[str, dict[str, str]] = {
        str(copy_root): {"bind": workspace_mount_path, "mode": "rw"}
    }
    if poc_dir is not None:
        volumes[str(poc_dir.resolve(strict=True))] = {"bind": "/shadowlens_poc", "mode": "ro"}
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
        for key, val in extra_env.items():
            if not isinstance(key, str) or not key or _has_control_chars(key):
                continue
            if not isinstance(val, str) or _has_control_chars(val):
                continue
            environment[key] = val

    labels = {"shadowlens.managed": "true", "shadowlens.purpose": purpose}
    if project_id:
        labels["shadowlens.project_id"] = project_id

    tmpfs = {"/tmp": "size=512m,rw,nosuid,nodev,mode=1777"}
    if mount_work_tmpfs and workspace_mount_path == "/workspace":
        tmpfs["/work"] = "size=256m,rw,nosuid,nodev,mode=1777"

    container_name = f"shadowlens-dual-proof-{uuid.uuid4().hex[:16]}"
    run_kwargs: dict[str, Any] = {
        "image": image,
        "entrypoint": [],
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
        "working_dir": container_workdir,
        "volumes": volumes,
        "tmpfs": tmpfs,
        "environment": environment,
        "labels": labels,
    }

    client: Any = None
    container: Any = None
    try:
        try:
            client = docker_client_factory()
            container = start_container(client, run_kwargs)
        except (
            docker.errors.ImageNotFound,
            docker.errors.DockerException,
            requests.exceptions.RequestException,
            OSError,
        ) as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            return (
                "unavailable",
                None,
                duration_ms,
                f"Docker sandbox unavailable: {redact_secrets(str(exc))[:200]}",
                "",
                "",
            )

        try:
            wait_result = container.wait(timeout=timeout_seconds)
        except Exception as exc:
            stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
            stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
            duration_ms = int((time.monotonic() - started) * 1000)
            if is_timeout(exc):
                return (
                    "timed_out",
                    None,
                    duration_ms,
                    f"Verification timed out after {timeout_seconds}s",
                    stdout_excerpt,
                    stderr_excerpt,
                )
            return (
                "unavailable",
                None,
                duration_ms,
                f"Docker sandbox error while waiting: {redact_secrets(str(exc))[:200]}",
                stdout_excerpt,
                stderr_excerpt,
            )

        exit_code = int(wait_result.get("StatusCode", -1)) if isinstance(wait_result, dict) else -1
        stdout_excerpt = truncate_log(safe_logs(container, stdout=True))
        stderr_excerpt = truncate_log(safe_logs(container, stdout=False))
        duration_ms = int((time.monotonic() - started) * 1000)
        return "ok", exit_code, duration_ms, "", stdout_excerpt, stderr_excerpt
    finally:
        if container is not None:
            remove_container(container, container_name, "dual-proof")
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
