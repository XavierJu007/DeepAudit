"""Security-hardened workspace loader for ZIP and Git repository projects."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote, unquote, urlparse

from app.models.project import Project
from app.services.archive import MAX_ARCHIVE_BYTES, ArchiveError, extract_zip
from app.services.git_ssh_service import (
    GitSSHOperations,
    is_valid_branch_name,
    run_git_clone,
    run_git_remote,
)
from app.utils.async_utils import prepare_in_thread
from app.utils.git_transport import git_http_client, gitblit_http_remote
from app.utils.git_transport import validate_git_url as validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import basic_auth_header, bitbucket_git_credentials, parse_repository_url

logger = logging.getLogger(__name__)
_WORKSPACE_ROOT = Path("/tmp/deepaudit")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_HARDENED_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.sshCommand=false",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "core.askPass=",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.fd.allow=never",
)
_UNSAFE_GIT_ENV_KEYS: frozenset[str] = frozenset(
    {
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_PROXY_COMMAND",
    }
)
_UNSAFE_LOCAL_CONFIG_KEY_RE = re.compile(
    r"^(?:"
    r"include\.path"
    r"|includeif\..+"
    r"|core\.(?:gitproxy|fsmonitor|sshcommand|askpass|hookspath)"
    r"|credential(?:\..+)?\.helper"
    r"|diff\.external"
    r"|diff\..+\.(?:command|textconv)"
    r"|url\..*\.(?:insteadof|pushinsteadof)"
    r"|http\.(?:.*\.)?(?:proxy|followredirects)"
    r"|remote\..*\.(?:proxy|vcs|uploadpack|receivepack)"
    r")$"
)


def _isolated_git_env(*, allow_protocols: str | None = "") -> dict[str, str]:
    """Build a sanitized environment that blocks user/system git config and hook overrides."""
    env = {k: v for k, v in os.environ.items() if k not in _UNSAFE_GIT_ENV_KEYS}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_PROXY_COMMAND"] = ""
    if allow_protocols is not None:
        env["GIT_ALLOW_PROTOCOL"] = allow_protocols
    return env


def _strip_untrusted_git_metadata(destination: str | Path) -> None:
    """Remove any `.git` files or directories extracted from untrusted ZIP archives."""
    dest = Path(destination)
    for dirpath, dirnames, filenames in os.walk(dest, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname.casefold() == ".git":
                target = current / dname
                if target.is_symlink():
                    with suppress(OSError):
                        target.unlink(missing_ok=True)
                else:
                    shutil.rmtree(target, ignore_errors=True)
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in filenames:
            if fname.casefold() == ".git":
                with suppress(OSError):
                    (current / fname).unlink(missing_ok=True)


@dataclass
class DiffScope:
    diff_base: str
    commit_sha: str | None
    changed_files: list[str]
    changed_lines: dict[str, list[tuple[int, int]]]
    warning: str | None = None


def _validate_git_ref(ref: str) -> str:
    """Validate a git ref/SHA strictly to prevent option and shell injection."""
    if not isinstance(ref, str):
        raise ValueError("Invalid git ref: expected string")
    if (
        not ref
        or len(ref) > 256
        or "\x00" in ref
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref)
        or ref.startswith(("-", ".", "/"))
        or ref.endswith((".", "/"))
        or ".." in ref
        or "//" in ref
        or "@{" in ref
        or not re.fullmatch(r"[A-Za-z0-9._/\-]+", ref)
    ):
        raise ValueError("Invalid git ref format")
    parts = ref.split("/")
    if any(not part or part.startswith(".") or part.endswith(".lock") for part in parts):
        raise ValueError("Invalid git ref segment")
    return ref


def resolve_git_commit_sha(root: Path) -> str | None:
    """Return the full HEAD commit SHA when root contains git metadata, else None."""
    if not (root / ".git").exists():
        return None
    git_bin = shutil.which("git")
    if git_bin is None:
        return None
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(root), *_HARDENED_GIT_FLAGS, "rev-parse", "--verify", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            env=_isolated_git_env(),
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip().lower()
    return sha if _GIT_SHA_RE.fullmatch(sha) else None


def resolve_git_diff_scope(root: Path, diff_base: str) -> DiffScope:
    """Compute changed files and line intervals between diff_base and HEAD."""
    base = _validate_git_ref(diff_base)
    commit_sha = resolve_git_commit_sha(root)
    if not (root / ".git").exists():
        return DiffScope(
            diff_base=base,
            commit_sha=commit_sha,
            changed_files=[],
            changed_lines={},
            warning="Repository has no .git metadata; diff scope unavailable.",
        )

    def _run_git(args: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
        git_bin = shutil.which("git")
        if git_bin is None:
            raise FileNotFoundError("git executable not found")
        return subprocess.run(
            [git_bin, "-C", str(root), *_HARDENED_GIT_FLAGS, *args],
            check=False,
            capture_output=True,
            text=True,
            env=_isolated_git_env(),
            timeout=timeout,
        )

    warning: str | None = None
    try:
        verify = _run_git(["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"], timeout=10)
        if verify.returncode != 0:
            if base.startswith("origin/"):
                branch = base[len("origin/") :]
                refspec = f"+refs/heads/{branch}:refs/remotes/origin/{branch}"
            else:
                refspec = base
            cfg_proc = _run_git(["config", "--local", "--includes", "-z", "--list"], timeout=10)
            origin_url = ""
            unsafe_transport = cfg_proc.returncode != 0
            if cfg_proc.returncode == 0:
                for entry in cfg_proc.stdout.split("\x00"):
                    if not entry:
                        continue
                    key, _, value = entry.partition("\n")
                    key_low = key.strip().lower()
                    if _UNSAFE_LOCAL_CONFIG_KEY_RE.match(key_low):
                        unsafe_transport = True
                        break
                    if key_low == "remote.origin.url":
                        origin_url = value.strip()
            if unsafe_transport:
                warning = (
                    f"Best-effort fetch for diff base '{base}' skipped: "
                    "untrusted git transport configuration."
                )
            elif not origin_url:
                warning = (
                    f"Best-effort fetch for diff base '{base}' skipped: "
                    "no origin remote configured."
                )
            elif not validate_git_url(origin_url):
                warning = (
                    f"Best-effort fetch for diff base '{base}' blocked: "
                    "untrusted origin remote URL."
                )
            else:
                try:
                    fetch_env = _isolated_git_env(allow_protocols=None)
                    fetch_env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes"
                    fetched = run_git_remote(
                        [
                            "git",
                            "-C",
                            str(root),
                            *_HARDENED_GIT_FLAGS,
                            "fetch",
                            "--no-tags",
                            "--depth=50",
                            "--",
                        ],
                        origin_url,
                        refspec,
                        env=fetch_env,
                        timeout=30,
                    )
                    if fetched.returncode != 0:
                        detail = redact_secrets((fetched.stderr or "").strip())[:200]
                        warning = f"Best-effort fetch for diff base '{base}' failed: {detail}"
                except ValueError as exc:
                    warning = (
                        f"Best-effort fetch for diff base '{base}' blocked: "
                        f"{redact_secrets(str(exc))[:200]}"
                    )

        diff_proc = _run_git(
            [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=0",
                "--no-color",
                f"{base}...HEAD",
                "--",
            ]
        )
        if diff_proc.returncode != 0:
            diff_proc = _run_git(
                [
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--unified=0",
                    "--no-color",
                    f"{base}..HEAD",
                    "--",
                ]
            )
        if diff_proc.returncode != 0:
            detail = redact_secrets((diff_proc.stderr or "").strip())[:200]
            return DiffScope(
                diff_base=base,
                commit_sha=commit_sha,
                changed_files=[],
                changed_lines={},
                warning=warning or f"Unable to compute git diff against '{base}': {detail}",
            )
    except (OSError, subprocess.SubprocessError) as exc:
        return DiffScope(
            diff_base=base,
            commit_sha=commit_sha,
            changed_files=[],
            changed_lines={},
            warning=f"Git diff failed for '{base}': {redact_secrets(str(exc))[:200]}",
        )

    resolved_root = root.resolve()
    changed_lines: dict[str, list[tuple[int, int]]] = {}
    changed_set: set[str] = set()
    current_file: str | None = None

    for raw_line in diff_proc.stdout.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            if not target or target.startswith("/") or ".." in Path(target).parts:
                current_file = None
                continue
            candidate = (resolved_root / target).resolve()
            if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
                current_file = None
                continue
            rel = candidate.relative_to(resolved_root).as_posix()
            current_file = rel
            changed_set.add(rel)
            changed_lines.setdefault(rel, [])
        elif raw_line.startswith("@@ ") and current_file is not None:
            match = _DIFF_HUNK_RE.match(raw_line)
            if not match:
                continue
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count <= 0:
                continue
            changed_lines[current_file].append((start, start + count - 1))

    return DiffScope(
        diff_base=base,
        commit_sha=commit_sha,
        changed_files=sorted(changed_set),
        changed_lines=changed_lines,
        warning=warning,
    )


def _extract_workspace(
    archive: BinaryIO,
    destination: str,
    with_fingerprint: bool,
    *,
    cancel_check: Callable[[], bool],
) -> str | None:
    digest = sha256()
    if with_fingerprint:
        archive.seek(0)
        while chunk := archive.read(1024 * 1024):
            if cancel_check():
                raise asyncio.CancelledError
            digest.update(chunk)
        archive.seek(0)
    with zipfile.ZipFile(archive, "r") as zip_ref:
        extract_zip(zip_ref, destination, cancel_check=cancel_check)
    _strip_untrusted_git_metadata(destination)
    return digest.hexdigest() if with_fingerprint else None


def _extract_workspace_path(
    zip_path: str,
    destination: str,
    *,
    cancel_check: Callable[[], bool],
) -> str | None:
    with open(zip_path, "rb") as archive:
        return _extract_workspace(archive, destination, False, cancel_check=cancel_check)


def workspace_fingerprint(root: Path) -> str:
    """Identify a checkout, or the contents of a directory supplied by a custom loader."""
    if (root / ".git").exists():
        git_bin = shutil.which("git")
        if git_bin is None:
            raise FileNotFoundError("git executable not found")
        head = subprocess.run(
            [git_bin, "-C", str(root), *_HARDENED_GIT_FLAGS, "rev-parse", "--verify", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            env=_isolated_git_env(),
            timeout=10,
        ).stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
            raise ValueError("Invalid Git HEAD")
        return head
    digest = sha256()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            content = sha256(os.fsencode(os.readlink(path))).digest()
            kind = b"link"
        elif path.is_file():
            file_hash = sha256()
            with path.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    file_hash.update(chunk)
            content, kind = file_hash.digest(), b"file"
        else:
            continue
        digest.update(kind + b"\0" + os.fsencode(path.relative_to(root)) + b"\0" + content)
    return digest.hexdigest()


def validate_branch_name(branch: str) -> bool:
    """Validate Git branch ref safety (prevents path traversal and flag injection)."""
    return bool(branch and len(branch) <= 256 and branch.isascii() and is_valid_branch_name(branch))


async def load_project_workspace(
    project: Project,
    task_id: str,
    *,
    branch_name: str | None = None,
    github_token: str | None = None,
    gitlab_token: str | None = None,
    gitea_token: str | None = None,
    bitbucket_token: str | None = None,
    gitblit_token: str | None = None,
    ssh_private_key: str | None = None,
    cancel_check: Callable[[], bool] | None = None,
    git_clone_fn: Callable[..., subprocess.CompletedProcess[str]] = run_git_clone,
    with_fingerprint: bool = False,
    workspace_id: str | None = None,
) -> str | tuple[str, str]:
    """Materialize a project's ZIP archive or Git repository into an isolated task directory."""

    def check_cancelled() -> None:
        if cancel_check and cancel_check():
            raise asyncio.CancelledError("任务已取消")

    base_path = f"{_WORKSPACE_ROOT}/{workspace_id or task_id}"
    if os.path.exists(base_path):
        shutil.rmtree(base_path)
    os.makedirs(base_path, exist_ok=True)
    check_cancelled()
    fingerprint = None

    if project.source_type == "zip":
        from app.services.zip_storage import open_project_zip

        try:
            check_cancelled()
            async with open_project_zip(project.id, project.owner_id) as archive:
                fingerprint = await prepare_in_thread(
                    _extract_workspace,
                    archive,
                    base_path,
                    with_fingerprint,
                    cancel_check=cancel_check,
                )
            logger.info("Extracted ZIP project %s to %s", project.id, base_path)
        except FileNotFoundError:
            raise RuntimeError(f"项目 ZIP 文件不存在: {project.id}") from None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Failed to extract ZIP for project %s: %s", project.id, exc)
            raise RuntimeError(f"无法解压项目文件: {exc}") from exc

    elif project.source_type == "repository" and project.repository_url:
        repo_url = project.repository_url
        repo_type = project.repository_type or "other"
        is_ssh_url = GitSSHOperations.is_ssh_url(repo_url)
        repo_info = None
        origin = ""
        url_credentials = None
        git_env = None
        if repo_url.lower().startswith(("http://", "https://")) and repo_type in (
            "github",
            "gitlab",
            "gitea",
            "bitbucket",
        ):
            repo_info = parse_repository_url(repo_url, repo_type)
        if repo_type == "gitblit" and not is_ssh_url:
            repo_url, git_env = await asyncio.to_thread(
                gitblit_http_remote, repo_url, gitblit_token
            )
        elif not await asyncio.to_thread(validate_git_url, repo_url, repo_type):
            raise RuntimeError("无效或未获授权的仓库 URL")
        if repo_type == "gitblit" and is_ssh_url and not ssh_private_key:
            raise RuntimeError("请先配置 SSH 密钥")
        if repo_info:
            origin = repo_info["server_url"]
            parsed = urlparse(repo_url)
            if parsed.username is not None:
                url_credentials = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}"
            if repo_type == "bitbucket":
                repo_url = f"{origin}/{repo_info['project_path']}.git"
            else:
                repo_url = parsed._replace(netloc=urlparse(origin).netloc).geturl()

        branches_to_try: list[str] = []
        if branch_name:
            if not validate_branch_name(branch_name):
                raise RuntimeError(f"无效的分支名称: {branch_name}")
            branches_to_try.append(branch_name)
        elif project.default_branch and validate_branch_name(project.default_branch):
            branches_to_try.append(project.default_branch)
        if not branch_name:
            for fallback in ("main", "master"):
                if fallback not in branches_to_try:
                    branches_to_try.append(fallback)

        download_success = False
        last_error = ""

        # Pinned repository audits need the commit of the actual checkout. A branch
        # archive has no Git object database and its ZIP encoding can change.
        if not with_fingerprint and repo_info and repo_type in ("github", "gitlab"):
            for branch in branches_to_try:
                check_cancelled()
                if os.path.exists(base_path) and os.listdir(base_path):
                    shutil.rmtree(base_path)
                os.makedirs(base_path, exist_ok=True)

                if repo_type == "github":
                    owner, repo = repo_info["owner"], repo_info["repo"]
                    zip_url = f"https://github.com/{owner}/{repo}/archive/refs/heads/{branch}.zip"
                    headers = {"Authorization": f"token {github_token}"} if github_token else {}
                else:
                    project_path = quote(repo_info["project_path"], safe="")
                    zip_url = f"{origin}/api/v4/projects/{project_path}/repository/archive.zip?sha={branch}"
                    headers = {"PRIVATE-TOKEN": gitlab_token} if gitlab_token else {}

                zip_temp_path: str | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        prefix="deepaudit-repo-", suffix=".zip", delete=False
                    ) as tmp:
                        zip_temp_path = tmp.name

                    async with git_http_client(timeout=60.0) as client:
                        request = client.build_request("GET", zip_url, headers=headers)
                        resp = await client.send(request, stream=True)
                        try:
                            redirect = resp.next_request
                            if (
                                repo_type == "github"
                                and redirect is not None
                                and redirect.url.scheme == "https"
                                and redirect.url.host == "codeload.github.com"
                                and redirect.url.port is None
                                and not redirect.url.userinfo
                            ):
                                await resp.aclose()
                                resp = await client.send(
                                    client.build_request("GET", redirect.url), stream=True
                                )
                            if resp.status_code != 200:
                                last_error = f"HTTP {resp.status_code}"
                                continue
                            received = 0
                            target = await asyncio.to_thread(open, zip_temp_path, "wb")
                            try:
                                async for chunk in resp.aiter_bytes(64 * 1024):
                                    received += len(chunk)
                                    if received > MAX_ARCHIVE_BYTES:
                                        raise ArchiveError("仓库压缩包超过 500 MB 上限")
                                    await asyncio.to_thread(target.write, chunk)
                            finally:
                                await asyncio.to_thread(target.close)
                        finally:
                            await resp.aclose()

                    check_cancelled()
                    await prepare_in_thread(
                        _extract_workspace_path,
                        zip_temp_path,
                        base_path,
                        cancel_check=cancel_check,
                    )
                    download_success = True
                    break
                except (ArchiveError, asyncio.CancelledError):
                    raise
                except Exception as exc:
                    last_error = str(exc)
                    logger.warning("ZIP archive download failed (branch %s): %s", branch, exc)
                finally:
                    if zip_temp_path:
                        Path(zip_temp_path).unlink(missing_ok=True)

        # Strategy 2: shallow git clone with origin-scoped auth headers
        if not download_success:
            try:
                git_check = await asyncio.to_thread(
                    subprocess.run, ["git", "--version"], capture_output=True, text=True, timeout=10
                )
                if git_check.returncode != 0:
                    raise RuntimeError("Git 未安装，无法克隆仓库。")
            except FileNotFoundError as exc:
                raise RuntimeError("Git 未安装，无法克隆仓库。") from exc
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("Git 检测超时") from exc

            git_command = ["git", "-c", "http.followRedirects=false"]
            if repo_info:
                credentials = {
                    "github": f"x-access-token:{github_token}" if github_token else None,
                    "gitlab": f"oauth2:{gitlab_token}" if gitlab_token else None,
                    "gitea": f"{gitea_token}:" if gitea_token else None,
                    "bitbucket": bitbucket_git_credentials(bitbucket_token)
                    if bitbucket_token
                    else None,
                }
                credential = credentials[repo_type] or url_credentials
                if credential:
                    git_env = {
                        **os.environ,
                        "DEEPAUDIT_GIT_AUTH": f"Authorization: {basic_auth_header(credential)}",
                    }
                    git_command.append(
                        f"--config-env=http.{origin}/.extraHeader=DEEPAUDIT_GIT_AUTH"
                    )

            for branch in branches_to_try:
                check_cancelled()
                if os.path.exists(base_path) and os.listdir(base_path):
                    shutil.rmtree(base_path)
                    os.makedirs(base_path, exist_ok=True)
                try:
                    if is_ssh_url and ssh_private_key:
                        res = await prepare_in_thread(
                            GitSSHOperations.clone_repo_with_ssh,
                            repo_url,
                            ssh_private_key,
                            base_path,
                            branch,
                        )
                        if res.get("success"):
                            download_success = True
                            break
                        last_error = res.get("message", "SSH 克隆失败")
                    else:
                        clone_res = await prepare_in_thread(
                            git_clone_fn,
                            [
                                *git_command,
                                "clone",
                                "--depth",
                                "1",
                                "--branch",
                                branch,
                                "--",
                                repo_url,
                                base_path,
                            ],
                            env=git_env,
                            timeout=120,
                        )
                        if clone_res.returncode == 0:
                            download_success = True
                            break
                        last_error = clone_res.stderr or ""
                except subprocess.TimeoutExpired:
                    last_error = f"克隆分支 {branch} 超时"
                except asyncio.CancelledError:
                    raise

            if not download_success and not branch_name:
                check_cancelled()
                if os.path.exists(base_path) and os.listdir(base_path):
                    shutil.rmtree(base_path)
                    os.makedirs(base_path, exist_ok=True)
                try:
                    if is_ssh_url and ssh_private_key:
                        res = await prepare_in_thread(
                            GitSSHOperations.clone_repo_with_ssh,
                            repo_url,
                            ssh_private_key,
                            base_path,
                        )
                        if res.get("success"):
                            download_success = True
                        else:
                            last_error = res.get("message", "SSH 克隆失败")
                    else:
                        clone_res = await prepare_in_thread(
                            git_clone_fn,
                            [*git_command, "clone", "--depth", "1", "--", repo_url, base_path],
                            env=git_env,
                            timeout=120,
                        )
                        if clone_res.returncode == 0:
                            download_success = True
                        else:
                            last_error = clone_res.stderr or ""
                except subprocess.TimeoutExpired:
                    last_error = "克隆超时"
                except asyncio.CancelledError:
                    raise

        if not download_success:
            if "Authentication failed" in last_error or "401" in last_error:
                raise RuntimeError("认证失败，请检查仓库凭据配置")
            if "not found" in last_error.lower() or "404" in last_error:
                raise RuntimeError("仓库不存在或无访问权限")
            if "Could not resolve host" in last_error:
                raise RuntimeError("无法解析主机名，请检查网络连接")
            if "Permission denied" in last_error or "403" in last_error:
                raise RuntimeError("无访问权限，请检查仓库权限或 Token")
            if repo_type == "bitbucket":
                # Remote Git errors can echo the Authorization header.
                raise RuntimeError("无法克隆 Bitbucket 仓库，请检查仓库地址、分支和访问权限")
            if repo_type == "gitblit":
                raise RuntimeError("Gitblit 克隆失败，请检查分支、仓库地址与访问权限")
            raise RuntimeError(f"克隆仓库失败: {last_error[:200]}")

    if not os.listdir(base_path):
        raise RuntimeError(f"项目目录为空，可能是克隆/解压失败: {base_path}")

    items = os.listdir(base_path)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = os.path.join(base_path, real_items[0])
        if not os.path.islink(single_item) and os.path.isdir(single_item):
            base_path = single_item

    if with_fingerprint:
        return base_path, fingerprint or await asyncio.to_thread(
            workspace_fingerprint, Path(base_path)
        )
    return base_path


def cleanup_workspace(task_id: str) -> None:
    """Remove the temporary workspace directory created for a task."""
    shutil.rmtree(_WORKSPACE_ROOT / task_id, ignore_errors=True)
