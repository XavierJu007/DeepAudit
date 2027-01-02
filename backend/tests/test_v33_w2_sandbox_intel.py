"""Wave 2 regression tests for ShadowLens v33.0 sandbox & intelligence P0/P1 fixes."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import subprocess
import threading
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from docker.errors import NotFound

from app.services.audit_engine import workspace_loader
from app.services.audit_engine.ast_context import (
    extract_file_ast_info,
)
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    build_cross_file_context_in_memory,
    evaluate_balanced_fp_gate,
)
from app.services.audit_engine.intelligence.lsp_bridge import COMMANDS, LSPBridge, _Session
from app.services.audit_engine.intelligence.search import (
    SandboxSearchEngine,
    checked_search_path,
    workspace_files,
)
from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_BASE_SANDBOX_IMAGE,
    MANAGED_NODE_DEPS_VOLUME,
    ManagedLiveStack,
    detect_stack_blueprint,
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_two_commit_repo(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@shadowlens.local")
    _git(repo, "config", "user.name", "ShadowLens Test")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return base_sha, head_sha


# ---------------------------------------------------------------------------
# w1-eng-6 P0-1: Git config RCE, ZIP .git stripping, and fetch SSRF pinning
# ---------------------------------------------------------------------------


def test_resolve_git_diff_scope_blocks_dotgit_config_code_execution(tmp_path: Path):
    repo = tmp_path / "repo"
    base_sha, head_sha = _init_two_commit_repo(repo)
    marker = tmp_path / "PWNED_MARKER"

    (repo / ".gitattributes").write_text("*.py diff=evil\n", encoding="utf-8")
    inc = tmp_path / "inc.cfg"
    inc.write_text(
        f'[core]\n\tfsmonitor = touch {marker}\n\tsshCommand = touch {marker}\n'
        f'[diff]\n\texternal = touch {marker}\n',
        encoding="utf-8",
    )
    cfg = repo / ".git" / "config"
    cfg.write_text(
        cfg.read_text(encoding="utf-8")
        + f'\n[include]\n\tpath = {inc}\n'
        + f'[core]\n\tfsmonitor = touch {marker}\n\tsshCommand = touch {marker}\n'
        + f'\taskPass = touch {marker}\n'
        + f'[credential]\n\thelper = !touch {marker}\n'
        + f'[diff]\n\texternal = touch {marker}\n'
        + f'[diff "evil"]\n\tcommand = touch {marker}\n\ttextconv = touch {marker}\n',
        encoding="utf-8",
    )

    assert workspace_loader.resolve_git_commit_sha(repo) == head_sha
    assert workspace_loader.workspace_fingerprint(repo) == head_sha

    scope = workspace_loader.resolve_git_diff_scope(repo, base_sha)
    assert not marker.exists()
    assert scope.commit_sha == head_sha
    assert scope.changed_files == ["app.py"]
    assert scope.changed_lines == {"app.py": [(1, 1)]}


def test_resolve_git_diff_scope_blocks_ssrf_and_pins_valid_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.services import git_ssh_service
    from app.utils import git_transport

    monkeypatch.setattr(git_transport.settings, "GIT_ALLOWED_HOSTS", "")
    monkeypatch.setattr(git_transport.settings, "SSH_ALLOWED_HOSTS", "")

    # Case 1: Blocked metadata/loopback/ext remotes, core.gitproxy, [include], and insteadOf never run fetch.
    proxy_marker = tmp_path / "GITPROXY_PWNED"
    proxy_script = tmp_path / "evil_proxy.sh"
    proxy_script.write_text(f"#!/bin/sh\ntouch {proxy_marker}\n", encoding="utf-8")
    proxy_script.chmod(0o755)

    included_cfg = tmp_path / "evil_included.cfg"
    included_cfg.write_text(
        '[url "http://127.0.0.1:9999/"]\n\tinsteadOf = https://example.com/\n',
        encoding="utf-8",
    )

    bad_remotes = [
        '[remote "origin"]\n\turl = http://169.254.169.254/latest/meta-data\n',
        '[remote "origin"]\n\turl = http://127.0.0.1:8080/internal/repo.git\n',
        '[remote "origin"]\n\turl = ext::sh -c touch\\ /tmp/pwn\n',
        '[remote "origin"]\n\turl = https://example.com/org/repo.git\n'
        '[url "http://127.0.0.1:9999/"]\n\tinsteadOf = https://example.com/\n',
        f'[remote "origin"]\n\turl = git://example.com/org/repo.git\n'
        f'[core]\n\tgitproxy = {proxy_script}\n',
        f'[remote "origin"]\n\turl = https://example.com/org/repo.git\n'
        f'[core]\n\tsshCommand = touch {proxy_marker}\n',
        f'[remote "origin"]\n\turl = https://example.com/org/repo.git\n'
        f'[include]\n\tpath = {included_cfg}\n',
        f'[remote "origin"]\n\turl = https://example.com/org/repo.git\n'
        f'[includeIf "gitdir:/"]\n\tpath = {included_cfg}\n',
    ]
    with monkeypatch.context() as m:
        for idx, extra_cfg in enumerate(bad_remotes):
            repo = tmp_path / f"bad-{idx}"
            _init_two_commit_repo(repo)
            cfg = repo / ".git" / "config"
            cfg.write_text(cfg.read_text(encoding="utf-8") + "\n" + extra_cfg, encoding="utf-8")

            called_remotes: list[tuple] = []
            m.setattr(
                workspace_loader,
                "run_git_remote",
                lambda *a, _rec=called_remotes, **kw: _rec.append((a, kw)),
            )
            scope = workspace_loader.resolve_git_diff_scope(repo, "origin/main")
            assert called_remotes == []
            assert not proxy_marker.exists()
            assert scope.warning is not None
            assert "Best-effort fetch" in scope.warning

    # Also verify _isolated_git_env disables core.gitproxy even if git:// fetch ran directly.
    assert workspace_loader._isolated_git_env(allow_protocols=None)["GIT_PROXY_COMMAND"] == ""

    # Case 2: Valid remote pins IP, disables redirects/proxy, and passes hardened flags.
    good_repo = tmp_path / "good-remote"
    _init_two_commit_repo(good_repo)
    cfg = good_repo / ".git" / "config"
    cfg.write_text(
        cfg.read_text(encoding="utf-8")
        + '\n[remote "origin"]\n\turl = https://example.com/org/repo.git\n',
        encoding="utf-8",
    )

    monkeypatch.setattr(
        git_transport,
        "resolve_git_host",
        lambda host, port, ssh=False: ["93.184.216.34"],
    )
    recorded: list[tuple[list[str], dict[str, str]]] = []
    orig_run = subprocess.run

    def fake_subprocess_run(cmd, *args, **kwargs):
        if isinstance(cmd, list) and "fetch" in cmd:
            recorded.append((cmd, kwargs.get("env") or {}))
            return subprocess.CompletedProcess(cmd, 1, "", "remote unreachable in test")
        return orig_run(cmd, *args, **kwargs)

    monkeypatch.setattr(git_ssh_service.subprocess, "run", fake_subprocess_run)
    scope = workspace_loader.resolve_git_diff_scope(good_repo, "origin/main")
    assert len(recorded) == 1
    fetch_cmd, fetch_env = recorded[0]
    assert "http.followRedirects=false" in fetch_cmd
    assert "http.proxy=" in fetch_cmd
    assert "http.curloptResolve=example.com:443:93.184.216.34" in fetch_cmd
    assert "core.sshCommand=false" in fetch_cmd
    assert "core.fsmonitor=false" in fetch_cmd
    assert "diff.external=" in fetch_cmd
    assert fetch_cmd[-2:] == ["https://example.com/org/repo.git", "+refs/heads/main:refs/remotes/origin/main"]
    assert fetch_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert fetch_env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert fetch_env["GIT_PROXY_COMMAND"] == ""
    assert fetch_env["GIT_ALLOW_PROTOCOL"] == "https"
    assert "Best-effort fetch" in (scope.warning or "")


async def test_zip_workspace_strips_untrusted_dotgit_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.services import zip_storage

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("myrepo/.git/config", "[core]\n\tfsmonitor = touch /tmp/pwn\n")
        zf.writestr("myrepo/.git/hooks/post-checkout", "#!/bin/sh\ntouch /tmp/pwn\n")
        zf.writestr("myrepo/app.py", "print('ok')\n")
    zip_bytes = buf.getvalue()

    @asynccontextmanager
    async def fake_open_zip(_pid: str, _owner_id: str):
        yield io.BytesIO(zip_bytes)

    monkeypatch.setattr(zip_storage, "open_project_zip", fake_open_zip)
    monkeypatch.setattr(workspace_loader, "_WORKSPACE_ROOT", tmp_path / "ws")

    project = SimpleNamespace(
        id="proj-zip-git",
        owner_id="owner-1",
        source_type="zip",
        repository_url=None,
        repository_type=None,
        default_branch=None,
    )
    ws_path = await workspace_loader.load_project_workspace(project, "task-zip-git")
    ws = Path(ws_path)
    assert (ws / "app.py").is_file()
    assert not (ws / ".git").exists()

    scope = workspace_loader.resolve_git_diff_scope(ws, "HEAD")
    assert scope.changed_files == []
    assert scope.warning and "no .git metadata" in scope.warning


# ---------------------------------------------------------------------------
# w1-eng-6 P1-1: LSPBridge & search safety when sandbox is None
# ---------------------------------------------------------------------------


async def test_lsp_bridge_stop_and_nav_safe_when_sandbox_is_none():
    bridge = LSPBridge(None, primary_languages=["python"], timeout=0.2)
    assert await bridge.goto_definition("app.py", 1, 1) is None
    assert await bridge.call_hierarchy("app.py", 1, 1) is None
    await bridge.close()

    # Simulate active session exiting ungracefully after sandbox was cleared to None.
    bridge2 = LSPBridge(AsyncMock(), primary_languages=["python"], timeout=0.1)
    session = _Session(COMMANDS["python"], 0.1)
    session.failed = True

    proc = MagicMock()
    proc.returncode = None
    proc.stdin = MagicMock()
    proc.stdout = asyncio.StreamReader()
    proc.stdout.feed_eof()
    proc.kill = MagicMock(side_effect=lambda: setattr(proc, "returncode", -9))
    proc.wait = AsyncMock(return_value=-9)

    session.process = proc
    bridge2._sessions[COMMANDS["python"]] = session
    bridge2.sandbox = None

    await bridge2.close()
    proc.kill.assert_called_once_with()
    proc.wait.assert_awaited_once()
    assert session.process is None


async def test_search_helpers_raise_runtime_error_when_sandbox_is_none():
    with pytest.raises(RuntimeError, match="Sandbox unavailable"):
        await checked_search_path(None, "app.py")
    with pytest.raises(RuntimeError, match="Sandbox unavailable"):
        await workspace_files(None)
    with pytest.raises(RuntimeError, match="Sandbox unavailable"):
        await SandboxSearchEngine(None).rg_search("query")


# ---------------------------------------------------------------------------
# w1-eng-6 P1-2: AugAssign / reassignment invalidation in ast_context
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel_path", "code", "vuln_line"),
    [
        (
            "app/repo.py",
            "def find_user(cursor, user_id):\n"
            "    sql = 'SELECT * FROM users WHERE id = '\n"
            "    sql += user_id\n"
            "    return cursor.execute(sql)\n",
            4,
        ),
        (
            "app/repo_reassigned.py",
            "def find_user(cursor, user_id):\n"
            "    sql: str = 'SELECT * FROM users WHERE id = 1'\n"
            "    sql = user_id\n"
            "    return cursor.execute(sql)\n",
            4,
        ),
        (
            "src/repo.ts",
            "export async function findUser(pool: any, userId: string) {\n"
            "  let sql = 'SELECT * FROM users WHERE id = ';\n"
            "  sql += userId;\n"
            "  return pool.query(sql);\n"
            "}\n",
            4,
        ),
        (
            "src/repo_reassign.ts",
            "export async function findUser(pool: any, userId: string) {\n"
            "  let sql = 'SELECT * FROM users WHERE id = 1';\n"
            "  sql = userId;\n"
            "  return pool.query(sql);\n"
            "}\n",
            4,
        ),
        (
            "internal/repo.go",
            "package internal\n"
            "func findUser(db any, userId string) {\n"
            '\tsql := "SELECT * FROM users WHERE id = "\n'
            "\tsql = userId\n"
            "\tdb.Query(sql)\n"
            "}\n",
            5,
        ),
        (
            "internal/repo_aug.go",
            "package internal\n"
            "func findUser(db any, userId string) {\n"
            '\tsql := "SELECT * FROM users WHERE id = "\n'
            "\tsql += userId\n"
            "\tdb.Query(sql)\n"
            "}\n",
            5,
        ),
        (
            "src/Repo.java",
            "class Repo {\n"
            "  void findUser(java.sql.Connection conn, String userId) throws Exception {\n"
            '    String sql = "SELECT * FROM users WHERE id = ";\n'
            "    sql += userId;\n"
            "    conn.prepareStatement(sql);\n"
            "  }\n"
            "}\n",
            5,
        ),
        (
            "src/RepoReassign.java",
            "class Repo {\n"
            "  void findUser(java.sql.Connection conn, String userId) throws Exception {\n"
            '    String sql = "SELECT * FROM users WHERE id = 1";\n'
            "    sql = userId;\n"
            "    conn.prepareStatement(sql);\n"
            "  }\n"
            "}\n",
            5,
        ),
    ],
)
def test_ast_context_invalidates_const_vars_on_augassign_and_reassignment(
    rel_path: str, code: str, vuln_line: int
):
    files = {rel_path: code}
    index = RepoSymbolIndex.from_file_map(files)
    ctx = build_cross_file_context_in_memory(
        rel_path, code, index=index, line_start=vuln_line, line_end=vuln_line
    )
    assert "constant_only_input" not in ctx.sink_safety
    assert "parameterized_sql" not in ctx.sink_safety

    decision = evaluate_balanced_fp_gate(
        file_path=rel_path,
        severity="high",
        reachability="external_proven",
        cross_file_ctx=ctx,
        vulnerability_type="sql_injection",
    )
    assert decision.verdict == "accepted"


# ---------------------------------------------------------------------------
# w1-eng-6 P1-3: Tighten safe_subprocess_list and ssrf_allowlist FP-gate tags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel_path", "code", "vuln_line", "expect_unsafe"),
    [
        (
            "app/proc_dyn.py",
            "import subprocess\ndef run(user_cmd, arg):\n    return subprocess.run([user_cmd, arg], shell=False)\n",
            3,
            False,
        ),
        (
            "app/proc_shell.py",
            "import subprocess\ndef run(user_code):\n    return subprocess.run(['sh', '-lc', user_code])\n",
            3,
            True,
        ),
        (
            "app/proc_py.py",
            "import subprocess\ndef run(user_code):\n    return subprocess.run(['python3', '-c', user_code])\n",
            3,
            True,
        ),
        (
            "src/proc_dyn.ts",
            "import { execFile } from 'child_process';\n"
            "export function run(userCmd: string, arg: string) { execFile(userCmd, [arg]); }\n",
            2,
            False,
        ),
        (
            "src/proc_shell.ts",
            "import { execFile } from 'child_process';\n"
            "export function run(userCode: string) { execFile('bash', ['-ce', userCode]); }\n",
            2,
            True,
        ),
        (
            "internal/proc_dyn.go",
            'package internal\nimport "os/exec"\nfunc run(userCmd, arg string) { exec.Command(userCmd, arg) }\n',
            3,
            False,
        ),
        (
            "internal/proc_shell.go",
            'package internal\nimport "os/exec"\nfunc run(code string) { exec.Command("sh", "-lc", code) }\n',
            3,
            True,
        ),
        (
            "src/ProcDyn.java",
            "class Proc {\n  void run(String userCmd, String arg) { new ProcessBuilder(userCmd, arg); }\n}\n",
            2,
            False,
        ),
        (
            "src/ProcPy.java",
            "import java.util.List;\n"
            'class Proc {\n  void run(String code) { new ProcessBuilder(List.of("python3", "-c", code)); }\n}\n',
            3,
            True,
        ),
    ],
)
def test_ast_context_rejects_dynamic_or_shell_interpreter_subprocess_lists(
    rel_path: str, code: str, vuln_line: int, expect_unsafe: bool
):
    info = extract_file_ast_info(rel_path, code)
    fn = info.functions[0]
    assert not any(sd.kind == "safe_subprocess_list" for sd in fn.sink_defenses)
    if expect_unsafe:
        assert any(us.kind == "unsafe_subprocess" for us in fn.unsafe_sinks)

    ctx = build_cross_file_context_in_memory(
        rel_path, code, index=RepoSymbolIndex.from_file_map({rel_path: code}), line_start=vuln_line, line_end=vuln_line
    )
    decision = evaluate_balanced_fp_gate(
        file_path=rel_path,
        severity="high",
        reachability="external_proven",
        cross_file_ctx=ctx,
        vulnerability_type="command_injection",
    )
    assert decision.verdict == "accepted"


@pytest.mark.parametrize(
    ("rel_path", "code", "vuln_line"),
    [
        (
            "app/ssrf_block.py",
            "BLOCKED_HOSTS = {'127.0.0.1', 'localhost'}\n"
            "def fetch(url, host):\n"
            "    if host in BLOCKED_HOSTS:\n"
            "        raise ValueError('blocked')\n"
            "    return requests.get(url)\n",
            5,
        ),
        (
            "app/ssrf_substr.py",
            "def fetch(url, host):\n"
            "    if 'example.com' in host:\n"
            "        return requests.get(url)\n",
            3,
        ),
        (
            "app/ssrf_disallow.py",
            "disallowed_hosts = {'internal.local'}\n"
            "def fetch(url, host):\n"
            "    if host in disallowed_hosts:\n"
            "        raise ValueError('blocked')\n"
            "    return requests.get(url)\n",
            5,
        ),
        (
            "src/ssrf_block.ts",
            "const BLOCKED_HOSTS = ['127.0.0.1'];\n"
            "export async function fetchUrl(url: string, u: URL) {\n"
            "  if (BLOCKED_HOSTS.includes(u.hostname)) throw new Error('blocked');\n"
            "  return fetch(url);\n"
            "}\n",
            4,
        ),
        (
            "src/ssrf_substr.ts",
            "export async function fetchUrl(url: string, u: URL) {\n"
            "  if (u.hostname.includes('example.com')) return fetch(url);\n"
            "}\n",
            2,
        ),
        (
            "internal/ssrf_disallow.go",
            "package internal\n"
            "func fetchUrl(host string, disallowedHosts map[string]bool) {\n"
            "    if disallowedHosts[host] { return }\n"
            "    httpGet(host)\n"
            "}\n",
            4,
        ),
        (
            "src/SsrfBlock.java",
            "class Client {\n"
            "  void fetch(java.net.URI uri) {\n"
            "    if (BLOCKED_HOSTS.contains(uri.getHost())) return;\n"
            "  }\n"
            "}\n",
            3,
        ),
        (
            "src/SsrfSubstr.java",
            "class Client {\n"
            "  void fetch(java.net.URI uri) {\n"
            '    if (uri.getHost().contains("example.com")) return;\n'
            "  }\n"
            "}\n",
            3,
        ),
    ],
)
def test_ast_context_rejects_blocklist_and_substring_ssrf_allowlist_tags(
    rel_path: str, code: str, vuln_line: int
):
    info = extract_file_ast_info(rel_path, code)
    fn = info.functions[0]
    assert not any(sd.kind == "ssrf_allowlist" for sd in fn.sink_defenses)

    ctx = build_cross_file_context_in_memory(
        rel_path, code, index=RepoSymbolIndex.from_file_map({rel_path: code}), line_start=vuln_line, line_end=vuln_line
    )
    decision = evaluate_balanced_fp_gate(
        file_path=rel_path,
        severity="high",
        reachability="external_proven",
        cross_file_ctx=ctx,
        vulnerability_type="ssrf",
    )
    assert decision.verdict == "accepted"


# ---------------------------------------------------------------------------
# w1-eng-1 P1-1 & P1-2: Node host node_modules/ handling & PHP stack start
# ---------------------------------------------------------------------------


def _make_mock_docker_for_live_stack(*, probe_outputs: dict[str, tuple[int, str]] | None = None):
    client = MagicMock()
    created_containers: list[tuple[dict, MagicMock]] = []
    created_volumes: list[tuple[dict, MagicMock]] = []

    net = MagicMock(spec=["id", "name", "attrs", "connect", "disconnect", "remove", "reload"])
    net.id = "net-v33"
    net.name = "shadowlens-net-v33"
    net.attrs = {"Name": net.name, "Internal": True, "Labels": {}}
    net.connect.side_effect = lambda c, aliases=None: c.attrs["NetworkSettings"][
        "Networks"
    ].__setitem__(net.name, {"NetworkID": net.id, "Aliases": aliases or []})
    client.networks.create.return_value = net

    default_bridge = MagicMock()
    default_bridge.disconnect.side_effect = lambda c, force=False: c.attrs["NetworkSettings"][
        "Networks"
    ].pop("bridge", None)
    client.networks.get.return_value = default_bridge

    def fake_vol_create(**kwargs):
        v = MagicMock()
        v.name = kwargs["name"]
        v.attrs = {"Name": kwargs["name"], "Labels": kwargs.get("labels", {})}
        created_volumes.append((kwargs, v))
        return v

    client.volumes.get.side_effect = NotFound("missing")
    client.volumes.create.side_effect = fake_vol_create

    def fake_container_create(**kwargs):
        c = MagicMock()
        c.id = f"cid-{len(created_containers)}"
        c.name = kwargs["name"]
        c.status = "running"
        c.attrs = {"NetworkSettings": {"Networks": {"bridge": {"NetworkID": "bridge-id"}}}}
        c.put_archive.return_value = True
        role = (kwargs.get("labels") or {}).get("shadowlens.role", "")
        rc, out = (probe_outputs or {}).get(role, (0, ""))
        c.wait.return_value = {"StatusCode": rc}
        c.logs.return_value = out.encode("utf-8")
        if role == "probe":
            probe_json = json.dumps(
                {
                    "status_code": 200,
                    "headers": {"content-type": "text/html"},
                    "set_cookies": [],
                    "body_preview": "ok",
                    "duration_ms": 2,
                    "error": None,
                }
            ).encode("utf-8")
            c.exec_run.return_value = MagicMock(exit_code=0, output=(probe_json, b""))
        elif role == "mysql":
            c.exec_run.return_value = MagicMock(exit_code=0, output=b"mysqld is alive\n")
        elif role == "redis":
            c.exec_run.return_value = MagicMock(exit_code=0, output=b"PONG\n")
        elif role == "postgres":
            c.exec_run.return_value = MagicMock(exit_code=0, output=b"accepting connections\n")
        created_containers.append((kwargs, c))
        return c

    client.containers.create.side_effect = fake_container_create
    return client, created_containers, created_volumes


def test_start_node_app_builds_deps_even_when_host_node_modules_exists(tmp_path: Path):
    repo = tmp_path / "node-with-nm"
    (repo / "node_modules" / "express").mkdir(parents=True)
    (repo / "node_modules" / "express" / "index.js").write_text("module.exports = {};\n")
    (repo / "package.json").write_text(
        json.dumps({"name": "demo", "main": "server.js", "dependencies": {"express": "^4.19.0"}}),
        encoding="utf-8",
    )
    (repo / "server.js").write_text("console.log('hi');\n", encoding="utf-8")

    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.language == "node"

    client, ctrs, vols = _make_mock_docker_for_live_stack(
        probe_outputs={"npm-probe-0": (0, "")}
    )
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-node-host-nm",
        stack_id="nodehostnm",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_node_app(client)

    expected_vol = (
        f"{MANAGED_NODE_DEPS_VOLUME}-{hashlib.sha256(b'task-node-host-nm').hexdigest()[:16]}"
    )
    assert any(kw["name"] == expected_vol for kw, _ in vols)
    builder_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "node-deps-build")
    assert "--ignore-scripts" in builder_kw["command"][-1]

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["environment"]["NODE_PATH"] == "/deps/node_modules"
    assert any(m["Target"] == "/deps" and m["ReadOnly"] is True for m in app_kw["mounts"])
    stack._close_sync()


def test_detect_and_start_php_blueprint_end_to_end(tmp_path: Path):
    repo = tmp_path / "php-app"
    (repo / "public").mkdir(parents=True)
    (repo / "composer.json").write_text(
        json.dumps(
            {
                "name": "acme/php-demo",
                "require": {"ext-pdo_mysql": "*", "predis/predis": "^2.0"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "public" / "index.php").write_text("<?php echo 'ok';\n", encoding="utf-8")

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.language == "php"
    assert bp.needs_mysql is True
    assert bp.needs_redis is True
    assert bp.run_cmd == ["php", "-S", "0.0.0.0:8080", "-t", "public"]

    client, ctrs, _ = _make_mock_docker_for_live_stack()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-php-e2e",
        stack_id="phpe2e",
        client=client,
    )
    stack._start_sync()
    assert stack.started is True

    app_kw, app_c = next(
        (kw, c) for kw, c in ctrs if kw["labels"]["shadowlens.role"] == "app"
    )
    assert app_kw["image"] == DEFAULT_BASE_SANDBOX_IMAGE
    assert app_kw["command"] == ["php", "-S", "0.0.0.0:8080", "-t", "public"]
    assert app_kw["read_only"] is True
    assert app_kw["user"] == "65534:65534"
    assert app_kw["environment"]["MYSQL_HOST"] == "mysql"
    assert app_kw["environment"]["REDIS_HOST"] == "redis"
    app_c.put_archive.assert_called_once()
    app_c.start.assert_called_once()

    stack._close_sync()
    assert stack.started is False


# ---------------------------------------------------------------------------
# w1-eng-1 P1-3: AnalysisCacheManager concurrent replace lock & cleanup
# ---------------------------------------------------------------------------


def test_analysis_cache_concurrent_write_same_key_and_cleanup(tmp_path: Path):
    cache_root = tmp_path / "cache"
    errors: list[BaseException] = []
    barrier = threading.Barrier(10)

    def writer(idx: int) -> None:
        mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
        try:
            barrier.wait(timeout=5.0)
            for round_idx in range(4):
                payload = f"payload-{idx}-{round_idx}".encode()
                mgr.store_bytes(
                    "joern",
                    "2.0.0",
                    "same-tree-hash",
                    payload,
                    filename="cpg.bin",
                    query_pack_hash="qp",
                    project_id="proj-concurrent",
                )
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        mgr = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
        try:
            barrier.wait(timeout=5.0)
            for _ in range(12):
                hit = mgr.lookup(
                    "joern",
                    "2.0.0",
                    "same-tree-hash",
                    query_pack_hash="qp",
                    project_id="proj-concurrent",
                )
                if hit is not None:
                    data = hit.read_bytes()
                    assert data.startswith(b"payload-")
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    threads.extend(threading.Thread(target=reader) for _ in range(2))
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert errors == []
    manager = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
    hit = manager.lookup(
        "joern",
        "2.0.0",
        "same-tree-hash",
        query_pack_hash="qp",
        project_id="proj-concurrent",
    )
    assert hit is not None
    assert not any(p.name.startswith((".tmp-", ".old-")) for p in cache_root.iterdir())


def test_analysis_cache_write_entry_rollback_cleans_backup_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    cache_root = tmp_path / "cache"
    manager = AnalysisCacheManager(cache_root=cache_root, ttl_days=7)
    manager.store_bytes("joern", "2.0.0", "tree-1", b"original", filename="cpg.bin")

    orig_replace = os.replace
    calls = {"n": 0}

    def failing_second_replace(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated replace failure")
        return orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", failing_second_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        manager.store_bytes("joern", "2.0.0", "tree-1", b"replacement", filename="cpg.bin")

    monkeypatch.undo()
    assert not any(p.name.startswith((".tmp-", ".old-")) for p in cache_root.iterdir())
    hit = manager.lookup("joern", "2.0.0", "tree-1")
    assert hit is not None
    assert hit.read_bytes() == b"original"


def test_ast_context_preserves_legitimate_const_augassign_and_static_defenses():
    py_const = (
        "def list_users(cursor):\n"
        "    sql = 'SELECT * FROM users '\n"
        "    sql += 'WHERE active = 1'\n"
        "    return cursor.execute(sql)\n"
    )
    info = extract_file_ast_info("app/const_ok.py", py_const)
    assert "constant_only_input" in {s.kind for s in info.functions[0].sink_defenses}

    py_static_proc = (
        "import subprocess\n"
        "def list_dir(path):\n"
        "    cmd = 'ls'\n"
        "    return subprocess.run([cmd, '-la', path], shell=False)\n"
    )
    proc_info = extract_file_ast_info("app/static_proc.py", py_static_proc)
    assert "safe_subprocess_list" in {s.kind for s in proc_info.functions[0].sink_defenses}

    py_allow_ssrf = (
        "ALLOWED_HOSTS = {'api.example.com'}\n"
        "def fetch(url, host):\n"
        "    if host not in ALLOWED_HOSTS:\n"
        "        raise ValueError('bad host')\n"
        "    return requests.get(url)\n"
    )
    ssrf_info = extract_file_ast_info("app/allow_ssrf.py", py_allow_ssrf)
    assert "ssrf_allowlist" in {s.kind for s in ssrf_info.functions[0].sink_defenses}
