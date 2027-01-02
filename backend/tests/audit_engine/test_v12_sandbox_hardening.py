"""Unit and LIVE Docker containment tests for Wave 12B sandbox hardening."""

from __future__ import annotations

import errno
import io
import json
import os
import tarfile
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
import yaml
from docker.errors import DockerException, ImageNotFound
from docker.types import Ulimit

from app.services import patch_verification_service
from app.services.audit_engine.intelligence.backends.joern import _JOERN_ENV, JoernBackend
from app.services.audit_engine.sandbox import (
    PersistentSandbox,
    SandboxProfile,
    SandboxSpec,
    _work_files,
)
from app.services.audit_engine.sandbox._workspace import (
    MAX_ARCHIVE_FILES,
    MAX_ARCHIVE_TOTAL_BYTES,
    project_archive,
)
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sast.runner import _GOSEC_ENV

REPO_ROOT = Path(__file__).resolve().parents[3]


def _require_docker_image(image: str):
    try:
        client = create_docker_client(timeout=15)
        client.ping()
    except DockerException as exc:
        pytest.skip(f"Docker daemon unavailable: {exc}")
    try:
        client.images.get(image)
    except ImageNotFound:
        client.close()
        pytest.skip(f"Required Docker image missing locally: {image}")
    return client


def _ulimit_map(ulimits: list[Ulimit] | list[dict]) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for entry in ulimits:
        if isinstance(entry, dict):
            out[entry["Name"]] = (int(entry["Soft"]), int(entry["Hard"]))
        else:
            out[entry.name] = (int(entry.soft), int(entry.hard))
    return out


# ---------------------------------------------------------------------------
# 1. Unit tests: defaults, hardening kwargs, env-secret filter, archive caps,
#    work_files, patch_verification_service, and docker-compose.hardened.yml
# ---------------------------------------------------------------------------


def test_sandbox_spec_defaults_read_only_root_true():
    spec = SandboxSpec(task_id="v12b-default")
    assert spec.read_only_root is True
    assert spec.network_mode == "none"


async def test_persistent_sandbox_create_enforces_hardening_kwargs_and_abs_chmod(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('ok')\n", encoding="utf-8")
    client = MagicMock()
    container = client.containers.create.return_value
    container.put_archive.return_value = True
    container.exec_run.return_value = (0, b"")

    spec = SandboxSpec(task_id="v12b-create-kwargs")
    sandbox = PersistentSandbox(spec, client=client)
    await sandbox.start(tmp_path)
    try:
        kwargs = client.containers.create.call_args.kwargs
        assert kwargs["read_only"] is True
        assert kwargs["init"] is True
        assert kwargs["network_mode"] == "none"
        assert kwargs["ipc_mode"] == "private"
        assert kwargs["privileged"] is False
        assert kwargs["devices"] == []
        assert kwargs["user"] == "1000:1000"
        assert kwargs["cap_drop"] == ["ALL"]
        assert kwargs["security_opt"] == ["no-new-privileges:true"]
        assert kwargs["mem_limit"] == spec.memory_limit
        assert kwargs["memswap_limit"] == spec.memory_limit

        tmpfs = kwargs["tmpfs"]
        assert tmpfs["/work"] == "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=256m"
        assert tmpfs["/tmp"] == "rw,nosuid,nodev,mode=1777,size=256m"
        assert tmpfs["/var/tmp"] == "rw,exec,nosuid,nodev,mode=1777,size=256m"
        assert tmpfs["/home/sandbox"] == "rw,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=64m"

        ulimits = _ulimit_map(kwargs["ulimits"])
        assert ulimits == {
            "core": (0, 0),
            "nofile": (1024, 1024),
            "fsize": (268_435_456, 268_435_456),
        }

        container.exec_run.assert_called_once_with(
            ["/bin/chmod", "0555", "/workspace"],
            user="0:0",
        )
    finally:
        await sandbox.close()


@pytest.mark.parametrize(
    "blocked_key",
    [
        "SECRET_KEY",
        "secret_key",
        "JWT_SECRET",
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "database_url",
        "REDIS_PASSWORD",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GITHUB_TOKEN",
        "GITLAB_TOKEN",
        "DOCKER_HOST",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "CUSTOM_SERVICE_TOKEN",
        "STRIPE_API_KEY",
    ],
)
async def test_exec_env_filter_blocks_host_secrets_before_docker(blocked_key: str):
    client = MagicMock()
    sandbox = PersistentSandbox(SandboxSpec(task_id="env-deny"), client=client)
    with pytest.raises(ValueError, match="Blocked sensitive host environment variable"):
        await sandbox.exec(["echo", "hi"], env={blocked_key: "super-secret"})
    client.api.exec_create.assert_not_called()


def test_exec_env_filter_allows_legitimate_tool_env_vars():
    from app.services.audit_engine.sandbox.manager import _validate_exec_env

    legit = {
        "PYTHONPATH": "/workspace",
        "NODE_PATH": "/workspace/node_modules",
        "GOCACHE": "/tmp/gocache",
        "GOMODCACHE": "/tmp/gomodcache",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTOOLCHAIN": "local",
        "GOMAXPROCS": "2",
        "GOFLAGS": "'-gcflags=all=-N -l'",
        "JAVA_TOOL_OPTIONS": "-Djava.io.tmpdir=/var/tmp",
        "TMPDIR": "/var/tmp",
        "HOME": "/home/sandbox",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "TERM": "xterm-256color",
    }
    assert _validate_exec_env(legit) == legit
    assert _validate_exec_env(None) is None


def test_workspace_archive_rejects_size_and_file_bombs_and_skips_symlinks_and_fifos(tmp_path: Path):
    assert MAX_ARCHIVE_TOTAL_BYTES == 512 * 1024 * 1024
    assert MAX_ARCHIVE_FILES == 50_000

    # 1. Symlink + FIFO skip test
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "host_secret.txt"
    outside.write_text("TOP_SECRET_HOST_DATA", encoding="utf-8")
    outside_dir = tmp_path / "host_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.txt").write_text("LEAK", encoding="utf-8")

    (repo / "legit.py").write_text("print('ok')\n", encoding="utf-8")
    (repo / "link_file.txt").symlink_to(outside)
    (repo / "link_dir").symlink_to(outside_dir)
    (repo / "dangling").symlink_to(tmp_path / "nonexistent")
    os.mkfifo(repo / "trap.fifo")

    with project_archive(repo, ()) as fh, tarfile.open(fileobj=fh) as tar:
        names = sorted(m.name for m in tar.getmembers())
    assert "legit.py" in names
    assert all(
        bad not in names
        for bad in ("link_file.txt", "link_dir", "link_dir/leak.txt", "dangling", "trap.fifo")
    )

    # 2. Total byte cap bomb
    byte_bomb = tmp_path / "byte_bomb"
    byte_bomb.mkdir()
    (byte_bomb / "a.txt").write_bytes(b"A" * 600)
    (byte_bomb / "b.txt").write_bytes(b"B" * 600)
    with pytest.raises(ValueError, match="maximum total size"):
        with project_archive(byte_bomb, (), max_total_bytes=1024):
            pass

    # 3. File count / inode bomb
    inode_bomb = tmp_path / "inode_bomb"
    inode_bomb.mkdir()
    for i in range(6):
        (inode_bomb / f"f{i}.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="maximum file count"):
        with project_archive(inode_bomb, (), max_files=5):
            pass


def test_work_files_rejects_symlinks_fifos_and_hardlinks(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")

    (work / "sym_file").symlink_to(outside)
    (work / "sym_dir").symlink_to(tmp_path)
    os.mkfifo(work / "pipe.fifo")
    real_file = work / "real.txt"
    real_file.write_text("hello", encoding="utf-8")
    os.link(real_file, work / "hardlink.txt")

    for bad_path in ("sym_file", "sym_dir/secret.txt", "pipe.fifo"):
        with pytest.raises(ValueError):
            _work_files.transfer(str(work), bad_path, io.BytesIO(b"x"), write=True, expected_size=1)
        with pytest.raises(ValueError):
            _work_files.transfer(str(work), bad_path, io.BytesIO(), write=False)

    with pytest.raises(ValueError, match="single link"):
        _work_files.transfer(str(work), "hardlink.txt", io.BytesIO(), write=False)


def test_patch_verification_safe_copy_and_hardened_container_kwargs(tmp_path: Path):
    # Verify zero symlinks=True remains in patch_verification_service.py or patch_verify_service_pkg/*.py
    svc_file = Path(patch_verification_service.__file__)
    pkg_files = sorted(svc_file.with_name("patch_verify_service_pkg").rglob("*.py"))
    assert pkg_files, "Expected patch_verify_service_pkg/*.py modules"
    for source_path in [svc_file, *pkg_files]:
        assert "symlinks=True" not in source_path.read_text(encoding="utf-8"), (
            f"Forbidden symlinks=True found in {source_path}"
        )

    # Verify _copy_workspace skips symlinks, dir symlinks, dangling symlinks, FIFOs, and .git
    src = tmp_path / "src"
    src.mkdir()
    (src / ".git").mkdir()
    (src / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (src / "sub").mkdir()
    (src / "sub" / "app.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "host.key"
    outside.write_text("PRIVATE", encoding="utf-8")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.txt").write_text("LEAK", encoding="utf-8")

    (src / "evil_link.py").symlink_to(outside)
    (src / "evil_dir").symlink_to(outside_dir)
    (src / "dangling").symlink_to(tmp_path / "missing")
    os.mkfifo(src / "evil.fifo")

    dst = tmp_path / "dst"
    patch_verification_service._copy_workspace(src, dst)
    assert (dst / "sub" / "app.py").read_text(encoding="utf-8") == "x = 1\n"
    assert not (dst / ".git").exists()
    assert not (dst / "evil_link.py").exists() and not (dst / "evil_link.py").is_symlink()
    assert not (dst / "evil_dir").exists() and not (dst / "evil_dir").is_symlink()
    assert not (dst / "dangling").exists() and not (dst / "dangling").is_symlink()
    assert not (dst / "evil.fifo").exists()

    # Verify hardened container run kwargs on BOTH patch verification & dual-proof sites
    fake_container = MagicMock()
    fake_container.wait.return_value = {"StatusCode": 0}
    fake_container.logs.return_value = b"ok"
    fake_client = MagicMock()
    fake_client.containers.run.return_value = fake_container

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

    outcome, code, *_ = patch_verification_service._execute_in_temp_workspace(
        project_id="p-harden",
        source_root=repo,
        patch_text="--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
        docker_image="python:3.12-slim-bookworm",
        command_argv=["pytest", "-q"],
        working_subdir=".",
        timeout_seconds=10,
        network_disabled=True,
        has_profile_or_preset=True,
        docker_client_factory=lambda: fake_client,
    )
    assert outcome == patch_verification_service.OUTCOME_TESTS_PASSED and code == 0
    pv_kwargs = fake_client.containers.run.call_args.kwargs
    fake_container.remove.assert_called_once_with(force=True, v=True)

    fake_container.reset_mock()
    fake_client.reset_mock()
    status, code2, *_ = patch_verification_service._run_isolated_container(
        image="python:3.12-slim-bookworm",
        command_argv=["python3", "/shadowlens_poc/poc.py"],
        workspace_copy=repo,
        working_subdir=".",
        timeout_seconds=10,
        docker_client_factory=lambda: fake_client,
        purpose="dual-proof-before",
    )
    assert status == "ok" and code2 == 0
    dp_kwargs = fake_client.containers.run.call_args.kwargs
    fake_container.remove.assert_called_once_with(force=True, v=True)

    for kwargs in (pv_kwargs, dp_kwargs):
        assert kwargs["read_only"] is True
        assert kwargs["init"] is True
        assert kwargs["ipc_mode"] == "private"
        assert kwargs["privileged"] is False
        assert kwargs["memswap_limit"] == "1g"
        assert kwargs["security_opt"] == ["no-new-privileges:true"]
        assert kwargs["cap_drop"] == ["ALL"]
        assert _ulimit_map(kwargs["ulimits"]) == {
            "core": (0, 0),
            "nofile": (1024, 1024),
            "fsize": (134_217_728, 134_217_728),
        }
    assert pv_kwargs["tmpfs"] == {"/tmp": "size=128m,rw,nosuid,nodev,mode=1777"}
    assert dp_kwargs["tmpfs"] == {"/tmp": "size=512m,rw,nosuid,nodev,mode=1777"}


def test_docker_compose_hardened_yaml_least_privilege_socket_proxy():
    compose_path = REPO_ROOT / "docker-compose.hardened.yml"
    assert compose_path.is_file()
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    proxy = data["services"]["docker-socket-proxy"]
    assert proxy["build"]["context"] == "./docker/socket-proxy"
    assert (REPO_ROOT / "docker" / "socket-proxy" / "proxy.py").is_file()
    assert (REPO_ROOT / "docker" / "socket-proxy" / "Dockerfile").is_file()
    assert proxy["read_only"] is True
    assert proxy["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in proxy["security_opt"]
    assert "ports" not in proxy
    assert proxy["networks"] == ["docker-proxy-internal"]
    env = proxy.get("environment") or {}
    assert "PRIVILEGED" not in env

    net = data["networks"]["docker-proxy-internal"]
    assert net["driver"] == "bridge"
    assert net["internal"] is True

    assert "ports" not in data["services"]["db"]
    assert "ports" not in data["services"]["redis"]

    backend = data["services"]["backend"]
    backend_vols = backend.get("volumes") or []
    assert all("/var/run/docker.sock" not in str(v) for v in backend_vols)
    backend_env = backend.get("environment") or []
    assert any("DOCKER_HOST=tcp://docker-socket-proxy:2375" == str(item) for item in backend_env)
    assert any(str(item).startswith("SECRET_KEY=${SECRET_KEY:?") for item in backend_env)
    assert "healthcheck" in backend
    assert data["services"]["frontend"]["depends_on"]["backend"]["condition"] == "service_healthy"


# ---------------------------------------------------------------------------
# 2. LIVE Docker defensive containment + normal workload tests
# ---------------------------------------------------------------------------


def _assert_no_leaked_task_resources(client, task_id: str) -> None:
    assert client.containers.list(all=True, filters={"label": f"deepaudit.task_id={task_id}"}) == []
    assert client.volumes.list(filters={"label": f"deepaudit.task_id={task_id}"}) == []


async def test_live_docker_base_sandbox_containment_and_pytest_semgrep(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox:latest")
    repo = tmp_path / "py-repo"
    repo.mkdir()
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "from app import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    outside = tmp_path / "host_secret.txt"
    outside.write_text("DO_NOT_LEAK", encoding="utf-8")
    (repo / "escape_link.txt").symlink_to(outside)
    os.mkfifo(repo / "trap.fifo")

    task_id = f"v12b-base-{uuid4().hex[:10]}"
    spec = SandboxSpec(task_id=task_id, image="deepaudit/sandbox:latest")
    assert spec.read_only_root is True

    try:
        async with PersistentSandbox(spec, repo, client=client) as sandbox:
            (container,) = client.containers.list(filters={"label": f"deepaudit.task_id={task_id}"})
            host_cfg = container.attrs["HostConfig"]
            assert host_cfg["ReadonlyRootfs"] is True
            assert host_cfg["IpcMode"] == "private"
            assert host_cfg["Privileged"] is False
            assert host_cfg["Init"] is True
            assert host_cfg["MemorySwap"] == host_cfg["Memory"]
            assert host_cfg["CapDrop"] == ["ALL"]
            assert "no-new-privileges:true" in host_cfg["SecurityOpt"]

            probe_script = r"""
import errno, json, os, resource, signal, socket

status = {}
with open("/proc/self/status", "r", encoding="utf-8") as fh:
    for line in fh:
        if ":" in line:
            k, v = line.split(":", 1)
            status[k.strip()] = v.strip()

def write_errno(path):
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        return 0
    except OSError as exc:
        return exc.errno

tcp_blocked = False
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=1.5)
    s.close()
except OSError:
    tcp_blocked = True

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
fsize_errno = 0
try:
    with open("/tmp/fsize_probe", "wb") as fh:
        fh.seek(268_435_456)
        fh.write(b"x")
except OSError as exc:
    fsize_errno = exc.errno
finally:
    if os.path.exists("/tmp/fsize_probe"):
        os.unlink("/tmp/fsize_probe")

print(json.dumps({
    "uid": os.getuid(),
    "gid": os.getgid(),
    "cap_eff": status.get("CapEff"),
    "no_new_privs": status.get("NoNewPrivs"),
    "root_write_errno": write_errno("/root_write_probe"),
    "workspace_write_errno": write_errno("/workspace/ws_write_probe"),
    "docker_sock_exists": os.path.exists("/var/run/docker.sock"),
    "tcp_blocked": tcp_blocked,
    "rlimit_core": list(resource.getrlimit(resource.RLIMIT_CORE)),
    "rlimit_nofile": list(resource.getrlimit(resource.RLIMIT_NOFILE)),
    "rlimit_fsize": list(resource.getrlimit(resource.RLIMIT_FSIZE)),
    "fsize_errno": fsize_errno,
    "escape_link_exists": os.path.lexists("/workspace/escape_link.txt"),
    "fifo_exists": os.path.lexists("/workspace/trap.fifo"),
}))
"""
            probe = await sandbox.exec(["python3", "-c", probe_script])
            assert probe.exit_code == 0, probe.stderr
            data = json.loads(probe.stdout)
            assert data["uid"] == 1000 and data["gid"] == 1000
            id_out = await sandbox.exec(["id"])
            assert "uid=1000(sandbox)" in id_out.stdout
            assert data["cap_eff"] == "0000000000000000"
            assert data["no_new_privs"] == "1"
            assert data["root_write_errno"] == errno.EROFS
            assert data["workspace_write_errno"] in {errno.EACCES, errno.EROFS}
            assert data["docker_sock_exists"] is False
            assert data["tcp_blocked"] is True
            assert data["rlimit_core"] == [0, 0]
            assert data["rlimit_nofile"] == [1024, 1024]
            assert data["rlimit_fsize"] == [268_435_456, 268_435_456]
            assert data["fsize_errno"] == errno.EFBIG
            assert data["escape_link_exists"] is False
            assert data["fifo_exists"] is False

            ulimit_c = await sandbox.exec(["sh", "-c", "ulimit -c"])
            assert ulimit_c.exit_code == 0 and ulimit_c.stdout.strip() == "0"

            # Env-secret filter blocks DATABASE_URL and SECRET_KEY on live sandbox.
            for secret_var in ("DATABASE_URL", "SECRET_KEY"):
                with pytest.raises(ValueError, match="Blocked sensitive host environment variable"):
                    await sandbox.exec(["env"], env={secret_var: "leaked"})

            # Symlink & FIFO rejected by write_work_file/read_work_file inside live container.
            assert (
                await sandbox.exec(["ln", "-s", "/etc/passwd", "/work/bad_link"])
            ).exit_code == 0
            assert (await sandbox.exec(["mkfifo", "/work/bad.fifo"])).exit_code == 0
            for bad_work in ("bad_link", "bad.fifo"):
                with pytest.raises(ValueError):
                    await sandbox.write_work_file(bad_work, "x")
                with pytest.raises(ValueError):
                    await sandbox.read_work_file(bad_work)

            # Normal workloads: pytest and semgrep both pass on read_only_root=True.
            pt = await sandbox.exec(
                ["pytest", "-q", "-o", "cache_dir=/tmp/pytest_cache", "/workspace/test_app.py"],
                env={"PYTHONPATH": "/workspace"},
            )
            assert pt.exit_code == 0 and "1 passed" in pt.stdout, (pt.stdout, pt.stderr)

            sg = await sandbox.exec(
                [
                    "semgrep",
                    "scan",
                    "--experimental",
                    "--metrics=off",
                    "--no-git-ignore",
                    "--quiet",
                    "--json",
                    "--jobs=1",
                    "--config",
                    "/opt/rules/semgrep/python",
                    "app.py",
                ],
                timeout=90,
            )
            assert sg.exit_code == 0, sg.stderr
            assert json.loads(sg.stdout)["errors"] == []

        _assert_no_leaked_task_resources(client, task_id)
    finally:
        client.close()


async def test_live_docker_jvm_go_sandbox_containment_and_go_java_workloads(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox-jvm-go:latest")
    repo = tmp_path / "jvm-go-repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/v12b\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        'package main\n\nimport "os/exec"\n\n'
        'func run(arg string) ([]byte, error) {\n\treturn exec.Command("sh", "-c", arg).CombinedOutput()\n}\n'
        'func main() { _, _ = run("hi") }\n',
        encoding="utf-8",
    )
    (repo / "Hello.java").write_text(
        "public class Hello {\n    public static void main(String[] args) {\n"
        '        System.out.println("JAVAC_V12B_OK");\n    }\n}\n',
        encoding="utf-8",
    )

    task_id = f"v12b-jvmgo-{uuid4().hex[:10]}"
    spec = SandboxSpec(
        task_id=task_id,
        profile=SandboxProfile.JVM_GO,
        image="deepaudit/sandbox-jvm-go:latest",
    )
    try:
        async with PersistentSandbox(spec, repo, client=client) as sandbox:
            check = await sandbox.exec(
                [
                    "python3",
                    "-c",
                    (
                        "import errno, json, os; "
                        "s = dict(l.split(':', 1) for l in open('/proc/self/status') if ':' in l); "
                        "e = 0\n"
                        "try:\n open('/ro_probe', 'w')\n"
                        "except OSError as ex:\n e = ex.errno\n"
                        "print(json.dumps({'uid': os.getuid(), 'cap': s['CapEff'].strip(), "
                        "'nnp': s['NoNewPrivs'].strip(), 'ro': e == errno.EROFS}))"
                    ),
                ]
            )
            assert check.exit_code == 0, check.stderr
            info = json.loads(check.stdout)
            assert info == {"uid": 1000, "cap": "0000000000000000", "nnp": "1", "ro": True}

            go_ver = await sandbox.exec(["go", "version"])
            assert go_ver.exit_code == 0 and "go version" in go_ver.stdout, go_ver.stderr

            gosec_res = await sandbox.exec(
                ["gosec", "-fmt=json", "-no-fail", "-concurrency=1", "./..."],
                env=dict(_GOSEC_ENV),
                timeout=60,
            )
            assert gosec_res.exit_code == 0, gosec_res.stderr
            gosec_json = json.loads(gosec_res.stdout)
            assert any(i.get("rule_id") == "G204" for i in gosec_json.get("Issues", [])), gosec_json

            javac_res = await sandbox.exec(
                ["sh", "-ec", "javac -d /tmp /workspace/Hello.java && java -cp /tmp Hello"],
                timeout=60,
            )
            assert javac_res.exit_code == 0 and "JAVAC_V12B_OK" in javac_res.stdout, (
                javac_res.stdout,
                javac_res.stderr,
            )

        _assert_no_leaked_task_resources(client, task_id)
    finally:
        client.close()


async def test_live_docker_deep_sandbox_containment_and_joern_parse(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox-deep:latest")
    repo = tmp_path / "java-deep-repo"
    repo.mkdir()
    (repo / "UserController.java").write_text(
        "public class UserController {\n"
        "    public String getParameter(String k) { return k; }\n"
        "    public void executeQuery(String sql) {}\n"
        "    public void handle() {\n"
        '        String u = getParameter("user");\n'
        '        executeQuery("SELECT * FROM users WHERE name = " + u);\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    task_id = f"v12b-deep-{uuid4().hex[:10]}"
    spec = SandboxSpec(
        task_id=task_id,
        profile=SandboxProfile.DEEP,
        image="deepaudit/sandbox-deep:latest",
    )
    try:
        async with PersistentSandbox(spec, repo, client=client) as sandbox:
            # Verify containment + executable /var/tmp tmpfs mount on read_only_root=True
            mounts = await sandbox.exec(["grep", " /var/tmp ", "/proc/mounts"])
            assert mounts.exit_code == 0 and "tmpfs" in mounts.stdout
            assert "noexec" not in mounts.stdout

            ro_probe = await sandbox.exec(
                [
                    "python3",
                    "-c",
                    (
                        "import errno, json, os; "
                        "s = dict(l.split(':', 1) for l in open('/proc/self/status') if ':' in l); "
                        "e = 0\n"
                        "try:\n open('/ro_probe', 'w')\n"
                        "except OSError as ex:\n e = ex.errno\n"
                        "print(json.dumps({'uid': os.getuid(), 'cap': s['CapEff'].strip(), "
                        "'nnp': s['NoNewPrivs'].strip(), 'ro': e == errno.EROFS}))"
                    ),
                ]
            )
            assert ro_probe.exit_code == 0, ro_probe.stderr
            assert json.loads(ro_probe.stdout) == {
                "uid": 1000,
                "cap": "0000000000000000",
                "nnp": "1",
                "ro": True,
            }

            backend = JoernBackend()
            version = await backend._detect_version(sandbox)
            assert version == "4.0.583", f"Expected Joern 4.0.583, got {version!r}"

            parse_res = await sandbox.exec(
                ["joern-parse", "--language", "JAVASRC", "/workspace", "--output", "/work/cpg.bin"],
                workdir="/work",
                env=dict(_JOERN_ENV),
                timeout=120,
            )
            assert parse_res.exit_code == 0, (parse_res.stdout, parse_res.stderr)
            cpg_stat = await sandbox.exec(["test", "-s", "/work/cpg.bin"])
            assert cpg_stat.exit_code == 0

        _assert_no_leaked_task_resources(client, task_id)
    finally:
        client.close()


def test_live_docker_dual_proof_hardening_blocks_symlink_and_fifo_pivot(tmp_path: Path):
    image = "python:3.12-slim-bookworm"
    client = _require_docker_image(image)
    client.close()

    host_secret = tmp_path / "host_secret.txt"
    host_secret.write_text("HOST_SECRET_CANARY", encoding="utf-8")

    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "auth.py").write_text("def check(tok: str) -> bool:\n    return True\n", encoding="utf-8")
    (ws / "pivot.txt").symlink_to(host_secret)
    os.mkfifo(ws / "hang.fifo")

    fix_diff = (
        "--- a/auth.py\n"
        "+++ b/auth.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def check(tok: str) -> bool:\n"
        "-    return True\n"
        "+    return tok == 'secret'\n"
    )
    poc_script = (
        "import errno, os, resource, sys\n"
        "sys.path.insert(0, '/workspace')\n"
        "assert not os.path.lexists('/workspace/pivot.txt'), 'symlink leaked!'\n"
        "assert not os.path.lexists('/workspace/hang.fifo'), 'fifo leaked!'\n"
        "try:\n"
        "    open('/ro_probe', 'w')\n"
        "    raise AssertionError('rootfs writable!')\n"
        "except OSError as exc:\n"
        "    assert exc.errno == errno.EROFS, exc.errno\n"
        "status = dict(l.split(':', 1) for l in open('/proc/self/status') if ':' in l)\n"
        "assert status['CapEff'].strip() == '0000000000000000'\n"
        "assert status['NoNewPrivs'].strip() == '1'\n"
        "assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)\n"
        "assert resource.getrlimit(resource.RLIMIT_FSIZE) == (134_217_728, 134_217_728)\n"
        "from auth import check\n"
        "if check('wrong'):\n"
        "    print('SHADOWLENS_VULN_CONFIRMED')\n"
        "    sys.exit(0)\n"
        "print('SHADOWLENS_BLOCKED')\n"
        "sys.exit(1)\n"
    )

    res = patch_verification_service.run_dual_proof_verification(
        ws,
        fix_diff,
        poc_script,
        "python",
        docker_image=image,
        timeout_seconds=60,
    )
    assert res.outcome == patch_verification_service.OUTCOME_VERIFIED_FIX, (
        res.summary,
        res.poc_before_excerpt,
        res.poc_after_excerpt,
    )

    check_client = create_docker_client(timeout=10)
    try:
        assert (
            check_client.containers.list(all=True, filters={"name": "shadowlens-dual-proof-"}) == []
        )
    finally:
        check_client.close()
