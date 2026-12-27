"""Unit tests for v17 Python 3.12 distutils/setuptools compat & Go writable exec dir + Viper env wiring."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from docker.errors import NotFound

from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_BASE_SANDBOX_IMAGE,
    PREWARM_BASE_PIP_VOLUME,
    ManagedLiveStack,
    StackBlueprint,
    _collect_unconditional_python_imports,
    detect_stack_blueprint,
)

REDTEAM_ROOT = Path(
    "/Users/6wyndoiin/.gemini/antigravity/brain/aaa16b90-21f3-45be-a6a2-bd85712beae5/scratch/redteam-v14"
)
RT_PYTHON_CVE_DIR = REDTEAM_ROOT / "rt-python-cve"
RT_GO_CVE_DIR = REDTEAM_ROOT / "rt-go-cve"


def _make_mock_docker(
    *,
    existing_volumes: dict[str, dict[str, str]] | None = None,
    probe_outputs: dict[str, tuple[int, str]] | None = None,
):
    client = MagicMock()
    created_containers: list[tuple[dict, MagicMock]] = []
    created_volumes: list[tuple[dict, MagicMock]] = []
    vol_store: dict[str, MagicMock] = {}

    net = MagicMock(spec=["id", "name", "attrs", "connect", "disconnect", "remove", "reload"])
    net.id = "net-v17"
    net.name = "shadowlens-net-v17"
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

    for name, labels in (existing_volumes or {}).items():
        v = MagicMock()
        v.name = name
        v.attrs = {"Name": name, "Labels": dict(labels)}
        vol_store[name] = v

    def fake_vol_get(name: str):
        if name in vol_store:
            return vol_store[name]
        raise NotFound(f"missing volume {name}")

    def fake_vol_create(**kwargs):
        v = MagicMock()
        v.name = kwargs["name"]
        v.attrs = {"Name": kwargs["name"], "Labels": dict(kwargs.get("labels") or {})}
        vol_store[v.name] = v
        created_volumes.append((kwargs, v))
        return v

    client.volumes.get.side_effect = fake_vol_get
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
        created_containers.append((kwargs, c))
        return c

    client.containers.create.side_effect = fake_container_create
    return client, created_containers, created_volumes


# ---------------------------------------------------------------------------
# 1. Python 3.12 distutils detection & setuptools positional pip arg injection
# ---------------------------------------------------------------------------


def test_collect_python_imports_prioritizes_package_init_and_detects_distutils(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo = tmp_path / "big-py"
    repo.mkdir()
    # Create >64 root files so a naive walk would never reach zpkg/__init__.py.
    for i in range(68):
        (repo / f"a_mod_{i:02d}.py").write_text("import json\n", encoding="utf-8")
    pkg = repo / "zpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from distutils.util import strtobool\n", encoding="utf-8")
    (repo / "guarded.py").write_text(
        "try:\n    from distutils.core import setup\nexcept ImportError:\n    pass\n",
        encoding="utf-8",
    )

    # Simulate a Python 3.11 host where distutils is still listed in sys.stdlib_module_names.
    monkeypatch.setattr(sys, "stdlib_module_names", sys.stdlib_module_names | {"distutils"})

    mods, parsed_any = _collect_unconditional_python_imports(repo, ["python3", "-m", "flask"])
    assert parsed_any is True
    assert "distutils" in mods
    assert "flask" in mods


def test_collect_python_imports_skips_try_except_guarded_distutils(tmp_path: Path):
    repo = tmp_path / "guarded-py"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "try:\n"
        "    from distutils.util import strtobool\n"
        "except ModuleNotFoundError:\n"
        "    strtobool = lambda x: x == 'true'\n"
        "app = Flask(__name__)\n",
        encoding="utf-8",
    )

    mods, parsed_any = _collect_unconditional_python_imports(repo, ["python3", "-m", "flask"])
    assert parsed_any is True
    assert "distutils" not in mods
    assert "flask" in mods


def test_python_deps_builder_maps_distutils_to_setuptools_positional_arg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    (tmp_path / "requirements.txt").write_text("Flask~=3.0\n", encoding="utf-8")
    monkeypatch.setenv("SHADOWLENS_PIP_INDEX_URL", "https://pypi.example.invalid/simple")

    client, created_containers, _ = _make_mock_docker(
        existing_volumes={PREWARM_BASE_PIP_VOLUME: {"shadowlens.prewarm_base": "true"}}
    )
    bp = StackBlueprint(language="python", framework="flask")
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-py-distutils", client=client, allow_dependency_cache=True
    )
    stack._build_python_deps_into_volume(
        client,
        image=DEFAULT_BASE_SANDBOX_IMAGE,
        missing_modules=["flask", "distutils"],
    )

    cmd = created_containers[0][0]["command"]
    assert cmd[:2] == ["sh", "-ec"]
    script = cmd[2]
    sep_idx = cmd.index("--")
    pos_args = cmd[sep_idx + 1 :]

    # Strictly passed via positional args, never shell-interpolated.
    assert "setuptools" in pos_args
    assert "setuptools" not in script
    assert "pypi.example.invalid" not in script
    assert '"$@"' in script
    assert pos_args[pos_args.index("--find-links") + 1] == "/pip-base"
    assert pos_args[pos_args.index("--index-url") + 1] == "https://pypi.example.invalid/simple"
    assert pos_args.count("setuptools") == 1
    assert "/deps/pkg/sitecustomize.py" in script

    # Execute the generated sitecustomize.py writer snippet against tmp_path to verify quoting.
    snippet_start = script.index("if [ ! -e /deps/pkg/sitecustomize.py ]")
    snippet_end = script.index(" && chmod -R a+rX")
    snippet = script[snippet_start:snippet_end].replace("/deps/pkg", str(tmp_path))
    subprocess.run(["sh", "-ec", snippet], check=True)
    sitecustomize = tmp_path / "sitecustomize.py"
    assert sitecustomize.is_file()
    assert sitecustomize.read_text(encoding="utf-8") == (
        f'import site; site.addsitedir("{tmp_path}")\n'
    )


def test_python_deps_builder_does_not_add_setuptools_without_distutils(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("Flask~=3.0\n", encoding="utf-8")
    client, created_containers, _ = _make_mock_docker()
    bp = StackBlueprint(language="python", framework="flask")
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-py-nodist", client=client, allow_dependency_cache=True
    )
    stack._build_python_deps_into_volume(
        client, image=DEFAULT_BASE_SANDBOX_IMAGE, missing_modules=["flask"]
    )

    cmd = created_containers[0][0]["command"]
    assert "setuptools" not in cmd
    assert "sitecustomize.py" not in cmd[2]
    assert "--target /deps/pkg -r /src/requirements.txt" in cmd[-1]


def test_start_python_app_creates_datastore_and_wires_setuptools_end_to_end(tmp_path: Path):
    repo = tmp_path / "py-ds"
    pkg = repo / "myapp"
    pkg.mkdir(parents=True)
    (repo / "requirements.txt").write_text("Flask~=3.0\n", encoding="utf-8")
    (pkg / "__init__.py").write_text("from distutils.util import strtobool\n", encoding="utf-8")
    (pkg / "web.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.framework == "flask"

    client, ctrs, _ = _make_mock_docker(probe_outputs={"py-probe": (0, '["distutils"]')})
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-py-e2e",
        stack_id="pye2e",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_python_app(client)

    builder_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "py-deps-build")
    bcmd = builder_kw["command"]
    assert bcmd[bcmd.index("--") + 1 :] == ["setuptools"]
    assert "setuptools" not in bcmd[2]

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert "mkdir -p /tmp/exports /tmp/datastore" in app_kw["command"][2]
    assert app_kw["environment"]["DATASTORE_PATH"] == "/tmp/datastore"
    deps_mounts = [m for m in app_kw["mounts"] if m["Target"] == "/deps"]
    assert len(deps_mounts) == 1 and deps_mounts[0]["ReadOnly"] is True

    # Explicit DATASTORE_PATH override is preserved.
    custom_client, custom_ctrs, _ = _make_mock_docker(probe_outputs={"py-probe": (0, "[]")})
    custom_stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-py-custom-ds",
        stack_id="pyds2",
        client=custom_client,
        extra_env={"DATASTORE_PATH": "/tmp/custom-ds"},
    )
    custom_stack._create_internal_network(custom_client)
    custom_stack._start_python_app(custom_client)
    custom_app_kw = next(kw for kw, _ in custom_ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert custom_app_kw["environment"]["DATASTORE_PATH"] == "/tmp/custom-ds"


# ---------------------------------------------------------------------------
# 2. Go writable exec dir & generic Cobra/Viper env auto-wiring
# ---------------------------------------------------------------------------


def test_start_go_app_copies_binary_to_writable_run_dir_keeping_bin_ro(tmp_path: Path):
    repo = tmp_path / "go-viper"
    (repo / "cmd").mkdir(parents=True)
    (repo / "go.mod").write_text(
        "module example.com/demo\n\ngo 1.22\n\nrequire github.com/labstack/echo/v4 v4.12.0\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "cmd" / "root.go").write_text(
        "package cmd\n"
        'import "github.com/spf13/viper"\n'
        "func init() {\n"
        '\tviper.BindPFlag("mode", nil)\n'
        '\tviper.BindPFlag("port", nil)\n'
        '\tviper.BindPFlag("data", nil)\n'
        '\tviper.SetEnvPrefix("demo")\n'
        "}\n",
        encoding="utf-8",
    )

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.app_env["DATA_DIR"] == "/tmp/data"
    assert bp.app_env["DEMO_PORT"] == "8080"
    assert bp.app_env["DEMO_DATA"] == "/tmp/data"
    assert bp.app_env["DEMO_MODE"] == "demo"

    client, ctrs, _ = _make_mock_docker()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-go-run-dir",
        stack_id="gorun",
        client=client,
        allow_dependency_cache=True,
    )
    stack._create_internal_network(client)
    stack._start_go_app(client)

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert app_kw["command"] == [
        "sh",
        "-ec",
        "mkdir -p /var/tmp/run /tmp/data /tmp/exports /tmp/artifacts && "
        "cp /opt/sl-bin/bin/server /var/tmp/run/server && "
        "chmod 0555 /var/tmp/run/server && "
        "exec /var/tmp/run/server",
    ]
    assert "cd /var/tmp/run" not in app_kw["command"][2]
    assert app_kw["working_dir"] == "/workspace"
    assert "exec" in app_kw["tmpfs"]["/var/tmp"]
    bin_mounts = [m for m in app_kw["mounts"] if m["Target"] == "/opt/sl-bin"]
    assert len(bin_mounts) == 1 and bin_mounts[0]["ReadOnly"] is True
    assert app_kw["environment"]["DATA_DIR"] == "/tmp/data"
    assert app_kw["environment"]["DEMO_PORT"] == "8080"
    assert app_kw["environment"]["DEMO_DATA"] == "/tmp/data"
    assert app_kw["environment"]["DEMO_MODE"] == "demo"


def test_start_go_app_without_external_deps_sets_data_dir_and_creates_tmp_data(tmp_path: Path):
    repo = tmp_path / "go-local"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/local\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    bp = detect_stack_blueprint(repo)
    assert bp is not None and bp.app_env["DATA_DIR"] == "/tmp/data"

    client, ctrs, _ = _make_mock_docker()
    stack = ManagedLiveStack(
        bp,
        repo,
        task_id="task-go-local",
        stack_id="goloc",
        client=client,
        extra_env={"DATA_DIR": "/tmp/custom-data"},
    )
    stack._create_internal_network(client)
    stack._start_go_app(client)

    app_kw = next(kw for kw, _ in ctrs if kw["labels"]["shadowlens.role"] == "app")
    assert "/tmp/data" in app_kw["command"][2]
    assert app_kw["environment"]["DATA_DIR"] == "/tmp/custom-data"


def test_detect_go_viper_partial_keys_comments_and_large_api_dir(tmp_path: Path):
    repo = tmp_path / "go-big"
    (repo / "api").mkdir(parents=True)
    (repo / "cmd").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/big\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    # >30 api/*.go files sorting before cmd/ must not hide cmd/root.go.
    for i in range(35):
        (repo / "api" / f"handler_{i:02d}.go").write_text("package api\n", encoding="utf-8")
    (repo / "cmd" / "root.go").write_text(
        "package cmd\n"
        '// viper.SetEnvPrefix("ignored_comment")\n'
        "func init() {\n"
        "\tviper.SetEnvPrefix(`my_app_1`)\n"
        '\trootCmd.PersistentFlags().Int("port", 8080, "port")\n'
        '\tviper.BindEnv("data")\n'
        "}\n",
        encoding="utf-8",
    )

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.app_env["DATA_DIR"] == "/tmp/data"
    assert bp.app_env["MY_APP_1_PORT"] == "8080"
    assert bp.app_env["MY_APP_1_DATA"] == "/tmp/data"
    assert "MY_APP_1_MODE" not in bp.app_env
    assert not any(k.startswith("IGNORED_COMMENT_") for k in bp.app_env)


@pytest.mark.parametrize(
    "bad_prefix",
    [
        "",
        "123abc",
        "bad;id",
        "$(whoami)",
        "my-app",
        "foo bar",
        "a.b",
        "good\n",
        "a" * 25,
    ],
)
def test_detect_go_viper_rejects_invalid_prefixes(tmp_path: Path, bad_prefix: str):
    repo = tmp_path / "go-bad-prefix"
    (repo / "cmd").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/bad\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "cmd" / "root.go").write_text(
        "package cmd\n"
        "func init() {\n"
        f'\tviper.SetEnvPrefix("{bad_prefix}")\n'
        '\tviper.BindPFlag("port", nil)\n'
        '\tviper.BindPFlag("data", nil)\n'
        '\tviper.BindPFlag("mode", nil)\n'
        "}\n",
        encoding="utf-8",
    )

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.app_env == {"PORT": "8080", "DATA_DIR": "/tmp/data"}


@pytest.mark.parametrize("valid_prefix", ["a", "a" + "1" * 23])
def test_detect_go_viper_accepts_boundary_valid_prefixes(tmp_path: Path, valid_prefix: str):
    repo = tmp_path / "go-ok-prefix"
    (repo / "cmd").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/ok\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "cmd" / "root.go").write_text(
        "package cmd\n"
        "func init() {\n"
        f'\tviper.SetEnvPrefix("{valid_prefix}")\n'
        '\tviper.BindPFlag("port", nil)\n'
        "}\n",
        encoding="utf-8",
    )

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.app_env[f"{valid_prefix.upper()}_PORT"] == "8080"


def test_detect_real_redteam_targets_when_present():
    if RT_PYTHON_CVE_DIR.is_dir():
        py_bp = detect_stack_blueprint(RT_PYTHON_CVE_DIR)
        assert py_bp is not None and py_bp.language == "python" and py_bp.framework == "flask"
        mods, parsed = _collect_unconditional_python_imports(RT_PYTHON_CVE_DIR, py_bp.run_cmd)
        assert parsed is True and "distutils" in mods

    if RT_GO_CVE_DIR.is_dir():
        go_bp = detect_stack_blueprint(RT_GO_CVE_DIR)
        assert go_bp is not None and go_bp.language == "go"
        assert go_bp.app_env["DATA_DIR"] == "/tmp/data"
        assert go_bp.app_env["MEMOS_PORT"] == "8080"
        assert go_bp.app_env["MEMOS_DATA"] == "/tmp/data"
        assert go_bp.app_env["MEMOS_MODE"] == "demo"
