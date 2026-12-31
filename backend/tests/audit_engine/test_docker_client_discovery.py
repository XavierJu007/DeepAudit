import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.services.audit_engine.sandbox import client as docker_client_mod


def _write_context(home: Path, current: str, meta_dir: str, payload: dict | str) -> None:
    docker_dir = home / ".docker"
    docker_dir.mkdir(parents=True, exist_ok=True)
    (docker_dir / "config.json").write_text(
        json.dumps({"currentContext": current}), encoding="utf-8"
    )
    meta_path = docker_dir / "contexts" / "meta" / meta_dir / "meta.json"
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    meta_path.write_text(text, encoding="utf-8")


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(docker_client_mod.os, "name", "posix")
    monkeypatch.setattr(docker_client_mod, "_DEFAULT_UNIX_SOCKET", tmp_path / "var-run-docker.sock")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


def test_docker_host_env_takes_precedence(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
    docker_client_mod._DEFAULT_UNIX_SOCKET.touch()
    sock = isolated_env / ".docker" / "run" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    _write_context(
        isolated_env,
        "desktop-linux",
        "ctx1",
        {"Name": "desktop-linux", "Endpoints": {"docker": {"Host": f"unix://{sock}"}}},
    )

    from_env = MagicMock()
    docker_client = MagicMock()
    monkeypatch.setattr(docker_client_mod.docker, "from_env", from_env)
    monkeypatch.setattr(docker_client_mod.docker, "DockerClient", docker_client)

    assert docker_client_mod.discover_docker_host() is None
    result = docker_client_mod.create_docker_client(timeout=7)
    assert result is from_env.return_value
    from_env.assert_called_once_with(timeout=7)
    docker_client.assert_not_called()


def test_default_socket_and_windows_use_from_env(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    from_env = MagicMock()
    docker_client = MagicMock()
    monkeypatch.setattr(docker_client_mod.docker, "from_env", from_env)
    monkeypatch.setattr(docker_client_mod.docker, "DockerClient", docker_client)

    docker_client_mod._DEFAULT_UNIX_SOCKET.touch()
    assert docker_client_mod.discover_docker_host() is None
    assert docker_client_mod.create_docker_client() is from_env.return_value
    from_env.assert_called_once_with()
    docker_client.assert_not_called()

    docker_client_mod._DEFAULT_UNIX_SOCKET.unlink()
    monkeypatch.setattr(docker_client_mod.os, "name", "nt")
    assert docker_client_mod.discover_docker_host() is None


def test_context_lookup_unix_and_tcp_hosts(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    custom_sock = isolated_env / "custom" / "docker.sock"
    custom_sock.parent.mkdir(parents=True)
    custom_sock.touch()

    _write_context(isolated_env, "target", "aaa", "{not-json")
    _write_context(
        isolated_env,
        "target",
        "bbb",
        {"Name": "other", "Endpoints": {"docker": {"Host": "tcp://ignored:2375"}}},
    )
    _write_context(
        isolated_env,
        "target",
        "ccc",
        {"Name": "target", "Endpoints": {"docker": {"Host": f"unix://{custom_sock}"}}},
    )

    from_env = MagicMock()
    docker_client = MagicMock()
    monkeypatch.setattr(docker_client_mod.docker, "from_env", from_env)
    monkeypatch.setattr(docker_client_mod.docker, "DockerClient", docker_client)

    assert docker_client_mod.discover_docker_host() == f"unix://{custom_sock}"
    result = docker_client_mod.create_docker_client(timeout=5)
    assert result is docker_client.return_value
    docker_client.assert_called_once_with(base_url=f"unix://{custom_sock}", timeout=5)
    from_env.assert_not_called()

    _write_context(
        isolated_env,
        "remote",
        "ddd",
        {"Name": "remote", "Endpoints": {"docker": {"Host": "tcp://10.0.0.2:2376"}}},
    )
    assert docker_client_mod.discover_docker_host() == "tcp://10.0.0.2:2376"


def test_dead_context_socket_and_corrupt_config_fall_back(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    missing_sock = isolated_env / "gone.sock"
    _write_context(
        isolated_env,
        "stale",
        "ctx",
        {"Name": "stale", "Endpoints": {"docker": {"Host": f"unix://{missing_sock}"}}},
    )
    colima = isolated_env / ".colima" / "default" / "docker.sock"
    colima.parent.mkdir(parents=True)
    colima.touch()
    assert docker_client_mod.discover_docker_host() == f"unix://{colima}"

    (isolated_env / ".docker" / "config.json").write_text("{broken", encoding="utf-8")
    assert docker_client_mod.discover_docker_host() == f"unix://{colima}"


@pytest.mark.parametrize(
    "relative_socket",
    [
        ".docker/run/docker.sock",
        ".orbstack/run/docker.sock",
        ".colima/default/docker.sock",
        "xdg/docker.sock",
    ],
)
def test_fallback_sockets_individual(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch, relative_socket: str
):
    if relative_socket.startswith("xdg/"):
        xdg = isolated_env / "xdg"
        xdg.mkdir()
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg))
    sock = isolated_env / relative_socket
    sock.parent.mkdir(parents=True, exist_ok=True)
    sock.touch()

    assert docker_client_mod.discover_docker_host() == f"unix://{sock}"


def test_fallback_socket_precedence_and_missing_fallback(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    xdg = isolated_env / "xdg"
    xdg.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg))
    ordered = [
        isolated_env / ".docker" / "run" / "docker.sock",
        isolated_env / ".orbstack" / "run" / "docker.sock",
        isolated_env / ".colima" / "default" / "docker.sock",
        xdg / "docker.sock",
    ]
    for sock in ordered:
        sock.parent.mkdir(parents=True, exist_ok=True)
        sock.touch()

    for sock in ordered:
        assert docker_client_mod.discover_docker_host() == f"unix://{sock}"
        sock.unlink()

    from_env = MagicMock()
    docker_client = MagicMock()
    monkeypatch.setattr(docker_client_mod.docker, "from_env", from_env)
    monkeypatch.setattr(docker_client_mod.docker, "DockerClient", docker_client)

    assert docker_client_mod.discover_docker_host() is None
    assert docker_client_mod.create_docker_client() is from_env.return_value
    from_env.assert_called_once_with()
    docker_client.assert_not_called()
