import json
import os
from pathlib import Path

import docker  # type: ignore[import-untyped]

_DEFAULT_UNIX_SOCKET = Path("/var/run/docker.sock")


def _context_docker_host(home: Path) -> str | None:
    config_path = home / ".docker" / "config.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    context = config.get("currentContext") if isinstance(config, dict) else None
    if not isinstance(context, str) or not context:
        return None

    meta_root = home / ".docker" / "contexts" / "meta"
    if not meta_root.is_dir():
        return None
    for meta_path in sorted(meta_root.glob("*/meta.json")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict) or meta.get("Name") != context:
            continue
        endpoints = meta.get("Endpoints")
        docker_endpoint = endpoints.get("docker") if isinstance(endpoints, dict) else None
        host = docker_endpoint.get("Host") if isinstance(docker_endpoint, dict) else None
        if not isinstance(host, str) or not host:
            return None
        if host.startswith("unix://") and not Path(host.removeprefix("unix://")).exists():
            return None
        return host
    return None


def _fallback_sockets(home: Path) -> list[Path]:
    candidates = [
        home / ".docker" / "run" / "docker.sock",
        home / ".orbstack" / "run" / "docker.sock",
        home / ".colima" / "default" / "docker.sock",
    ]
    if xdg_runtime_dir := os.environ.get("XDG_RUNTIME_DIR"):
        candidates.append(Path(xdg_runtime_dir) / "docker.sock")
    return candidates


def discover_docker_host() -> str | None:
    """Return a discovered Docker daemon URL when docker.from_env() would miss it."""
    if os.environ.get("DOCKER_HOST"):
        return None
    if os.name == "nt" or _DEFAULT_UNIX_SOCKET.exists():
        return None

    home = Path.home()
    if host := _context_docker_host(home):
        return host

    for socket_path in _fallback_sockets(home):
        if socket_path.exists():
            return f"unix://{socket_path}"
    return None


def create_docker_client(*, timeout: int | None = None) -> docker.DockerClient:
    """Create a Docker client honoring DOCKER_HOST, default sockets, contexts, and desktop runtimes."""
    kwargs = {"timeout": timeout} if timeout is not None else {}
    if host := discover_docker_host():
        return docker.DockerClient(base_url=host, **kwargs)
    return docker.from_env(**kwargs)
