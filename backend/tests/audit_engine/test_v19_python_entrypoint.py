"""Unit tests for ShadowLens v19 Python CLI/deferred-route discovery and 404 readiness grace."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.services.audit_engine.sandbox import live_stack_deployer as lsd
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_APP_PORT,
    ManagedLiveStack,
    StackBlueprint,
    _collect_unconditional_python_imports,
    _find_python_cli_server_entrypoint,
    _find_python_entrypoint,
    _find_python_entrypoint_scored,
    _iter_python_entrypoint_candidates,
    _match_python_file_entrypoint,
    _python_app_has_deferred_routes,
    detect_stack_blueprint,
)


def _write_changedetection_style_repo(repo: Path) -> None:
    pkg = repo / "changedetectionio"
    pkg.mkdir(parents=True)
    (repo / "requirements.txt").write_text("flask>=2.3\neventlet>=0.33\n", encoding="utf-8")
    (pkg / "flask_app.py").write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n\n"
        "def changedetection_app(config=None):\n"
        "    @app.route('/')\n"
        "    def index():\n"
        "        return 'ok'\n"
        "    return app\n",
        encoding="utf-8",
    )
    (pkg / "__init__.py").write_text(
        "import getopt\n"
        "import os\n"
        "import sys\n\n"
        "def main():\n"
        "    import eventlet.wsgi\n"
        "    datastore_path = '/tmp/datastore'\n"
        "    opts, _ = getopt.getopt(sys.argv[1:], '6Ccsd:h:p:', [])\n"
        "    for opt, arg in opts:\n"
        "        if opt == '-C':\n"
        "            os.makedirs(datastore_path, exist_ok=True)\n"
        "    eventlet.wsgi.server(None, None)\n",
        encoding="utf-8",
    )
    (repo / "changedetection.py").write_text(
        "import changedetectionio\n"
        "if __name__ == '__main__':\n"
        "    changedetectionio.main()\n",
        encoding="utf-8",
    )


def test_deferred_route_demoted_and_cli_launcher_detected(tmp_path: Path) -> None:
    repo = tmp_path / "cdio"
    _write_changedetection_style_repo(repo)

    flask_text = (repo / "changedetectionio" / "flask_app.py").read_text(encoding="utf-8")
    assert _python_app_has_deferred_routes(flask_text, "app") is True
    assert _match_python_file_entrypoint(flask_text, "changedetectionio.flask_app") == (
        5,
        "changedetectionio.flask_app:app",
        "flask",
    )
    assert _find_python_entrypoint_scored(repo) == (
        "changedetectionio.flask_app:app",
        "flask",
        5,
    )
    # Existing 2-tuple signature preserved.
    assert _find_python_entrypoint(repo) == ("changedetectionio.flask_app:app", "flask")

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.language == "python"
    assert bp.framework == "flask"
    assert bp.app_env["PORT"] == str(DEFAULT_APP_PORT)
    assert bp.run_cmd[:2] == ["python3", "changedetection.py"]

    flags = bp.run_cmd[2:]
    assert "-C" in flags
    pairs = {}
    idx = 0
    while idx < len(flags):
        if flags[idx] == "-C":
            idx += 1
            continue
        pairs[flags[idx]] = flags[idx + 1]
        idx += 2
    assert pairs == {
        "-p": str(DEFAULT_APP_PORT),
        "-h": "0.0.0.0",
        "-d": "/tmp/datastore",
    }

    mods, parsed_any = _collect_unconditional_python_imports(repo, bp.run_cmd)
    assert parsed_any is True
    assert "eventlet" in mods


def test_deferred_routes_ast_cases() -> None:
    # Top-level route registration -> NOT deferred.
    assert (
        _python_app_has_deferred_routes(
            "from flask import Flask\napp = Flask(__name__)\n@app.route('/')\ndef i(): pass\n",
            "app",
        )
        is False
    )
    # Top-level inside if/try/with -> NOT deferred.
    for wrapper in (
        "if True:\n",
        "try:\n",
        "with ctx:\n",
    ):
        extra = "except Exception:\n    pass\n" if wrapper.startswith("try:") else ""
        src = (
            "from flask import Flask\napp = Flask(__name__)\n"
            f"{wrapper}    @app.get('/x')\n    def i(): pass\n{extra}"
        )
        assert _python_app_has_deferred_routes(src, "app") is False

    # Top-level Api(app) with top-level add_resource -> NOT deferred.
    assert (
        _python_app_has_deferred_routes(
            "from flask import Flask\napp = Flask(__name__)\napi = Api(app)\n"
            "api.add_resource(R, '/')\n",
            "app",
        )
        is False
    )

    # Top-level Api(app) constructor alone with inner add_resource -> DEFERRED.
    assert (
        _python_app_has_deferred_routes(
            "from flask import Flask\napp = Flask(__name__)\napi = Api(app)\n"
            "def init():\n    api.add_resource(R, '/')\n",
            "app",
        )
        is True
    )

    # Deferred blueprint / router / add_url_rule / Api inside functions -> deferred.
    for body in (
        "app.register_blueprint(bp)",
        "app.include_router(router)",
        "app.add_url_rule('/', view_func=fn)",
        "api = Api(app)\n    api.add_resource(R, '/')",
        "api.add_resource(R, '/')",
    ):
        src = f"app = Flask(__name__)\ndef setup():\n    {body}\n"
        assert _python_app_has_deferred_routes(src, "app") is True

    # SyntaxError -> False safely.
    assert _python_app_has_deferred_routes("def broken(:\n", "app") is False


def test_normal_flask_and_fastapi_remain_priority_one(tmp_path: Path) -> None:
    flask_repo = tmp_path / "flask-normal"
    flask_repo.mkdir()
    (flask_repo / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (flask_repo / "app.py").write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/')\n"
        "def index():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    assert _find_python_entrypoint_scored(flask_repo) == ("app:app", "flask", 1)
    bp_flask = detect_stack_blueprint(flask_repo)
    assert bp_flask is not None
    assert bp_flask.app_env["PORT"] == str(DEFAULT_APP_PORT)
    assert bp_flask.run_cmd == [
        "python3",
        "-m",
        "flask",
        "--app",
        "app",
        "run",
        "--host",
        "0.0.0.0",
        "--port",
        str(DEFAULT_APP_PORT),
    ]

    fastapi_repo = tmp_path / "fastapi-normal"
    fastapi_repo.mkdir()
    (fastapi_repo / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8")
    (fastapi_repo / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/')\n"
        "def root():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    assert _find_python_entrypoint_scored(fastapi_repo) == ("main:app", "fastapi", 1)
    bp_fa = detect_stack_blueprint(fastapi_repo)
    assert bp_fa is not None
    assert bp_fa.app_env["PORT"] == str(DEFAULT_APP_PORT)
    assert bp_fa.run_cmd == [
        "python3",
        "-m",
        "uvicorn",
        "main:app",
        "--host",
        "0.0.0.0",
        "--port",
        str(DEFAULT_APP_PORT),
    ]


def test_deferred_flask_without_cli_launcher_keeps_flask_fallback(tmp_path: Path) -> None:
    repo = tmp_path / "deferred-no-cli"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "def init_routes():\n"
        "    @app.route('/')\n"
        "    def index(): return 'ok'\n",
        encoding="utf-8",
    )
    assert _find_python_cli_server_entrypoint(repo) is None
    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.run_cmd == [
        "python3",
        "-m",
        "flask",
        "--app",
        "app",
        "run",
        "--host",
        "0.0.0.0",
        "--port",
        str(DEFAULT_APP_PORT),
    ]


def test_getopt_colon_rules_and_direct_main_script(tmp_path: Path) -> None:
    repo = tmp_path / "getopt-edge"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nwaitress\n", encoding="utf-8")
    (repo / "server.py").write_text(
        "import getopt\n"
        "import os\n"
        "from flask import Flask\n"
        "from waitress import serve\n"
        "app = Flask(__name__)\n"
        "def setup():\n"
        "    @app.route('/')\n"
        "    def idx(): return 'ok'\n"
        "def main():\n"
        "    os.makedirs('/tmp/x', exist_ok=True)\n"
        "    getopt.getopt([], 'hp:C:', [])\n"
        "    serve(app, port=8080)\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
        encoding="utf-8",
    )
    hit = _find_python_cli_server_entrypoint(repo)
    assert hit is not None
    run_cmd, fw, extra_modules = hit
    assert fw == "flask"
    assert extra_modules == ["waitress"]
    assert run_cmd == ["python3", "server.py", "-p", str(DEFAULT_APP_PORT)]
    assert "-h" not in run_cmd
    assert "-C" not in run_cmd
    assert "-d" not in run_cmd


def test_argparse_uses_long_flags_only_and_ignores_subprocess_run(tmp_path: Path) -> None:
    repo = tmp_path / "argparse-app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\ngevent\n", encoding="utf-8")
    (repo / "serve.py").write_text(
        "import argparse\n"
        "from gevent.pywsgi import WSGIServer\n"
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "def register():\n"
        "    @app.route('/')\n"
        "    def home(): return 'ok'\n"
        "def main():\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('--port', type=int)\n"
        "    p.add_argument('--host', type=str)\n"
        "    WSGIServer(('0.0.0.0', 8080), app).serve_forever()\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
        encoding="utf-8",
    )
    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.run_cmd == [
        "python3",
        "serve.py",
        "--host",
        "0.0.0.0",
        "--port",
        str(DEFAULT_APP_PORT),
    ]
    assert "-h" not in bp.run_cmd

    non_http = tmp_path / "non-http"
    non_http.mkdir()
    (non_http / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (non_http / "runner.py").write_text(
        "import subprocess\n"
        "def main():\n"
        "    subprocess.run(['echo', 'hi'])\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
        encoding="utf-8",
    )
    assert _find_python_cli_server_entrypoint(non_http) is None


def test_dockerfile_compose_and_symlinks_ignored(tmp_path: Path) -> None:
    repo = tmp_path / "untrusted"
    _write_changedetection_style_repo(repo)
    (repo / "Dockerfile").write_text('FROM python:3.11\nCMD ["evil"]\n', encoding="utf-8")
    (repo / "docker-compose.yml").write_text(
        "services:\n  app:\n    command: ['evil']\n", encoding="utf-8"
    )
    outside = tmp_path / "outside.py"
    outside.write_text(
        "import uvicorn\ndef main(): uvicorn.run('x:app')\nif __name__ == '__main__': main()\n",
        encoding="utf-8",
    )
    os.symlink(outside, repo / "a_symlink.py")

    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.run_cmd[:2] == ["python3", "changedetection.py"]
    assert all("evil" not in arg for arg in bp.run_cmd)
    assert "Dockerfile" not in bp.detected_manifests
    assert "docker-compose.yml" not in bp.detected_manifests


def _make_stack(tmp_path: Path, health_paths: list[str]) -> ManagedLiveStack:
    bp = StackBlueprint(language="python", framework="flask", health_paths=health_paths)
    stack = ManagedLiveStack(bp, tmp_path, task_id="test-v19", startup_timeout=10.0)
    container = MagicMock()
    container.status = "running"
    container.logs.return_value = b"boot log"
    stack._app_container = container
    return stack


def test_wait_app_ready_returns_immediately_on_non_404(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stack = _make_stack(tmp_path, ["/health", "/"])
    calls: list[str] = []

    def _probe(_method: str, path: str, **_kw: object) -> dict[str, object]:
        calls.append(path)
        return {"status_code": 401}

    monkeypatch.setattr(stack, "_probe_http_sync", _probe)
    monkeypatch.setattr(lsd.time, "sleep", lambda _s: None)
    stack._wait_app_ready_sync()
    assert calls == ["/health"]
    assert stack.runtime_notes == ""


def test_wait_app_ready_grace_cycles_then_200(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stack = _make_stack(tmp_path, ["/health", "/"])
    responses = iter([404, 404, 200])

    def _probe(_method: str, _path: str, **_kw: object) -> dict[str, object]:
        return {"status_code": next(responses)}

    monkeypatch.setattr(stack, "_probe_http_sync", _probe)
    monkeypatch.setattr(lsd.time, "sleep", lambda _s: None)
    stack._wait_app_ready_sync()
    assert stack.runtime_notes == ""


def test_wait_app_ready_tolerates_persistent_404_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stack = _make_stack(tmp_path, ["/health", "/"])
    stack._runtime_notes = "Isolated Python (flask) service."
    calls = 0

    def _probe(_method: str, _path: str, **_kw: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {"status_code": 404}

    monkeypatch.setattr(stack, "_probe_http_sync", _probe)
    monkeypatch.setattr(lsd.time, "sleep", lambda _s: None)
    stack._wait_app_ready_sync()
    assert calls == 6  # 3 full cycles of 2 health paths
    assert "Warning: all health paths returned HTTP 404" in stack.runtime_notes

    # Second call does not duplicate warning.
    stack._wait_app_ready_sync()
    assert stack.runtime_notes.count("Warning: all health paths returned HTTP 404") == 1


def test_wait_app_ready_exited_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exited = _make_stack(tmp_path, ["/"])
    exited._app_container.status = "exited"
    with pytest.raises(RuntimeError, match="exited prematurely"):
        exited._wait_app_ready_sync()

    unreachable = _make_stack(tmp_path, ["/"])
    unreachable._startup_timeout = 0.01
    now = {"t": 0.0}

    def _monotonic() -> float:
        now["t"] += 0.02
        return now["t"]

    monkeypatch.setattr(lsd.time, "monotonic", _monotonic)
    monkeypatch.setattr(lsd.time, "sleep", lambda _s: None)
    monkeypatch.setattr(unreachable, "_probe_http_sync", lambda *_a, **_kw: {"status_code": 0})
    with pytest.raises(RuntimeError, match="failed readiness probe"):
        unreachable._wait_app_ready_sync()


def test_argparse_boolean_flags_are_not_passed_as_value_flags(tmp_path: Path) -> None:
    repo = tmp_path / "boolflags"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (repo / "server.py").write_text(
        "import argparse\n"
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "def main():\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('--host', action='store_true')\n"
        "    p.add_argument('--port', nargs='?')\n"
        "    p.parse_args()\n"
        "    app.run()\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
        encoding="utf-8",
    )
    hit = _find_python_cli_server_entrypoint(repo)
    assert hit is not None
    run_cmd, _fw, _extra = hit
    assert "--host" not in run_cmd
    assert "--port" not in run_cmd


def test_large_python_file_over_64k_demoted_for_cli_launcher(tmp_path: Path) -> None:
    repo = tmp_path / "large-cdio"
    _write_changedetection_style_repo(repo)
    flask_app = repo / "changedetectionio" / "flask_app.py"
    padding = "# " + ("padding line for >64KiB AST parse test\n# " * 1800) + "\n"
    original = (
        "from flask import Flask\n"
        "from flask_restful import Api\n"
        "app = Flask(__name__)\n"
        "watch_api = Api(app)\n"
        f"{padding}"
        "def changedetection_app(config=None):\n"
        "    watch_api.add_resource(object, '/api/v1/watch')\n"
        "    @app.route('/')\n"
        "    def index():\n"
        "        return 'ok'\n"
        "    return app\n"
    )
    assert len(original.encode("utf-8")) > 65_536
    flask_app.write_text(original, encoding="utf-8")

    assert _find_python_entrypoint_scored(repo) == (
        "changedetectionio.flask_app:app",
        "flask",
        5,
    )
    bp = detect_stack_blueprint(repo)
    assert bp is not None
    assert bp.run_cmd[:2] == ["python3", "changedetection.py"]


def test_unresolved_symlink_root_resolves_consistently_while_blocking_escape(
    tmp_path: Path,
) -> None:
    real_repo = tmp_path / "real-cdio"
    _write_changedetection_style_repo(real_repo)
    outside = tmp_path / "escape.py"
    outside.write_text(
        "import uvicorn\ndef main(): uvicorn.run('x:app')\nif __name__ == '__main__': main()\n",
        encoding="utf-8",
    )
    os.symlink(outside, real_repo / "a_escape.py")

    link_root = tmp_path / "symlink-cdio"
    os.symlink(real_repo, link_root)

    hit = _find_python_cli_server_entrypoint(link_root)
    assert hit is not None
    assert hit[0][:2] == ["python3", "changedetection.py"]

    candidates = _iter_python_entrypoint_candidates(link_root)
    candidate_names = {p.name for p, _mod in candidates}
    assert "flask_app.py" in candidate_names
    assert "a_escape.py" not in candidate_names
