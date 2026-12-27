"""Unit tests for v16 read-only prewarmed dependency caches, mirrors, and transient retries."""

from __future__ import annotations

import base64
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from docker.errors import NotFound

from app.services.audit_engine.sandbox import live_stack_deployer as lsd
from app.services.audit_engine.sandbox.live_stack_deployer import (
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
    DEFAULT_MAVEN_BUILD_IMAGE,
    MANAGED_M2_CACHE_VOLUME,
    PREWARM_BASE_GO_VOLUME,
    PREWARM_BASE_M2_VOLUME,
    PREWARM_BASE_NPM_VOLUME,
    PREWARM_BASE_PIP_VOLUME,
    ManagedLiveStack,
    StackBlueprint,
    StackDependencyError,
    _find_prewarm_base_volume,
    _is_transient_build_error,
    _validate_goproxy,
    _validate_mirror_url,
)
from scripts import prewarm_sandbox_caches as prewarm


def _make_mock_docker_for_builds(
    *,
    existing_volumes: dict[str, dict[str, str]] | None = None,
    wait_results: list[tuple[int, str]] | None = None,
):
    client = MagicMock()
    created_containers: list[tuple[dict, MagicMock]] = []
    created_volumes: list[tuple[dict, MagicMock]] = []
    vol_store: dict[str, MagicMock] = {}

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

    queue = list(wait_results or [(0, "")])

    def fake_container_create(**kwargs):
        idx = len(created_containers)
        exit_code, logs_text = queue[min(idx, len(queue) - 1)]
        c = MagicMock()
        c.name = kwargs["name"]
        c.put_archive.return_value = True
        c.wait.return_value = {"StatusCode": exit_code}
        c.logs.return_value = logs_text.encode("utf-8")
        created_containers.append((kwargs, c))
        return c

    client.containers.create.side_effect = fake_container_create
    return client, created_containers, created_volumes, vol_store


def _mount_map(kwargs: dict) -> dict[str, tuple[str, bool]]:
    """Map mount Source -> (Target, ReadOnly)."""
    return {
        m["Source"]: (m["Target"], bool(m.get("ReadOnly", False)))
        for m in (kwargs.get("mounts") or [])
    }


def test_ensure_managed_m2_cache_volume_tracks_ephemeral_without_duplicates(tmp_path: Path):
    bp = StackBlueprint(language="java", framework="java_maven")
    client, _, created_volumes, _ = _make_mock_docker_for_builds()
    stack = ManagedLiveStack(bp, tmp_path, task_id="task-m2-ephemeral", client=client)

    expected = f"{MANAGED_M2_CACHE_VOLUME}-{hashlib.sha256(b'task-m2-ephemeral').hexdigest()[:16]}"
    assert stack._ensure_managed_m2_cache_volume(client) == expected
    assert stack._ensure_managed_m2_cache_volume(client) == expected
    assert len(created_volumes) == 1
    assert [v.name for v in stack._ephemeral_volumes] == [expected]

    stack._close_sync()
    created_volumes[0][1].remove.assert_called_once_with(force=True)


def test_find_prewarm_base_volume_enforces_exact_label():
    client = MagicMock()
    unlabeled = SimpleNamespace(name=PREWARM_BASE_M2_VOLUME, attrs={"Labels": {}})
    wrong_val = SimpleNamespace(
        name=PREWARM_BASE_M2_VOLUME,
        attrs={"Labels": {"shadowlens.prewarm_base": "yes"}},
    )
    managed_only = SimpleNamespace(
        name=PREWARM_BASE_M2_VOLUME,
        attrs={"Labels": {"shadowlens.managed": "true"}},
    )
    both_labels = SimpleNamespace(
        name=PREWARM_BASE_M2_VOLUME,
        attrs={"Labels": {"shadowlens.prewarm_base": "true", "shadowlens.managed": "true"}},
    )
    valid = SimpleNamespace(
        name=PREWARM_BASE_M2_VOLUME,
        attrs={"Labels": {"shadowlens.prewarm_base": "true"}},
    )

    client.volumes.get.side_effect = NotFound("missing")
    assert _find_prewarm_base_volume(client, PREWARM_BASE_M2_VOLUME) is None

    for bad in (unlabeled, wrong_val, managed_only, both_labels):
        client.volumes.get.side_effect = None
        client.volumes.get.return_value = bad
        assert _find_prewarm_base_volume(client, PREWARM_BASE_M2_VOLUME) is None

    client.volumes.get.return_value = valid
    assert _find_prewarm_base_volume(client, PREWARM_BASE_M2_VOLUME) == PREWARM_BASE_M2_VOLUME


@pytest.mark.parametrize(
    "valid_url",
    [
        "https://maven.aliyun.com/repository/public",
        "http://127.0.0.1:8081/repository/maven-public/",
        "https://pypi.tuna.tsinghua.edu.cn/simple",
        "https://registry.npmmirror.com",
    ],
)
def test_validate_mirror_url_accepts_valid(valid_url: str):
    assert _validate_mirror_url(valid_url, env_name="TEST_MIRROR") == valid_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://evil.example/repo;id",
        "https://evil.example/$(whoami)",
        "https://evil.example/`id`",
        "https://evil.example/repo|cat",
        "https://evil.example/repo foo",
        " https://maven.aliyun.com/repository/public",
        "https://evil.example/repo\nX=1",
        "ftp://mirror.example.com/repo",
        "file:///etc/passwd",
        "https://user:pass@mirror.example.com/repo",
        "https://mirror.example.com/repo?a=1",
        "https://mirror.example.com/repo</url>",
        "https://mirror.example.com:99999/repo",
    ],
)
def test_validate_mirror_url_rejects_unsafe(bad_url: str):
    with pytest.raises(ValueError, match="Invalid TEST_MIRROR"):
        _validate_mirror_url(bad_url, env_name="TEST_MIRROR")


@pytest.mark.parametrize(
    "valid_proxy",
    [
        "https://goproxy.cn,direct",
        "https://proxy.golang.org,https://goproxy.io,direct",
        "direct",
        "off",
    ],
)
def test_validate_goproxy_accepts_valid(valid_proxy: str):
    assert _validate_goproxy(valid_proxy) == valid_proxy


@pytest.mark.parametrize(
    "bad_proxy",
    [
        "https://goproxy.cn|direct",
        "https://goproxy.cn, direct",
        "https://goproxy.cn,",
        "https://goproxy.cn;id,direct",
        "file:///go-base/cache/download,direct",
        "unknown-token",
    ],
)
def test_validate_goproxy_rejects_unsafe(bad_proxy: str):
    with pytest.raises(ValueError, match="Invalid SHADOWLENS_GOPROXY"):
        _validate_goproxy(bad_proxy)


def test_maven_builder_mounts_prewarm_ro_jansi_and_mirror_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    monkeypatch.setenv("SHADOWLENS_MAVEN_MIRROR_URL", "https://maven.aliyun.com/repository/public")

    client, created_containers, _, _ = _make_mock_docker_for_builds(
        existing_volumes={PREWARM_BASE_M2_VOLUME: {"shadowlens.prewarm_base": "true"}}
    )
    bp = StackBlueprint(
        language="java",
        framework="spring_boot",
        build_image=DEFAULT_MAVEN_BUILD_IMAGE,
    )
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-mvn-prewarm", client=client, allow_dependency_cache=True
    )
    out_vol = stack._create_ephemeral_volume(client, "app")
    stack._build_maven_jar_into_volume(client, out_vol)

    kwargs = created_containers[0][0]
    mounts = _mount_map(kwargs)
    assert mounts[PREWARM_BASE_M2_VOLUME] == ("/m2-base", True)
    assert "-Djansi.tmpdir=/var/tmp" in kwargs["environment"]["MAVEN_OPTS"]
    cmd_str = kwargs["command"][-1]
    assert "cp -rn /m2-base/. /m2/repo/ 2>/dev/null || true" in cmd_str
    assert "-s /tmp/settings.xml" in cmd_str
    assert "maven.aliyun.com" not in cmd_str  # never shell-interpolated

    settings_xml = base64.b64decode(kwargs["environment"]["SHADOWLENS_MVN_SETTINGS_B64"]).decode(
        "utf-8"
    )
    assert "<localRepository>/m2/repo</localRepository>" in settings_xml
    assert "<mirrorOf>external:*</mirrorOf>" in settings_xml
    assert "<url>https://maven.aliyun.com/repository/public</url>" in settings_xml


def test_python_builder_mounts_prewarm_ro_and_mirror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    monkeypatch.setenv("SHADOWLENS_PIP_INDEX_URL", "https://pypi.tuna.tsinghua.edu.cn/simple")

    client, created_containers, _, _ = _make_mock_docker_for_builds(
        existing_volumes={PREWARM_BASE_PIP_VOLUME: {"shadowlens.prewarm_base": "true"}}
    )
    bp = StackBlueprint(language="python", framework="fastapi")
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-pip-prewarm", client=client, allow_dependency_cache=True
    )
    stack._build_python_deps_into_volume(
        client, image=DEFAULT_BASE_SANDBOX_IMAGE, missing_modules=["fastapi"]
    )

    kwargs = created_containers[0][0]
    assert _mount_map(kwargs)[PREWARM_BASE_PIP_VOLUME] == ("/pip-base", True)
    cmd = kwargs["command"]
    assert cmd[cmd.index("--find-links") + 1] == "/pip-base"
    assert cmd[cmd.index("--index-url") + 1] == "https://pypi.tuna.tsinghua.edu.cn/simple"
    assert "pypi.tuna.tsinghua.edu.cn" not in cmd[2]


def test_go_builder_mounts_prewarm_ro_and_goproxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "go.mod").write_text("module demo\n", encoding="utf-8")
    monkeypatch.setenv("SHADOWLENS_GOPROXY", "https://goproxy.cn,direct")

    client, created_containers, _, _ = _make_mock_docker_for_builds(
        existing_volumes={PREWARM_BASE_GO_VOLUME: {"shadowlens.prewarm_base": "true"}}
    )
    bp = StackBlueprint(language="go", framework="echo", build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE)
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-go-prewarm", client=client, allow_dependency_cache=True
    )
    stack._build_go_binary_into_volume(
        client,
        build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        main_pkg=".",
        requires_cgo=False,
    )

    kwargs = created_containers[0][0]
    assert _mount_map(kwargs)[PREWARM_BASE_GO_VOLUME] == ("/go-base", True)
    assert (
        kwargs["environment"]["GOPROXY"]
        == "file:///go-base/cache/download,https://goproxy.cn,direct"
    )


def test_node_builder_mounts_prewarm_ro_and_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"express":"4.19.2"}}', encoding="utf-8"
    )
    monkeypatch.setenv("SHADOWLENS_NPM_REGISTRY", "https://registry.npmmirror.com")

    client, created_containers, _, _ = _make_mock_docker_for_builds(
        existing_volumes={PREWARM_BASE_NPM_VOLUME: {"shadowlens.prewarm_base": "true"}}
    )
    bp = StackBlueprint(language="node", framework="express")
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-npm-prewarm", client=client, allow_dependency_cache=True
    )
    stack._build_node_deps_into_volume(
        client, npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False
    )

    kwargs = created_containers[0][0]
    assert _mount_map(kwargs)[PREWARM_BASE_NPM_VOLUME] == ("/npm-base", True)
    assert kwargs["environment"]["npm_config_registry"] == "https://registry.npmmirror.com"
    cmd_str = kwargs["command"][-1]
    assert "--prefer-offline" in cmd_str
    assert "cp -rn /npm-base/. /tmp/npm-cache/ 2>/dev/null || true" in cmd_str


def test_unlabeled_prewarm_volumes_are_ignored_across_builders(tmp_path: Path):
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    client, created_containers, _, _ = _make_mock_docker_for_builds(
        existing_volumes={PREWARM_BASE_M2_VOLUME: {"shadowlens.managed": "true"}}
    )
    bp = StackBlueprint(language="java", framework="spring_boot")
    stack = ManagedLiveStack(
        bp, tmp_path, task_id="task-unlabeled", client=client, allow_dependency_cache=True
    )
    out_vol = stack._create_ephemeral_volume(client, "app")
    stack._build_maven_jar_into_volume(client, out_vol)
    assert PREWARM_BASE_M2_VOLUME not in _mount_map(created_containers[0][0])


def test_transient_retry_behavior_succeeds_stops_at_three_and_skips_compile_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    sleeps: list[float] = []
    monkeypatch.setattr(lsd.time, "sleep", sleeps.append)
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text("module demo\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"express":"4.19.2"}}', encoding="utf-8"
    )

    assert _is_transient_build_error("Temporary failure in name resolution")
    assert _is_transient_build_error("Could not transfer artifact foo:jar:1.0")
    assert _is_transient_build_error("ERR! EAI_AGAIN registry.npmjs.org")
    assert _is_transient_build_error("504 Gateway Timeout")
    assert not _is_transient_build_error("[ERROR] COMPILATION ERROR: cannot find symbol")

    # 1. Maven retries once on DNS failure and succeeds on 2nd attempt.
    client_ok, c_ok, _, _ = _make_mock_docker_for_builds(
        wait_results=[(1, "Unknown host repo.maven.apache.org"), (0, "")]
    )
    s_ok = ManagedLiveStack(
        StackBlueprint(language="java", framework="spring_boot"),
        tmp_path,
        task_id="task-retry-ok",
        client=client_ok,
        allow_dependency_cache=True,
    )
    out_ok = s_ok._create_ephemeral_volume(client_ok, "app")
    s_ok._build_maven_jar_into_volume(client_ok, out_ok)
    assert len(c_ok) == 2
    assert sleeps == [2.0]
    cleanup_snippet = "find /m2/repo -name '*.lastUpdated' -delete 2>/dev/null || true;"
    assert cleanup_snippet not in c_ok[0][0]["command"][-1]
    assert cleanup_snippet in c_ok[1][0]["command"][-1]

    # 2. Maven stops after 3 attempts on persistent transient error.
    sleeps.clear()
    client_max, c_max, _, _ = _make_mock_docker_for_builds(
        wait_results=[
            (1, "Connection timed out"),
            (1, "TLS handshake timeout"),
            (1, "503 Service Unavailable"),
        ]
    )
    s_max = ManagedLiveStack(
        StackBlueprint(language="java", framework="spring_boot"),
        tmp_path,
        task_id="task-retry-max",
        client=client_max,
        allow_dependency_cache=True,
    )
    out_max = s_max._create_ephemeral_volume(client_max, "app")
    with pytest.raises(RuntimeError, match="503 Service Unavailable"):
        s_max._build_maven_jar_into_volume(client_max, out_max)
    assert len(c_max) == 3
    assert sleeps == [2.0, 5.0]
    assert cleanup_snippet not in c_max[0][0]["command"][-1]
    assert cleanup_snippet in c_max[1][0]["command"][-1]
    assert cleanup_snippet in c_max[2][0]["command"][-1]

    # 3. Compile error does NOT retry.
    sleeps.clear()
    client_cmp, c_cmp, _, _ = _make_mock_docker_for_builds(
        wait_results=[(1, "[ERROR] COMPILATION ERROR: cannot find symbol Foo")]
    )
    s_cmp = ManagedLiveStack(
        StackBlueprint(language="java", framework="spring_boot"),
        tmp_path,
        task_id="task-no-retry",
        client=client_cmp,
        allow_dependency_cache=True,
    )
    out_cmp = s_cmp._create_ephemeral_volume(client_cmp, "app")
    with pytest.raises(RuntimeError, match="COMPILATION ERROR"):
        s_cmp._build_maven_jar_into_volume(client_cmp, out_cmp)
    assert len(c_cmp) == 1
    assert sleeps == []

    # 4. Python, Go, and Node also retry transient errors and succeed on 2nd attempt.
    sleeps.clear()
    c_py, py_ctrs, _, _ = _make_mock_docker_for_builds(
        wait_results=[(1, "Temporary failure in name resolution"), (0, "")]
    )
    ManagedLiveStack(
        StackBlueprint(language="python", framework="fastapi"),
        tmp_path,
        task_id="task-py-retry",
        client=c_py,
        allow_dependency_cache=True,
    )._build_python_deps_into_volume(
        c_py, image=DEFAULT_BASE_SANDBOX_IMAGE, missing_modules=["fastapi"]
    )
    assert len(py_ctrs) == 2

    c_go, go_ctrs, _, _ = _make_mock_docker_for_builds(
        wait_results=[(1, "read: connection reset by peer"), (0, "")]
    )
    ManagedLiveStack(
        StackBlueprint(language="go", framework="echo"),
        tmp_path,
        task_id="task-go-retry",
        client=c_go,
        allow_dependency_cache=True,
    )._build_go_binary_into_volume(
        c_go, build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE, main_pkg=".", requires_cgo=False
    )
    assert len(go_ctrs) == 2

    c_node, node_ctrs, _, _ = _make_mock_docker_for_builds(
        wait_results=[(1, "npm ERR! code ETIMEDOUT"), (0, "")]
    )
    with pytest.raises(StackDependencyError, match="SyntaxError"):
        c_node_bad, node_bad_ctrs, _, _ = _make_mock_docker_for_builds(
            wait_results=[(1, "SyntaxError: Unexpected token")]
        )
        ManagedLiveStack(
            StackBlueprint(language="node", framework="express"),
            tmp_path,
            task_id="task-node-noretry",
            client=c_node_bad,
            allow_dependency_cache=True,
        )._build_node_deps_into_volume(
            c_node_bad, npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False
        )
    assert len(node_bad_ctrs) == 1

    ManagedLiveStack(
        StackBlueprint(language="node", framework="express"),
        tmp_path,
        task_id="task-node-retry",
        client=c_node,
        allow_dependency_cache=True,
    )._build_node_deps_into_volume(c_node, npm_image=DEFAULT_BASE_SANDBOX_IMAGE, has_lockfile=False)
    assert len(node_ctrs) == 2
    assert sleeps == [2.0, 2.0, 2.0]


def test_prewarm_script_pom_generation_and_label_enforcement():
    dry_with_ruoyi = prewarm.prewarm_maven_cache(dry_run=True, include_ruoyi=True)
    assert dry_with_ruoyi["volume"] == PREWARM_BASE_M2_VOLUME
    assert dry_with_ruoyi["labels"] == {
        "shadowlens.prewarm_base": "true",
        "shadowlens.role": "prewarm-base-m2",
    }
    assert "shadowlens.managed" not in dry_with_ruoyi["labels"]
    assert dry_with_ruoyi["poms"] == ["spring-boot-325", "ruoyi-484"]

    dry_no_ruoyi = prewarm.prewarm_maven_cache(dry_run=True, include_ruoyi=False)
    assert dry_no_ruoyi["poms"] == ["spring-boot-325"]

    sb_pom = prewarm.build_spring_boot_325_pom()
    ry_pom = prewarm.build_ruoyi_484_pom()
    ET.fromstring(sb_pom)
    ET.fromstring(ry_pom)
    assert "3.2.5" in sb_pom and "mybatis-spring-boot-starter" in sb_pom
    assert "spring-boot-starter-jdbc" in sb_pom and "mysql-connector-j" in sb_pom
    assert "4.1.2" in ry_pom and "druid-spring-boot-4-starter" in ry_pom

    # Volume creation applies prewarm label only; mismatched existing volume is refused.
    client, created_containers, created_volumes, _ = _make_mock_docker_for_builds()
    prewarm.prewarm_maven_cache(client=client, include_ruoyi=True, dry_run=False)
    assert created_volumes[0][0]["name"] == PREWARM_BASE_M2_VOLUME
    assert created_volumes[0][0]["labels"]["shadowlens.prewarm_base"] == "true"
    assert "shadowlens.managed" not in created_volumes[0][0]["labels"]

    ckwargs, ctr = created_containers[0]
    assert ckwargs["cap_drop"] == ["ALL"]
    assert ckwargs["security_opt"] == ["no-new-privileges:true"]
    assert ckwargs["user"] == "65534:65534"
    assert "exec" in ckwargs["tmpfs"]["/var/tmp"]
    assert "-Djansi.tmpdir=/var/tmp" in ckwargs["environment"]["MAVEN_OPTS"]
    cmd = ckwargs["command"][-1]
    assert "dependency:go-offline" in cmd and "package" in cmd
    assert "_remote.repositories" in cmd and "*.lastUpdated" in cmd
    ctr.remove.assert_called_once_with(force=True, v=True)

    bad_client = MagicMock()
    bad_client.volumes.get.return_value = SimpleNamespace(
        name=PREWARM_BASE_M2_VOLUME,
        attrs={"Labels": {"shadowlens.prewarm_base": "true", "shadowlens.managed": "true"}},
    )
    with pytest.raises(RuntimeError, match="Refusing to reuse volume"):
        prewarm.ensure_prewarm_base_volume(bad_client)
