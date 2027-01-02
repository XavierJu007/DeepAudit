"""Hardened container lifecycle orchestration for ManagedLiveStack."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from contextlib import suppress
from copy import deepcopy
from pathlib import Path, PurePosixPath
from typing import Any, Self

import docker
from docker.errors import DockerException, NotFound
from docker.types import Mount

from .._workspace import MAX_ARCHIVE_FILES, MAX_ARCHIVE_TOTAL_BYTES, project_archive
from ..client import create_docker_client
from ..manager import _validate_exec_env
from . import _ls_attr
from .canary_and_probes import _CanaryAndProbeMixin
from .language_blueprints import (
    _collect_unconditional_python_imports,
    _go_mod_has_external_requires,
    _go_mod_requires_cgo,
    _parse_python_requirement_modules,
)
from .models_and_helpers import (
    _BUILD_RETRY_BACKOFF_SECONDS,
    _BUILD_RETRY_MAX_ATTEMPTS,
    _GO_CGO_CANDIDATE_IMAGES,
    _IGNORED_UNTRUSTED_FILES,
    _MAX_PREBUILT_JAR_BYTES,
    _MAX_SQL_INIT_BYTES,
    _MAX_SQL_SEED_FILE_BYTES,
    _NODE_NPM_CANDIDATE_IMAGES,
    _PY_MISSING_MOD_TO_PACKAGE,
    _PY_MODULE_NAME_RE,
    _SAFE_DB_NAME_RE,
    _SAFE_GO_PKG_RE,
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_CANARY_PORT,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
    DEFAULT_MAVEN_BUILD_IMAGE,
    DEFAULT_MYSQL_IMAGE,
    DEFAULT_POSTGRES_IMAGE,
    DEFAULT_REDIS_IMAGE,
    MANAGED_GO_DEPS_VOLUME,
    MANAGED_M2_CACHE_VOLUME,
    MANAGED_NODE_DEPS_VOLUME,
    MANAGED_PY_DEPS_VOLUME,
    PREWARM_BASE_GO_VOLUME,
    PREWARM_BASE_M2_VOLUME,
    PREWARM_BASE_NPM_VOLUME,
    PREWARM_BASE_PIP_VOLUME,
    StackBlueprint,
    StackDependencyError,
    _build_maven_settings_xml,
    _extract_framework_runtime_overrides,
    _find_prewarm_base_volume,
    _has_symlink_component,
    _is_transient_build_error,
    _make_tar_from_bytes,
    _make_writable_subdir_tar,
    _read_goproxy_env,
    _read_mirror_url_env,
    _safe_read_text,
    _stack_ulimits,
    logger,
    resolve_local_postgres_image,
)
from .sql_and_session_seed import (
    _materialize_sql_session_seed,
    _plan_sql_session_seed,
    _plan_sqlite_session_seed,
    _seed_sqlite_db_copy,
)


class ManagedLiveStack(_CanaryAndProbeMixin):
    """Lifecycle manager for an isolated, hardened Docker live-target stack."""

    def __init__(self, blueprint: StackBlueprint, project_root: Path, *, task_id: str, stack_id: str | None=None, client: docker.DockerClient | None=None, allow_dependency_cache: bool=False, prebuilt_jar_path: Path | None=None, extra_env: dict[str, str] | None=None, startup_timeout: float=90.0, build_timeout: float=300.0, mem_limit: str='1g', pids_limit: int=256, mysql_image: str=DEFAULT_MYSQL_IMAGE, postgres_image: str | None=None, redis_image: str=DEFAULT_REDIS_IMAGE, framework_truth: Any=None) -> None:
        if not task_id or not task_id.strip():
            raise ValueError('task_id must be a non-empty string')
        self._blueprint = blueprint.model_copy(deep=True)
        self._project_root = Path(project_root)
        self._task_id = task_id.strip()
        raw_sid = stack_id or f"v13-{_ls_attr('secrets', secrets).token_hex(6)}"
        self._stack_id = _ls_attr('re', re).sub('[^A-Za-z0-9_.-]+', '-', raw_sid).strip('-')[:48] or _ls_attr('secrets', secrets).token_hex(6)
        self._client = client
        self._owns_client = client is None
        self._allow_dependency_cache = bool(allow_dependency_cache)
        self._prebuilt_jar_path = Path(prebuilt_jar_path) if prebuilt_jar_path else None
        self._extra_env = _ls_attr('_validate_exec_env', _validate_exec_env)(extra_env) or {}
        self._startup_timeout = float(startup_timeout)
        self._build_timeout = float(build_timeout)
        self._mem_limit = mem_limit
        self._pids_limit = int(pids_limit)
        self._mysql_image = mysql_image
        self._postgres_image_explicit = postgres_image is not None
        self._postgres_image = postgres_image or _ls_attr('DEFAULT_POSTGRES_IMAGE', DEFAULT_POSTGRES_IMAGE)
        self._redis_image = redis_image
        extra_jvm, extra_rt_env, override_notes = _ls_attr('_extract_framework_runtime_overrides', _extract_framework_runtime_overrides)(self._blueprint, framework_truth)
        merged_jvm = list(self._blueprint.runtime_jvm_args)
        for flag in extra_jvm:
            if flag not in merged_jvm:
                merged_jvm.append(flag)
        self._runtime_jvm_args: list[str] = merged_jvm
        self._runtime_env_overrides: dict[str, str] = {**self._blueprint.runtime_env_overrides, **extra_rt_env}
        self._runtime_override_notes: list[str] = list(override_notes)
        if not self._runtime_override_notes and (self._runtime_jvm_args or self._runtime_env_overrides):
            self._runtime_override_notes.append('Applied isolated test-runtime overrides from blueprint')
        self._network: Any = None
        self._containers: list[Any] = []
        self._ephemeral_volumes: list[Any] = []
        self._probe_container: Any = None
        self._canary_container: Any = None
        self._app_container: Any = None
        self._db_password: str = _ls_attr('secrets', secrets).token_hex(12)
        self._runtime_credentials: dict[str, str] = {}
        self._preseeded_sessions: dict[str, dict[str, Any]] = {}
        self._runtime_notes: str = ''
        self._started: bool = False
        self._lifecycle = _ls_attr('asyncio', asyncio).Lock()

    @property
    def blueprint(self) -> StackBlueprint:
        return self._blueprint

    @property
    def task_id(self) -> str:
        return self._task_id

    @property
    def stack_id(self) -> str:
        return self._stack_id

    @property
    def network_name(self) -> str | None:
        return getattr(self._network, 'name', None) if self._network is not None else None

    @property
    def base_url(self) -> str:
        return f'http://app:{self._blueprint.app_port}'

    @property
    def app_internal_url(self) -> str:
        return f'http://app:{self._blueprint.app_port}'

    @property
    def canary_url(self) -> str | None:
        return f"http://canary:{_ls_attr('DEFAULT_CANARY_PORT', DEFAULT_CANARY_PORT)}" if self._canary_container is not None else None

    @property
    def started(self) -> bool:
        return self._started

    @property
    def runtime_notes(self) -> str:
        return self._runtime_notes

    @property
    def runtime_credentials(self) -> dict[str, str]:
        return dict(self._runtime_credentials)

    @property
    def preseeded_sessions(self) -> dict[str, dict[str, Any]]:
        return _ls_attr('deepcopy', deepcopy)(self._preseeded_sessions)

    def _stack_labels(self, role: str, *, ephemeral: bool=False) -> dict[str, str]:
        labels = {'shadowlens.managed': 'true', 'deepaudit.managed': 'true', 'shadowlens.task_id': self._task_id, 'deepaudit.task_id': self._task_id, 'shadowlens.stack_id': self._stack_id, 'shadowlens.role': role}
        if ephemeral:
            labels['deepaudit.ephemeral'] = 'true'
            labels['shadowlens.ephemeral'] = 'true'
        return labels

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    def _ensure_client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = _ls_attr('create_docker_client', create_docker_client)(timeout=30)
        return self._client

    def _create_internal_network(self, client: docker.DockerClient) -> Any:
        net = client.networks.create(name=f'shadowlens-net-{self._stack_id}', driver='bridge', internal=True, labels=self._stack_labels('network', ephemeral=True))
        self._network = net
        return net

    def _create_ephemeral_volume(self, client: docker.DockerClient, suffix: str) -> Any:
        vol = client.volumes.create(name=f'shadowlens-vol-{self._stack_id}-{suffix}', labels=self._stack_labels(f'volume-{suffix}', ephemeral=True))
        self._ephemeral_volumes.append(vol)
        return vol

    def _task_scoped_volume_name(self, prefix: str) -> str:
        digest = _ls_attr('hashlib', hashlib).sha256(self._task_id.encode('utf-8')).hexdigest()[:16]
        return f'{prefix}-{digest}'

    def _managed_m2_cache_volume_name(self) -> str:
        return self._task_scoped_volume_name(_ls_attr('MANAGED_M2_CACHE_VOLUME', MANAGED_M2_CACHE_VOLUME))

    def _managed_py_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(_ls_attr('MANAGED_PY_DEPS_VOLUME', MANAGED_PY_DEPS_VOLUME))

    def _managed_go_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(_ls_attr('MANAGED_GO_DEPS_VOLUME', MANAGED_GO_DEPS_VOLUME))

    def _managed_node_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(_ls_attr('MANAGED_NODE_DEPS_VOLUME', MANAGED_NODE_DEPS_VOLUME))

    def _validate_managed_volume_ownership(self, vol: Any, vol_name: str) -> None:
        attrs = getattr(vol, 'attrs', None)
        labels = attrs.get('Labels') if isinstance(attrs, dict) else None
        if not isinstance(labels, dict) or labels.get('shadowlens.managed') != 'true' or labels.get('shadowlens.task_id') != self._task_id:
            raise RuntimeError(f"Refusing to mount existing volume {vol_name!r} with mismatched ownership labels (expected shadowlens.managed='true' and shadowlens.task_id={self._task_id!r})")

    def _create_or_get_dep_volume(self, client: docker.DockerClient, *, prefix: str, role: str) -> Any:
        vol_name = self._task_scoped_volume_name(prefix)
        try:
            vol = client.volumes.get(vol_name)
        except NotFound:
            vol = client.volumes.create(name=vol_name, labels=self._stack_labels(role, ephemeral=True))
        else:
            self._validate_managed_volume_ownership(vol, vol_name)
        if all(getattr(v, 'name', None) != vol_name for v in self._ephemeral_volumes):
            self._ephemeral_volumes.append(vol)
        return vol

    def _ensure_managed_m2_cache_volume(self, client: docker.DockerClient) -> str:
        vol_name = self._managed_m2_cache_volume_name()
        try:
            vol = client.volumes.get(vol_name)
        except NotFound:
            vol = client.volumes.create(name=vol_name, labels={'shadowlens.managed': 'true', 'deepaudit.managed': 'true', 'shadowlens.task_id': self._task_id, 'deepaudit.task_id': self._task_id, 'shadowlens.role': 'maven-cache'})
        else:
            self._validate_managed_volume_ownership(vol, vol_name)
        if all(getattr(v, 'name', None) != vol_name for v in self._ephemeral_volumes):
            self._ephemeral_volumes.append(vol)
        return vol_name

    def _create_hardened_container(self, client: docker.DockerClient, *, role: str, image: str, command: list[str] | str, alias: str | None, mem_limit: str | None=None, pids_limit: int | None=None, nano_cpus: int | None=None, read_only: bool=True, tmpfs: dict[str, str] | None=None, environment: dict[str, str] | None=None, user: str='65534:65534', volumes: dict[str, dict[str, str]] | None=None, working_dir: str | None=None, entrypoint: list[str] | str | None=None, attach_internal_network: bool=True, network_mode: str | None=None) -> Any:
        effective_mem = mem_limit or self._mem_limit
        effective_pids = pids_limit or self._pids_limit
        default_tmpfs = {'/tmp': 'rw,nosuid,nodev,mode=1777,size=256m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}
        kwargs: dict[str, Any] = {'image': image, 'name': f'shadowlens-{self._stack_id}-{role}', 'command': command, 'detach': True, 'init': True, 'labels': self._stack_labels(role, ephemeral=True), 'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'], 'privileged': False, 'devices': [], 'ipc_mode': 'private', 'read_only': read_only, 'tmpfs': tmpfs if tmpfs is not None else default_tmpfs, 'mem_limit': effective_mem, 'memswap_limit': effective_mem, 'pids_limit': effective_pids, 'ulimits': _ls_attr('_stack_ulimits', _stack_ulimits)(), 'user': user, 'environment': environment or {}}
        if nano_cpus is not None:
            kwargs['nano_cpus'] = int(nano_cpus)
        if volumes:
            mounts: list[Mount] = []
            for vol_key, spec in volumes.items():
                if vol_key.startswith('/') or vol_key.startswith('.') or 'docker.sock' in vol_key:
                    raise ValueError(f'Host bind mount forbidden in ManagedLiveStack: {vol_key!r}')
                target_path = str(spec['bind'])
                read_only_mount = str(spec.get('mode', 'rw')).lower() == 'ro'
                mounts.append(Mount(target=target_path, source=vol_key, type='volume', read_only=read_only_mount))
            kwargs['mounts'] = mounts
        if working_dir:
            kwargs['working_dir'] = working_dir
        if entrypoint is not None:
            kwargs['entrypoint'] = entrypoint
        if not attach_internal_network and network_mode:
            kwargs['network_mode'] = network_mode
        if attach_internal_network and self._network is None:
            raise RuntimeError('Internal stack network has not been created')
        if attach_internal_network:
            kwargs['network_mode'] = self._network.name
        container = client.containers.create(**kwargs)
        self._containers.append(container)
        if attach_internal_network:
            try:
                container.reload()
                attrs = getattr(container, 'attrs', None) or {}
                existing_nets = list(((attrs.get('NetworkSettings') or {}).get('Networks') or {}).keys())
                for net_name in existing_nets:
                    if net_name != self._network.name:
                        client.networks.get(net_name).disconnect(container, force=True)
                aliases = [alias] if alias else None
                if self._network.name in existing_nets:
                    if aliases:
                        self._network.disconnect(container, force=True)
                        self._network.connect(container, aliases=aliases)
                else:
                    self._network.connect(container, aliases=aliases)
                container.reload()
                post_attrs = getattr(container, 'attrs', None) or {}
                post_networks = (post_attrs.get('NetworkSettings') or {}).get('Networks')
                if isinstance(post_networks, dict) and post_networks and (set(post_networks.keys()) != {self._network.name}):
                    raise RuntimeError(f"Container {getattr(container, 'name', role)!r} remained attached to unexpected networks {sorted(post_networks.keys())!r} (expected only [{self._network.name!r}])")
            except BaseException:
                if container in self._containers:
                    self._containers.remove(container)
                try:
                    container.remove(force=True, v=True)
                except NotFound:
                    pass
                except Exception as cleanup_exc:
                    logger.warning('Failed to remove container %r after internal-network failure (stack=%s): %s', getattr(container, 'name', role), self._stack_id, cleanup_exc)
                raise
        return container

    def _upload_project_source(self, container: Any, dest: str='/workspace') -> None:
        with _ls_attr('project_archive', project_archive)(self._project_root, (), max_total_bytes=_ls_attr('MAX_ARCHIVE_TOTAL_BYTES', MAX_ARCHIVE_TOTAL_BYTES), max_files=_ls_attr('MAX_ARCHIVE_FILES', MAX_ARCHIVE_FILES)) as archive:
            ok = container.put_archive(dest, archive)
            if not ok:
                raise RuntimeError(f'Docker failed to upload project archive to {dest}')

    def _load_sql_init_tar(self) -> bytes | None:
        if not self._blueprint.sql_init_files:
            return None
        root = self._project_root.resolve(strict=True)
        items: dict[str, bytes] = {}
        total = 0
        for idx, rel_path in enumerate(self._blueprint.sql_init_files, 1):
            raw_rel = str(rel_path or '')
            if not raw_rel or '\x00' in raw_rel or raw_rel.startswith(('/', '\\')):
                continue
            rel_obj = Path(raw_rel)
            if rel_obj.is_absolute() or '..' in rel_obj.parts or '..' in PurePosixPath(raw_rel).parts:
                continue
            name_low = rel_obj.name.lower()
            if name_low in _ls_attr('_IGNORED_UNTRUSTED_FILES', _IGNORED_UNTRUSTED_FILES) or 'docker-compose' in name_low or rel_obj.suffix.lower() != '.sql':
                continue
            if _ls_attr('_has_symlink_component', _has_symlink_component)(root, rel_obj):
                continue
            raw_candidate = root / rel_obj
            try:
                st = _ls_attr('os', os).lstat(raw_candidate)
            except OSError:
                continue
            if not _ls_attr('stat', stat).S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _ls_attr('_MAX_SQL_SEED_FILE_BYTES', _MAX_SQL_SEED_FILE_BYTES):
                continue
            try:
                candidate = raw_candidate.resolve(strict=True)
            except OSError:
                continue
            if not candidate.is_relative_to(root) or not candidate.is_file():
                continue
            data = candidate.read_bytes()
            if len(data) > _ls_attr('_MAX_SQL_SEED_FILE_BYTES', _MAX_SQL_SEED_FILE_BYTES):
                continue
            total += len(data)
            if total > _ls_attr('_MAX_SQL_INIT_BYTES', _MAX_SQL_INIT_BYTES):
                raise ValueError(f"SQL init scripts exceed {_ls_attr('_MAX_SQL_INIT_BYTES', _MAX_SQL_INIT_BYTES)} byte cap")
            safe_name = _ls_attr('re', re).sub('[^A-Za-z0-9_.-]+', '_', candidate.name)
            items[f'{idx:02d}_{safe_name}'] = data
        return _ls_attr('_make_tar_from_bytes', _make_tar_from_bytes)(items, mode=292) if items else None

    def _start_redis_sidecar(self, client: docker.DockerClient) -> None:
        redis_c = self._create_hardened_container(client, role='redis', image=self._redis_image, command=['redis-server', '--save', '', '--appendonly', 'no'], alias='redis', mem_limit='256m', pids_limit=128, read_only=True, user='999:999', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=64m', '/data': 'rw,nosuid,nodev,mode=1777,size=64m'})
        redis_c.start()
        deadline = _ls_attr('time', time).monotonic() + min(self._startup_timeout, 30.0)
        while _ls_attr('time', time).monotonic() < deadline:
            res = redis_c.exec_run(['redis-cli', 'ping'])
            if res.exit_code == 0 and b'PONG' in (res.output or b''):
                return
            _ls_attr('time', time).sleep(0.5)
        raise RuntimeError('Redis sidecar failed to become ready')

    def _start_mysql_sidecar(self, client: docker.DockerClient) -> None:
        db_name = self._blueprint.db_name
        if not _ls_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(db_name):
            db_name = 'app'
        data_vol = self._create_ephemeral_volume(client, 'mysql-data')
        volumes: dict[str, dict[str, str]] = {data_vol.name: {'bind': '/var/lib/mysql', 'mode': 'rw'}}
        sql_tar = self._load_sql_init_tar()
        if sql_tar is not None:
            init_vol = self._create_ephemeral_volume(client, 'mysql-init')
            volumes[init_vol.name] = {'bind': '/docker-entrypoint-initdb.d', 'mode': 'rw'}
        mysql_c = self._create_hardened_container(client, role='mysql', image=self._mysql_image, command=['--character-set-server=utf8mb4', '--collation-server=utf8mb4_unicode_ci'], alias='mysql', mem_limit='1g', pids_limit=256, read_only=False, user='999:999', environment={'MYSQL_ROOT_PASSWORD': self._db_password, 'MYSQL_DATABASE': db_name}, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=128m', '/var/run/mysqld': 'rw,nosuid,nodev,mode=1777,size=32m'})
        if sql_tar is not None:
            if not mysql_c.put_archive('/docker-entrypoint-initdb.d', sql_tar):
                raise RuntimeError('Failed to upload SQL init scripts to MySQL sidecar')
        mysql_c.start()
        deadline = _ls_attr('time', time).monotonic() + self._startup_timeout
        while _ls_attr('time', time).monotonic() < deadline:
            res = mysql_c.exec_run(['mysqladmin', 'ping', '--protocol=TCP', '-h', '127.0.0.1', '-uroot', f'-p{self._db_password}'])
            if res.exit_code == 0 and b'mysqld is alive' in (res.output or b''):
                return
            _ls_attr('time', time).sleep(1.5)
        logs = ''
        with _ls_attr('suppress', suppress)(Exception):
            logs = mysql_c.logs(tail=30).decode('utf-8', errors='replace')
        raise RuntimeError(f'MySQL sidecar did not become ready:\n{logs}')

    def _start_postgres_sidecar(self, client: docker.DockerClient) -> None:
        db_name = self._blueprint.db_name
        if not _ls_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(db_name):
            db_name = 'app'
        data_vol = self._create_ephemeral_volume(client, 'pg-data')
        volumes: dict[str, dict[str, str]] = {data_vol.name: {'bind': '/var/lib/postgresql/data', 'mode': 'rw'}}
        sql_tar = self._load_sql_init_tar()
        if sql_tar is not None:
            init_vol = self._create_ephemeral_volume(client, 'pg-init')
            volumes[init_vol.name] = {'bind': '/docker-entrypoint-initdb.d', 'mode': 'rw'}
        pg_image = self._postgres_image if self._postgres_image_explicit else _ls_attr('resolve_local_postgres_image', resolve_local_postgres_image)(client)
        self._postgres_image = pg_image
        pg_user = '70:70' if 'alpine' in pg_image.lower() else '999:999'
        pg_c = self._create_hardened_container(client, role='postgres', image=pg_image, command=['postgres'], alias='postgres', mem_limit='512m', pids_limit=256, read_only=True, user=pg_user, environment={'POSTGRES_PASSWORD': self._db_password, 'POSTGRES_DB': db_name, 'POSTGRES_USER': 'postgres'}, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=128m', '/var/run/postgresql': 'rw,nosuid,nodev,mode=1777,size=32m'})
        if sql_tar is not None:
            if not pg_c.put_archive('/docker-entrypoint-initdb.d', sql_tar):
                raise RuntimeError('Failed to upload SQL init scripts to PostgreSQL sidecar')
        pg_c.start()
        deadline = _ls_attr('time', time).monotonic() + self._startup_timeout
        while _ls_attr('time', time).monotonic() < deadline:
            res = pg_c.exec_run(['pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', db_name])
            if res.exit_code == 0:
                return
            _ls_attr('time', time).sleep(1.0)
        logs = ''
        with _ls_attr('suppress', suppress)(Exception):
            logs = pg_c.logs(tail=30).decode('utf-8', errors='replace')
        raise RuntimeError(f'PostgreSQL sidecar did not become ready:\n{logs}')

    def _build_maven_jar_into_volume(self, client: docker.DockerClient, out_vol: Any) -> None:
        """Build a Spring Boot JAR in an ephemeral hardened Maven container."""
        mirror_url = _ls_attr('_read_mirror_url_env', _read_mirror_url_env)('SHADOWLENS_MAVEN_MIRROR_URL')
        src_vol = self._create_ephemeral_volume(client, 'maven-src')
        volumes: dict[str, dict[str, str]] = {src_vol.name: {'bind': '/src', 'mode': 'rw'}, out_vol.name: {'bind': '/out', 'mode': 'rw'}}
        m2_local = '/tmp/.m2/repository'
        build_network_mode = 'none'
        mvn_offline_flag = '-o'
        if self._allow_dependency_cache:
            m2_vol_name = self._ensure_managed_m2_cache_volume(client)
            volumes[m2_vol_name] = {'bind': '/m2', 'mode': 'rw'}
            m2_local = '/m2/repo'
            build_network_mode = 'bridge'
            mvn_offline_flag = ''
        m2_base_vol = _ls_attr('_find_prewarm_base_volume', _find_prewarm_base_volume)(client, _ls_attr('PREWARM_BASE_M2_VOLUME', PREWARM_BASE_M2_VOLUME))
        seed_m2_cmd = ''
        if m2_base_vol is not None:
            volumes[m2_base_vol] = {'bind': '/m2-base', 'mode': 'ro'}
            seed_m2_cmd = f'cp -rn /m2-base/. {m2_local}/ 2>/dev/null || true; '
        mvn_env: dict[str, str] = {'HOME': '/tmp', 'MAVEN_CONFIG': '/tmp/.m2', 'MAVEN_OPTS': '-Duser.home=/tmp -Djansi.tmpdir=/var/tmp -Xmx1024m'}
        settings_cmd = ''
        mvn_cmd_parts = ['mvn', '-B', '-q']
        if mvn_offline_flag:
            mvn_cmd_parts.append(mvn_offline_flag)
        if mirror_url is not None:
            settings_xml = _ls_attr('_build_maven_settings_xml', _build_maven_settings_xml)(m2_local=m2_local, mirror_url=mirror_url)
            mvn_env['SHADOWLENS_MVN_SETTINGS_B64'] = _ls_attr('base64', base64).b64encode(settings_xml.encode('utf-8')).decode('ascii')
            settings_cmd = 'printf "%s" "$SHADOWLENS_MVN_SETTINGS_B64" | base64 -d > /tmp/settings.xml; '
            mvn_cmd_parts.extend(['-s', '/tmp/settings.xml'])
        mvn_cmd_parts.extend(['-DskipTests', f'-Dmaven.repo.local={m2_local}', 'package'])
        base_build_script_head = f'set -e; mkdir -p /tmp/build /tmp/.m2 {m2_local}; {seed_m2_cmd}'
        build_script_tail = f"""{settings_cmd}cp -r /src/. /tmp/build/ && chmod -R u+w /tmp/build && cd /tmp/build && {' '.join(mvn_cmd_parts)} && JAR=$(find /tmp/build -path '*/target/*.jar' ! -name 'original-*.jar' ! -name '*-sources.jar' ! -name '*-javadoc.jar' -type f -exec ls -S {{}} + | head -n 1); if [ -z "$JAR" ]; then echo "No built JAR found" >&2; exit 2; fi; cp "$JAR" /out/dist/app.jar && chmod 0444 /out/dist/app.jar"""
        try:
            for attempt in range(1, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) + 1):
                retry_cleanup_cmd = f"find {m2_local} -name '*.lastUpdated' -delete 2>/dev/null || true; " if attempt > 1 and self._allow_dependency_cache else ''
                build_script = f'{base_build_script_head}{retry_cleanup_cmd}{build_script_tail}'
                builder = self._create_hardened_container(client, role='maven-build', image=self._blueprint.build_image or _ls_attr('DEFAULT_MAVEN_BUILD_IMAGE', DEFAULT_MAVEN_BUILD_IMAGE), entrypoint=[''], command=['sh', '-ec', build_script], alias=None, mem_limit='2g', pids_limit=256, read_only=True, user='65534:65534', environment=mvn_env, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=1g', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}, attach_internal_network=False, network_mode=build_network_mode)
                try:
                    if attempt == 1:
                        self._upload_project_source(builder, '/src')
                        builder.put_archive('/out', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('dist'))
                        if self._allow_dependency_cache:
                            builder.put_archive('/m2', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('repo'))
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get('StatusCode', 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return
                    logs = ''
                    with _ls_attr('suppress', suppress)(Exception):
                        logs = builder.logs(tail=160).decode('utf-8', errors='replace')
                    if attempt < _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) and _ls_attr('_is_transient_build_error', _is_transient_build_error)(logs):
                        delay = _ls_attr('_BUILD_RETRY_BACKOFF_SECONDS', _BUILD_RETRY_BACKOFF_SECONDS)[attempt - 1]
                        logger.warning('Maven build failed with transient network/DNS error (attempt %d/%d, exit=%d); retrying in %.1fs', attempt, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS), code, delay)
                        _ls_attr('time', time).sleep(delay)
                        continue
                    lines = [ln for ln in logs.splitlines() if ln.strip()]
                    key_lines = [ln for ln in lines if '[ERROR]' in ln or 'Caused by:' in ln or 'Exception:' in ln][:25]
                    tail_lines = lines[-25:]
                    if key_lines:
                        seen = set(key_lines)
                        diag = '\n'.join(key_lines + ['--- tail ---'] + [ln for ln in tail_lines if ln not in seen])
                    else:
                        diag = '\n'.join(tail_lines)
                    raise RuntimeError(f'Maven build failed (exit={code}):\n{diag}')
                finally:
                    with _ls_attr('suppress', suppress)(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        finally:
            with _ls_attr('suppress', suppress)(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_java_app(self, client: docker.DockerClient) -> Any:
        app_vol = self._create_ephemeral_volume(client, 'app')
        prebuilt_tar: bytes | None = None
        if self._prebuilt_jar_path is not None:
            jar_path = self._prebuilt_jar_path.resolve(strict=True)
            if jar_path.is_symlink() or not jar_path.is_file():
                raise ValueError(f'Invalid prebuilt JAR path: {self._prebuilt_jar_path}')
            jar_bytes = jar_path.read_bytes()
            if len(jar_bytes) > _ls_attr('_MAX_PREBUILT_JAR_BYTES', _MAX_PREBUILT_JAR_BYTES):
                raise ValueError('Prebuilt JAR exceeds maximum allowed size')
            prebuilt_tar = _ls_attr('_make_tar_from_bytes', _make_tar_from_bytes)({'app.jar': jar_bytes}, mode=292)
        else:
            self._build_maven_jar_into_volume(client, app_vol)
        db_name = self._blueprint.db_name if _ls_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(self._blueprint.db_name) else 'app'
        jar_path_in_container = '/workspace/app.jar' if prebuilt_tar is not None else '/workspace/dist/app.jar'
        java_args = ['java', '-Xmx640m', '-Djava.io.tmpdir=/tmp', *self._runtime_jvm_args, '-jar', jar_path_in_container, f'--server.port={self._blueprint.app_port}']
        if self._blueprint.is_ruoyi:
            java_args.extend(['--ruoyi.profile=/tmp/ruoyi-upload', '--logging.file.path=/tmp/logs'])
        if self._blueprint.needs_mysql:
            jdbc_url = f'jdbc:mysql://mysql:3306/{db_name}?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=GMT%2B8'
            java_args.extend([f'--spring.datasource.url={jdbc_url}', '--spring.datasource.username=root', f'--spring.datasource.password={self._db_password}', f'--spring.datasource.druid.master.url={jdbc_url}', '--spring.datasource.druid.master.username=root', f'--spring.datasource.druid.master.password={self._db_password}'])
        elif self._blueprint.needs_postgres:
            jdbc_url = f'jdbc:postgresql://postgres:5432/{db_name}'
            java_args.extend([f'--spring.datasource.url={jdbc_url}', '--spring.datasource.username=postgres', f'--spring.datasource.password={self._db_password}'])
        if self._blueprint.needs_redis:
            java_args.extend(['--spring.data.redis.host=redis', '--spring.data.redis.port=6379', '--spring.redis.host=redis', '--spring.redis.port=6379'])
        self._preseeded_sessions = {}
        session_seed_b64: str | None = None
        if not self._blueprint.needs_mysql and (not self._blueprint.needs_postgres):
            session_plan = _ls_attr('_plan_sql_session_seed', _plan_sql_session_seed)(self._project_root)
            if session_plan is not None:
                _seed_sql, session_seed_b64, preseeded = _ls_attr('_materialize_sql_session_seed', _materialize_sql_session_seed)(session_plan)
                self._preseeded_sessions = preseeded
                data_locs = list(session_plan['data_locations']) + ['file:/tmp/shadowlens-session-seed.sql']
                java_args.extend(['--spring.sql.init.mode=always', f"--spring.sql.init.data-locations={','.join(data_locs)}"])
        java_tmpfs = {'/tmp': 'rw,nosuid,nodev,mode=1777,size=256m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}
        if self._blueprint.is_ruoyi:
            java_tmpfs['/home/ruoyi/logs'] = 'rw,nosuid,nodev,mode=1777,size=64m'
        app_environment = {**self._blueprint.app_env, **self._runtime_env_overrides, **self._extra_env, 'HOME': '/tmp'}
        if session_seed_b64 is not None:
            app_environment['SHADOWLENS_SESSION_SEED_B64'] = session_seed_b64
        app = self._create_hardened_container(client, role='app', image=self._blueprint.image or _ls_attr('DEFAULT_JVM_GO_SANDBOX_IMAGE', DEFAULT_JVM_GO_SANDBOX_IMAGE), command=['sh', '-ec', 'mkdir -p /tmp/ruoyi-upload /tmp/logs && if [ -n "${SHADOWLENS_SESSION_SEED_B64:-}" ]; then printf %s "$SHADOWLENS_SESSION_SEED_B64" | base64 -d > /tmp/shadowlens-session-seed.sql; fi && exec "$@"', '--', *java_args], alias='app', mem_limit=self._mem_limit, pids_limit=self._pids_limit, read_only=True, user='65534:65534', environment=app_environment, volumes={app_vol.name: {'bind': '/workspace', 'mode': 'rw'}}, working_dir='/workspace', tmpfs=java_tmpfs)
        if prebuilt_tar is not None:
            if not app.put_archive('/workspace', prebuilt_tar):
                raise RuntimeError('Failed to upload prebuilt JAR to app container')
        app.start()
        notes = [f'Isolated Java ({self._blueprint.framework}) service at {self.base_url}.']
        if self._blueprint.seed_credentials_hint:
            notes.append(self._blueprint.seed_credentials_hint)
        if self._preseeded_sessions:
            notes.append(f'Preseeded {len(self._preseeded_sessions)} ephemeral SQL session(s) for roles {sorted(self._preseeded_sessions)}.')
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = ' '.join(notes)
        return app

    def _run_offline_probe_container(self, client: docker.DockerClient, *, role: str, image: str, command: list[str], timeout: float=15.0) -> tuple[int, str]:
        """Run a short-lived zero-network hardened probe command inside ``image``."""
        probe = self._create_hardened_container(client, role=role, image=image, entrypoint=[''], command=command, alias=None, mem_limit='128m', pids_limit=32, nano_cpus=1000000000, read_only=True, user='65534:65534', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=32m'}, attach_internal_network=False, network_mode='none')
        try:
            probe.start()
            wait_res = probe.wait(timeout=timeout)
            code = int(wait_res.get('StatusCode', 1)) if isinstance(wait_res, dict) else 1
            logs = ''
            with _ls_attr('suppress', suppress)(Exception):
                logs = probe.logs(stdout=True, stderr=True, tail=20).decode('utf-8', errors='replace')
            return (code, logs.strip())
        finally:
            with _ls_attr('suppress', suppress)(Exception):
                probe.remove(force=True, v=True)
            if probe in self._containers:
                self._containers.remove(probe)

    def _probe_python_missing_modules(self, client: docker.DockerClient, image: str, modules: list[str]) -> list[str]:
        safe_mods = [m for m in modules if _ls_attr('_PY_MODULE_NAME_RE', _PY_MODULE_NAME_RE).match(m)]
        if not safe_mods:
            return []
        script = 'import importlib.util, json, sys\nmissing = [m for m in sys.argv[1:] if importlib.util.find_spec(m) is None]\nprint(json.dumps(missing))\n'
        code, output = self._run_offline_probe_container(client, role='py-probe', image=image, command=['python3', '-I', '-c', script, *safe_mods], timeout=15.0)
        if code == 0 and output:
            last_line = output.splitlines()[-1].strip()
            with _ls_attr('suppress', suppress)(ValueError, TypeError):
                parsed = _ls_attr('json', json).loads(last_line)
                if isinstance(parsed, list):
                    return [str(m) for m in parsed if isinstance(m, str)]
        return safe_mods

    def _build_python_deps_into_volume(self, client: docker.DockerClient, *, image: str, missing_modules: list[str]) -> Any:
        if not self._allow_dependency_cache:
            raise _ls_attr('StackDependencyError', StackDependencyError)('dependency_cache_disabled', f'Python image {image} is missing required module(s) {missing_modules} and allow_dependency_cache=False', language='python', details={'image': image, 'missing_modules': missing_modules})
        pip_index_url = _ls_attr('_read_mirror_url_env', _read_mirror_url_env)('SHADOWLENS_PIP_INDEX_URL')
        src_vol = self._create_ephemeral_volume(client, 'py-src')
        deps_vol = self._create_or_get_dep_volume(client, prefix=_ls_attr('MANAGED_PY_DEPS_VOLUME', MANAGED_PY_DEPS_VOLUME), role='py-deps')
        volumes: dict[str, dict[str, str]] = {src_vol.name: {'bind': '/src', 'mode': 'rw'}, deps_vol.name: {'bind': '/deps', 'mode': 'rw'}}
        pip_extra_args: list[str] = []
        pip_base_vol = _ls_attr('_find_prewarm_base_volume', _find_prewarm_base_volume)(client, _ls_attr('PREWARM_BASE_PIP_VOLUME', PREWARM_BASE_PIP_VOLUME))
        if pip_base_vol is not None:
            volumes[pip_base_vol] = {'bind': '/pip-base', 'mode': 'ro'}
            pip_extra_args.extend(['--find-links', '/pip-base'])
        if pip_index_url is not None:
            pip_extra_args.extend(['--index-url', pip_index_url])
        extra_packages: list[str] = []
        for mod in missing_modules:
            pkg = _ls_attr('_PY_MISSING_MOD_TO_PACKAGE', _PY_MISSING_MOD_TO_PACKAGE).get(mod)
            if pkg and pkg not in extra_packages:
                extra_packages.append(pkg)
        pip_extra_args.extend(extra_packages)
        sitecustomize_cmd = ''
        if 'setuptools' in extra_packages:
            sitecustomize_cmd = 'if [ ! -e /deps/pkg/sitecustomize.py ]; then printf \'%s\\n\' \'import site; site.addsitedir("/deps/pkg")\' > /deps/pkg/sitecustomize.py; fi && '
        if pip_extra_args:
            command = ['sh', '-ec', f'mkdir -p /tmp/pip-cache && python3 -m pip install --no-cache-dir --disable-pip-version-check --target /deps/pkg -r /src/requirements.txt "$@" && {sitecustomize_cmd}chmod -R a+rX /deps/pkg', '--', *pip_extra_args]
        else:
            command = ['sh', '-ec', 'mkdir -p /tmp/pip-cache && python3 -m pip install --no-cache-dir --disable-pip-version-check --target /deps/pkg -r /src/requirements.txt && chmod -R a+rX /deps/pkg']
        try:
            for attempt in range(1, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) + 1):
                builder = self._create_hardened_container(client, role='py-deps-build', image=image, entrypoint=[''], command=command, alias=None, mem_limit='1536m', pids_limit=256, nano_cpus=2000000000, read_only=True, user='65534:65534', environment={'HOME': '/tmp', 'TMPDIR': '/tmp', 'PIP_CACHE_DIR': '/tmp/pip-cache'}, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=512m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}, attach_internal_network=False, network_mode='bridge')
                try:
                    if attempt == 1:
                        if not builder.put_archive('/deps', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('pkg')):
                            raise _ls_attr('StackDependencyError', StackDependencyError)('pip_builder_error', 'Failed to initialize writable /deps/pkg directory in dependency volume', language='python', details={'missing_modules': missing_modules})
                        self._upload_project_source(builder, '/src')
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get('StatusCode', 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return deps_vol
                    logs = ''
                    with _ls_attr('suppress', suppress)(Exception):
                        logs = builder.logs(tail=60).decode('utf-8', errors='replace')
                    if attempt < _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) and _ls_attr('_is_transient_build_error', _is_transient_build_error)(logs):
                        delay = _ls_attr('_BUILD_RETRY_BACKOFF_SECONDS', _BUILD_RETRY_BACKOFF_SECONDS)[attempt - 1]
                        logger.warning('Python dependency install failed with transient network/DNS error (attempt %d/%d, exit=%d); retrying in %.1fs', attempt, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS), code, delay)
                        _ls_attr('time', time).sleep(delay)
                        continue
                    raise _ls_attr('StackDependencyError', StackDependencyError)('pip_install_failed', f'Python dependency install failed (exit={code}):\n{logs}', language='python', details={'exit_code': code, 'missing_modules': missing_modules})
                finally:
                    with _ls_attr('suppress', suppress)(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise _ls_attr('StackDependencyError', StackDependencyError)('pip_builder_error', f'Python dependency builder failed: {exc}', language='python', details={'missing_modules': missing_modules}) from exc
        finally:
            with _ls_attr('suppress', suppress)(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _apply_sqlite_db_seed_to_container(self, app: Any) -> list[str]:
        """Seed a temp copy of a repo SQLite DB and upload it into the isolated container volume."""
        if self._blueprint.needs_mysql or self._blueprint.needs_postgres:
            return []
        plan = _ls_attr('_plan_sqlite_session_seed', _plan_sqlite_session_seed)(self._project_root)
        if not plan or not plan.get('db_path'):
            return []
        rel_db = str(plan['db_path'])
        try:
            root_resolved = self._project_root.resolve(strict=True)
            src_db = (root_resolved / rel_db).resolve(strict=True)
            if not src_db.is_relative_to(root_resolved) or src_db.is_symlink():
                return []
            with _ls_attr('tempfile', tempfile).TemporaryDirectory(prefix='shadowlens-sqlite-seed-') as tmp_dir:
                dst_db = Path(tmp_dir) / src_db.name
                _sql, _sql_b64, preseeded = _ls_attr('_seed_sqlite_db_copy', _seed_sqlite_db_copy)(src_db, dst_db, plan)
                db_bytes = dst_db.read_bytes()
            rel_parent = Path(rel_db).parent.as_posix()
            target_dir = '/workspace' if rel_parent in {'', '.'} else f'/workspace/{rel_parent}'
            tar_items: dict[str, bytes] = {src_db.name: db_bytes}
            for sidecar in ('-wal', '-shm'):
                sc_path = src_db.with_name(src_db.name + sidecar)
                if sc_path.is_file() and (not sc_path.is_symlink()):
                    tar_items[sc_path.name] = b''
            tar_bytes = _ls_attr('_make_tar_from_bytes', _make_tar_from_bytes)(tar_items, mode=420, uid=65534, gid=65534, include_dir_mode=493)
            if not app.put_archive(target_dir, tar_bytes):
                return []
            self._preseeded_sessions = preseeded
            return [f'Preseeded {len(preseeded)} ephemeral SQLite session(s) for roles {sorted(preseeded)}.']
        except Exception as exc:
            logger.warning('SQLite session DB bootstrap skipped: %s', exc)
            return []

    def _start_python_app(self, client: docker.DockerClient) -> Any:
        image = self._blueprint.image or _ls_attr('DEFAULT_BASE_SANDBOX_IMAGE', DEFAULT_BASE_SANDBOX_IMAGE)
        run_cmd = list(self._blueprint.run_cmd)
        if not run_cmd:
            run_cmd = ['python3', '-m', 'uvicorn', 'app.main:app', '--host', '0.0.0.0', '--port', str(self._blueprint.app_port)]
        deps_vol: Any = None
        req_path = self._project_root / 'requirements.txt'
        if req_path.is_file() and (not req_path.is_symlink()):
            probe_modules, parsed_any = _ls_attr('_collect_unconditional_python_imports', _collect_unconditional_python_imports)(self._project_root, run_cmd)
            if not parsed_any:
                fw = self._blueprint.framework.lower()
                if fw in {'fastapi', 'flask', 'django', 'starlette'} and fw not in probe_modules:
                    probe_modules.append(fw)
                for mod in _ls_attr('_parse_python_requirement_modules', _parse_python_requirement_modules)(req_path):
                    if mod not in probe_modules:
                        probe_modules.append(mod)
            missing = self._probe_python_missing_modules(client, image, probe_modules)
            if missing:
                deps_vol = self._build_python_deps_into_volume(client, image=image, missing_modules=missing)
        app_vol = self._create_ephemeral_volume(client, 'app')
        env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'PYTHONDONTWRITEBYTECODE': '1', 'BENCH_DB_PATH': '/tmp/bench.db', 'BENCH_EXPORT_DIR': '/tmp/exports', **self._blueprint.app_env, **self._runtime_env_overrides, **self._extra_env}
        env.setdefault('DATASTORE_PATH', '/tmp/datastore')
        py_paths: list[str] = []
        existing_pp = env.get('PYTHONPATH', '')
        for part in existing_pp.split(':'):
            if part and part not in py_paths:
                py_paths.append(part)
        if '/workspace' not in py_paths:
            py_paths.insert(0, '/workspace')
        if deps_vol is not None and '/deps/pkg' not in py_paths:
            py_paths.append('/deps/pkg')
        env['PYTHONPATH'] = ':'.join(py_paths)
        if self._blueprint.needs_redis:
            env.setdefault('REDIS_HOST', 'redis')
            env.setdefault('REDIS_PORT', '6379')
        if self._blueprint.needs_mysql:
            env.setdefault('MYSQL_HOST', 'mysql')
            env.setdefault('MYSQL_PORT', '3306')
        if self._blueprint.needs_postgres:
            env.setdefault('POSTGRES_HOST', 'postgres')
            env.setdefault('POSTGRES_PORT', '5432')
        volumes: dict[str, dict[str, str]] = {app_vol.name: {'bind': '/workspace', 'mode': 'rw'}}
        if deps_vol is not None:
            volumes[deps_vol.name] = {'bind': '/deps', 'mode': 'ro'}
        app = self._create_hardened_container(client, role='app', image=image, command=['sh', '-ec', 'mkdir -p /tmp/exports /tmp/datastore && exec "$@"', '--', *run_cmd], alias='app', mem_limit=self._mem_limit, pids_limit=self._pids_limit, read_only=True, user='65534:65534', environment=env, volumes=volumes, working_dir='/workspace', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=256m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=128m'})
        self._upload_project_source(app, '/workspace')
        sqlite_notes = self._apply_sqlite_db_seed_to_container(app)
        app.start()
        notes = [f'Isolated Python ({self._blueprint.framework}) service at {self.base_url}.']
        if deps_vol is not None:
            notes.append('Mounted task-scoped Python dependencies at /deps:ro.')
        notes.extend(sqlite_notes)
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = ' '.join(notes)
        return app

    def _find_local_go_cgo_image(self, client: docker.DockerClient, preferred_build_image: str) -> tuple[str | None, list[str]]:
        candidates: list[str] = []
        for img in (*_ls_attr('_GO_CGO_CANDIDATE_IMAGES', _GO_CGO_CANDIDATE_IMAGES), preferred_build_image):
            if img and img not in candidates:
                candidates.append(img)
        checked: list[str] = []
        for idx, img in enumerate(candidates):
            try:
                client.images.get(img)
            except DockerException:
                continue
            checked.append(img)
            rc, _ = self._run_offline_probe_container(client, role=f'go-cgo-probe-{idx}', image=img, command=['sh', '-c', 'command -v go >/dev/null 2>&1 && (command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1)'], timeout=10.0)
            if rc == 0:
                return (img, checked)
        return (None, checked)

    def _build_go_binary_into_volume(self, client: docker.DockerClient, *, build_image: str, main_pkg: str, requires_cgo: bool) -> Any:
        effective_build_image = build_image
        if requires_cgo:
            cgo_image, checked = self._find_local_go_cgo_image(client, build_image)
            if cgo_image is None:
                raise _ls_attr('StackDependencyError', StackDependencyError)('missing_cgo_compiler', f'Go project requires CGO (e.g. go-sqlite3), but no locally cached builder image provides go + gcc/cc (checked: {checked})', language='go', details={'image': build_image, 'checked_images': checked, 'requires_cgo': True})
            effective_build_image = cgo_image
        if not self._allow_dependency_cache:
            raise _ls_attr('StackDependencyError', StackDependencyError)('dependency_cache_disabled', 'Go project has external go.mod dependencies requiring download, but allow_dependency_cache=False', language='go', details={'image': effective_build_image, 'main_pkg': main_pkg, 'requires_cgo': requires_cgo})
        goproxy_override = _ls_attr('_read_goproxy_env', _read_goproxy_env)('SHADOWLENS_GOPROXY')
        src_vol = self._create_ephemeral_volume(client, 'go-src')
        bin_vol = self._create_ephemeral_volume(client, 'go-bin')
        go_deps_vol = self._create_or_get_dep_volume(client, prefix=_ls_attr('MANAGED_GO_DEPS_VOLUME', MANAGED_GO_DEPS_VOLUME), role='go-deps')
        volumes: dict[str, dict[str, str]] = {src_vol.name: {'bind': '/src', 'mode': 'rw'}, bin_vol.name: {'bind': '/out', 'mode': 'rw'}, go_deps_vol.name: {'bind': '/gomodcache', 'mode': 'rw'}}
        go_env: dict[str, str] = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'GOCACHE': '/tmp/gocache', 'GOPATH': '/tmp/gopath', 'GOMODCACHE': '/gomodcache/cache', 'GOTOOLCHAIN': 'local', 'CGO_ENABLED': '1' if requires_cgo else '0'}
        go_base_vol = _ls_attr('_find_prewarm_base_volume', _find_prewarm_base_volume)(client, _ls_attr('PREWARM_BASE_GO_VOLUME', PREWARM_BASE_GO_VOLUME))
        if go_base_vol is not None:
            volumes[go_base_vol] = {'bind': '/go-base', 'mode': 'ro'}
            upstream = goproxy_override or 'https://proxy.golang.org,direct'
            go_env['GOPROXY'] = f'file:///go-base/cache/download,{upstream}'
        elif goproxy_override is not None:
            go_env['GOPROXY'] = goproxy_override
        build_script = 'set -e; mkdir -p /tmp/build /tmp/gocache /tmp/gopath /gomodcache/cache && cp -r /src/. /tmp/build/ && chmod -R u+w /tmp/build && cd /tmp/build && go build -o /out/bin/server "$1" && chmod 0555 /out/bin/server'
        try:
            for attempt in range(1, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) + 1):
                builder = self._create_hardened_container(client, role='go-build', image=effective_build_image, entrypoint=[''], command=['sh', '-ec', build_script, '--', main_pkg], alias=None, mem_limit='2g', pids_limit=256, nano_cpus=2000000000, read_only=True, user='65534:65534', environment=go_env, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=1g', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}, attach_internal_network=False, network_mode='bridge')
                try:
                    if attempt == 1:
                        if not builder.put_archive('/out', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('bin')):
                            raise _ls_attr('StackDependencyError', StackDependencyError)('go_builder_error', 'Failed to initialize writable /out/bin directory in Go output volume', language='go', details={'main_pkg': main_pkg, 'requires_cgo': requires_cgo})
                        if not builder.put_archive('/gomodcache', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('cache')):
                            raise _ls_attr('StackDependencyError', StackDependencyError)('go_builder_error', 'Failed to initialize writable /gomodcache/cache directory in Go deps volume', language='go', details={'main_pkg': main_pkg, 'requires_cgo': requires_cgo})
                        self._upload_project_source(builder, '/src')
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get('StatusCode', 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return bin_vol
                    logs = ''
                    with _ls_attr('suppress', suppress)(Exception):
                        logs = builder.logs(tail=60).decode('utf-8', errors='replace')
                    if attempt < _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) and _ls_attr('_is_transient_build_error', _is_transient_build_error)(logs):
                        delay = _ls_attr('_BUILD_RETRY_BACKOFF_SECONDS', _BUILD_RETRY_BACKOFF_SECONDS)[attempt - 1]
                        logger.warning('Go build failed with transient network/DNS error (attempt %d/%d, exit=%d); retrying in %.1fs', attempt, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS), code, delay)
                        _ls_attr('time', time).sleep(delay)
                        continue
                    raise _ls_attr('StackDependencyError', StackDependencyError)('go_build_failed', f'Go builder failed (exit={code}):\n{logs}', language='go', details={'exit_code': code, 'main_pkg': main_pkg, 'requires_cgo': requires_cgo})
                finally:
                    with _ls_attr('suppress', suppress)(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise _ls_attr('StackDependencyError', StackDependencyError)('go_builder_error', f'Go dependency builder failed: {exc}', language='go', details={'main_pkg': main_pkg, 'requires_cgo': requires_cgo}) from exc
        finally:
            with _ls_attr('suppress', suppress)(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_go_app(self, client: docker.DockerClient) -> Any:
        build_cmd = list(self._blueprint.build_cmd or ['go', 'build', '-o', '/var/tmp/server', '.'])
        main_pkg = build_cmd[-1]
        if not _ls_attr('_SAFE_GO_PKG_RE', _SAFE_GO_PKG_RE).match(main_pkg):
            raise ValueError(f'Unsafe Go main package path: {main_pkg!r}')
        gomod_path = self._project_root / 'go.mod'
        gomod_text = _ls_attr('_safe_read_text', _safe_read_text)(gomod_path) if gomod_path.is_file() and (not gomod_path.is_symlink()) else ''
        bin_vol: Any = None
        if gomod_text and _ls_attr('_go_mod_has_external_requires', _go_mod_has_external_requires)(self._project_root, gomod_text):
            requires_cgo = _ls_attr('_go_mod_requires_cgo', _go_mod_requires_cgo)(self._project_root, gomod_text)
            bin_vol = self._build_go_binary_into_volume(client, build_image=self._blueprint.build_image or _ls_attr('DEFAULT_JVM_GO_SANDBOX_IMAGE', DEFAULT_JVM_GO_SANDBOX_IMAGE), main_pkg=main_pkg, requires_cgo=requires_cgo)
        app_vol = self._create_ephemeral_volume(client, 'app')
        env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'GOCACHE': '/tmp/gocache', 'GOPATH': '/tmp/gopath', 'GOMODCACHE': '/tmp/gomodcache', 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTOOLCHAIN': 'local', 'PORT': str(self._blueprint.app_port), 'DATA_DIR': '/tmp/data', 'EXPORT_DIR': '/tmp/exports', 'ARTIFACT_DIR': '/tmp/artifacts', **self._blueprint.app_env, **self._runtime_env_overrides, **self._extra_env}
        if self._blueprint.seed_credentials_hint and 'ENTERPRISE_API_TOKEN' in self._blueprint.seed_credentials_hint and ('ENTERPRISE_API_TOKEN' not in env):
            api_token = f"sl-live-{_ls_attr('secrets', secrets).token_hex(8)}"
            env['ENTERPRISE_API_TOKEN'] = api_token
            self._runtime_credentials['ENTERPRISE_API_TOKEN'] = api_token
        volumes: dict[str, dict[str, str]] = {app_vol.name: {'bind': '/workspace', 'mode': 'rw'}}
        if bin_vol is not None:
            volumes[bin_vol.name] = {'bind': '/opt/sl-bin', 'mode': 'ro'}
            command: list[str] = ['sh', '-ec', 'mkdir -p /var/tmp/run /tmp/data /tmp/exports /tmp/artifacts && cp /opt/sl-bin/bin/server /var/tmp/run/server && chmod 0555 /var/tmp/run/server && exec /var/tmp/run/server']
        else:
            script = 'mkdir -p /tmp/gocache /tmp/gopath /tmp/gomodcache /tmp/data /tmp/exports /tmp/artifacts && cd /workspace && go build -o /var/tmp/server "$1" && exec /var/tmp/server'
            command = ['sh', '-ec', script, '--', main_pkg]
        app = self._create_hardened_container(client, role='app', image=self._blueprint.image or _ls_attr('DEFAULT_JVM_GO_SANDBOX_IMAGE', DEFAULT_JVM_GO_SANDBOX_IMAGE), command=command, alias='app', mem_limit=self._mem_limit, pids_limit=self._pids_limit, read_only=True, user='65534:65534', environment=env, volumes=volumes, working_dir='/workspace', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=512m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'})
        self._upload_project_source(app, '/workspace')
        sqlite_notes = self._apply_sqlite_db_seed_to_container(app)
        app.start()
        notes = [f'Isolated Go ({self._blueprint.framework}) service at {self.base_url}.']
        if bin_vol is not None:
            notes.append('Built in isolated Go builder stage; zero-egress runtime.')
        notes.extend(sqlite_notes)
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = ' '.join(notes)
        return app

    def _find_local_npm_image(self, client: docker.DockerClient) -> tuple[str | None, list[str]]:
        candidates: list[str] = []
        for img in (*_ls_attr('_NODE_NPM_CANDIDATE_IMAGES', _NODE_NPM_CANDIDATE_IMAGES), self._blueprint.image):
            if img and img not in candidates:
                candidates.append(img)
        checked: list[str] = []
        for idx, img in enumerate(candidates):
            try:
                client.images.get(img)
            except DockerException:
                continue
            checked.append(img)
            rc, _ = self._run_offline_probe_container(client, role=f'npm-probe-{idx}', image=img, command=['sh', '-c', 'command -v npm >/dev/null 2>&1'], timeout=10.0)
            if rc == 0:
                return (img, checked)
        return (None, checked)

    def _build_node_deps_into_volume(self, client: docker.DockerClient, *, npm_image: str, has_lockfile: bool) -> Any:
        if not self._allow_dependency_cache:
            raise _ls_attr('StackDependencyError', StackDependencyError)('dependency_cache_disabled', 'Node project requires npm install from package.json, but allow_dependency_cache=False', language='node', details={'npm_image': npm_image})
        npm_registry = _ls_attr('_read_mirror_url_env', _read_mirror_url_env)('SHADOWLENS_NPM_REGISTRY')
        src_vol = self._create_ephemeral_volume(client, 'node-src')
        deps_vol = self._create_or_get_dep_volume(client, prefix=_ls_attr('MANAGED_NODE_DEPS_VOLUME', MANAGED_NODE_DEPS_VOLUME), role='node-deps')
        volumes: dict[str, dict[str, str]] = {src_vol.name: {'bind': '/src', 'mode': 'rw'}, deps_vol.name: {'bind': '/deps', 'mode': 'rw'}}
        npm_env: dict[str, str] = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'npm_config_cache': '/tmp/npm-cache'}
        if npm_registry is not None:
            npm_env['npm_config_registry'] = npm_registry
        install_cmd = 'npm ci --omit=dev --ignore-scripts --no-audit --no-fund' if has_lockfile else 'npm install --omit=dev --ignore-scripts --no-audit --no-fund'
        seed_npm_cmd = ''
        npm_base_vol = _ls_attr('_find_prewarm_base_volume', _find_prewarm_base_volume)(client, _ls_attr('PREWARM_BASE_NPM_VOLUME', PREWARM_BASE_NPM_VOLUME))
        if npm_base_vol is not None:
            volumes[npm_base_vol] = {'bind': '/npm-base', 'mode': 'ro'}
            seed_npm_cmd = 'cp -rn /npm-base/. /tmp/npm-cache/ 2>/dev/null || true; '
            install_cmd = f'{install_cmd} --prefer-offline'
        build_script = f'set -e; mkdir -p /tmp/node-build /tmp/npm-cache; {seed_npm_cmd}cp /src/package.json /tmp/node-build/ && if [ -f /src/package-lock.json ]; then cp /src/package-lock.json /tmp/node-build/; fi && cd /tmp/node-build && {install_cmd} && cp -r /tmp/node-build/node_modules/. /deps/node_modules/ && chmod -R a+rX /deps/node_modules'
        try:
            for attempt in range(1, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) + 1):
                builder = self._create_hardened_container(client, role='node-deps-build', image=npm_image, entrypoint=[''], command=['sh', '-ec', build_script], alias=None, mem_limit='1536m', pids_limit=256, nano_cpus=2000000000, read_only=True, user='65534:65534', environment=npm_env, volumes=volumes, tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=512m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=256m'}, attach_internal_network=False, network_mode='bridge')
                try:
                    if attempt == 1:
                        if not builder.put_archive('/deps', _ls_attr('_make_writable_subdir_tar', _make_writable_subdir_tar)('node_modules')):
                            raise _ls_attr('StackDependencyError', StackDependencyError)('npm_builder_error', 'Failed to initialize writable /deps/node_modules directory in Node deps volume', language='node', details={'npm_image': npm_image})
                        self._upload_project_source(builder, '/src')
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get('StatusCode', 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return deps_vol
                    logs = ''
                    with _ls_attr('suppress', suppress)(Exception):
                        logs = builder.logs(tail=60).decode('utf-8', errors='replace')
                    if attempt < _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS) and _ls_attr('_is_transient_build_error', _is_transient_build_error)(logs):
                        delay = _ls_attr('_BUILD_RETRY_BACKOFF_SECONDS', _BUILD_RETRY_BACKOFF_SECONDS)[attempt - 1]
                        logger.warning('Node dependency install failed with transient network/DNS error (attempt %d/%d, exit=%d); retrying in %.1fs', attempt, _ls_attr('_BUILD_RETRY_MAX_ATTEMPTS', _BUILD_RETRY_MAX_ATTEMPTS), code, delay)
                        _ls_attr('time', time).sleep(delay)
                        continue
                    raise _ls_attr('StackDependencyError', StackDependencyError)('npm_install_failed', f'Node dependency install failed (exit={code}):\n{logs}', language='node', details={'exit_code': code, 'npm_image': npm_image})
                finally:
                    with _ls_attr('suppress', suppress)(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise _ls_attr('StackDependencyError', StackDependencyError)('npm_builder_error', f'Node dependency builder failed: {exc}', language='node', details={'npm_image': npm_image}) from exc
        finally:
            with _ls_attr('suppress', suppress)(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_node_app(self, client: docker.DockerClient) -> Any:
        deps_vol: Any = None
        pkg_path = self._project_root / 'package.json'
        if pkg_path.is_file() and (not pkg_path.is_symlink()):
            raw_pkg = _ls_attr('_safe_read_text', _safe_read_text)(pkg_path)
            pkg_data: Any = None
            with _ls_attr('suppress', suppress)(ValueError):
                pkg_data = _ls_attr('json', json).loads(raw_pkg) if raw_pkg else None
            deps_section = pkg_data.get('dependencies') if isinstance(pkg_data, dict) else None
            if isinstance(deps_section, dict) and deps_section:
                npm_image, checked = self._find_local_npm_image(client)
                if npm_image is None:
                    raise _ls_attr('StackDependencyError', StackDependencyError)('missing_npm_in_sandbox_image', 'Node project has package.json dependencies without node_modules, and no locally cached sandbox image provides npm', language='node', details={'checked_images': checked, 'missing_dependencies': sorted(str(k) for k in deps_section)[:20]})
                lock_path = self._project_root / 'package-lock.json'
                deps_vol = self._build_node_deps_into_volume(client, npm_image=npm_image, has_lockfile=lock_path.is_file() and (not lock_path.is_symlink()))
        app_vol = self._create_ephemeral_volume(client, 'app')
        run_cmd = list(self._blueprint.run_cmd or ['node', 'index.js'])
        env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'PORT': str(self._blueprint.app_port), **self._blueprint.app_env, **self._runtime_env_overrides, **self._extra_env}
        if self._blueprint.needs_redis:
            env.setdefault('REDIS_HOST', 'redis')
            env.setdefault('REDIS_PORT', '6379')
        if self._blueprint.needs_mysql:
            env.setdefault('MYSQL_HOST', 'mysql')
            env.setdefault('MYSQL_PORT', '3306')
        if self._blueprint.needs_postgres:
            env.setdefault('POSTGRES_HOST', 'postgres')
            env.setdefault('POSTGRES_PORT', '5432')
        volumes: dict[str, dict[str, str]] = {app_vol.name: {'bind': '/workspace', 'mode': 'rw'}}
        if deps_vol is not None:
            volumes[deps_vol.name] = {'bind': '/deps', 'mode': 'ro'}
            existing_np = env.get('NODE_PATH', '')
            env['NODE_PATH'] = f'/deps/node_modules:{existing_np}' if existing_np else '/deps/node_modules'
        app = self._create_hardened_container(client, role='app', image=self._blueprint.image or _ls_attr('DEFAULT_BASE_SANDBOX_IMAGE', DEFAULT_BASE_SANDBOX_IMAGE), command=run_cmd, alias='app', mem_limit=self._mem_limit, pids_limit=self._pids_limit, read_only=True, user='65534:65534', environment=env, volumes=volumes, working_dir='/workspace', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=256m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=128m'})
        self._upload_project_source(app, '/workspace')
        sqlite_notes = self._apply_sqlite_db_seed_to_container(app)
        app.start()
        notes = [f'Isolated Node ({self._blueprint.framework}) service at {self.base_url}.']
        if deps_vol is not None:
            notes.append('Mounted task-scoped Node dependencies at /deps:ro via NODE_PATH.')
        notes.extend(sqlite_notes)
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = ' '.join(notes)
        return app

    def _start_php_app(self, client: docker.DockerClient) -> Any:
        app_vol = self._create_ephemeral_volume(client, 'app')
        run_cmd = list(self._blueprint.run_cmd or ['php', '-S', f'0.0.0.0:{self._blueprint.app_port}', '-t', '.'])
        env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'PORT': str(self._blueprint.app_port), **self._blueprint.app_env, **self._runtime_env_overrides, **self._extra_env}
        if self._blueprint.needs_redis:
            env.setdefault('REDIS_HOST', 'redis')
            env.setdefault('REDIS_PORT', '6379')
        if self._blueprint.needs_mysql:
            env.setdefault('MYSQL_HOST', 'mysql')
            env.setdefault('MYSQL_PORT', '3306')
        if self._blueprint.needs_postgres:
            env.setdefault('POSTGRES_HOST', 'postgres')
            env.setdefault('POSTGRES_PORT', '5432')
        volumes: dict[str, dict[str, str]] = {app_vol.name: {'bind': '/workspace', 'mode': 'rw'}}
        app = self._create_hardened_container(client, role='app', image=self._blueprint.image or _ls_attr('DEFAULT_BASE_SANDBOX_IMAGE', DEFAULT_BASE_SANDBOX_IMAGE), command=run_cmd, alias='app', mem_limit=self._mem_limit, pids_limit=self._pids_limit, read_only=True, user='65534:65534', environment=env, volumes=volumes, working_dir='/workspace', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=256m', '/var/tmp': 'rw,exec,nosuid,nodev,mode=1777,size=128m'})
        self._upload_project_source(app, '/workspace')
        sqlite_notes = self._apply_sqlite_db_seed_to_container(app)
        app.start()
        notes = [f'Isolated PHP ({self._blueprint.framework}) service at {self.base_url}.']
        notes.extend(sqlite_notes)
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = ' '.join(notes)
        return app

    def _start_sync(self) -> None:
        root = self._project_root.resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)
        self._project_root = root
        client = self._ensure_client()
        try:
            self._create_internal_network(client)
            self._start_probe_container(client)
            self._start_canary_sidecar(client)
            if self._blueprint.needs_redis:
                self._start_redis_sidecar(client)
            if self._blueprint.needs_mysql:
                self._start_mysql_sidecar(client)
            if self._blueprint.needs_postgres:
                self._start_postgres_sidecar(client)
            lang = self._blueprint.language.lower()
            if lang == 'java':
                self._app_container = self._start_java_app(client)
            elif lang == 'python':
                self._app_container = self._start_python_app(client)
            elif lang == 'go':
                self._app_container = self._start_go_app(client)
            elif lang == 'node':
                self._app_container = self._start_node_app(client)
            elif lang == 'php':
                self._app_container = self._start_php_app(client)
            else:
                raise ValueError(f'Unsupported stack blueprint language: {self._blueprint.language!r}')
            self._wait_app_ready_sync()
            self._started = True
        except BaseException:
            try:
                self._close_sync()
            except Exception:
                logger.warning('Failed to roll back partial live stack resources', exc_info=True)
            raise

    async def start(self) -> None:
        """Start the isolated stack and wait until the app responds to HTTP probes."""
        async with self._lifecycle:
            if self._started:
                return
            job = _ls_attr('asyncio', asyncio).create_task(_ls_attr('asyncio', asyncio).to_thread(self._start_sync))
            try:
                await _ls_attr('asyncio', asyncio).shield(job)
            except BaseException:
                try:
                    await job
                except Exception:
                    pass
                finally:
                    await _ls_attr('asyncio', asyncio).to_thread(self._close_sync)
                raise

    def _close_sync(self) -> None:
        containers = list(reversed(self._containers))
        volumes = list(reversed(self._ephemeral_volumes))
        network = self._network
        self._containers.clear()
        self._ephemeral_volumes.clear()
        self._network = None
        self._probe_container = None
        self._canary_container = None
        self._app_container = None
        self._preseeded_sessions.clear()
        self._started = False
        try:
            for container in containers:
                try:
                    container.remove(force=True, v=True)
                except NotFound:
                    continue
                except Exception as exc:
                    logger.warning('Failed to remove live stack container %r (stack=%s): %s', getattr(container, 'name', None) or getattr(container, 'id', 'unknown'), self._stack_id, exc)
            for volume in volumes:
                try:
                    volume.remove(force=True)
                except NotFound:
                    continue
                except Exception as exc:
                    logger.warning('Failed to remove live stack volume %r (stack=%s): %s', getattr(volume, 'name', 'unknown'), self._stack_id, exc)
            if network is not None:
                try:
                    network.remove()
                except NotFound:
                    pass
                except Exception as exc:
                    logger.warning('Failed to remove live stack network %r (stack=%s): %s', getattr(network, 'name', None) or getattr(network, 'id', 'unknown'), self._stack_id, exc)
        finally:
            if self._owns_client and self._client is not None:
                try:
                    self._client.close()
                except Exception as exc:
                    logger.warning('Failed to close Docker client (stack=%s): %s', self._stack_id, exc)
                self._client = None

    async def close(self) -> None:
        """Tear down all stack containers, ephemeral volumes, and the internal network."""
        async with self._lifecycle:
            job = _ls_attr('asyncio', asyncio).create_task(_ls_attr('asyncio', asyncio).to_thread(self._close_sync))
            try:
                await _ls_attr('asyncio', asyncio).shield(job)
            finally:
                await job
