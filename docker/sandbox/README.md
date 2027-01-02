# ShadowLens Docker Sandbox Images

ShadowLens executes static analysis and verification tools inside isolated, offline Docker containers. `SandboxImageRouter` resolves local tags (`deepaudit/sandbox-*:latest`) first and falls back to base only when an extension image is missing.

## 1. Quick Start: Pull & Tag Official GHCR Images

Pull the prebuilt multi-arch images from GHCR and tag them locally so ShadowLens finds them immediately with zero fallback warnings:

```bash
# Pull official base, JVM/Go, and Deep (Joern) sandbox images
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:latest
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:jvm-go-latest
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:deep-latest

# Tag locally for SandboxImageRouter and legacy SANDBOX_IMAGE default
docker tag ghcr.io/lintsinghua/deepaudit-sandbox:latest deepaudit/sandbox-base:latest
docker tag ghcr.io/lintsinghua/deepaudit-sandbox:latest deepaudit/sandbox:latest
docker tag ghcr.io/lintsinghua/deepaudit-sandbox:jvm-go-latest deepaudit/sandbox-jvm-go:latest
docker tag ghcr.io/lintsinghua/deepaudit-sandbox:deep-latest deepaudit/sandbox-deep:latest
```

| Profile | Local Tag | Tools Included |
| :--- | :--- | :--- |
| `base` | `deepaudit/sandbox-base:latest` (also `deepaudit/sandbox:latest`) | Python 3.12, Node 20, Semgrep + offline rules (`/opt/rules/semgrep`), `ast-grep`, Bandit, Gitleaks, OSV-Scanner, ripgrep, `fd`, `jq`, `basedpyright`, TypeScript LS, PHP CLI |
| `jvm-go` | `deepaudit/sandbox-jvm-go:latest` | Everything in `base` + OpenJDK 17, Go, `gosec`, `gopls`, Eclipse `jdtls` |
| `native` | `deepaudit/sandbox-native:latest` | Everything in `base` + `clangd`, `cppcheck`, `flawfinder`, `rust-analyzer` |
| `deep` | `deepaudit/sandbox-deep:latest` | Everything in `base` + Zulu JDK 21, Joern (optional `--with-codeql`) |
| `builder` *(build-stage ONLY)* | `shadowlens/sandbox-builder:latest` | Everything in `jvm-go` + `npm`, `gcc`, `libc6-dev` (adds to `node`, `go`, `python3` + `pip`). **Never** used for `--internal` runtime containers. |

## 2. Offline Verification (`--network none`)

Verify all pulled images work completely offline as the non-root `sandbox` user (`uid=1000`):

```bash
# Verify base image offline
docker run --rm --network none deepaudit/sandbox-base:latest sh -ec '
  id
  python3 --version
  node --version
  semgrep --version
  ast-grep --version
  gitleaks version
  bandit --version
  ls /opt/rules/semgrep | head
'

# Verify JVM/Go extension offline
docker run --rm --network none deepaudit/sandbox-jvm-go:latest sh -ec '
  id
  java -version
  go version
  gosec -version
  gopls version
  jdtls --help >/dev/null && echo JDTLS_OK
'

# Verify Deep (Joern + Zulu JDK 21) extension offline
docker run --rm --network none deepaudit/sandbox-deep:latest sh -ec '
  id
  java -version
  joern --help >/dev/null && echo JOERN_OK
  joern-parse --help >/dev/null && echo JOERN_PARSE_OK
  joern-parse --list-languages | head -n 20
'
```

> **Note (`read_only_root=True` & Joern JNI)**: `PersistentSandbox` defaults to `read_only_root=True` and mounts `/tmp`, `/work`, and `/home/sandbox` as `noexec,nosuid,nodev` tmpfs while providing a bounded executable RAM tmpfs at `/var/tmp` (`rw,exec,nosuid,nodev,mode=1777,size=256m`). `JoernBackend` sets `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=/var/tmp` and `TMPDIR=/var/tmp` so Joern's `flatgraph` (`zstd-jni`) and `jline-native` extract and load shared libraries cleanly inside read-only offline containers on both `linux/amd64` and `linux/arm64`.

Inspect exact local image IDs and GHCR `RepoDigests` for provenance checks:

```bash
docker image inspect \
  --format '{{.RepoTags}} id={{.Id}} arch={{.Architecture}} digests={{.RepoDigests}}' \
  deepaudit/sandbox-base:latest deepaudit/sandbox-jvm-go:latest deepaudit/sandbox-deep:latest
```

## 3. Local & Mirror-Friendly Builds

`docker/sandbox/Dockerfile.base` exposes optional build args before the first `FROM` (defaults remain unchanged upstream Docker Hub images):

- `PYTHON_BASE_IMAGE` (default: `python:3.12-slim-bookworm`)
- `NODE_BASE_IMAGE` (default: `node:20.20.2-bookworm-slim`)
- `ALPINE_BASE_IMAGE` (default: `alpine:3.23`)

Use `docker/sandbox/build.sh` to build profiles locally and verify them offline:

```bash
# Default upstream build (also tag deepaudit/sandbox:latest)
bash docker/sandbox/build.sh base --tag-legacy

# Build behind a restricted network using a registry mirror prefix
# (<prefix>/<image>; include /library if your mirror requires it)
bash docker/sandbox/build.sh base --mirror docker.m.daocloud.io/library
bash docker/sandbox/build.sh base --mirror docker.m.daocloud.io

# Override individual base images (explicit flags take precedence over --mirror)
bash docker/sandbox/build.sh base \
  --python-base mirror.example.com/library/python:3.12-slim-bookworm \
  --node-base mirror.example.com/library/node:20.20.2-bookworm-slim \
  --alpine-base mirror.example.com/library/alpine:3.23

# Build extensions (auto-builds base if missing locally)
bash docker/sandbox/build.sh jvm-go
bash docker/sandbox/build.sh native
bash docker/sandbox/build.sh deep

# Build the dedicated build-stage-only builder image (based on jvm-go; auto-builds
# base/jvm-go if missing locally). Used ONLY for ephemeral npm / Go CGO build
# containers in ManagedLiveStack, never for --internal runtime containers.
bash docker/sandbox/build.sh builder
```

> **Build-stage vs Runtime Separation (`shadowlens/sandbox-builder:latest`)**: `ManagedLiveStack` probes `shadowlens/sandbox-builder:latest` first only for ephemeral dependency/compilation stages (`npm install`/`npm ci` and Go `CGO_ENABLED=1` builds, executed as `65534:65534` with `cap_drop=["ALL"]`, `no-new-privileges:true`, and `read_only=True`). Runtime `--internal` app containers stay strictly on minimal `deepaudit/sandbox-base:latest` / `deepaudit/sandbox-jvm-go:latest` with zero `npm` or `gcc` exposure.

## 4. Non-Root & Isolation Guarantees

- **Non-root image user**: All sandbox images drop to `USER sandbox` (`uid=1000`, `gid=1000`) with `HOME=/home/sandbox` and `WORKDIR=/workspace`.
- **Offline execution**: `PersistentSandbox` starts containers with `network_mode="none"`, bundled Semgrep rules under `/opt/rules/semgrep`, and telemetry/version checks disabled (`SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`).
- **Least privilege & kernel hardening**: Runtime containers enforce `user="1000:1000"`, `read_only=True` (`SandboxSpec.read_only_root=True` by default), `cap_drop=["ALL"]`, `security_opt=["no-new-privileges:true"]`, `ipc_mode="private"`, `privileged=False`, `devices=[]`, `init=True`, `memswap_limit=memory_limit` (swap disabled), explicit ulimits (`core=0`, `nofile=1024`, `fsize=256 MiB`), and Docker's default seccomp profile. An optional hardened seccomp profile blocking `CLONE_NEW*` flags and returning `ENOSYS` for `clone3` is also provided in `docker/sandbox/seccomp.json` for operators who pass `--security-opt seccomp=docker/sandbox/seccomp.json`.
- **Filesystem, archive & env-boundary isolation**: Target source code in `/workspace` is sealed read-only (`0555` via `/bin/chmod` or read-only volume subpath mount) after enforcing archive size/inode safety caps (`512 MiB`, `50,000` files) and skipping symlinks/FIFOs/device nodes. Writable scratch space is limited to bounded `nosuid,nodev` tmpfs mounts (`/work` 256m, `/tmp` 256m, `/home/sandbox` 64m `noexec`; `/var/tmp` 256m `exec` for Joern JNI / Go compiler). `PersistentSandbox.exec()` rejects accidental host-secret environment variables (`SECRET_KEY`, `DATABASE_URL`, `AWS_*`, `DOCKER_HOST`, `*_API_KEY`, `*_TOKEN`, etc.).

## 5. Hardened Production Deployment (`docker-compose.hardened.yml`)

For production deployments, avoid mounting `/var/run/docker.sock` directly into the `backend` container. Use the standalone hardened Compose file `docker-compose.hardened.yml`, which places ShadowLens's JSON-body-validating Docker Socket Policy Proxy (`docker/socket-proxy/proxy.py`) on an `internal: true` bridge network (`docker-proxy-internal`) with zero host port exposure:

```bash
# Validate the hardened stack configuration
SECRET_KEY="<32+ random bytes>" POSTGRES_PASSWORD="<strong-db-pass>" REDIS_PASSWORD="<strong-redis-pass>" \
  docker compose -f docker-compose.hardened.yml config

# Start ShadowLens with JSON-policy-enforcing Docker API mediation (no raw socket in backend)
SECRET_KEY="<32+ random bytes>" POSTGRES_PASSWORD="<strong-db-pass>" REDIS_PASSWORD="<strong-redis-pass>" \
  docker compose -f docker-compose.hardened.yml up -d
```

- **Enforced JSON-body policy**: Rejects `HostConfig.Privileged=true`, host bind mounts (`Binds` host paths and `Mounts` with `Type != volume|tmpfs`), `PidMode`/`IpcMode`/`UTSMode`/`UsernsMode`/`CgroupnsMode` host/container sharing, `NetworkMode=host|container:*`, `CapAdd`, `Devices`, `VolumesFrom`, `Sysctls`, `MaskedPaths`/`ReadonlyPaths` overrides, unconfined `SecurityOpt`, privileged `exec`, volume `DriverOpts`, and non-internal networks (`POST /networks/create` requires `Internal=true` on `bridge` only).
- **Allowlisted API surface**: Permits only the Docker endpoints required by ShadowLens (`/_ping`, `/version`, `/info`, read-only `/images/*`, `/containers/*`, `/exec/*`, `/volumes/*`, and internal-only `/networks/*`); denies `/swarm`, `/nodes`, `/secrets`, `/configs`, `/services`, `/tasks`, `/auth`, `/build`, `/commit`, `/plugins`, `/system`, image pulls, and container export/update.
- **Backend wiring**: `backend` connects via `DOCKER_HOST=tcp://docker-socket-proxy:2375` with zero `/var/run/docker.sock` bind mount, and `db`/`redis` expose zero host ports. Keep `docker-compose.yml` for local development.
