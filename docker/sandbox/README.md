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

> **Note (`noexec` tmpfs & Joern JNI)**: `PersistentSandbox` mounts `/tmp`, `/work`, and `/home/sandbox` as `noexec` tmpfs. `JoernBackend` sets `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=/var/tmp` and `TMPDIR=/var/tmp` so Joern's `flatgraph` (`zstd-jni`) and `jline-native` extract and load shared libraries cleanly inside offline containers on both `linux/amd64` and `linux/arm64`.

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
```

## 4. Non-Root & Isolation Guarantees

- **Non-root image user**: All sandbox images drop to `USER sandbox` (`uid=1000`, `gid=1000`) with `HOME=/home/sandbox` and `WORKDIR=/workspace`.
- **Offline execution**: `PersistentSandbox` starts containers with `network_mode="none"`, bundled Semgrep rules under `/opt/rules/semgrep`, and telemetry/version checks disabled (`SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`).
- **Least privilege**: Runtime containers enforce `user="1000:1000"`, `cap_drop=["ALL"]`, `security_opt=["no-new-privileges:true"]`, and `init=True`. A restrictive seccomp profile is also provided in `docker/sandbox/seccomp.json`.
- **Filesystem & resource isolation**: Target source code in `/workspace` is sealed read-only (`0555` or read-only volume subpath mount). Writable scratch space is limited to `nosuid,nodev` tmpfs mounts (`/work`, `/home/sandbox`, `/tmp`), bounded by memory (`1g`), CPU (`2.0`), and PID (`256`) limits.
