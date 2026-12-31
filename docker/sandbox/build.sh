#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat <<EOF
Usage: ${0##*/} [base|jvm-go|native|deep|builder|browser|all|legacy] [options]

  base          Build deepaudit/sandbox-base:latest (default).
  jvm-go        Build the Java and Go tools.
  native        Build the C/C++ and Rust tools.
  deep          Build Joern for Layer B analysis.
  builder       Build shadowlens/sandbox-builder:latest (build-stage ONLY: adds
                npm and gcc/libc6-dev on top of jvm-go; NEVER used for
                --internal runtime containers).
  browser       Build deepaudit/sandbox-browser:latest (headless Chromium /
                Playwright verifier for isolated internal-network checks).
  all           Build base and all three runtime extensions.
  legacy        Build the original Dockerfile as deepaudit/sandbox:latest.

  --tag-legacy  Also tag base as deepaudit/sandbox:latest (base or all).
  --with-codeql Include the separately licensed CodeQL bundle (deep or all).
  --platform    Target linux/amd64, linux/arm64, or a comma-separated list.
  --mirror      Registry prefix for base images (e.g. docker.m.daocloud.io/library).
  --python-base Override PYTHON_BASE_IMAGE for Dockerfile.base.
  --node-base   Override NODE_BASE_IMAGE for Dockerfile.base.
  --alpine-base Override ALPINE_BASE_IMAGE for Dockerfile.base.
  -h, --help    Show this help.

An extension builds its base if missing locally. Images are loaded into Docker
and checked offline on each requested platform. Loading multiple platforms
requires a multi-platform image store.
EOF
}

fail() {
    echo "$*" >&2
    usage >&2
    exit 2
}

profile=
platforms=${DOCKER_DEFAULT_PLATFORM:-}
tag_legacy=false
with_codeql=false
mirror=
python_base=
node_base=
alpine_base=
while (( $# )); do
    case "$1" in
        base|jvm-go|native|deep|builder|browser|all|legacy)
            [[ -z $profile ]] || fail "Choose one profile."
            profile=$1 ;;
        --tag-legacy) tag_legacy=true ;;
        --with-codeql) with_codeql=true ;;
        --platform)
            [[ $# -gt 1 && -n $2 && $2 != -* ]] || fail "--platform requires a target."
            platforms=$2
            shift ;;
        --platform=?*) platforms=${1#*=} ;;
        --mirror)
            [[ $# -gt 1 && -n $2 && $2 != -* ]] || fail "--mirror requires a registry prefix."
            mirror=$2
            shift ;;
        --mirror=?*) mirror=${1#*=} ;;
        --python-base)
            [[ $# -gt 1 && -n $2 && $2 != -* ]] || fail "--python-base requires an image reference."
            python_base=$2
            shift ;;
        --python-base=?*) python_base=${1#*=} ;;
        --node-base)
            [[ $# -gt 1 && -n $2 && $2 != -* ]] || fail "--node-base requires an image reference."
            node_base=$2
            shift ;;
        --node-base=?*) node_base=${1#*=} ;;
        --alpine-base)
            [[ $# -gt 1 && -n $2 && $2 != -* ]] || fail "--alpine-base requires an image reference."
            alpine_base=$2
            shift ;;
        --alpine-base=?*) alpine_base=${1#*=} ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift
done
profile=${profile:-base}
if [[ $tag_legacy == true && $profile != base && $profile != all ]]; then
    fail "--tag-legacy applies to base or all."
fi
if [[ $with_codeql == true && $profile != deep && $profile != all ]]; then
    fail "--with-codeql applies to deep or all."
fi
if [[ $profile == legacy && ( -n $mirror || -n $python_base || -n $node_base || -n $alpine_base ) ]]; then
    fail "--mirror and --*-base do not apply to legacy."
fi
if [[ -n $mirror ]]; then
    while [[ $mirror == */ ]]; do
        mirror=${mirror%/}
    done
    [[ -n $mirror ]] || fail "--mirror requires a non-empty registry prefix."
    python_base=${python_base:-${mirror}/python:3.12-slim-bookworm}
    node_base=${node_base:-${mirror}/node:20.20.2-bookworm-slim}
    alpine_base=${alpine_base:-${mirror}/alpine:3.23}
fi
platforms=${platforms:-$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')}
IFS=, read -r -a targets <<< "$platforms"

build_profile() {
    local name=$1 image="deepaudit/sandbox-$1:latest" dockerfile="Dockerfile.$1" target
    local check='python3 --version; node --version'
    local args=(--load --platform "$platforms")
    local run_args=(--rm --network none)
    case "$name" in
        base)
            if [[ $tag_legacy == true ]]; then
                args+=(-t deepaudit/sandbox:latest)
            fi
            if [[ -n $python_base ]]; then
                args+=(--build-arg "PYTHON_BASE_IMAGE=$python_base")
            fi
            if [[ -n $node_base ]]; then
                args+=(--build-arg "NODE_BASE_IMAGE=$node_base")
            fi
            if [[ -n $alpine_base ]]; then
                args+=(--build-arg "ALPINE_BASE_IMAGE=$alpine_base")
            fi
            ;;
        legacy)
            image=deepaudit/sandbox:latest
            dockerfile=Dockerfile ;;
        jvm-go)
            run_args+=(--read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m --cap-drop ALL --security-opt no-new-privileges)
            check='java -version; go version; gopls version; gosec -version; jdtls --help >/dev/null; gcc --version | head -n 1; wd=$(mktemp -d /tmp/sl_gorace_chk.XXXXXX); trap "rm -rf \"$wd\" /tmp/gocache /tmp/gopath" EXIT; printf "%s\n" "module example.com/racechk" "go 1.22" > "$wd/go.mod"; printf "%s\n" "package racechk" "import \"testing\"" "func TestRace(t *testing.T){done:=make(chan struct{}); x:=0; go func(){x=1; close(done)}(); _=x; <-done}" > "$wd/race_test.go"; if (cd "$wd" && HOME=/tmp CGO_ENABLED=1 GOCACHE=/tmp/gocache GOPATH=/tmp/gopath GOMAXPROCS=2 TMPDIR=/tmp go test -race -count=1 ./... >"$wd/out" 2>&1); then cat "$wd/out" >&2; echo "Go -race smoke test unexpectedly succeeded" >&2; exit 1; else rc=$?; grep -q "WARNING: DATA RACE" "$wd/out" || { cat "$wd/out" >&2; exit 1; }; echo "Go -race smoke OK (rc=$rc)"; fi' ;;
        native)
            run_args+=(--read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=128m --cap-drop ALL --security-opt no-new-privileges)
            check='python3 -c "import ast, pathlib; ast.parse(pathlib.Path(\"/opt/shadowlens/native_probe.py\").read_text(encoding=\"utf-8\"))"; clang --version | head -n 1; clangd --version | head -n 1; cppcheck --version; flawfinder --version; rustc --version; rust-analyzer --version; wd=$(mktemp -d /tmp/sl_asan_chk.XXXXXX); trap "rm -rf \"$wd\"" EXIT; printf "%s\n" "#include <string.h>" "int main(int argc, char **argv){char b[4]; strcpy(b, argc > 1 ? argv[1] : \"ABCDEFGH\"); return b[0];}" > "$wd/t.c"; clang -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -o "$wd/t" "$wd/t.c"; if ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:exitcode=77 "$wd/t" "ABCDEFGH" 2>"$wd/err"; then echo "ASan smoke test unexpectedly succeeded" >&2; exit 1; else rc=$?; test "$rc" -eq 77; grep -q "stack-buffer-overflow" "$wd/err"; echo "ASan smoke OK (rc=$rc)"; fi' ;;
        deep)
            check='getent hosts "$(hostname)" >/dev/null; java -version; joern --help; joern-parse --help'
            if [[ $with_codeql == true ]]; then
                args+=(--build-arg INSTALL_CODEQL=true)
                check+='; codeql version --format=terse'
            fi
            ;;
        builder)
            image=shadowlens/sandbox-builder:latest
            run_args+=(--user 65534:65534 -e HOME=/tmp)
            check='python3 --version; python3 -m pip --version; node --version; npm --version; go version; gcc --version | head -n 1; cc --version | head -n 1'
            ;;
        browser)
            if [[ -n $python_base ]]; then
                args+=(--build-arg "PYTHON_BASE_IMAGE=$python_base")
            fi
            check='python3 -c "import ast, pathlib; ast.parse(pathlib.Path(\"/opt/shadowlens/browser_probe.py\").read_text(encoding=\"utf-8\")); from playwright.sync_api import sync_playwright; pw = sync_playwright().start(); exe = pathlib.Path(pw.chromium.executable_path); pw.stop(); assert exe.is_file(), exe"'
            ;;
    esac
    DOCKER_BUILDKIT=1 docker build "${args[@]}" -f "$SCRIPT_DIR/$dockerfile" -t "$image" "$SCRIPT_DIR"
    for target in "${targets[@]}"; do
        docker run "${run_args[@]}" --platform "$target" "$image" sh -ec "$check"
    done
}

case "$profile" in
    all)
        for name in base jvm-go native deep; do
            build_profile "$name"
        done
        ;;
    base|browser|legacy) build_profile "$profile" ;;
    builder)
        for target in "${targets[@]}"; do
            if ! docker image inspect --platform "$target" deepaudit/sandbox-jvm-go:latest >/dev/null 2>&1; then
                if ! docker image inspect --platform "$target" deepaudit/sandbox-base:latest >/dev/null 2>&1; then
                    build_profile base
                fi
                build_profile jvm-go
                break
            fi
        done
        build_profile builder ;;
    *)
        for target in "${targets[@]}"; do
            if ! docker image inspect --platform "$target" deepaudit/sandbox-base:latest >/dev/null 2>&1; then
                build_profile base
                break
            fi
        done
        build_profile "$profile" ;;
esac
