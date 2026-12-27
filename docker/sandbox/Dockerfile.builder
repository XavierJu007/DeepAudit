# Build-stage-only sandbox builder image for ShadowLens ManagedLiveStack.
# WARNING: NEVER use this image for --internal runtime app containers.
# Runtime containers remain on minimal hardened deepaudit/sandbox-base:latest
# or deepaudit/sandbox-jvm-go:latest with zero npm/gcc exposure.
ARG BASE_IMAGE=deepaudit/sandbox-jvm-go:latest
ARG NPM_VERSION=10.9.2
ARG NPM_SHA256=5cd1e5ab971ea6333f910bc2d50700167c5ef4e66da279b2a3efc874c6b116e4

FROM ${BASE_IMAGE}
ARG NPM_VERSION
ARG NPM_SHA256

LABEL org.opencontainers.image.title="shadowlens-sandbox-builder" \
      org.opencontainers.image.description="Build-stage-only ShadowLens sandbox image (node+npm, go+gcc+libc6-dev, python3+pip). Never use for --internal runtime containers." \
      shadowlens.role="builder-only"

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install npm directly from the official tarball (checksum-verified) so it uses
# the existing /usr/local/bin/node (v20) without pulling Debian's conflicting nodejs 18.
RUN set -eu; \
    curl -fsSL --retry 3 "https://registry.npmjs.org/npm/-/npm-${NPM_VERSION}.tgz" -o /tmp/npm.tgz; \
    echo "${NPM_SHA256}  /tmp/npm.tgz" | sha256sum -c -; \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx; \
    mkdir -p /usr/local/lib/node_modules/npm; \
    tar -xzf /tmp/npm.tgz --strip-components=1 --no-same-owner -C /usr/local/lib/node_modules/npm; \
    rm /tmp/npm.tgz; \
    chmod -R a+rX /usr/local/lib/node_modules/npm; \
    chmod 0755 /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/lib/node_modules/npm/bin/npx-cli.js; \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm; \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

USER sandbox
WORKDIR /workspace
CMD ["sleep", "infinity"]
