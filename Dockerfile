# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: AGPL-3.0-or-later
# Multi-stage Sovereign Device-AS & Cozy Mesh Space container build (Redis sccache-accelerated)

ARG BUILDKIT_CACHE_MOUNT_NS=mycelium-runtime
ARG FOUNDATION_IMAGE=mycelium-foundation:latest

FROM ${FOUNDATION_IMAGE} AS builder
ARG BUILDKIT_CACHE_MOUNT_NS

# Ensure machine-native audio-free FFmpeg + libwebp exists even if FOUNDATION_IMAGE predates ffmpeg baking.
RUN --mount=type=bind,source=scripts/ci/build-native-ffmpeg.sh,target=/tmp/build-native-ffmpeg.sh \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    if [ ! -x /opt/mycelium-ffmpeg/linux-x86_64/ffmpeg ]; then \
        FFMPEG_TARGETS="linux-x86_64" DL_CACHE=/tmp/dl-cache /tmp/build-native-ffmpeg.sh /opt/mycelium-ffmpeg; \
    fi

WORKDIR /opt/mycelium-build/src
COPY --link Cargo.toml Cargo.lock LICENSE THIRD_PARTY_NOTICES.md ./
COPY --link crates ./crates

ENV CARGO_HOME=/usr/local/cargo \
    CARGO_TARGET_DIR=/opt/mycelium-build/target \
    CARGO_TERM_COLOR=always \
    CARGO_INCREMENTAL=0 \
    SCCACHE_BASEDIRS=/opt/mycelium-build \
    SCCACHE_REDIS_EXPIRATION=0 \
    SCCACHE_REDIS_RW_MODE=READ_WRITE

RUN --mount=type=secret,id=sccache_env,required=false \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    set -eu; \
    if [ -s /run/secrets/sccache_env ]; then \
        while IFS='=' read -r k v; do \
            [ -n "${k}" ] && export "${k}=${v}"; \
        done < /run/secrets/sccache_env; \
    fi; \
    set -x; \
    mkdir -p /tmp; \
    export SCCACHE_SERVER_UDS="/tmp/sccache-build-$$.sock"; \
    trap 'sccache --stop-server >/dev/null 2>&1 || true; rm -f "${SCCACHE_SERVER_UDS}"' EXIT; \
    sccache --version; \
    sccache --start-server; \
    sccache --zero-stats; \
    cargo build --release --locked -p mycelium-node; \
    sccache --show-stats; \
    strip /opt/mycelium-build/target/release/mycelium; \
    install -m 0755 /opt/mycelium-build/target/release/mycelium /usr/local/bin/mycelium

FROM debian:trixie-slim AS runtime
ARG BUILDKIT_CACHE_MOUNT_NS

RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-runtime-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-runtime-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    set -eux; \
    rm -f /etc/apt/apt.conf.d/docker-clean; \
    echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        libtss2-esys-3.0.2-0t64 \
        libtss2-tctildr0t64 \
        libdbus-1-3; \
    groupadd --system --gid 10001 mycelium; \
    useradd --system --uid 10001 --gid 10001 --create-home --home-dir /var/lib/mycelium mycelium

COPY --link --from=builder /usr/local/bin/mycelium /usr/local/bin/mycelium
COPY --link --from=builder /opt/mycelium-ffmpeg/linux-x86_64/ffmpeg /usr/local/bin/ffmpeg
COPY --link --from=builder /opt/mycelium-build/src/LICENSE /usr/share/doc/mycelium/LICENSE
COPY --link --from=builder /opt/mycelium-build/src/THIRD_PARTY_NOTICES.md /usr/share/doc/mycelium/THIRD_PARTY_NOTICES.md
USER 10001:10001
WORKDIR /var/lib/mycelium
EXPOSE 42819/udp 8080/tcp

ENTRYPOINT ["/usr/local/bin/mycelium"]
CMD ["relay", "--data-dir", "/var/lib/mycelium", "--udp-bind", "[::]:42819", "--health-listen", "0.0.0.0:8080"]

FROM runtime AS runtime-smoke
RUN /usr/local/bin/mycelium simulate-cathedral
