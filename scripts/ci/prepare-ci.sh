#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by GitLab CI before_script so working directory and exports persist.
set -euo pipefail

if [[ -z "${SCCACHE_REDIS_ENDPOINT:-}${SCCACHE_REDIS:-}${SCCACHE_REDIS_CLUSTER_ENDPOINTS:-}" ]]; then
    echo "Set the GitLab SCCACHE_REDIS / SCCACHE_REDIS_ENDPOINT variable (and credentials) for the shared cache." >&2
    exit 1
fi
: "${RUSTC_WRAPPER:?CI must configure RUSTC_WRAPPER}"

CI_PROJECT_DIR="${CI_PROJECT_DIR:-$(pwd)}"
BUILD_ROOT="/opt/mycelium-build"
BUILD_SRC="${BUILD_ROOT}/src"

# Copy (not symlink) into a fixed physical path (excluding .git and target) so
# rustc/Cargo canonicalized paths and sccache cache keys (SCCACHE_BASEDIRS=/opt/mycelium-build)
# are identical across concurrent Kubernetes runner pods.
rm -rf "${BUILD_SRC}"
mkdir -p "${BUILD_SRC}"
tar -C "${CI_PROJECT_DIR}" --exclude=./target --exclude=./.git -cf - . | tar -xf - -C "${BUILD_SRC}"
cd -P "${BUILD_SRC}"

# Bootstrap static sops v3.13.3 if running on a pre-existing foundation image prior to rebuild.
if ! command -v sops >/dev/null 2>&1 && [[ -n "${SOPS_AGE_KEY:-}" ]] && command -v curl >/dev/null 2>&1; then
    SOPS_DEST="/usr/local/bin/sops"
    if [[ ! -w /usr/local/bin ]]; then
        mkdir -p "${HOME}/.local/bin"
        SOPS_DEST="${HOME}/.local/bin/sops"
        export PATH="${HOME}/.local/bin:${PATH}"
    fi
    if curl --proto '=https' --tlsv1.2 -fsSL -o "${SOPS_DEST}.tmp" \
        "https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64"; then
        echo "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  ${SOPS_DEST}.tmp" | sha256sum -c - >/dev/null
        chmod 0755 "${SOPS_DEST}.tmp"
        mv "${SOPS_DEST}.tmp" "${SOPS_DEST}"
    else
        rm -f "${SOPS_DEST}.tmp"
    fi
fi

# Stream-decrypt `.env.sops` in RAM when `SOPS_AGE_KEY` is configured.
REPO_ROOT="${BUILD_SRC}"
# shellcheck source=scripts/dev/load-env.sh
source "${BUILD_SRC}/scripts/dev/load-env.sh"

export VERUS_BIN="${VERUS_BIN:-$(command -v verus || echo /usr/local/bin/verus)}"
export Z3_BIN="${Z3_BIN:-$(command -v z3 || echo /usr/local/bin/z3)}"
export KANI_BIN="${KANI_BIN:-$(command -v cargo-kani || echo /usr/local/bin/cargo-kani)}"
export CYCLECHECK_BIN="${CYCLECHECK_BIN:-$(command -v cyclecheck || echo /usr/local/bin/cyclecheck)}"

sccache --version
sccache --start-server || true
sccache --zero-stats

echo "=== Mycelium CI Environment Diagnostics ==="
echo "PWD: $(pwd -P)"
rustc -V
cargo -V
env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN "${VERUS_BIN}" --version
"${Z3_BIN}" --version
"${KANI_BIN}" --version
"${CYCLECHECK_BIN}" --version
cargo nextest --version
