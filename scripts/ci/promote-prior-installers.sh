#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Fast-promotes verified installer artifacts (`dist/`) from a prior green CI
# pipeline on the exact same commit hash H during a `v*` tag pipeline.
#
# Safety guarantees (fails open with exit 1 -> full rebuild on any mismatch):
#   1. Tag semver MUST match all 6 packaging manifests (`Cargo.toml`, `apps/desktop/Cargo.toml`,
#      `apps/desktop/tauri.conf.json`, `apps/android/app/build.gradle.kts`, `apps/apple/project.yml`,
#      `scripts/ci/package-installers.sh`).
#   2. Prior pipeline MUST contain a `status == "success"` `package_installers`
#      (or `package_installers_tag`) job with downloadable artifacts.
#   3. Extracted `dist/` MUST contain `SHA256SUMS` and pass `sha256sum -c SHA256SUMS`.
#   4. All 5 expected release packages for that exact version MUST be present.
set -euo pipefail

PRIOR_PIPELINE_ID="${1:-}"
DEST_DIR="${2:-}"

if [[ -z "${PRIOR_PIPELINE_ID}" || -z "${DEST_DIR}" || -z "${CI_COMMIT_TAG:-}" ]]; then
    exit 1
fi

if [[ ! "${CI_COMMIT_TAG}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+.*)$ ]]; then
    echo "[promote-dist] Non-semver tag '${CI_COMMIT_TAG}'; building fresh installers."
    exit 1
fi
TAG_VERSION="${BASH_REMATCH[1]}"

CARGO_VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -n 1)"
DESKTOP_CARGO_VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' apps/desktop/Cargo.toml | head -n 1)"
TAURI_VERSION="$(sed -nE 's/^[[:space:]]*"version":[[:space:]]*"([^"]+)".*/\1/p' apps/desktop/tauri.conf.json | head -n 1)"
ANDROID_VERSION="$(sed -nE 's/^[[:space:]]*versionName = "([^"]+)"/\1/p' apps/android/app/build.gradle.kts | head -n 1)"
APPLE_VERSION="$(sed -nE 's/^[[:space:]]*MARKETING_VERSION:[[:space:]]*"([^"]+)".*/\1/p' apps/apple/project.yml | head -n 1)"
PACKAGE_SCRIPT_VERSION="$(sed -nE 's/^VERSION="\$\{VERSION:-([^}]+)\}"/\1/p' scripts/ci/package-installers.sh | head -n 1)"
if ! [[ "${TAG_VERSION}" == "${CARGO_VERSION}" \
   && "${TAG_VERSION}" == "${DESKTOP_CARGO_VERSION}" \
   && "${TAG_VERSION}" == "${TAURI_VERSION}" \
   && "${TAG_VERSION}" == "${ANDROID_VERSION}" \
   && "${TAG_VERSION}" == "${APPLE_VERSION}" \
   && "${TAG_VERSION}" == "${PACKAGE_SCRIPT_VERSION}" ]]; then
    echo "[promote-dist] Version mismatch (tag=${TAG_VERSION}, Cargo.toml=${CARGO_VERSION}, desktop/Cargo.toml=${DESKTOP_CARGO_VERSION}, tauri.conf.json=${TAURI_VERSION}, Android=${ANDROID_VERSION}, Apple=${APPLE_VERSION}, package-installers.sh=${PACKAGE_SCRIPT_VERSION}); building fresh installers."
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/myc-promote-dist.XXXXXX)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

JOBS_JSON="${TMP_DIR}/jobs.json"
JOBS_URL="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/pipelines/${PRIOR_PIPELINE_ID}/jobs?per_page=100"

AUTH_HEADER_NAME=""
AUTH_TOKEN=""

fetch_with_auth() {
    local url="$1"
    local out="$2"
    local code
    if [[ -n "${AUTH_HEADER_NAME}" ]]; then
        code="$(curl --silent --show-error --location --max-time 60 \
            --output "${out}" --write-out '%{http_code}' \
            --header "${AUTH_HEADER_NAME}: ${AUTH_TOKEN}" \
            "${url}" || echo "000")"
        [[ "${code}" == "200" ]]
        return
    fi
    if [[ -n "${GITOPS_TOKEN:-}" ]]; then
        code="$(curl --silent --show-error --location --max-time 60 \
            --output "${out}" --write-out '%{http_code}' \
            --header "PRIVATE-TOKEN: ${GITOPS_TOKEN}" \
            "${url}" || echo "000")"
        if [[ "${code}" == "200" ]]; then
            AUTH_HEADER_NAME="PRIVATE-TOKEN"
            AUTH_TOKEN="${GITOPS_TOKEN}"
            return 0
        fi
    fi
    if [[ -n "${CI_JOB_TOKEN:-}" ]]; then
        code="$(curl --silent --show-error --location --max-time 60 \
            --output "${out}" --write-out '%{http_code}' \
            --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
            "${url}" || echo "000")"
        if [[ "${code}" == "200" ]]; then
            AUTH_HEADER_NAME="JOB-TOKEN"
            AUTH_TOKEN="${CI_JOB_TOKEN}"
            return 0
        fi
    fi
    return 1
}

if ! fetch_with_auth "${JOBS_URL}" "${JOBS_JSON}"; then
    echo "[promote-dist] Could not list jobs for prior pipeline #${PRIOR_PIPELINE_ID}; building fresh installers."
    exit 1
fi

PKG_JOB_ID="$(jq -r \
    '[.[] | select((.name == "package_installers" or .name == "package_installers_tag") and .status == "success")] | sort_by(.id) | reverse | .[0].id // empty' \
    "${JOBS_JSON}" 2>/dev/null || true)"

if [[ -z "${PKG_JOB_ID}" ]]; then
    echo "[promote-dist] No successful package_installers job in prior pipeline #${PRIOR_PIPELINE_ID}; building fresh installers."
    exit 1
fi

ZIP_PATH="${TMP_DIR}/artifacts.zip"
ARTIFACTS_URL="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/jobs/${PKG_JOB_ID}/artifacts"
echo "[promote-dist] Downloading verified dist/ from prior job #${PKG_JOB_ID} (pipeline #${PRIOR_PIPELINE_ID})..."
if ! fetch_with_auth "${ARTIFACTS_URL}" "${ZIP_PATH}"; then
    echo "[promote-dist] Could not download artifacts from job #${PKG_JOB_ID}; building fresh installers."
    exit 1
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"
if ! unzip -q "${ZIP_PATH}" 'dist/*' -d "${EXTRACT_DIR}"; then
    echo "[promote-dist] Failed to extract dist/ from job #${PKG_JOB_ID} archive; building fresh installers."
    exit 1
fi

if [[ ! -f "${EXTRACT_DIR}/dist/SHA256SUMS" ]]; then
    echo "[promote-dist] Prior dist/ missing SHA256SUMS; building fresh installers."
    exit 1
fi

REQUIRED_FILES=(
    "android/mycelium-${TAG_VERSION}-universal-release.apk"
    "linux/mycelium_${TAG_VERSION}_amd64.deb"
    "linux/mycelium-${TAG_VERSION}-x86_64-linux-gnu.tar.xz"
    "windows/mycelium-${TAG_VERSION}-x86_64-windows.zip"
    "apple/mycelium-${TAG_VERSION}-apple-xcode-bundle.tar.gz"
)
for rel in "${REQUIRED_FILES[@]}"; do
    if [[ ! -s "${EXTRACT_DIR}/dist/${rel}" ]]; then
        echo "[promote-dist] Missing expected package '${rel}' in prior dist/; building fresh installers."
        exit 1
    fi
done

if ! (cd "${EXTRACT_DIR}/dist" && sha256sum -c SHA256SUMS >/dev/null); then
    echo "[promote-dist] SHA256SUMS verification failed on prior dist/; building fresh installers."
    exit 1
fi

rm -rf "${DEST_DIR}"
mkdir -p "$(dirname "${DEST_DIR}")"
mv "${EXTRACT_DIR}/dist" "${DEST_DIR}"
echo "[promote-dist] OK: Promoted SHA-256 verified dist/ from prior job #${PKG_JOB_ID} (pipeline #${PRIOR_PIPELINE_ID}) into ${DEST_DIR}."
cat "${DEST_DIR}/SHA256SUMS"
