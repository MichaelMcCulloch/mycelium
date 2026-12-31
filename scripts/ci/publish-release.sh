#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Uploads cross-platform Mycelium installers from dist/ to GitLab's Generic
# Package Registry and publishes a GitLab Release on `v*` version tags.
set -eu

DIST_DIR="${1:-dist}"
TAG="${CI_COMMIT_TAG:?CI_COMMIT_TAG must be set (e.g. v1.0.0)}"
REL_VER="${TAG#v}"
API_BASE="${CI_API_V4_URL:?CI_API_V4_URL must be set}/projects/${CI_PROJECT_ID:?CI_PROJECT_ID must be set}"
PKG_BASE="${API_BASE}/packages/generic/mycelium/${REL_VER}"

if [ ! -d "${DIST_DIR}" ]; then
  echo "missing dist directory: ${DIST_DIR}" >&2
  exit 1
fi

LINKS_TMP="$(mktemp)"
RESP_TMP="$(mktemp)"
cleanup() {
  rm -f "${LINKS_TMP}" "${LINKS_TMP}.next" "${RESP_TMP}"
}
trap cleanup EXIT
printf '[]' > "${LINKS_TMP}"

upload_asset() {
  file_path="$1"
  display_name="$2"
  link_type="$3"

  [ -f "${file_path}" ] || return 0
  fname="$(basename "${file_path}")"
  pkg_url="${PKG_BASE}/${fname}"

  echo "==> Uploading ${fname} to Generic Package Registry (${pkg_url})..."
  curl --fail --silent --show-error \
    --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
    --upload-file "${file_path}" \
    "${pkg_url}" >/dev/null

  jq \
    --arg name "${display_name} (${fname})" \
    --arg url "${pkg_url}" \
    --arg ltype "${link_type}" \
    '. + [{name: $name, url: $url, direct_asset_path: ("/" + ($url | split("/") | last)), link_type: $ltype}]' \
    "${LINKS_TMP}" > "${LINKS_TMP}.next"
  mv "${LINKS_TMP}.next" "${LINKS_TMP}"
}

for f in "${DIST_DIR}"/android/*.apk; do
  [ -e "$f" ] || continue
  upload_asset "$f" "Android Universal Installer" "package"
done

for f in "${DIST_DIR}"/linux/*.deb; do
  [ -e "$f" ] || continue
  upload_asset "$f" "Linux Debian/Ubuntu Installer" "package"
done

for f in "${DIST_DIR}"/linux/*.tar.*; do
  [ -e "$f" ] || continue
  upload_asset "$f" "Linux Portable Bundle" "package"
done

for f in "${DIST_DIR}"/windows/*.zip; do
  [ -e "$f" ] || continue
  upload_asset "$f" "Windows x86_64 Installer Bundle" "package"
done

for f in "${DIST_DIR}"/apple/*.tar.gz; do
  [ -e "$f" ] || continue
  upload_asset "$f" "Apple iOS / macOS Xcode Bundle" "package"
done

if [ -f "${DIST_DIR}/SHA256SUMS" ]; then
  upload_asset "${DIST_DIR}/SHA256SUMS" "SHA-256 Checksums" "other"
fi

SHA_BLOCK=""
if [ -f "${DIST_DIR}/SHA256SUMS" ]; then
  SHA_BLOCK="$(cat "${DIST_DIR}/SHA256SUMS")"
fi

DESC="$(cat <<EOF
## Mycelium ${TAG}

Cross-platform verified release installers (Android Universal 16 KB-aligned APK, Linux \`.deb\` & portable \`.tar.xz\`, Windows \`x86_64\` \`.zip\`, and Apple iOS/macOS Xcode bundle).

### Container Image
\`\`\`
${CI_REGISTRY_IMAGE}:${TAG}
\`\`\`

### SHA-256 Checksums
\`\`\`
${SHA_BLOCK}
\`\`\`
EOF
)"

PAYLOAD="$(jq -n \
  --arg name "Mycelium ${TAG}" \
  --arg tag "${TAG}" \
  --arg desc "${DESC}" \
  --slurpfile links "${LINKS_TMP}" \
  '{
    name: $name,
    tag_name: $tag,
    description: $desc,
    assets: { links: $links[0] }
  }')"

echo "==> Publishing GitLab Release ${TAG}..."
HTTP_CODE="$(curl --silent --show-error --output "${RESP_TMP}" --write-out '%{http_code}' \
  --request POST \
  --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
  --header "Content-Type: application/json" \
  --data "${PAYLOAD}" \
  "${API_BASE}/releases")"

if [ "${HTTP_CODE}" = "409" ]; then
  echo "==> Release ${TAG} already exists; updating description..."
  UPDATE_PAYLOAD="$(jq -n --arg name "Mycelium ${TAG}" --arg desc "${DESC}" '{name: $name, description: $desc}')"
  curl --fail --silent --show-error \
    --request PUT \
    --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
    --header "Content-Type: application/json" \
    --data "${UPDATE_PAYLOAD}" \
    "${API_BASE}/releases/${TAG}" >/dev/null
elif [ "${HTTP_CODE}" -lt 200 ] || [ "${HTTP_CODE}" -ge 300 ]; then
  cat "${RESP_TMP}" >&2 || true
  echo "failed to create GitLab Release (HTTP ${HTTP_CODE})" >&2
  exit 1
fi

echo "==> Published ${TAG}: ${CI_PROJECT_URL}/-/releases/${TAG}"
