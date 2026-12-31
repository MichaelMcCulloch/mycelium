#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build universal staticlibs for iOS (arm64), iOS Simulator (arm64 + x86_64),
# and macOS (arm64 + x86_64), and package MyceliumAppleFFI.xcframework.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
for env_script in "${REPO_ROOT}/scripts/load-env.sh" "${REPO_ROOT}/scripts/ci/load-env.sh"; do
  if [[ -f "${env_script}" ]]; then
    # shellcheck disable=SC1090
    source "${env_script}"
    break
  fi
done
FFI_MANIFEST="${SCRIPT_DIR}/rust-ffi/Cargo.toml"
INCLUDE_DIR="${SCRIPT_DIR}/include"
OUT_DIR="${SCRIPT_DIR}/Frameworks"
DEFAULT_FFI_TARGET="$(cargo metadata --no-deps --format-version 1 --manifest-path "${FFI_MANIFEST}" 2>/dev/null | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n 1 || true)"
BUILD_TMP="${CARGO_TARGET_DIR:-${DEFAULT_FFI_TARGET:-${SCRIPT_DIR}/rust-ffi/target}}"
XCFRAMEWORK_PATH="${OUT_DIR}/MyceliumAppleFFI.xcframework"

export IPHONEOS_DEPLOYMENT_TARGET="16.0"
export MACOSX_DEPLOYMENT_TARGET="13.0"

TARGETS=(
  "aarch64-apple-ios"
  "aarch64-apple-ios-sim"
  "x86_64-apple-ios"
  "aarch64-apple-darwin"
  "x86_64-apple-darwin"
)

echo "==> Building Mycelium Apple Rust C-FFI targets..."
for target in "${TARGETS[@]}"; do
  echo "  -> cargo build --release --target ${target}"
  CARGO_TARGET_DIR="${BUILD_TMP}" cargo build \
    --manifest-path "${FFI_MANIFEST}" \
    --release \
    --target "${target}"
done

UNIVERSAL_DIR="${BUILD_TMP}/universal-apple"
mkdir -p "${UNIVERSAL_DIR}/ios-sim" "${UNIVERSAL_DIR}/macos" "${OUT_DIR}"

echo "==> Creating universal fat libraries via lipo..."
lipo -create \
  "${BUILD_TMP}/aarch64-apple-ios-sim/release/libmycelium_apple_ffi.a" \
  "${BUILD_TMP}/x86_64-apple-ios/release/libmycelium_apple_ffi.a" \
  -output "${UNIVERSAL_DIR}/ios-sim/libmycelium_apple_ffi.a"

lipo -create \
  "${BUILD_TMP}/aarch64-apple-darwin/release/libmycelium_apple_ffi.a" \
  "${BUILD_TMP}/x86_64-apple-darwin/release/libmycelium_apple_ffi.a" \
  -output "${UNIVERSAL_DIR}/macos/libmycelium_apple_ffi.a"

rm -rf "${XCFRAMEWORK_PATH}"

echo "==> Packaging ${XCFRAMEWORK_PATH}..."
xcodebuild -create-xcframework \
  -library "${BUILD_TMP}/aarch64-apple-ios/release/libmycelium_apple_ffi.a" \
  -headers "${INCLUDE_DIR}" \
  -library "${UNIVERSAL_DIR}/ios-sim/libmycelium_apple_ffi.a" \
  -headers "${INCLUDE_DIR}" \
  -library "${UNIVERSAL_DIR}/macos/libmycelium_apple_ffi.a" \
  -headers "${INCLUDE_DIR}" \
  -output "${XCFRAMEWORK_PATH}"

echo "==> Successfully built ${XCFRAMEWORK_PATH}"
