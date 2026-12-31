#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Cross-platform installer & artifact packager for Mycelium:
#   - Linux x86_64 (.deb + portable .tar.xz)
#   - Windows x86_64 (.zip via x86_64-pc-windows-gnu)
#   - Apple iOS/iPadOS/macOS (host FFI check + Xcode bundle .tar.gz)
#   - Android Universal APK (arm64-v8a + x86_64, 16 KB ELF + ZIP page-aligned)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

# Load optional `.env` or stream-decrypt `.env.sops` in RAM when Age key is available.
# shellcheck source=scripts/dev/load-env.sh
source "${REPO_ROOT}/scripts/dev/load-env.sh"

RAW_DIST_DIR="${1:-dist}"
mkdir -p "${RAW_DIST_DIR}"
DIST_DIR="$(cd "${RAW_DIST_DIR}" && pwd)"
mkdir -p "${DIST_DIR}"/{linux,windows,apple,android}

TAG_VERSION=""
if [[ "${CI_COMMIT_TAG:-}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+.*)$ ]]; then
    TAG_VERSION="${BASH_REMATCH[1]}"
fi
VERSION="${MYCELIUM_VERSION:-${TAG_VERSION:-$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -n 1)}}"
VERSION="${VERSION:-1.2.0}"
ANDROID_VERSION="${TAG_VERSION:-$(sed -nE 's/^[[:space:]]*versionName = "([^"]+)"/\1/p' apps/android/app/build.gradle.kts | head -n 1)}"
ANDROID_VERSION="${ANDROID_VERSION:-1.2.0}"

STAGE_PARENT="${RUNNER_TEMP:-${REPO_ROOT}}"
mkdir -p "${STAGE_PARENT}"
WORK_TMP="$(mktemp -d "${STAGE_PARENT}/.dist-stage.XXXXXX")"
CI_KEYSTORE_PATH="${WORK_TMP}/ci-release.jks"

cargo_target_dir_for() {
    cargo metadata --no-deps --format-version 1 --manifest-path "$1" 2>/dev/null \
        | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n 1
}

ROOT_TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo_target_dir_for "${REPO_ROOT}/Cargo.toml")}"
ROOT_TARGET_DIR="${ROOT_TARGET_DIR:-${REPO_ROOT}/target}"
DESKTOP_TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo_target_dir_for "${REPO_ROOT}/apps/desktop/Cargo.toml")}"
DESKTOP_TARGET_DIR="${DESKTOP_TARGET_DIR:-${REPO_ROOT}/apps/desktop/target}"
APPLE_TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo_target_dir_for "${REPO_ROOT}/apps/apple/rust-ffi/Cargo.toml")}"
APPLE_TARGET_DIR="${APPLE_TARGET_DIR:-${REPO_ROOT}/apps/apple/rust-ffi/target}"

# Isolated cross-target directories prevent Cargo lock contention while keeping
# Linux native builds on default `${ROOT_TARGET_DIR}` so 100% of Redis sccache hits are preserved.
WIN_TARGET_DIR="${ROOT_TARGET_DIR}-win"
ANDROID_ARM64_TARGET_DIR="${ROOT_TARGET_DIR}-android-arm64"
ANDROID_X64_TARGET_DIR="${ROOT_TARGET_DIR}-android-x64"
HALF_JOBS=$(( ($(nproc) + 1) / 2 ))

cleanup() {
    rm -rf "${WORK_TMP}"
}
trap cleanup EXIT

FFMPEG_DIST_ROOT="${MYCELIUM_FFMPEG_DIST_ROOT:-/opt/mycelium-ffmpeg}"
if [[ ! -x "${FFMPEG_DIST_ROOT}/linux-x86_64/ffmpeg" ]]; then
    echo "==> Building machine-native audio-free FFmpeg + libwebp bundle..."
    FFMPEG_TARGETS="linux-x86_64 windows-x86_64 android-arm64-v8a android-x86_64" \
        "${REPO_ROOT}/scripts/ci/build-native-ffmpeg.sh" "${WORK_TMP}/ffmpeg-dist"
    FFMPEG_DIST_ROOT="${WORK_TMP}/ffmpeg-dist"
fi
test -x "${FFMPEG_DIST_ROOT}/linux-x86_64/ffmpeg"
test -f "${FFMPEG_DIST_ROOT}/windows-x86_64/ffmpeg.exe"

echo "==> Packaging Mycelium installers (version=${VERSION}, android=${ANDROID_VERSION}, half_jobs=${HALF_JOBS}) into ${DIST_DIR}"

# ---------------------------------------------------------------------------
# Wave 1 (Parallel):
#   Track 1A: Linux native (mycelium + mycelium-desktop) + Apple FFI check & bundles
#             on default `${ROOT_TARGET_DIR}` (preserves 100% of Linux Redis sccache hits)
#   Track 1B: Windows x86_64-pc-windows-gnu cross-compile & .zip on `${ROOT_TARGET_DIR}-win`
# ---------------------------------------------------------------------------
echo "==> [Wave 1/2] Overlapping Linux+Apple native builds with Windows MinGW cross-compile (--jobs ${HALF_JOBS} each)..."

(
    set -euo pipefail
    echo "==> [1/4] Building Linux binaries (mycelium + mycelium-desktop)..."
    cargo build --release --jobs "${HALF_JOBS}" -p mycelium-node
    cargo build --manifest-path apps/desktop/Cargo.toml --release --jobs "${HALF_JOBS}"

    MYCELIUM_BIN_RAW="${ROOT_TARGET_DIR}/release/mycelium"
    DESKTOP_BIN_RAW="${DESKTOP_TARGET_DIR}/release/mycelium-desktop"
    test -x "${MYCELIUM_BIN_RAW}"
    test -x "${DESKTOP_BIN_RAW}"

    MYCELIUM_BIN="${WORK_TMP}/mycelium-stripped"
    DESKTOP_BIN="${WORK_TMP}/mycelium-desktop-stripped"
    install -m 0755 "${MYCELIUM_BIN_RAW}" "${MYCELIUM_BIN}"
    install -m 0755 "${DESKTOP_BIN_RAW}" "${DESKTOP_BIN}"
    strip -s "${MYCELIUM_BIN}" "${DESKTOP_BIN}"

    DEB_STAGE="${WORK_TMP}/deb-root"
    mkdir -p \
        "${DEB_STAGE}/DEBIAN" \
        "${DEB_STAGE}/usr/bin" \
        "${DEB_STAGE}/usr/lib/mycelium/bin" \
        "${DEB_STAGE}/usr/share/doc/mycelium" \
        "${DEB_STAGE}/lib/systemd/system" \
        "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps" \
        "${DEB_STAGE}/usr/share/icons/hicolor/128x128/apps" \
        "${DEB_STAGE}/usr/share/applications"

    cat > "${DEB_STAGE}/DEBIAN/control" <<EOF
Package: mycelium
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Maintainer: Michael McCulloch <michael.james.mcculloch@fastmail.com>
Depends: libc6, libdbus-1-3, libtss2-esys-3.0.2-0t64 | libtss2-esys0
Description: Private peer-to-peer messaging, groups, and events
 Mycelium desktop application, peer-to-peer daemon, and Always-On Home Bridge.
EOF

    install -m 0755 "${MYCELIUM_BIN}" "${DEB_STAGE}/usr/bin/mycelium"
    install -m 0755 "${DESKTOP_BIN}" "${DEB_STAGE}/usr/bin/mycelium-desktop"
    install -m 0755 "${FFMPEG_DIST_ROOT}/linux-x86_64/ffmpeg" "${DEB_STAGE}/usr/lib/mycelium/bin/ffmpeg"
    install -m 0644 LICENSE "${DEB_STAGE}/usr/share/doc/mycelium/LICENSE"
    install -m 0644 THIRD_PARTY_NOTICES.md "${DEB_STAGE}/usr/share/doc/mycelium/copyright"
    install -m 0644 THIRD_PARTY_NOTICES.md "${DEB_STAGE}/usr/share/doc/mycelium/THIRD_PARTY_NOTICES.md"
    install -m 0644 apps/desktop/packaging/linux/mycelium-home-bridge.service \
        "${DEB_STAGE}/lib/systemd/system/mycelium-home-bridge.service"
    install -m 0644 design/mycelium_icon.svg \
        "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps/mycelium.svg"
    install -m 0644 apps/desktop/icons/128x128.png \
        "${DEB_STAGE}/usr/share/icons/hicolor/128x128/apps/mycelium.png"
    cat > "${DEB_STAGE}/usr/share/applications/mycelium.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Mycelium
Comment=Private peer-to-peer messaging, groups, and events
Exec=/usr/bin/mycelium-desktop
Icon=mycelium
Terminal=false
Categories=Network;Security;
EOF
    chmod 0644 "${DEB_STAGE}/usr/share/applications/mycelium.desktop"

    DEB_OUT="${DIST_DIR}/linux/mycelium_${VERSION}_amd64.deb"
    dpkg-deb -Zxz -z9 --build --root-owner-group "${DEB_STAGE}" "${DEB_OUT}"

    TAR_NAME="mycelium-${VERSION}-x86_64-linux-gnu"
    TAR_STAGE="${WORK_TMP}/${TAR_NAME}"
    mkdir -p "${TAR_STAGE}/bin" "${TAR_STAGE}/systemd" "${TAR_STAGE}/icons"
    install -m 0755 "${MYCELIUM_BIN}" "${TAR_STAGE}/bin/mycelium"
    install -m 0755 "${DESKTOP_BIN}" "${TAR_STAGE}/bin/mycelium-desktop"
    install -m 0755 "${FFMPEG_DIST_ROOT}/linux-x86_64/ffmpeg" "${TAR_STAGE}/bin/ffmpeg"
    install -m 0644 apps/desktop/packaging/linux/mycelium-home-bridge.service \
        "${TAR_STAGE}/systemd/mycelium-home-bridge.service"
    install -m 0644 design/mycelium_icon.svg "${TAR_STAGE}/icons/mycelium.svg"
    install -m 0644 apps/desktop/icons/128x128.png "${TAR_STAGE}/icons/mycelium-128.png"
    install -m 0644 "${DEB_STAGE}/usr/share/applications/mycelium.desktop" \
        "${TAR_STAGE}/mycelium.desktop"
    install -m 0644 LICENSE "${TAR_STAGE}/LICENSE"
    install -m 0644 THIRD_PARTY_NOTICES.md "${TAR_STAGE}/THIRD_PARTY_NOTICES.md"
    cat > "${TAR_STAGE}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
install -d "${PREFIX}/bin" "${PREFIX}/lib/mycelium/bin" "${PREFIX}/share/doc/mycelium" "${HOME}/.config/systemd/user" "${HOME}/.local/share/applications" "${HOME}/.local/share/icons/hicolor/scalable/apps" "${HOME}/.local/share/icons/hicolor/128x128/apps"
install -m 0755 "${SCRIPT_DIR}/bin/mycelium" "${PREFIX}/bin/mycelium"
install -m 0755 "${SCRIPT_DIR}/bin/mycelium-desktop" "${PREFIX}/bin/mycelium-desktop"
install -m 0755 "${SCRIPT_DIR}/bin/ffmpeg" "${PREFIX}/lib/mycelium/bin/ffmpeg"
install -m 0644 "${SCRIPT_DIR}/LICENSE" "${PREFIX}/share/doc/mycelium/LICENSE"
install -m 0644 "${SCRIPT_DIR}/THIRD_PARTY_NOTICES.md" "${PREFIX}/share/doc/mycelium/THIRD_PARTY_NOTICES.md"
install -m 0644 "${SCRIPT_DIR}/systemd/mycelium-home-bridge.service" "${HOME}/.config/systemd/user/mycelium-home-bridge.service"
install -m 0644 "${SCRIPT_DIR}/icons/mycelium.svg" "${HOME}/.local/share/icons/hicolor/scalable/apps/mycelium.svg"
install -m 0644 "${SCRIPT_DIR}/icons/mycelium-128.png" "${HOME}/.local/share/icons/hicolor/128x128/apps/mycelium.png"
sed "s|/usr/bin/mycelium-desktop|${PREFIX}/bin/mycelium-desktop|g" "${SCRIPT_DIR}/mycelium.desktop" > "${HOME}/.local/share/applications/mycelium.desktop"
echo "Installed mycelium and mycelium-desktop to ${PREFIX}/bin"
EOF
    chmod 0755 "${TAR_STAGE}/install.sh"
    tar -C "${WORK_TMP}" -cf - "${TAR_NAME}" | xz -9 -T0 -c > "${DIST_DIR}/linux/${TAR_NAME}.tar.xz"

    echo "==> [3/4] Building Apple FFI verification archive & Xcode bundle..."
    cargo build --manifest-path apps/apple/rust-ffi/Cargo.toml --release --jobs "${HALF_JOBS}"
    test -f "${APPLE_TARGET_DIR}/release/libmycelium_apple_ffi.a"

    tar \
        --exclude='apps/apple/rust-ffi/target' \
        --exclude='apps/apple/Frameworks' \
        -czf "${DIST_DIR}/apple/mycelium-${VERSION}-apple-xcode-bundle.tar.gz" \
        apps/apple/Package.swift \
        apps/apple/project.yml \
        apps/apple/build_xcframework.sh \
        apps/apple/include \
        apps/apple/MyceliumApp \
        apps/apple/rust-ffi \
        scripts/ci/build-native-ffmpeg.sh \
        design/mycelium_icon.svg \
        LICENSE \
        THIRD_PARTY_NOTICES.md
) > "${WORK_TMP}/wave1-linux-apple.log" 2>&1 &
PID_LINUX_APPLE=$!

(
    set -euo pipefail
    echo "==> [2/4] Cross-compiling Windows desktop binary (x86_64-pc-windows-gnu)..."
    CARGO_TARGET_DIR="${WIN_TARGET_DIR}" \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER:-x86_64-w64-mingw32-gcc}" \
        cargo build \
        --manifest-path apps/desktop/Cargo.toml \
        --release \
        --target x86_64-pc-windows-gnu \
        --jobs "${HALF_JOBS}"

    WIN_BIN="${WIN_TARGET_DIR}/x86_64-pc-windows-gnu/release/mycelium-desktop.exe"
    test -f "${WIN_BIN}"

    WIN_STAGE="${WORK_TMP}/win-bundle"
    mkdir -p "${WIN_STAGE}"
    cp "${WIN_BIN}" "${WIN_STAGE}/mycelium-desktop.exe"
    x86_64-w64-mingw32-strip -s "${WIN_STAGE}/mycelium-desktop.exe"
    cp "${FFMPEG_DIST_ROOT}/windows-x86_64/ffmpeg.exe" "${WIN_STAGE}/ffmpeg.exe"
    cp apps/desktop/icons/icon.ico "${WIN_STAGE}/icon.ico"
    cp LICENSE "${WIN_STAGE}/LICENSE"
    cp THIRD_PARTY_NOTICES.md "${WIN_STAGE}/THIRD_PARTY_NOTICES.md"
    cp apps/desktop/packaging/windows/mycelium-home-bridge-task.xml \
        "${WIN_STAGE}/mycelium-home-bridge-task.xml"
    cat > "${WIN_STAGE}/README-WINDOWS.txt" <<EOF
Mycelium Desktop & Always-On Home Bridge v${VERSION} (Windows x86_64)
======================================================================

1. Copy mycelium-desktop.exe to %LOCALAPPDATA%\\Programs\\Mycelium\\mycelium-desktop.exe
   (or run directly from any directory).
2. Optional Always-On Home Bridge Task Scheduler registration:
   schtasks /Create /TN "Mycelium Home Bridge" /XML mycelium-home-bridge-task.xml
3. Launch GUI / loopback shell:
   mycelium-desktop.exe --listen 127.0.0.1:7963
EOF
    (cd "${WIN_STAGE}" && zip -9qr "${DIST_DIR}/windows/mycelium-${VERSION}-x86_64-windows.zip" .)
) > "${WORK_TMP}/wave1-windows.log" 2>&1 &
PID_WIN=$!

RC_LINUX_APPLE=0
RC_WIN=0
wait "${PID_LINUX_APPLE}" || RC_LINUX_APPLE=$?
wait "${PID_WIN}" || RC_WIN=$?
cat "${WORK_TMP}/wave1-linux-apple.log"
cat "${WORK_TMP}/wave1-windows.log"
if [[ "${RC_LINUX_APPLE}" -ne 0 ]]; then
    exit "${RC_LINUX_APPLE}"
fi
if [[ "${RC_WIN}" -ne 0 ]]; then
    exit "${RC_WIN}"
fi

# ---------------------------------------------------------------------------
# Wave 2 (Parallel Android NDK arm64-v8a + x86_64 16 KB-Aligned Universal APK)
# ---------------------------------------------------------------------------
SDK_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"

if [[ -n "${SDK_HOME}" && -d "${SDK_HOME}" && -n "${NDK_HOME}" && -d "${NDK_HOME}" ]]; then
    echo "==> [4/4] Building 16 KB-aligned Android Universal APK (parallel arm64-v8a + x86_64, --jobs ${HALF_JOBS} each)..."
    if [[ -f apps/android/local.properties ]]; then
        LOCAL_SDK="$(sed -nE 's/^sdk\.dir=(.*)$/\1/p' apps/android/local.properties | head -n 1 || true)"
        if [[ -z "${LOCAL_SDK}" || ! -d "${LOCAL_SDK}" ]]; then
            rm -f apps/android/local.properties
        fi
    fi

    NDK_TOOLCHAIN="${NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin"
    test -d "${NDK_TOOLCHAIN}"

    (
        set -euo pipefail
        CARGO_TARGET_DIR="${ANDROID_ARM64_TARGET_DIR}" \
        AR_aarch64_linux_android="${NDK_TOOLCHAIN}/llvm-ar" \
        CC_aarch64_linux_android="${NDK_TOOLCHAIN}/aarch64-linux-android29-clang" \
        CXX_aarch64_linux_android="${NDK_TOOLCHAIN}/aarch64-linux-android29-clang++" \
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${NDK_TOOLCHAIN}/aarch64-linux-android29-clang" \
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            cargo build --manifest-path apps/android/rust-bridge/Cargo.toml --release --target aarch64-linux-android --jobs "${HALF_JOBS}"
    ) > "${WORK_TMP}/wave2-android-arm64.log" 2>&1 &
    PID_ANDROID_ARM64=$!

    (
        set -euo pipefail
        CARGO_TARGET_DIR="${ANDROID_X64_TARGET_DIR}" \
        AR_x86_64_linux_android="${NDK_TOOLCHAIN}/llvm-ar" \
        CC_x86_64_linux_android="${NDK_TOOLCHAIN}/x86_64-linux-android29-clang" \
        CXX_x86_64_linux_android="${NDK_TOOLCHAIN}/x86_64-linux-android29-clang++" \
        CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${NDK_TOOLCHAIN}/x86_64-linux-android29-clang" \
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            cargo build --manifest-path apps/android/rust-bridge/Cargo.toml --release --target x86_64-linux-android --jobs "${HALF_JOBS}"
    ) > "${WORK_TMP}/wave2-android-x64.log" 2>&1 &
    PID_ANDROID_X64=$!

    RC_ANDROID_ARM64=0
    RC_ANDROID_X64=0
    wait "${PID_ANDROID_ARM64}" || RC_ANDROID_ARM64=$?
    wait "${PID_ANDROID_X64}" || RC_ANDROID_X64=$?
    cat "${WORK_TMP}/wave2-android-arm64.log"
    cat "${WORK_TMP}/wave2-android-x64.log"
    if [[ "${RC_ANDROID_ARM64}" -ne 0 ]]; then
        exit "${RC_ANDROID_ARM64}"
    fi
    if [[ "${RC_ANDROID_X64}" -ne 0 ]]; then
        exit "${RC_ANDROID_X64}"
    fi

    mkdir -p apps/android/app/src/main/jniLibs/arm64-v8a apps/android/app/src/main/jniLibs/x86_64
    cp "${ANDROID_ARM64_TARGET_DIR}/aarch64-linux-android/release/libmycelium_android.so" \
        apps/android/app/src/main/jniLibs/arm64-v8a/libmycelium_android.so
    cp "${ANDROID_X64_TARGET_DIR}/x86_64-linux-android/release/libmycelium_android.so" \
        apps/android/app/src/main/jniLibs/x86_64/libmycelium_android.so
    "${NDK_TOOLCHAIN}/llvm-strip" --strip-unneeded \
        apps/android/app/src/main/jniLibs/arm64-v8a/libmycelium_android.so \
        apps/android/app/src/main/jniLibs/x86_64/libmycelium_android.so
    test -x "${FFMPEG_DIST_ROOT}/android-arm64-v8a/libffmpeg.so"
    test -x "${FFMPEG_DIST_ROOT}/android-x86_64/libffmpeg.so"
    install -m 0755 "${FFMPEG_DIST_ROOT}/android-arm64-v8a/libffmpeg.so" \
        apps/android/app/src/main/jniLibs/arm64-v8a/libffmpeg.so
    install -m 0755 "${FFMPEG_DIST_ROOT}/android-x86_64/libffmpeg.so" \
        apps/android/app/src/main/jniLibs/x86_64/libffmpeg.so

    if [[ -n "${ANDROID_KEYSTORE_BASE64:-}" ]]; then
        printf '%s' "${ANDROID_KEYSTORE_BASE64}" | base64 -d > "${CI_KEYSTORE_PATH}"
        export MYCELIUM_STORE_FILE="${CI_KEYSTORE_PATH}"
        export MYCELIUM_STORE_PASSWORD="${ANDROID_KEYSTORE_PASSWORD:?ANDROID_KEYSTORE_PASSWORD must be set when ANDROID_KEYSTORE_BASE64 is set}"
        export MYCELIUM_KEY_ALIAS="${ANDROID_KEY_ALIAS:-mycelium-release}"
        export MYCELIUM_KEY_PASSWORD="${ANDROID_KEY_PASSWORD:-${ANDROID_KEYSTORE_PASSWORD}}"
    else
        rm -f "${CI_KEYSTORE_PATH}"
        keytool -genkeypair -v \
            -keystore "${CI_KEYSTORE_PATH}" \
            -alias mycelium-ci \
            -keyalg RSA \
            -keysize 2048 \
            -validity 365 \
            -storepass mycelium-ci-pass \
            -keypass mycelium-ci-pass \
            -dname "CN=Mycelium CI,O=Mycelium,C=US"
        export MYCELIUM_STORE_FILE="${CI_KEYSTORE_PATH}"
        export MYCELIUM_STORE_PASSWORD="mycelium-ci-pass"
        export MYCELIUM_KEY_ALIAS="mycelium-ci"
        export MYCELIUM_KEY_PASSWORD="mycelium-ci-pass"
    fi

    (cd apps/android && ./gradlew --offline --no-daemon assembleRelease)

    APK_IN="apps/android/app/build/outputs/apk/release/app-release.apk"
    if [[ ! -f "${APK_IN}" ]]; then
        APK_IN="apps/android/app/build/outputs/apk/release/mycelium-${ANDROID_VERSION}-universal-release.apk"
    fi
    test -f "${APK_IN}"

    "${NDK_TOOLCHAIN}/llvm-readelf" -lW apps/android/app/src/main/jniLibs/arm64-v8a/libmycelium_android.so | grep LOAD
    "${NDK_TOOLCHAIN}/llvm-readelf" -lW apps/android/app/src/main/jniLibs/arm64-v8a/libffmpeg.so | grep LOAD
    "${SDK_HOME}/build-tools/36.0.0/zipalign" -c -P 16 -v 4 "${APK_IN}" | tail -n 20

    cp "${APK_IN}" "${DIST_DIR}/android/mycelium-${ANDROID_VERSION}-universal-release.apk"
else
    echo "==> [4/4] SKIPPED Android APK packaging (ANDROID_HOME/ANDROID_NDK_HOME not configured)"
fi

echo "==> Generating SHA256SUMS..."
(
    cd "${DIST_DIR}"
    rm -f SHA256SUMS
    find . -type f -print0 | sort -z | xargs -0 sha256sum > "${WORK_TMP}/SHA256SUMS"
    mv "${WORK_TMP}/SHA256SUMS" SHA256SUMS
)
cat "${DIST_DIR}/SHA256SUMS"
echo "==> Packaged installer bundle sizes:"
ls -lh "${DIST_DIR}"/*/*
du -sh "${DIST_DIR}"
