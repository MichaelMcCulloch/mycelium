# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Mycelium CI Foundation Image:
#   - Build/cross-compile system deps (TPM2 TSS2, D-Bus, MinGW-w64, OpenJDK 21, clang/lld, dpkg-dev)
#   - sccache v0.18.0 (path-independent compilation cache for multithreaded runners)
#   - age + sops v3.13.3 (in-memory SOPS + Post-Quantum Age environment decryption)
#   - Rust clippy, rustfmt, rust-src, rustc-dev, llvm-tools + Linux/Android/Windows targets
#   - Verus 0.2026.12.13.c2ee748 + Z3 + Rust 1.100.1 toolchain
#   - Kani 0.68.0 (CBMC) + pinned Kani nightly toolchain (KANI_HOME=/opt/kani)
#   - cyclecheck v0.5.2 (DAG acyclicity & GitLab Code Quality)
#   - cargo-nextest 0.9.137
#   - Android Command-Line SDK + NDK 29.0.14206865 + Platform 36/37 + Build-Tools 36.0.0
#   - Android Emulator + x86_64 system image + 3 pre-configured 4 GiB AVDs (ANDROID_AVD_HOME=/opt/android-avds)
#   - Pre-warmed Cargo registry cache across root + Android/Apple/Desktop workspaces

FROM rust:1-trixie

ARG BUILDKIT_CACHE_MOUNT_NS=mycelium-foundation

ENV DEBIAN_FRONTEND=noninteractive \
    KANI_HOME=/opt/kani \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_NDK_HOME=/opt/android-sdk/ndk/29.0.14206865 \
    ANDROID_AVD_HOME=/opt/android-avds \
    GRADLE_USER_HOME=/opt/gradle-cache \
    PATH="/opt/android-sdk/cmdline-tools/latest/bin:/opt/android-sdk/emulator:/opt/android-sdk/platform-tools:/usr/local/cargo/bin:${PATH}"

RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    set -eux; \
    rm -f /etc/apt/apt.conf.d/docker-clean; \
    echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libtss2-dev \
        libdbus-1-dev \
        curl \
        ca-certificates \
        git \
        unzip \
        zip \
        xz-utils \
        jq \
        age \
        python3 \
        librsvg2-bin \
        imagemagick \
        fonts-dejavu-core \
        dpkg-dev \
        fakeroot \
        gcc-mingw-w64-x86-64 \
        nasm \
        openjdk-21-jdk-headless \
        clang \
        lld \
        zbar-tools \
        procps \
        iproute2 \
        libpulse0 \
        libgl1 \
        libnss3 \
        libxcomposite1 \
        libxcursor1 \
        libxi6 \
        libxtst6 \
        libxcb-cursor0 \
        libxkbfile1 \
        libfontconfig1 \
        libasound2t64

ARG SCCACHE_VERSION=v0.18.0
ARG SCCACHE_SHA256=45f1447fbe231e3037bde351ef70677dd212216c8d62ae7ca409fecc4d6acc89
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    dir="sccache-${SCCACHE_VERSION}-x86_64-unknown-linux-musl"; \
    archive="/tmp/dl-cache/${dir}.tar.gz"; \
    if ! echo "${SCCACHE_SHA256}  ${archive}" | sha256sum -c - >/dev/null 2>&1; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${archive}" \
            "https://github.com/mozilla/sccache/releases/download/${SCCACHE_VERSION}/${dir}.tar.gz"; \
    fi; \
    echo "${SCCACHE_SHA256}  ${archive}" | sha256sum -c -; \
    tar -xzf "${archive}" -C /tmp; \
    install -m 0755 "/tmp/${dir}/sccache" /usr/local/bin/sccache; \
    rm -rf "/tmp/${dir}"; \
    sccache --version

ARG SOPS_VERSION=v3.13.3
ARG SOPS_SHA256=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    bin="/tmp/dl-cache/sops-${SOPS_VERSION}.linux.amd64"; \
    if ! echo "${SOPS_SHA256}  ${bin}" | sha256sum -c - >/dev/null 2>&1; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${bin}" \
            "https://github.com/getsops/sops/releases/download/${SOPS_VERSION}/sops-${SOPS_VERSION}.linux.amd64"; \
    fi; \
    echo "${SOPS_SHA256}  ${bin}" | sha256sum -c -; \
    install -m 0755 "${bin}" /usr/local/bin/sops; \
    /usr/local/bin/sops --disable-version-check --version

RUN rustup component add clippy rustfmt rust-src rustc-dev llvm-tools \
    && rustup target add \
        x86_64-unknown-linux-gnu \
        aarch64-linux-android \
        x86_64-linux-android \
        x86_64-pc-windows-gnu

ARG VERUS_VERSION=0.2026.12.13.c2ee748
ARG VERUS_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    umask 022; \
    archive="/tmp/dl-cache/verus-${VERUS_VERSION}-x86-linux.zip"; \
    if [ ! -s "${archive}" ]; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${archive}" \
            "https://github.com/verus-lang/verus/releases/download/release/${VERUS_VERSION}/verus-${VERUS_VERSION}-x86-linux.zip"; \
    fi; \
    rm -rf /opt/verus; \
    mkdir -p /opt/verus; \
    unzip -oq "${archive}" -d /opt/verus; \
    chmod +x \
        /opt/verus/verus-x86-linux/verus \
        /opt/verus/verus-x86-linux/cargo-verus \
        /opt/verus/verus-x86-linux/z3; \
    ln -sf /opt/verus/verus-x86-linux/verus /usr/local/bin/verus; \
    ln -sf /opt/verus/verus-x86-linux/cargo-verus /usr/local/bin/cargo-verus; \
    ln -sf /opt/verus/verus-x86-linux/z3 /usr/local/bin/z3; \
    rustup toolchain install "${VERUS_TOOLCHAIN}" \
        --component rust-src \
        --component rustc-dev \
        --component llvm-tools; \
    env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN /usr/local/bin/verus --version; \
    /usr/local/bin/z3 --version

ARG KANI_VERSION=0.68.0
ARG KANI_SHA256=32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    umask 022; \
    env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN cargo install --locked kani-verifier --version "${KANI_VERSION}" --root /usr/local; \
    archive="/tmp/dl-cache/kani-${KANI_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; \
    if ! echo "${KANI_SHA256}  ${archive}" | sha256sum -c - >/dev/null 2>&1; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${archive}" \
            "https://github.com/model-checking/kani/releases/download/kani-${KANI_VERSION}/kani-${KANI_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; \
    fi; \
    echo "${KANI_SHA256}  ${archive}" | sha256sum -c -; \
    rm -rf "${KANI_HOME}"; \
    env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN cargo-kani setup --use-local-bundle "${archive}"; \
    test -d "${KANI_HOME}/kani-${KANI_VERSION}"; \
    test -s "${KANI_HOME}/kani-${KANI_VERSION}/rust-toolchain-version"; \
    test -x "${KANI_HOME}/kani-${KANI_VERSION}/bin/cbmc"; \
    /usr/local/bin/cargo-kani --version; \
    mkdir -p /tmp/kani-smoke/src; \
    printf '[package]\nname = "kani-smoke"\nversion = "0.1.0"\nedition = "2024"\n' > /tmp/kani-smoke/Cargo.toml; \
    printf '#[kani::proof]\nfn smoke() { assert_eq!(1u8 + 1, 2); }\n' > /tmp/kani-smoke/src/lib.rs; \
    (cd /tmp/kani-smoke && env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN cargo-kani --output-format terse); \
    rm -rf /tmp/kani-smoke

ARG CYCLECHECK_VERSION=v0.5.2
ARG CYCLECHECK_SHA256=9b6cfeb083d28c17964dfdd17a8930e4e69d1b14de9713dfa237910812a7a89d
ARG CYCLECHECK_DOWNLOAD_URL=""
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    bin="/tmp/dl-cache/cyclecheck-${CYCLECHECK_VERSION}-x86_64-unknown-linux-musl"; \
    if ! echo "${CYCLECHECK_SHA256}  ${bin}" | sha256sum -c - >/dev/null 2>&1; then \
        if [ -z "${CYCLECHECK_DOWNLOAD_URL}" ]; then \
            echo "ERROR: Set --build-arg CYCLECHECK_DOWNLOAD_URL=<url> when building foundation image from cold cache." >&2; \
            exit 1; \
        fi; \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${bin}" "${CYCLECHECK_DOWNLOAD_URL}"; \
    fi; \
    echo "${CYCLECHECK_SHA256}  ${bin}" | sha256sum -c -; \
    install -m 0755 "${bin}" /usr/local/bin/cyclecheck; \
    /usr/local/bin/cyclecheck --version

ARG NEXTEST_VERSION=0.9.137
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    archive="/tmp/dl-cache/cargo-nextest-${NEXTEST_VERSION}-linux.tar.gz"; \
    if [ ! -s "${archive}" ]; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${archive}" \
            "https://get.nexte.st/${NEXTEST_VERSION}/linux"; \
    fi; \
    tar -xzf "${archive}" -C /usr/local/bin cargo-nextest; \
    chmod 0755 /usr/local/bin/cargo-nextest; \
    cargo nextest --version

ARG ANDROID_CMDLINE_TOOLS_ZIP=commandlinetools-linux-11076708_latest.zip
ARG ANDROID_NDK_VERSION=29.0.14206865
RUN --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    umask 022; \
    archive="/tmp/dl-cache/${ANDROID_CMDLINE_TOOLS_ZIP}"; \
    if [ ! -s "${archive}" ]; then \
        curl --proto '=https' --tlsv1.2 -fsSL -o "${archive}" \
            "https://dl.google.com/android/repository/${ANDROID_CMDLINE_TOOLS_ZIP}"; \
    fi; \
    rm -rf "${ANDROID_HOME}" /tmp/android-cmdline-extract; \
    mkdir -p "${ANDROID_HOME}/cmdline-tools" /tmp/android-cmdline-extract; \
    unzip -oq "${archive}" -d /tmp/android-cmdline-extract; \
    mv /tmp/android-cmdline-extract/cmdline-tools "${ANDROID_HOME}/cmdline-tools/bootstrap"; \
    rm -rf /tmp/android-cmdline-extract; \
    (yes || true) | "${ANDROID_HOME}/cmdline-tools/bootstrap/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" --licenses >/dev/null; \
    "${ANDROID_HOME}/cmdline-tools/bootstrap/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" "cmdline-tools;latest"; \
    rm -rf "${ANDROID_HOME}/cmdline-tools/bootstrap"; \
    (yes || true) | "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" --licenses >/dev/null; \
    "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" \
        "emulator" \
        "platform-tools" \
        "platforms;android-36" \
        "build-tools;36.0.0" \
        "ndk;${ANDROID_NDK_VERSION}"; \
    SDK_LIST="/tmp/sdkmanager-list.txt"; \
    "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" --list > "${SDK_LIST}"; \
    if grep -q "platforms;android-37\.0" "${SDK_LIST}"; then \
        "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" "platforms;android-37.0"; \
    fi; \
    if grep -q "system-images;android-37\.0;google_apis;x86_64" "${SDK_LIST}"; then \
        SELECTED_SYSIMG="system-images;android-37.0;google_apis;x86_64"; \
    elif grep -q "system-images;android-36;google_apis;x86_64" "${SDK_LIST}"; then \
        SELECTED_SYSIMG="system-images;android-36;google_apis;x86_64"; \
    else \
        SELECTED_SYSIMG="system-images;android-36;google_apis_playstore;x86_64"; \
    fi; \
    SYS_TARGET="$(printf '%s' "${SELECTED_SYSIMG}" | cut -d';' -f2)"; \
    rm -f "${SDK_LIST}"; \
    (yes || true) | "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" --sdk_root="${ANDROID_HOME}" "${SELECTED_SYSIMG}"; \
    ( \
        umask 000; \
        rm -rf "${ANDROID_AVD_HOME}"; \
        install -d -m 0777 "${ANDROID_AVD_HOME}"; \
        for avd in Medium_Phone_API_37.0 Medium_Phone_2_API_37.0 Medium_Phone_3_API_37.0; do \
            if ! echo no | "${ANDROID_HOME}/cmdline-tools/latest/bin/avdmanager" create avd --force \
                -n "${avd}" -k "${SELECTED_SYSIMG}" --device medium_phone; then \
                if ! echo no | "${ANDROID_HOME}/cmdline-tools/latest/bin/avdmanager" create avd --force \
                    -n "${avd}" -k "${SELECTED_SYSIMG}" --device pixel_6; then \
                    echo no | "${ANDROID_HOME}/cmdline-tools/latest/bin/avdmanager" create avd --force \
                        -n "${avd}" -k "${SELECTED_SYSIMG}"; \
                fi; \
            fi; \
            ini="${ANDROID_AVD_HOME}/${avd}.ini"; \
            cfg="${ANDROID_AVD_HOME}/${avd}.avd/config.ini"; \
            test -f "${ini}"; \
            test -f "${cfg}"; \
            printf 'avd.ini.encoding=UTF-8\npath=%s/%s.avd\npath.rel=avd/%s.avd\ntarget=%s\n' \
                "${ANDROID_AVD_HOME}" "${avd}" "${avd}" "${SYS_TARGET}" > "${ini}"; \
            sed -i -E '/^(target|hw\.device\.(manufacturer|name)|skin\.(dynamic|name|path)|hw\.lcd\.(width|height|density)|hw\.mainKeys|hw\.gps|hw\.ramSize|hw\.cpu\.ncore|vm\.heapSize|hw\.keyboard|hw\.gpu\.(enabled|mode)|disk\.dataPartition\.size|hw\.sdCard|sdcard\.size)=/d' "${cfg}"; \
            printf '%s\n' \
                "target=${SYS_TARGET}" \
                'hw.device.manufacturer=Generic' \
                'hw.device.name=medium_phone' \
                'skin.dynamic=yes' \
                'skin.name=1080x2400' \
                'skin.path=1080x2400' \
                'hw.lcd.width=1080' \
                'hw.lcd.height=2400' \
                'hw.lcd.density=420' \
                'hw.mainKeys=no' \
                'hw.gps=yes' \
                'hw.ramSize=4096' \
                'hw.cpu.ncore=2' \
                'vm.heapSize=384' \
                'hw.keyboard=yes' \
                'hw.gpu.enabled=yes' \
                'hw.gpu.mode=swiftshader_indirect' \
                'disk.dataPartition.size=6G' \
                'hw.sdCard=yes' \
                'sdcard.size=512M' >> "${cfg}"; \
        done; \
        ! grep -q 'android-0' "${ANDROID_AVD_HOME}"/*.ini "${ANDROID_AVD_HOME}"/*.avd/config.ini; \
    ); \
    emulator -version; \
    zbarimg --version; \
    avdmanager list avd

# Cross-compile minimal, audio-free, machine-native static `libwebp` + `ffmpeg`
# binaries for Linux x86_64, Windows x86_64, Android arm64-v8a (16 KB ELF), and Android x86_64 (16 KB ELF).
RUN --mount=type=bind,source=scripts/ci/build-native-ffmpeg.sh,target=/tmp/build-native-ffmpeg.sh \
    --mount=type=cache,id=${BUILDKIT_CACHE_MOUNT_NS}-dl-cache,target=/tmp/dl-cache,sharing=locked \
    set -eux; \
    umask 022; \
    DL_CACHE=/tmp/dl-cache /tmp/build-native-ffmpeg.sh /opt/mycelium-ffmpeg; \
    ln -sf /opt/mycelium-ffmpeg/linux-x86_64/ffmpeg /usr/local/bin/ffmpeg; \
    /usr/local/bin/ffmpeg -encoders | grep -F "libwebp"

# Pre-warm Cargo dependency cache across all 4 workspaces without forcing CARGO_NET_OFFLINE=true,
# so older foundation images continue working seamlessly as Cargo.lock evolves.
RUN --mount=type=bind,source=.,target=/repo-src \
    set -eux; \
    umask 022; \
    rm -rf /tmp/prefetch; \
    mkdir -p /tmp/prefetch; \
    (cd /repo-src && find Cargo.toml Cargo.lock crates apps -maxdepth 4 \
        -not -path '*/target/*' \
        -not -path '*/.gradle/*' \
        \( -name Cargo.toml -o -name Cargo.lock \) \
        -exec cp --parents {} /tmp/prefetch \;); \
    for dir in /tmp/prefetch/crates/*; do \
        mkdir -p "${dir}/src"; \
        if [ "$(basename "${dir}")" = "mycelium-node" ]; then \
            printf 'fn main() {}\n' > "${dir}/src/main.rs"; \
        else \
            printf '' > "${dir}/src/lib.rs"; \
        fi; \
    done; \
    mkdir -p \
        /tmp/prefetch/apps/android/rust-bridge/src \
        /tmp/prefetch/apps/apple/rust-ffi/src \
        /tmp/prefetch/apps/desktop/src; \
    printf '' > /tmp/prefetch/apps/android/rust-bridge/src/lib.rs; \
    printf '' > /tmp/prefetch/apps/apple/rust-ffi/src/lib.rs; \
    printf '' > /tmp/prefetch/apps/desktop/src/lib.rs; \
    printf 'fn main() {}\n' > /tmp/prefetch/apps/desktop/src/main.rs; \
    env -u RUSTC_WRAPPER cargo fetch --locked --manifest-path /tmp/prefetch/Cargo.toml; \
    env -u RUSTC_WRAPPER cargo fetch --locked --manifest-path /tmp/prefetch/apps/android/rust-bridge/Cargo.toml; \
    env -u RUSTC_WRAPPER cargo fetch --locked --manifest-path /tmp/prefetch/apps/apple/rust-ffi/Cargo.toml; \
    env -u RUSTC_WRAPPER cargo fetch --locked --manifest-path /tmp/prefetch/apps/desktop/Cargo.toml; \
    rm -rf /tmp/prefetch; \
    install -d -m 0777 /tmp/gradle-prefetch "${GRADLE_USER_HOME}"; \
    cp -a /repo-src/apps/android/gradlew /repo-src/apps/android/gradle /repo-src/apps/android/build.gradle.kts /repo-src/apps/android/settings.gradle.kts /repo-src/apps/android/gradle.properties /tmp/gradle-prefetch/; \
    mkdir -p /tmp/gradle-prefetch/app/src/main/java/com/mycelium/app /tmp/gradle-prefetch/app/src/test/java/com/mycelium/app /tmp/gradle-prefetch/app/src/androidTest/java/com/mycelium/app; \
    cp -a /repo-src/apps/android/app/build.gradle.kts /tmp/gradle-prefetch/app/; \
    if [ -f /repo-src/apps/android/app/proguard-rules.pro ]; then \
        cp -a /repo-src/apps/android/app/proguard-rules.pro /tmp/gradle-prefetch/app/; \
    else \
        touch /tmp/gradle-prefetch/app/proguard-rules.pro; \
    fi; \
    printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:label="Mycelium" /></manifest>\n' \
        > /tmp/gradle-prefetch/app/src/main/AndroidManifest.xml; \
    printf 'package com.mycelium.app\nimport androidx.compose.runtime.Composable\n@Composable fun PrefetchStub() {}\n' \
        > /tmp/gradle-prefetch/app/src/main/java/com/mycelium/app/PrefetchStub.kt; \
    printf 'package com.mycelium.app\nimport org.junit.Assert.assertTrue\nimport org.junit.Test\nclass PrefetchStubTest { @Test fun ok() = assertTrue(true) }\n' \
        > /tmp/gradle-prefetch/app/src/test/java/com/mycelium/app/PrefetchStubTest.kt; \
    printf 'package com.mycelium.app\nimport androidx.compose.ui.test.junit4.createComposeRule\nimport androidx.test.ext.junit.runners.AndroidJUnit4\nimport org.junit.Rule\nimport org.junit.Test\nimport org.junit.runner.RunWith\n@RunWith(AndroidJUnit4::class)\nclass PrefetchAndroidTest { @get:Rule val rule = createComposeRule(); @Test fun ok() {} }\n' \
        > /tmp/gradle-prefetch/app/src/androidTest/java/com/mycelium/app/PrefetchAndroidTest.kt; \
    (umask 000 && cd /tmp/gradle-prefetch \
        && ./gradlew --no-daemon --version \
        && ./gradlew --no-daemon :app:assembleRelease :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest \
        && ./gradlew --no-daemon --offline :app:assembleRelease :app:assembleDebugAndroidTest :app:testDebugUnitTest); \
    rm -rf /tmp/gradle-prefetch "${GRADLE_USER_HOME}/daemon"; \
    install -d -m 1777 /opt/mycelium-build
