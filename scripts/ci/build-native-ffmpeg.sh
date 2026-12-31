#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Cross-compiles minimal, audio-free, machine-native static `libwebp` + `ffmpeg`
# binaries for Mycelium still & animated WebP rate-distortion transcoding:
#   - linux-x86_64       -> ${OUT_ROOT}/linux-x86_64/ffmpeg
#   - windows-x86_64     -> ${OUT_ROOT}/windows-x86_64/ffmpeg.exe
#   - android-arm64-v8a  -> ${OUT_ROOT}/android-arm64-v8a/libffmpeg.so (16 KB ELF page-aligned PIE)
#   - android-x86_64     -> ${OUT_ROOT}/android-x86_64/libffmpeg.so    (16 KB ELF page-aligned PIE)
set -euo pipefail

OUT_ROOT="${1:-/opt/mycelium-ffmpeg}"
DL_CACHE="${DL_CACHE:-/tmp/dl-cache}"
TARGETS="${FFMPEG_TARGETS:-linux-x86_64 windows-x86_64 android-arm64-v8a android-x86_64}"
JOBS="${FFMPEG_BUILD_JOBS:-$(nproc)}"

LIBWEBP_VER="1.5.0"
LIBWEBP_SHA256="7d6fab70cf844bf6769077bd5d7a74893f8ffd4dfb42861745750c63c2a5c92c"
FFMPEG_VER="7.1.1"
FFMPEG_SHA256="733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1"
ZLIB_VER="1.3.1"
ZLIB_SHA256="9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"

mkdir -p "${DL_CACHE}" "${OUT_ROOT}"

fetch_verified() {
    local url="$1"
    local file="$2"
    local sha="$3"
    if ! echo "${sha}  ${file}" | sha256sum -c - >/dev/null 2>&1; then
        echo "==> Downloading $(basename "${file}")..."
        curl --proto '=https' --tlsv1.2 -fsSL -o "${file}" "${url}"
    fi
    echo "${sha}  ${file}" | sha256sum -c - >/dev/null
}

WEBP_TAR="${DL_CACHE}/libwebp-${LIBWEBP_VER}.tar.gz"
FFMPEG_TAR="${DL_CACHE}/ffmpeg-${FFMPEG_VER}.tar.xz"
ZLIB_TAR="${DL_CACHE}/zlib-${ZLIB_VER}.tar.gz"

fetch_verified \
    "https://storage.googleapis.com/downloads.webmproject.org/releases/webp/libwebp-${LIBWEBP_VER}.tar.gz" \
    "${WEBP_TAR}" "${LIBWEBP_SHA256}"
fetch_verified \
    "https://ffmpeg.org/releases/ffmpeg-${FFMPEG_VER}.tar.xz" \
    "${FFMPEG_TAR}" "${FFMPEG_SHA256}"
fetch_verified \
    "https://github.com/madler/zlib/releases/download/v${ZLIB_VER}/zlib-${ZLIB_VER}.tar.gz" \
    "${ZLIB_TAR}" "${ZLIB_SHA256}"

WORK_ROOT="$(mktemp -d /tmp/mycelium-ffmpeg-build.XXXXXX)"
cleanup() {
    rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

# shellcheck disable=SC2054
COMMON_FFMPEG_FLAGS=(
    --disable-everything
    --disable-network
    --disable-autodetect
    --disable-doc
    --disable-htmlpages
    --disable-manpages
    --disable-podpages
    --disable-txtpages
    --disable-ffplay
    --disable-ffprobe
    --disable-avdevice
    --disable-postproc
    --disable-swresample
    --enable-static
    --disable-shared
    --enable-small
    --enable-ffmpeg
    --enable-avutil
    --enable-avcodec
    --enable-avformat
    --enable-avfilter
    --enable-swscale
    --enable-zlib
    --enable-libwebp
    --enable-protocol=file,pipe
    --enable-demuxer=image2,image_png_pipe,image_jpeg_pipe,image_webp_pipe,image_bmp_pipe,gif,webp,mov,matroska,avi
    --enable-muxer=webp,image2
    --enable-decoder=mjpeg,png,webp,gif,bmp,rawvideo,h264,hevc,vp8,vp9,mpeg4
    --enable-encoder=libwebp,libwebp_anim,png,rawvideo
    --enable-parser=mjpeg,png,webp,bmp,gif,h264,hevc,vp8,vp9,mpeg4video
    --enable-bsf=h264_mp4toannexb,hevc_mp4toannexb
    --enable-filter=scale,fps,format,null,transpose,vflip,hflip,crop,pad
)

X86_ASM_FLAG=()
if ! command -v nasm >/dev/null 2>&1 && ! command -v yasm >/dev/null 2>&1; then
    X86_ASM_FLAG=(--disable-x86asm)
fi

build_zlib_static() {
    local prefix="$1"
    local cc_bin="$2"
    local ar_bin="$3"
    local ranlib_bin="$4"
    local cflags="$5"
    local src="${WORK_ROOT}/zlib-src"
    rm -rf "${src}"
    mkdir -p "${src}"
    tar -xzf "${ZLIB_TAR}" --strip-components=1 -C "${src}"
    (
        cd "${src}"
        CC="${cc_bin}" AR="${ar_bin}" RANLIB="${ranlib_bin}" CFLAGS="${cflags}" \
            ./configure --prefix="${prefix}" --static
        make -j"${JOBS}" libz.a
        make install
    )
}

build_libwebp_static() {
    local prefix="$1"
    local host_flag="$2"
    local cc_bin="$3"
    local ar_bin="$4"
    local ranlib_bin="$5"
    local cflags="$6"
    local src="${WORK_ROOT}/webp-src"
    rm -rf "${src}"
    mkdir -p "${src}"
    tar -xzf "${WEBP_TAR}" --strip-components=1 -C "${src}"
    local host_args=()
    if [[ -n "${host_flag}" ]]; then
        host_args=(--host="${host_flag}")
    fi
    (
        cd "${src}"
        CC="${cc_bin}" AR="${ar_bin}" RANLIB="${ranlib_bin}" CFLAGS="${cflags}" \
            ./configure \
            --prefix="${prefix}" \
            "${host_args[@]}" \
            --enable-static \
            --disable-shared \
            --enable-libwebpmux \
            --disable-png \
            --disable-jpeg \
            --disable-tiff \
            --disable-gif \
            --disable-wic
        make -j"${JOBS}"
        make install
    )
}

build_target() {
    local target="$1"
    local deps_prefix="${WORK_ROOT}/deps-${target}"
    local ff_src="${WORK_ROOT}/ffmpeg-${target}"
    mkdir -p "${deps_prefix}" "${ff_src}" "${OUT_ROOT}/${target}"
    tar -xJf "${FFMPEG_TAR}" --strip-components=1 -C "${ff_src}"

    echo "=================================================================="
    echo "==> Building machine-native audio-free FFmpeg + libwebp: ${target}"
    echo "=================================================================="

    case "${target}" in
        linux-x86_64)
            build_zlib_static "${deps_prefix}" "gcc" "ar" "ranlib" "-O3 -fPIC"
            build_libwebp_static "${deps_prefix}" "" "gcc" "ar" "ranlib" "-O3 -fPIC"
            (
                cd "${ff_src}"
                PKG_CONFIG_PATH="${deps_prefix}/lib/pkgconfig" \
                PKG_CONFIG_LIBDIR="${deps_prefix}/lib/pkgconfig" \
                ./configure \
                    --prefix="${WORK_ROOT}/inst-${target}" \
                    --pkg-config-flags="--static" \
                    --extra-cflags="-O3 -I${deps_prefix}/include" \
                    --extra-ldflags="-L${deps_prefix}/lib" \
                    --extra-libs="-lm -lpthread" \
                    "${X86_ASM_FLAG[@]}" \
                    "${COMMON_FFMPEG_FLAGS[@]}"
                make -j"${JOBS}"
                strip ffmpeg
                install -m 0755 ffmpeg "${OUT_ROOT}/${target}/ffmpeg"
            )
            ;;

        windows-x86_64)
            local mingw_cc="x86_64-w64-mingw32-gcc"
            local mingw_ar="x86_64-w64-mingw32-ar"
            local mingw_ranlib="x86_64-w64-mingw32-ranlib"
            local mingw_strip="x86_64-w64-mingw32-strip"
            build_zlib_static "${deps_prefix}" "${mingw_cc}" "${mingw_ar}" "${mingw_ranlib}" "-O3"
            build_libwebp_static "${deps_prefix}" "x86_64-w64-mingw32" "${mingw_cc}" "${mingw_ar}" "${mingw_ranlib}" "-O3"
            (
                cd "${ff_src}"
                PKG_CONFIG_PATH="${deps_prefix}/lib/pkgconfig" \
                PKG_CONFIG_LIBDIR="${deps_prefix}/lib/pkgconfig" \
                ./configure \
                    --prefix="${WORK_ROOT}/inst-${target}" \
                    --arch=x86_64 \
                    --target-os=mingw32 \
                    --cross-prefix=x86_64-w64-mingw32- \
                    --enable-cross-compile \
                    --pkg-config=pkg-config \
                    --pkg-config-flags="--static" \
                    --enable-w32threads \
                    --disable-pthreads \
                    --extra-cflags="-O3 -I${deps_prefix}/include" \
                    --extra-ldflags="-L${deps_prefix}/lib -static -static-libgcc" \
                    --extra-libs="-lm" \
                    "${X86_ASM_FLAG[@]}" \
                    "${COMMON_FFMPEG_FLAGS[@]}"
                make -j"${JOBS}"
                "${mingw_strip}" ffmpeg.exe
                install -m 0755 ffmpeg.exe "${OUT_ROOT}/${target}/ffmpeg.exe"
            )
            ;;

        android-arm64-v8a|android-x86_64)
            local ndk_home="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
            if [[ -z "${ndk_home}" || ! -d "${ndk_home}" ]]; then
                echo "ANDROID_NDK_HOME is required for ${target}" >&2
                exit 1
            fi
            local ndk_bin="${ndk_home}/toolchains/llvm/prebuilt/linux-x86_64/bin"
            local ndk_ar="${ndk_bin}/llvm-ar"
            local ndk_ranlib="${ndk_bin}/llvm-ranlib"
            local ndk_strip="${ndk_bin}/llvm-strip"
            local ndk_nm="${ndk_bin}/llvm-nm"
            local host_triple ff_arch ndk_cc extra_asm=()

            if [[ "${target}" == "android-arm64-v8a" ]]; then
                host_triple="aarch64-linux-android"
                ff_arch="aarch64"
                ndk_cc="${ndk_bin}/aarch64-linux-android29-clang"
            else
                host_triple="x86_64-linux-android"
                ff_arch="x86_64"
                ndk_cc="${ndk_bin}/x86_64-linux-android29-clang"
                extra_asm=("${X86_ASM_FLAG[@]}")
            fi

            build_zlib_static "${deps_prefix}" "${ndk_cc}" "${ndk_ar}" "${ndk_ranlib}" "-O3 -fPIC"
            build_libwebp_static "${deps_prefix}" "${host_triple}" "${ndk_cc}" "${ndk_ar}" "${ndk_ranlib}" "-O3 -fPIC"
            (
                cd "${ff_src}"
                PKG_CONFIG_PATH="${deps_prefix}/lib/pkgconfig" \
                PKG_CONFIG_LIBDIR="${deps_prefix}/lib/pkgconfig" \
                ./configure \
                    --prefix="${WORK_ROOT}/inst-${target}" \
                    --arch="${ff_arch}" \
                    --target-os=android \
                    --enable-cross-compile \
                    --cc="${ndk_cc}" \
                    --cxx="${ndk_cc}++" \
                    --ar="${ndk_ar}" \
                    --ranlib="${ndk_ranlib}" \
                    --strip="${ndk_strip}" \
                    --nm="${ndk_nm}" \
                    --pkg-config=pkg-config \
                    --pkg-config-flags="--static" \
                    --enable-pic \
                    --extra-cflags="-O3 -fPIE -fPIC -I${deps_prefix}/include" \
                    --extra-ldflags="-L${deps_prefix}/lib -pie -Wl,-z,max-page-size=16384" \
                    --extra-libs="-lm" \
                    "${extra_asm[@]}" \
                    "${COMMON_FFMPEG_FLAGS[@]}"
                make -j"${JOBS}"
                "${ndk_strip}" --strip-unneeded ffmpeg
                install -m 0755 ffmpeg "${OUT_ROOT}/${target}/libffmpeg.so"
                "${ndk_bin}/llvm-readelf" -lW "${OUT_ROOT}/${target}/libffmpeg.so" | grep LOAD
            )
            ;;

        *)
            echo "Unknown FFMPEG target: ${target}" >&2
            exit 1
            ;;
    esac
}

for tgt in ${TARGETS}; do
    build_target "${tgt}"
done

echo "==> Built machine-native FFmpeg binaries in ${OUT_ROOT}:"
ls -lh "${OUT_ROOT}"/*/*
