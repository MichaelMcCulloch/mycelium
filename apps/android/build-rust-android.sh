#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOAD_ENV_SCRIPT="$(cd "$(dirname "$0")/../.." && pwd)/scripts/dev/load-env.sh"
if [ -f "$LOAD_ENV_SCRIPT" ]; then
  # shellcheck disable=SC1090
  source "$LOAD_ENV_SCRIPT"
fi
BRIDGE_DIR="$SCRIPT_DIR/rust-bridge"
JNILIBS_DIR="$SCRIPT_DIR/app/src/main/jniLibs"

NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$HOME/Android/Sdk/ndk/29.0.14206865}}"
if [[ ! -d "$NDK_HOME" ]]; then
  echo "Android NDK not found at $NDK_HOME" >&2
  exit 1
fi

TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
if [[ ! -d "$TOOLCHAIN" ]]; then
  echo "Android NDK LLVM toolchain not found at $TOOLCHAIN" >&2
  exit 1
fi

echo "Building 16 KB-aligned libmycelium_android.so for aarch64-linux-android (arm64-v8a)..."
AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar" \
CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android29-clang" \
CXX_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android29-clang++" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android29-clang" \
RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --manifest-path "$BRIDGE_DIR/Cargo.toml" --release --target aarch64-linux-android

echo "Building 16 KB-aligned libmycelium_android.so for x86_64-linux-android (x86_64)..."
AR_x86_64_linux_android="$TOOLCHAIN/llvm-ar" \
CC_x86_64_linux_android="$TOOLCHAIN/x86_64-linux-android29-clang" \
CXX_x86_64_linux_android="$TOOLCHAIN/x86_64-linux-android29-clang++" \
CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/x86_64-linux-android29-clang" \
RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo build --manifest-path "$BRIDGE_DIR/Cargo.toml" --release --target x86_64-linux-android

BRIDGE_TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --no-deps --format-version 1 --manifest-path "$BRIDGE_DIR/Cargo.toml" 2>/dev/null | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n 1)}"
BRIDGE_TARGET_DIR="${BRIDGE_TARGET_DIR:-$BRIDGE_DIR/target}"

mkdir -p "$JNILIBS_DIR/arm64-v8a" "$JNILIBS_DIR/x86_64"
cp "$BRIDGE_TARGET_DIR/aarch64-linux-android/release/libmycelium_android.so" "$JNILIBS_DIR/arm64-v8a/libmycelium_android.so"
cp "$BRIDGE_TARGET_DIR/x86_64-linux-android/release/libmycelium_android.so" "$JNILIBS_DIR/x86_64/libmycelium_android.so"

"$TOOLCHAIN/llvm-strip" --strip-unneeded \
  "$JNILIBS_DIR/arm64-v8a/libmycelium_android.so" \
  "$JNILIBS_DIR/x86_64/libmycelium_android.so"

FFMPEG_DIST_ROOT="${MYCELIUM_FFMPEG_DIST_ROOT:-/opt/mycelium-ffmpeg}"
if [[ -f "$FFMPEG_DIST_ROOT/android-arm64-v8a/libffmpeg.so" ]]; then
  install -m 0755 "$FFMPEG_DIST_ROOT/android-arm64-v8a/libffmpeg.so" "$JNILIBS_DIR/arm64-v8a/libffmpeg.so"
fi
if [[ -f "$FFMPEG_DIST_ROOT/android-x86_64/libffmpeg.so" ]]; then
  install -m 0755 "$FFMPEG_DIST_ROOT/android-x86_64/libffmpeg.so" "$JNILIBS_DIR/x86_64/libffmpeg.so"
fi

echo "Copied and stripped native libraries in $JNILIBS_DIR"
