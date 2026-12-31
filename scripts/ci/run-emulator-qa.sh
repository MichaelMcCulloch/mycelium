#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Parallel headless 3-emulator Android QA sweep inside the CI foundation image.
# Stages mutable AVD userdata/cache images and temporary files onto the /builds
# PVC (never /tmp tmpfs, which counts 1:1 against the pod's 20 GiB cgroup limit)
# and never mutates read-only image layers.
set -euo pipefail

CI_PROJECT_DIR="${CI_PROJECT_DIR:-$(pwd)}"
OUT_DIR="${CI_PROJECT_DIR}/emulator-qa-report"
mkdir -p "${OUT_DIR}"

SRC_AVD_HOME="${ANDROID_AVD_HOME:-/opt/android-avds}"
BUILDS_PARENT="$(dirname "${CI_PROJECT_DIR}")"
if [ -d "${BUILDS_PARENT}" ] && [ -w "${BUILDS_PARENT}" ]; then
    WORK_BASE="${BUILDS_PARENT}/.myc-emu-work-${CI_JOB_ID:-$$}"
else
    WORK_BASE="/opt/mycelium-build/emu-work-${CI_JOB_ID:-$$}"
fi
TMP_AVD_HOME="${WORK_BASE}/avds"
TMP_SCRATCH="${WORK_BASE}/tmp"
mkdir -p "${TMP_AVD_HOME}" "${TMP_SCRATCH}"
cleanup() {
    rm -rf "${WORK_BASE}"
}
trap cleanup EXIT

if [ ! -d "${SRC_AVD_HOME}" ]; then
    echo "ERROR: Pre-configured AVD directory not found at ${SRC_AVD_HOME}" >&2
    exit 1
fi

cp -a "${SRC_AVD_HOME}/." "${TMP_AVD_HOME}/"
for ini in "${TMP_AVD_HOME}"/*.ini; do
    [ -f "${ini}" ] || continue
    avd_name="$(basename "${ini}" .ini)"
    cfg="${TMP_AVD_HOME}/${avd_name}.avd/config.ini"
    sys_target="android-37.0"
    if [ -f "${cfg}" ]; then
        detected_target="$(sed -n 's|^image\.sysdir\.1=system-images/\([^/]*\)/.*|\1|p' "${cfg}" | head -n 1)"
        if [ -n "${detected_target}" ]; then
            sys_target="${detected_target}"
        fi
    fi
    # Repair legacy cmdline-tools (< 20.0) `target=android-0` bug on dotted API levels (e.g. android-37.0),
    # which otherwise forces legacy API-0 ranchu gralloc and crashes SurfaceFlinger RegionSampling with SIGABRT.
    cat > "${ini}" <<EOF
avd.ini.encoding=UTF-8
path=${TMP_AVD_HOME}/${avd_name}.avd
path.rel=avd/${avd_name}.avd
target=${sys_target}
EOF
    if [ -f "${cfg}" ]; then
        sed -i -E '/^(target|hw\.device\.(manufacturer|name)|skin\.(dynamic|name|path)|hw\.lcd\.(width|height|density)|hw\.mainKeys|hw\.keyboard|hw\.gps|hw\.ramSize|hw\.cpu\.ncore|vm\.heapSize|hw\.gpu\.(enabled|mode)|disk\.dataPartition\.size|hw\.sdCard|sdcard\.size)=/d' "${cfg}"
        printf '%s\n' \
            "target=${sys_target}" \
            'hw.device.manufacturer=Generic' \
            'hw.device.name=medium_phone' \
            'skin.dynamic=yes' \
            'skin.name=1080x2400' \
            'skin.path=1080x2400' \
            'hw.lcd.width=1080' \
            'hw.lcd.height=2400' \
            'hw.lcd.density=420' \
            'hw.mainKeys=no' \
            'hw.keyboard=yes' \
            'hw.gps=yes' \
            'hw.ramSize=4096' \
            'hw.cpu.ncore=2' \
            'vm.heapSize=384' \
            'hw.gpu.enabled=yes' \
            'hw.gpu.mode=swiftshader_indirect' \
            'disk.dataPartition.size=6G' \
            'hw.sdCard=yes' \
            'sdcard.size=512M' >> "${cfg}"
    fi
done
export ANDROID_AVD_HOME="${TMP_AVD_HOME}"
export TMPDIR="${TMP_SCRATCH}"

export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
export ANDROID_HOME="${ANDROID_SDK_ROOT}"

if [ -z "${JAVA_HOME:-}" ]; then
    JAVA_BIN="$(command -v java)"
    JAVA_HOME="$(dirname "$(dirname "$(readlink -f "${JAVA_BIN}")")")"
    export JAVA_HOME
fi

echo "=== [Android 3-Emulator QA] Environment, Storage & Cgroup Memory Diagnostics ==="
echo "ANDROID_SDK_ROOT=${ANDROID_SDK_ROOT}"
echo "ANDROID_AVD_HOME=${ANDROID_AVD_HOME}"
echo "TMPDIR=${TMPDIR}"
echo "JAVA_HOME=${JAVA_HOME}"
echo "nproc=$(nproc)"
df -h / /tmp /dev/shm "${CI_PROJECT_DIR}" "${WORK_BASE}" || true
if [ -r /sys/fs/cgroup/cpu.max ]; then
    echo "cgroup cpu.max=$(cat /sys/fs/cgroup/cpu.max)"
fi
if [ -r /sys/fs/cgroup/memory.max ]; then
    echo "cgroup memory.max=$(cat /sys/fs/cgroup/memory.max) memory.current=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo n/a)"
fi
if [ -e /dev/kvm ]; then
    ls -la /dev/kvm
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        echo "/dev/kvm: available (read/write)"
    else
        echo "WARNING: /dev/kvm exists but is not read/write by uid=$(id -u)" >&2
    fi
else
    echo "WARNING: /dev/kvm not present in container (hardware acceleration unavailable)" >&2
fi
emulator -list-avds
for sample_ini in "${TMP_AVD_HOME}"/*.ini; do
    [ -f "${sample_ini}" ] && echo "--- ${sample_ini} ---" && cat "${sample_ini}" && break
done

python3 -u scripts/dev/android-exhaustive-3emu-qa.py \
    --headless \
    --release-apk \
    --memory-mb 4096 \
    --sdk-root "${ANDROID_SDK_ROOT}" \
    --java-home "${JAVA_HOME}" \
    --relay-log "${TMP_SCRATCH}/mycelium_3emu_qa_relay.log" \
    --out-screenshot "${OUT_DIR}/3emu_qa_verified.png"
