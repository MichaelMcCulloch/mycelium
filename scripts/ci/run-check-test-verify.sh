#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Unified verify stage: Zero Shadow Gate + 18-crate Single-AST Verus +
# single-pass cyclecheck (with GitLab Code Quality JSON) + Static/Android JVM Gates +
# Clippy + unified nextest/cargo test across all 4 Rust workspaces.
# Zero tests or proofs skipped.
set -euo pipefail

CI_PROJECT_DIR="${CI_PROJECT_DIR:-$(pwd)}"
CYCLECHECK_CMD="${CYCLECHECK_BIN:-$(command -v cyclecheck || echo cyclecheck)}"
LOG_TMP="$(mktemp -d /tmp/myc-ci-verify.XXXXXX)"
FFMPEG_TMP=""
PROFILE_OUT="${CI_PROJECT_DIR}/profile-report"
cleanup() {
    rm -f "${PROFILE_OUT}"/*.pcap
    rm -rf "${LOG_TMP}" ${FFMPEG_TMP:+"${FFMPEG_TMP}"}
}
trap cleanup EXIT

if [ ! -x /usr/local/bin/ffmpeg ] && [ ! -x /opt/mycelium-ffmpeg/linux-x86_64/ffmpeg ]; then
    FFMPEG_TMP="$(mktemp -d /tmp/myc-ci-ffmpeg.XXXXXX)"
    FFMPEG_TARGETS="linux-x86_64" ./scripts/ci/build-native-ffmpeg.sh "${FFMPEG_TMP}"
    export PATH="${FFMPEG_TMP}/linux-x86_64:${PATH}"
fi

# ---------------------------------------------------------------------------
# Phase 1A: Single-pass cyclecheck (Code Quality JSON + hard gate) + 18-Crate Verus
# ---------------------------------------------------------------------------
echo "=== [Phase 1A/3] Formal Verification (Single-Pass cyclecheck + 18-Crate Single-AST Verus) ==="
CYCLECHECK_RC=0
"${CYCLECHECK_CMD}" --format codequality --scope production --opaque-macro verus --allow-unresolved=undeclared_dependency crates > "${LOG_TMP}/cq-crates.json" || CYCLECHECK_RC=$?
"${CYCLECHECK_CMD}" --format codequality --scope production --exclude "**/target/**" --opaque-macro verus --allow-unresolved=undeclared_dependency apps > "${LOG_TMP}/cq-apps.json" || CYCLECHECK_RC=$?
jq -s 'add // []' "${LOG_TMP}/cq-crates.json" "${LOG_TMP}/cq-apps.json" > "${CI_PROJECT_DIR}/gl-code-quality-report.json"
CQ_FINDINGS="$(jq 'length' "${CI_PROJECT_DIR}/gl-code-quality-report.json")"
if [ "${CYCLECHECK_RC}" -ne 0 ] || [ "${CQ_FINDINGS}" -ne 0 ]; then
    echo "FAIL: cyclecheck detected module/import cycles (${CQ_FINDINGS} finding(s), rc=${CYCLECHECK_RC}):" >&2
    cat "${CI_PROJECT_DIR}/gl-code-quality-report.json" >&2
    exit "${CYCLECHECK_RC:-1}"
fi
SKIP_CYCLECHECK=1 ./verification/run_all_proofs.sh

# ---------------------------------------------------------------------------
# Phase 1B (Overlapped): Static + Android Offline JVM Gates || Clippy (4 Workspaces)
# ---------------------------------------------------------------------------
(
    set -euo pipefail
    SKIP_CARGO_E2E_RUN=1 ./scripts/ci/run-e2e-matrix.sh
) > "${LOG_TMP}/static_and_gradle.log" 2>&1 &
PID_STATIC_GRADLE=$!

echo "=== [Phase 1B/3] Clippy Across All 4 Workspaces (overlapping Static + Android JVM Gates) ==="
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path apps/android/rust-bridge/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path apps/apple/rust-ffi/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path apps/desktop/Cargo.toml --all-targets -- -D warnings

STATIC_GRADLE_RC=0
wait "${PID_STATIC_GRADLE}" || STATIC_GRADLE_RC=$?
cat "${LOG_TMP}/static_and_gradle.log"
if [ "${STATIC_GRADLE_RC}" -ne 0 ]; then
    exit "${STATIC_GRADLE_RC}"
fi

# ---------------------------------------------------------------------------
# Phase 2: Unified Execution of Every Workspace, E2E, and App Bridge Test
# ---------------------------------------------------------------------------
echo "=== [Phase 2/3] Unified Full-Workspace & App-Bridge Test Execution ==="
if command -v cargo-nextest >/dev/null 2>&1; then
    cargo nextest run --workspace --lib --bins --tests --no-fail-fast
    cargo nextest run --manifest-path apps/android/rust-bridge/Cargo.toml --lib --tests --no-fail-fast
    cargo nextest run --manifest-path apps/apple/rust-ffi/Cargo.toml --lib --tests --no-fail-fast
    cargo nextest run --manifest-path apps/desktop/Cargo.toml --lib --bins --tests --no-fail-fast
else
    cargo test --workspace --exclude mycelium-ui --lib --bins --tests -- --test-threads=6
    cargo test -p mycelium-ui --lib --bins \
        --test two_engine_replaceability_e2e \
        --test fabric_typestate_and_vault \
        --test fabric_osc_custody_and_iblt \
        --test fabric_apk_dht_and_trace \
        --test fabric_engine_parity_and_chaos \
        --test live_mesh_transport_and_nat \
        --test negative_trust_and_tribunals \
        --test unified_groups_local_airshare \
        --test wire_entropy_and_zero_leak \
        --test heterogeneous_2000_peer_scaling \
        -- --test-threads=4
    cargo test -p mycelium-ui --test exhaustive_feature_scenario_e2e -- --test-threads=2
    cargo test --manifest-path apps/android/rust-bridge/Cargo.toml --lib --tests
    cargo test --manifest-path apps/apple/rust-ffi/Cargo.toml --lib --tests
    cargo test --manifest-path apps/desktop/Cargo.toml --lib --bins --tests
fi

# ---------------------------------------------------------------------------
# Phase 3: Release-Profile (opt-level=3, lto=fat) CPU & 7-Network Wire-Entropy
# Profiling Gate. Exercises the exact release codegen that ships on phones,
# desktops, and relays, warming Redis sccache for downstream packaging/images.
# ---------------------------------------------------------------------------
echo "=== [Phase 3/3] Release-Profile (opt-level=3, lto=fat) CPU & Wire-Entropy Gate ==="
mkdir -p "${PROFILE_OUT}"
cargo build --release --offline --locked -p mycelium-ui --example network_sniffer_profile
timeout 180 cargo run --release --offline --locked -p mycelium-ui --example network_sniffer_profile -- \
    --out-dir "${PROFILE_OUT}" \
    --ci-gate
rm -f "${PROFILE_OUT}"/*.pcap
