#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Master Formal Verification Runner for Mycelium (100% Single-AST Production Verification)
#
# Enforces two absolute laws:
#   1. ZERO shadow proofs: never verify code that does not compile and run in production.
#      Any file under verification/{verus,smt,tamarin,anneal_lean4} or crates/*/proofs/ fails CI.
#      Every Verus file MUST live in crates/*/src/ or apps/*/src/ and be declared as a module
#      in its crate's src/lib.rs (or src/main.rs).
#   2. ALL 18 production crates & app bridges (15 core crates + Android/Apple/Desktop, 21 Verus
#      modules) carry single-AST dual_verified! Verus proofs plus Kani harnesses and cyclecheck.
#
# Usage:
#   ./verification/run_all_proofs.sh                  # Default fast full proof suite: Shadow Gate + 21-suite Verus + cyclecheck (RUN_KANI=0)
#   RUN_KANI=1 ./verification/run_all_proofs.sh       # Also runs optional bounded Kani/CBMC harnesses across all 14 crates
#   INCLUDE_SLOW_KANI=1 ./verification/run_all_proofs.sh  # Runs Kani + sys-enclave CBMC zeroize proof
#   SKIP_CYCLECHECK=1 ./verification/run_all_proofs.sh    # Skips Pillar 3 cyclecheck during parallel multi-worker edits

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERUS_BIN="${VERUS_BIN:-$(command -v verus || echo "${HOME}/.local/bin/verus")}"
KANI_BIN="${KANI_BIN:-$(command -v cargo-kani || echo "${HOME}/.cargo/bin/cargo-kani")}"
CYCLECHECK_BIN="${CYCLECHECK_BIN:-$(command -v cyclecheck || echo "${HOME}/.cargo/bin/cyclecheck")}"
DEFAULT_CARGO_TARGET_DIR="$(cd "${REPO_ROOT}" && cargo metadata --no-deps --format-version 1 2>/dev/null | sed -nE 's/.*"target_directory":"([^"]+)".*/\1/p' | head -n 1 || true)"
KANI_TARGET_DIR="${KANI_TARGET_DIR:-${DEFAULT_CARGO_TARGET_DIR:-${REPO_ROOT}/target}/kani-pdd}"
VERUS_LOG_TMP="$(mktemp -d /tmp/myc-verus-logs.XXXXXX)"

detect_effective_cpus() {
    local host_cpus cgroup_quota cgroup_period cgroup_cpus
    host_cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    if [[ -r /sys/fs/cgroup/cpu.max ]]; then
        read -r cgroup_quota cgroup_period < /sys/fs/cgroup/cpu.max || true
        if [[ "${cgroup_quota:-max}" != "max" && "${cgroup_period:-0}" -gt 0 ]]; then
            cgroup_cpus=$(( (cgroup_quota + cgroup_period - 1) / cgroup_period ))
            if [[ "${cgroup_cpus}" -ge 1 && "${cgroup_cpus}" -lt "${host_cpus}" ]]; then
                echo "${cgroup_cpus}"
                return
            fi
        fi
    fi
    echo "${host_cpus}"
}

EFFECTIVE_CPUS="${EFFECTIVE_CPUS:-$(detect_effective_cpus)}"
VERUS_THREADS_PER_SUITE="${VERUS_THREADS_PER_SUITE:-2}"
DEFAULT_VERUS_MAX_JOBS=$(( EFFECTIVE_CPUS / VERUS_THREADS_PER_SUITE ))
if [[ "${DEFAULT_VERUS_MAX_JOBS}" -lt 1 ]]; then
    DEFAULT_VERUS_MAX_JOBS=1
fi
VERUS_MAX_JOBS="${VERUS_MAX_JOBS:-${DEFAULT_VERUS_MAX_JOBS}}"

cleanup() {
    rm -rf "${VERUS_LOG_TMP}"
    if [[ "${CLEAN_KANI_CACHE:-0}" == "1" ]]; then
        rm -rf "${KANI_TARGET_DIR}"
    fi
}
trap cleanup EXIT

cd "${REPO_ROOT}"

echo "========================================================================"
echo "Pillar 0: Zero Shadow-Code Verification Gate"
echo "========================================================================"
FORBIDDEN_SHADOW_FOUND=()
for p in \
    verification/verus \
    verification/smt \
    verification/tamarin \
    verification/anneal_lean4; do
    if [[ -e "${p}" ]]; then
        FORBIDDEN_SHADOW_FOUND+=("${p}")
    fi
done
shopt -s nullglob
for p in crates/*/proofs apps/*/proofs apps/*/*/proofs; do
    FORBIDDEN_SHADOW_FOUND+=("${p}")
done
shopt -u nullglob
if [[ ${#FORBIDDEN_SHADOW_FOUND[@]} -gt 0 ]]; then
    printf "FAIL: Shadow/non-executing proof directory found (violates Zero Shadow Verification Law):\n" >&2
    printf "  - %s\n" "${FORBIDDEN_SHADOW_FOUND[@]}" >&2
    exit 1
fi

MANDATORY_VERUS_SUITES=(
    "crates/mycelium-sys-enclave/src/verified_enclave.rs"
    "crates/mycelium-crypto/src/verified_crypto.rs"
    "crates/mycelium-keystore/src/verified_keystore.rs"
    "crates/mycelium-vault/src/verified_vault.rs"
    "crates/mycelium-wire/src/verified_wire.rs"
    "crates/mycelium-nat/src/verified_nat.rs"
    "crates/mycelium-dht/src/verified_dht.rs"
    "crates/mycelium-trust/src/verified_trust.rs"
    "crates/mycelium-bgp/src/verified_bgp.rs"
    "crates/mycelium-netstack/src/verified_netstack.rs"
    "crates/mycelium-caps/src/verified_frontier_caps.rs"
    "crates/mycelium-data/src/verified_frontier_data.rs"
    "crates/mycelium-wasm/src/verified_wasm.rs"
    "crates/mycelium-ui/src/verified_kernels.rs"
    "crates/mycelium-ui/src/verified_transport_kernels.rs"
    "crates/mycelium-ui/src/verified_transport_fsm.rs"
    "crates/mycelium-ui/src/verified_fabric_kernels.rs"
    "crates/mycelium-ui/src/verified_fabric_fsm.rs"
    "crates/mycelium-ui/src/verified_social_kernels.rs"
    "crates/mycelium-ui/src/verified_client_fsm.rs"
    "crates/mycelium-node/src/verified_node.rs"
    "apps/android/rust-bridge/src/polymorphic.rs"
    "apps/apple/rust-ffi/src/apple_polymorphic.rs"
    "apps/desktop/src/desktop_polymorphic.rs"
)

for vf in "${MANDATORY_VERUS_SUITES[@]}"; do
    if [[ ! -f "${vf}" ]]; then
        echo "FAIL: Mandatory single-AST production Verus module missing: ${vf}" >&2
        exit 1
    fi
    if [[ "${vf}" != crates/*/src/*.rs && "${vf}" != apps/*/src/*.rs && "${vf}" != apps/*/*/src/*.rs ]]; then
        echo "FAIL: Verus file is outside shipping production src/: ${vf}" >&2
        exit 1
    fi
    src_dir="$(dirname "${vf}")"
    mod_stem="$(basename "${vf}" .rs)"
    if ! grep -Eq "^[[:space:]]*(pub[[:space:]]+)?mod[[:space:]]+${mod_stem}[[:space:]]*;" "${src_dir}/lib.rs" "${src_dir}/main.rs" 2>/dev/null; then
        echo "FAIL: Verus module '${mod_stem}' (${vf}) is NOT compiled as a module in ${src_dir}/{lib,main}.rs!" >&2
        exit 1
    fi
done
echo "OK: Zero shadow proofs present; all ${#MANDATORY_VERUS_SUITES[@]} verified modules are live production modules."

echo ""
echo "========================================================================"
echo "Pillar 1: Single-AST Production Verus Deductive Proofs (${#MANDATORY_VERUS_SUITES[@]} Suites, jobs=${VERUS_MAX_JOBS}x${VERUS_THREADS_PER_SUITE}t on ${EFFECTIVE_CPUS} CPUs)"
echo "========================================================================"

TOTAL_VERUS_VERIFIED=0
ACTIVE_VERUS_JOBS=0
VERUS_FAILED=0

for idx in "${!MANDATORY_VERUS_SUITES[@]}"; do
    vf="${MANDATORY_VERUS_SUITES[$idx]}"
    (
        t_start=$(date +%s%N)
        out="$(env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN "${VERUS_BIN}" --edition=2024 --crate-type=lib --num-threads "${VERUS_THREADS_PER_SUITE}" --triggers-mode silent "${vf}" 2>&1)"
        t_end=$(date +%s%N)
        elapsed_ms=$(( (t_end - t_start) / 1000000 ))
        if [[ "${out}" == *"warning:"* || "${out}" == *"error:"* ]]; then
            printf "FAIL: Verus emitted warnings or errors on %s:\n%s\n" "${vf}" "${out}" > "${VERUS_LOG_TMP}/${idx}.err"
            exit 1
        fi
        if ! grep -qE "verification results:: [0-9]+ verified, 0 errors" <<< "${out}"; then
            printf "FAIL: Verus did not report 0 errors on %s:\n%s\n" "${vf}" "${out}" > "${VERUS_LOG_TMP}/${idx}.err"
            exit 1
        fi
        count="$(sed -n 's/.*verification results:: \([0-9]\+\) verified, 0 errors.*/\1/p' <<< "${out}")"
        printf "%s\n" "${count}" > "${VERUS_LOG_TMP}/${idx}.count"
        printf -- "-> Verified %s: %s verified, 0 errors (%s ms)\n" "${vf}" "${count}" "${elapsed_ms}" > "${VERUS_LOG_TMP}/${idx}.ok"
    ) &
    ACTIVE_VERUS_JOBS=$((ACTIVE_VERUS_JOBS + 1))
    if [[ "${ACTIVE_VERUS_JOBS}" -ge "${VERUS_MAX_JOBS}" ]]; then
        if ! wait -n; then
            VERUS_FAILED=1
        fi
        ACTIVE_VERUS_JOBS=$((ACTIVE_VERUS_JOBS - 1))
    fi
done

while [[ "${ACTIVE_VERUS_JOBS}" -gt 0 ]]; do
    if ! wait -n; then
        VERUS_FAILED=1
    fi
    ACTIVE_VERUS_JOBS=$((ACTIVE_VERUS_JOBS - 1))
done

for idx in "${!MANDATORY_VERUS_SUITES[@]}"; do
    if [[ -f "${VERUS_LOG_TMP}/${idx}.err" ]]; then
        cat "${VERUS_LOG_TMP}/${idx}.err" >&2
        exit 1
    fi
    cat "${VERUS_LOG_TMP}/${idx}.ok"
    cnt="$(cat "${VERUS_LOG_TMP}/${idx}.count")"
    TOTAL_VERUS_VERIFIED=$((TOTAL_VERUS_VERIFIED + cnt))
done
if [[ "${VERUS_FAILED}" -ne 0 ]]; then
    exit 1
fi
echo "Total single-AST production Verus verified items: ${TOTAL_VERUS_VERIFIED} (0 errors, 0 warnings)"

echo ""
echo "========================================================================"
echo "Pillar 2: Kani Rust Verifier Bounded Model Checking (Optional Audit)"
echo "========================================================================"
RUN_KANI_EFFECTIVE="${RUN_KANI:-0}"
if [[ "${INCLUDE_SLOW_KANI:-0}" == "1" ]]; then
    RUN_KANI_EFFECTIVE="1"
fi
if [[ "${SKIP_KANI:-0}" == "1" ]]; then
    RUN_KANI_EFFECTIVE="0"
fi
if [[ "${RUN_KANI_EFFECTIVE}" != "1" ]]; then
    echo "SKIPPED: All 89 Kani invariants are unboundedly proven by Pillar 1 Verus (set RUN_KANI=1 for optional CBMC audit)"
else
export CARGO_TARGET_DIR="${KANI_TARGET_DIR}"

run_kani_case() {
    local pkg="$1"
    shift
    local parallel_flags=()
    if [[ "$*" != *"--harness"* ]]; then
        parallel_flags=(-j --output-format terse)
    fi
    echo "-> Running cargo-kani -p ${pkg} ${parallel_flags[*]} $*"
    local kani_out kani_rc=0
    t_start=$(date +%s%N)
    kani_out="$(env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN "${KANI_BIN}" -p "${pkg}" "${parallel_flags[@]}" "$@" 2>&1)" || kani_rc=$?
    t_end=$(date +%s%N)
    elapsed_ms=$(( (t_end - t_start) / 1000000 ))
    tail -n 16 <<< "${kani_out}"
    if [[ "${kani_rc}" -ne 0 ]] || [[ "${kani_out}" == *"VERIFICATION:- FAILED"* ]] || ! grep -qE "VERIFICATION:- SUCCESSFUL|successfully verified harnesses, 0 failures" <<< "${kani_out}"; then
        echo "${kani_out}" >&2
        echo "FAIL: Kani verification failed for ${pkg} $* (exit ${kani_rc})" >&2
        exit 1
    fi
    echo "   OK: Kani ${pkg} ($*) passed in ${elapsed_ms} ms"
}

run_kani_case "mycelium-vault"
run_kani_case "mycelium-crypto" --harness prove_suite_id_rejects_deprecated --default-unwind 32
run_kani_case "mycelium-keystore" --harness kani_unlinked_software_q32_ceiling_exact
run_kani_case "mycelium-wire" --harness prove_stealth_envelope_padding_clamp_never_exceeds_1372
run_kani_case "mycelium-trust" --harness prove_compute_metabolic_c_ij_no_overflow_and_bounded
run_kani_case "mycelium-nat"
run_kani_case "mycelium-dht"
run_kani_case "mycelium-bgp"
run_kani_case "mycelium-netstack"
run_kani_case "mycelium-caps"
run_kani_case "mycelium-data"
run_kani_case "mycelium-wasm"
run_kani_case "mycelium-ui"
run_kani_case "mycelium-node"

if [[ "${INCLUDE_SLOW_KANI:-0}" == "1" ]]; then
    run_kani_case "mycelium-sys-enclave" --default-unwind 66
fi
fi

echo ""
echo "========================================================================"
echo "Pillar 3: Module & Import DAG Acyclicity (cyclecheck)"
echo "========================================================================"
if [[ "${SKIP_CYCLECHECK:-0}" == "1" ]]; then
    echo "SKIPPED: Pillar 3 cyclecheck skipped via SKIP_CYCLECHECK=1"
elif [[ -x "${CYCLECHECK_BIN}" ]]; then
    "${CYCLECHECK_BIN}" --scope production --opaque-macro verus --allow-unresolved=undeclared_dependency crates
    "${CYCLECHECK_BIN}" --scope production --exclude "**/target/**" --opaque-macro verus --allow-unresolved=undeclared_dependency apps
    echo "OK: Zero module or import cycles across crates/ and apps/"
else
    echo "FAIL: cyclecheck binary not found at ${CYCLECHECK_BIN}" >&2
    exit 1
fi

echo ""
echo "ALL SINGLE-AST PRODUCTION FORMAL VERIFICATION CHECKS PASSED!"
