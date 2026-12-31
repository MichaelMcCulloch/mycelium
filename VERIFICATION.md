# Mycelium: Single-AST Proof-Driven Development (PDD), Verification & Operations Guide

Mycelium is engineered under **Zero-Shadow Single-AST Proof-Driven Development**: every crate in the 15-crate strict acyclic workspace plus all 3 native app bridges (Android, Apple, Desktop) pairs concrete `#![forbid(unsafe_code)]` Rust (with `mycelium-sys-enclave` as the sole audited `mlock` leaf wrapper) with **21 single-AST `dual_verified!` Verus modules compiled directly into the shipping production binaries**, bit-exact Kani bounded model checking on production crates, `cyclecheck` DAG acyclicity, and live multi-node integration tests.

**Two enforced verification laws** (`verification/run_all_proofs.sh` fails CI on any violation):
1. **Zero shadow proofs**: never verify code that will not compile and run in production (no `verification/{verus,smt,tamarin,anneal_lean4}` or `crates/*/proofs/` directories; every verified file MUST live under `crates/*/src/` or `apps/*/src/` and be declared as a module in `src/lib.rs` or `src/main.rs`).
2. **All 18 production crates & apps verified across 21 single-AST Verus modules**: every pure decision kernel across L0–L7 and the 3 app bridges executes single-AST Verus-proved functions (`0` warnings, `0` dead verified functions under Clippy `-D warnings`) alongside production Kani harnesses.

---

## 1. Quick Verification & Build Commands

```bash
# 1. Zero-warning Clippy lint across all 15 workspace crates & targets
cargo clippy --workspace --all-targets -- -D warnings

# 2. Full unit, integration, and architecture/license DAG invariant test suite
cargo test --workspace

# 3. Default Fast Single-AST Formal Verification Gate (Shadow Gate + 21-Module Verus + cyclecheck; RUN_KANI=0)
./verification/run_all_proofs.sh

# 4. Optional Bounded Kani/CBMC Audit Across All 14 Crates (+ sys-enclave with INCLUDE_SLOW_KANI=1)
RUN_KANI=1 ./verification/run_all_proofs.sh

# 5. Run empirical PQ / Somatic Gate / Q0.32 EigenTrust / Wasmtime benchmarks
cargo run --release -p mycelium-node -- bench

# 6. Run the full 5-actor, 8-layer Cathedral E2E mesh simulation
cargo run --release -p mycelium-node -- simulate-cathedral

# 7. Launch Two Live Networked Mesh Nodes (Pair via ISO QR / myc://pair/...)
cargo run --release -p mycelium-node -- ui --listen 127.0.0.1:7963 --udp-bind 127.0.0.1:51820 --handle @alice.myc
cargo run --release -p mycelium-node -- ui --listen 127.0.0.1:7964 --udp-bind 127.0.0.1:51821 --handle @bob.myc

# 8. Liberate an Instagram / Facebook / WhatsApp / Mastodon Export Offline (Mojibake + EXIF/GPS Scrub + Blinded PSI)
cargo run --release -p mycelium-node -- exodus --platform sample_instagram
```

---

## 2. Layered Architecture & Single-AST Proofs

Enforced automatically on every test run by `crates/mycelium-node/tests/architecture_invariants.rs` and `verification/run_all_proofs.sh`:

| Tier | Crate / App | SPDX License | `#![forbid(unsafe_code)]` | Single-AST Production Proofs |
| :--- | :--- | :--- | :--- | :--- |
| **OS Leaf** | `crates/mycelium-sys-enclave` | `AGPL-3.0-or-later` | Audited `mlock` leaf | `src/verified_enclave.rs` + Kani |
| **Layer 0** | `crates/mycelium-crypto` | `AGPL-3.0-or-later` | Enforced | `src/verified_crypto.rs` + Kani + RFC 9381 KATs |
| **Layer 0** | `crates/mycelium-keystore` | `AGPL-3.0-or-later` | Enforced | `src/verified_keystore.rs` + Kani |
| **Cross-Layer** | `crates/mycelium-vault` | `AGPL-3.0-or-later` | Enforced | `src/verified_vault.rs` + Kani |
| **Layer 1** | `crates/mycelium-wire` | `AGPL-3.0-or-later` | Enforced | `src/verified_wire.rs` + Kani + RFC 9001 KATs |
| **Layer 2** | `crates/mycelium-nat` | `AGPL-3.0-or-later` | Enforced | `src/verified_nat.rs` + Kani |
| **Layer 2** | `crates/mycelium-dht` | `AGPL-3.0-or-later` | Enforced | `src/verified_dht.rs` + Kani |
| **Layer 3** | `crates/mycelium-trust` | `AGPL-3.0-or-later` | Enforced (`0` floats) | `src/verified_trust.rs` + Kani |
| **Layer 3** | `crates/mycelium-bgp` | `AGPL-3.0-or-later` | Enforced (`0` floats) | `src/verified_bgp.rs` + Kani |
| **Layer 4** | `crates/mycelium-netstack` | `AGPL-3.0-or-later` | Enforced | `src/verified_netstack.rs` + Kani |
| **Cross-Layer** | `crates/mycelium-caps` | `AGPL-3.0-or-later` | Enforced | `src/verified_frontier_caps.rs` + Kani |
| **Layer 5** | `crates/mycelium-data` | `AGPL-3.0-or-later` | Enforced | `src/verified_frontier_data.rs` + Kani |
| **Layer 6** | `crates/mycelium-wasm` | `AGPL-3.0-or-later` | Enforced | `src/verified_wasm.rs` + Kani |
| **Layer 7** | `crates/mycelium-ui` | `AGPL-3.0-or-later` | Enforced | `src/verified_{kernels,transport_kernels,fabric_kernels,social_kernels}.rs` + Kani |
| **Unified Node** | `crates/mycelium-node` | `AGPL-3.0-or-later` | Enforced | `src/verified_node.rs` + Kani + E2E Sim |
| **Android Bridge** | `apps/android/rust-bridge` | `AGPL-3.0-or-later` | JNI leaf | `src/polymorphic.rs` |
| **Apple FFI** | `apps/apple/rust-ffi` | `AGPL-3.0-or-later` | C-FFI leaf | `src/apple_polymorphic.rs` |
| **Desktop Host** | `apps/desktop` | `AGPL-3.0-or-later` | Enforced | `src/desktop_polymorphic.rs` |

---

## 3. Three-Pillar Production Formal Verification Gate (`verification/run_all_proofs.sh`)

0. **Zero Shadow-Code Gate**: Rejects any non-executing proof directory (`verification/{verus,smt,tamarin,anneal_lean4}`, `crates/*/proofs/`) and confirms all 21 Verus files are compiled modules inside shipping `src/` directories.
1. **Single-AST Deductive Verification (`Verus`)**: 21 live production modules across all 15 crates + Android/Apple/Desktop verifying unbounded deductive proof items (`0 errors, 0 warnings`) on the exact executing AST with cgroup-aware thread scheduling.
2. **Bit-Exact Bounded Model Checking (`Kani Rust Verifier`, optional via `RUN_KANI=1`)**: 89 verified Kani harnesses across all 15 shipping crates directly checking production Rust code (`RUN_KANI=0` by default since all 89 invariants are unboundedly proven by Pillar 1 Verus).
3. **Production Module & Import DAG Acyclicity (`cyclecheck`)**: Zero module or import cycles across `crates/` and `apps/`.
