# AGENTS.md — Mycelium Engineering & Process Guide

Distilled from hard-won failures, CI post-mortems, hardware debugging, and user corrections across the entire `Mycelium` build. Read this before planning, delegating, proving, building, or shipping.

---

## 0. Architectural Axioms & Quality Standard

Every design, refactor, proof, and review must satisfy six governing laws—not by accreting layers onto yesterday's code, but by converging toward the smallest correct model of the problem:

1. **Irreducible Architecture & Monotonic Parsimony**
   - *Design toward the minimal algebraic form, never the smallest diff.* Evaluate every addition retrospectively against the whole codebase: when a cleaner representation supersedes prior machinery, retire the superseded layer completely (zero compatibility shims, zero dead ontologies, zero excusing recent mistakes as "legacy"). Feature growth obligates code reduction—simplify and compact surrounding modules while monotonically strengthening security, latency, and scaling bounds.
   - *Fix root state machines; delete compensatory shims.* Rate limiters, retry loops, ad-hoc deduplicators, and defensive internal fallbacks are almost always symptoms of self-inflicted races or mis-specified transitions. Correct the state machine and remove the compensator. Reserve **failovers** strictly for exogenous uncertainty (physical link loss, stateful NAT diodes, untrusted peers, offline custody); never retain internal "fallbacks" where determinism is under our control.
   - *Literature and engine reuse over bespoke machinery.* Consult established cryptographic, systems, and HCI literature first (RFC 9420 TreeKEM, AmneziaWG/Shadowsocks wire stealth, 6NF/Datalog relational algebra, rate-distortion coding, friction analysis) and fold capabilities into the existing engine rather than spawning sidecars or independent actors.

2. **Bipolar Cohesion & Orthogonal Seams**
   - *Two cohesive poles, one narrow contract:* The **Backend** (authenticated replication, routing, custody, and encrypted persistence) and the **Frontend** (domain projection and presentation) are each a single cohesive unit coupled only across a narrow, transport-ignorant interface. The Backend must support arbitrary social applications unchanged; the Frontend must run identically over a P2P mesh, an offline sneakernet, or a client-server hub.
   - *Orthogonal horizontal composition:* Express seams via traits, macros, exhaustive pattern matching, and stateless functional combinators (`map`/`filter`/`fold`) rather than mutable imperative accumulators or actor soup. Link framing/stealth must swap independently of routing; physical bearers (UDP, ShadowTCP, BLE L2CAP, Wi-Fi Aware, AWDL) must swap independently of capsules. Multi-network bridging must emerge automatically when a device spans bearers—never via $N \times M$ special-case glue. Central relays exist solely to bridge asymmetric carrier NATs and must self-obviate as peer and multi-device constellation density grows.

3. **Continuous Distributed Physics & Structural Cryptographic Blindness**
   - *Model state and scale mathematically, free of legacy database or policy walls:* Represent state as irreducible 6NF signed atomic tuples and verified content-addressed streams (`MYCBAO11`) reconciled algebraically ($F_2^{64}$ peelable sketches). Bound million-peer traffic, fanout, trust, and custody eviction through continuous conservation laws, conductance decay, logarithmic prefix tries, logarithmic PQ TreeKEM, and interaction-derived EigenTrust—never arbitrary hop walls or magic-number caps. Sequence all mutations, edits, deletions, receipts, and recursive thread trees on one emergent causal-relativistic clock (`EntangledHlc` + radar offset).
   - *Structural impossibility over policy:* Blind relays, blind custodians, and local vaults hold zero decryption keys and zero cleartext metadata—payloads must remain cryptographically inaccessible even if the carrying binary or host is compromised, and legal/safety properties must hold by construction. Compress and encrypt everything on the wire and at rest (rate-distortion WebP stripping all metadata, decompressed in volatile RAM only while rendered); let profile recovery and multi-device mirroring emerge directly from normal peer/constellation replication rather than a separate backup layer.

4. **Overlapping Verification (`Proofs × Types × Tests`)**
   - Three orthogonal instruments guard three distinct failure modes across the Backend:
     - **Types** enforce boundary and representation validity (distinct newtypes for identifiers, quantities, secrets, ciphertexts, and state enums; zero bare `String`, untyped numeric, or raw `bool` parameters across `fabric/*` seams; domain-named test modules).
     - **Proofs** establish mathematical correctness, cryptographic seam isolation, and scaling/traffic bounds directly on the **live executing production AST** (zero shadow models; simplify code *before* and *while* proving it).
     - **Tests** (`>= 2:1` backend test:code ratio, OS-isolated 2,000-peer heterogeneous trace-replay simulations, exhaustive feature × fault matrices, and fine-grained braided 3-emulator DAG sweeps) verify that the proven implementation delivers the intended human and network behavior.

5. **Quiet, Invariant, High-Signal Product Surface**
   - *Invisible infrastructure, concise ergonomics:* Keep cryptographic and distributed plumbing completely out of sight—zero protocol/codename jargon, zero demo data, zero connection-churn toasts, and terse, high-signal copy.
   - *Universal primitive laws across all screens:* Every conversation channel (direct, group, event, or future scope) obeys identical delivery, sender-only receipt, reaction, quote-reply, media/file, and author-only edit/delete laws. Social mutations are symmetric and trust-auditable (clean bilateral unfriending; explicit introductions rather than scrapeable social graphs). Maintain 120 fps rendering, stable layout geometry under interaction, clean IME inset migration, OS-native intents and fine-grained notification channels (unique targets only, never broadcast noise), complete nav-graph reversibility from every entry path, and 1:1 behavioral parity across Android, Apple, Desktop, and Web.

6. **Measured Phone-Grade Zero-Waste & Autonomous Ownership**
   - *Quiescence and wire stealth verified on shipping builds:* Zero user or network activity must yield zero wakeups, zero packets (`0 pkt/s`), and `0.00 ms` CPU. Compile the shipping `opt-level = 3, lto = "fat"` profile once in CI and gate on live packet-capture and CPU profiling so wire payloads remain statistically indistinguishable from uniform random noise (`H ≈ 8.0000 bits/B`, zero magic leaks, length diversity).
   - *Parallelism and complete follow-through:* Braid multi-device verification as a partial-order causal DAG across parallel worker threads; stream CI reactively; resolve every non-blocking caveat before shipping rather than deferring partial work; execute autonomously end-to-end through verification and release.

---

## 1. Role Split, Delegation & Token Discipline

- **Coordinator = architect; split reading vs. execution by model strength:**
  - **Reading & reconnaissance (`eyes` ):** use **`Gemini Helium (XHigh)`** for repo-wide sweeps, code/log reading, ontology audits, and read-only triage.
  - **Research & Synthesis (`research`):** use **`Gemini Carbon (Medium)`** for literature synthesis, law discovery, and physics reasoning.
  - **Execution (`hands`):** use **`Gemini Neon (High)`** for implementation and braided multi-emulator QA engineering.
  - **Root-causing (`hands`):** use **`Gemini Carbon (Medium)`** for concurrency/protocol/proof debugging and braided multi-emulator QA debugging.
  - Reading multi-thousand-line files or full CI logs directly in the coordinator burns context and quota fast.
- **Strict disjoint file ownership.** Assign non-overlapping paths to parallel workers. Never run `git checkout`, `git reset`, or `git stash` in a multi-worker tree.
- **Never put `CARGO_TARGET_DIR` in `/tmp` (`tmpfs` = RAM!) or on the NVMe repo tree (`target/`, `apps/*/target`, `/var/tmp`).** A local untracked `.cargo/config.toml` can point all 4 workspaces (`Cargo.toml`, `apps/desktop`, `apps/android/rust-bridge`, `apps/apple/rust-ffi`) to a shared ZFS dataset `$HOME/.cache/cargo_build`—use it directly for single-worker Cargo commands. Only isolate `CARGO_TARGET_DIR` when running **parallel** Rust workers (e.g. `CARGO_TARGET_DIR=$HOME/.cache/cargo_build/w1a` on ZFS, removing it afterward) so Cargo never contends, hammers NVMe, or burns `20+ GiB` of `tmpfs` RAM.
- **Always attach a `schedule` watchdog (`TimerCondition: "any"`) when waiting on subagents.** A subagent hung silently for 3 hours waiting on an unbounded background UDP probe because no watchdog fired.
- **Check `cbmc` if a Kani subagent goes silent >3–5 min.** Kill bit-blasting runs immediately instead of waiting.
- **Verify reusable names & exact IDs.** Subagent types (`eyes`, `hands`) persist across compaction—invoke them directly instead of calling `define_subagent` with an existing name. Copy exact UUIDs from `invoke_subagent` before calling `send_message`.
- **Check existing platform resources before creating new ones.** Inspect project members and existing CI variables before minting tokens (a duplicate `gitops-ci` PAT had to be revoked because `GitOps` and the cluster Argo CD service account already existed).
- **No fabricated checklists & no weasel words.** Read actual reference docs (e.g. plugin `journeys.md`/`interact.md`, `AnatomyOfFun.md`, or `search_web` for Android Core App Quality `VX-N1..N3`) *before* enumerating criteria. Never label a bug written earlier in the session as "legacy code."

---

## 2. Architecture & Product Invariants (Do Not Repeat Past Rewrites)

- **One domain authority: Rust.** Never duplicate handle normalization, ID derivation (`dm:`/`grp:`/`evt:`), inbox filtering/sorting, feed-tab visibility, thread-tree assembly, search, or push-notification eligibility/dedupe in Kotlin, Swift, or JS. Client-side "shadow domains" caused every cross-platform discontinuity (split DM threads, empty 0-message chats, mismatched handles, restart notification storms). Clients are thin presenters over Rust's pre-computed DTOs, `feed_thread`, `feed_search`, `ui_focus_state`, and `notification_dispatch`.
- **Decouple "what" from "how" with traits, macros, exhaustive `match`, and stateless functors.** The application/capsule layer must stay completely ignorant of the transport mechanism (swapping P2P UDP for a client-server hub or in-memory transport must require zero changes to capsules or application state via `CapsuleTransport`), and transport/wire framing (`SecureLinkCodec`) must stay orthogonal to routing (`OverlayRouter` / `mycelium-bgp`). Prefer stateless functional combinators (`map`, `filter`, `filter_map`, `fold`, `try_fold`, `for_each`) over imperative mutable accumulator loops so logic stays compact, deterministic, and easy to verify.
- **Zero RAM-only persistent state; zero plaintext on disk.** Persist social graph, inbox, friends, wall notes, and relay specs atomically in encrypted `.mycenc` vaults from day one—never park "temporary" state in RAM or plaintext `.json`/`.cbor`/`UserDefaults`. Always think through upgrade paths from prior persisted schemas so posts/reposts/replies cannot silently vanish.
- **Watch for "built in a hurry" smells:** in-RAM notification dedupe sets (triggers `HelloSnapshot` catch-up notification storms on restart), shared revision counters (`profile_revision` vs `backup_revision` broke anti-entropy equilibrium), un-normalized `@handle` vs `handle.myc` comparisons, and locks held across `.await`.
- **Design UDP state machines correctly (the problem is never UDP itself):**
  - Decouple reliable outbound queues from ephemeral `PeerSession` lifetimes (key by `PeerId`, store compressed wire bytes, mint a fresh `transfer_id` after any re-handshake to avoid `completed_inbound_transfers` collisions).
  - Use adaptive Jacobson–Karels PTO (`SRTT + 4 * RTTVAR`) and dual-send via relay/next-hop on retry—not hardcoded multi-second cliffs.
  - Inbound direct UDP does **not** prove outbound direct reachability (one-way VLAN/stateful firewall diode); require explicit `Probe -> Pong` before skipping relay fallback.
  - On `SomaticGate` Stage-4 handshake retries, **include `Chunk 0`** (expired partial slots drop after 5s and replay caches only check `Chunk 0`); complete `CookieChallenge -> Ack` inside Stage 3.
  - Never let transitive 2-hop BGP announcements overwrite direct `RendezvousRegister` routes on a Home Relay.
  - Use self-centered binary-trie prefix splitting for peer selection—not static XOR leading-zero buckets (bucket 0 holds 50% of keyspace and evicts peers in small cliques).
- **Physics over walls.** Prefer continuous conservation laws, smooth conductance curves, algebraic set reconciliation (F₂⁶⁴ peelable sketch with recursive coset splitting), and RTT-scaled ratios over hard caps, arbitrary hop walls, or `take(N)` magic numbers.
- **One emergent clock ("spacetime").** Use `EntangledHlc` + Einstein–Poincaré radar offset for *every* timestamp across the stack. Model post threads as recursive trees from day one.
- **Hand-in-glove reuse.** Ask whether a requirement (e.g. backups) is already carried by data peers already share before inventing a separate piggyback/sync layer.
- **Consumer UX ("Mycelium Clear"):** zero demo data; zero crypto/plumbing/codename jargon in UI copy (no `"Spore"`, `"Campfire"`, `"restored"`, `"PQ"`, `"Bao"`, `"CRDT"`, `"STUN"`, `"MFSK"`, `"Stripped & optimized on device"`); zero connect/reconnect toasts; unique-target-only push notifications (never broadcasts); 1:1 parity across Android, Apple, and Web/Desktop; check existing navigation before adding duplicate tabs/sections.
- **Google Play Store publication gate (GPCSSP):** before submitting Mycelium to Google Play, strictly satisfy all 5 **Google Play Child Safety Standards Policy (GPCSSP)** requirements documented in `README.md` (*App Store & Google Play Distribution Compliance: Child Safety Standards Policy (GPCSSP)*)—published CSAE prohibition URL, in-app Report/Block & CAS purge (recipient-initiated, never client-side E2EE backdoor scanning), blind-conduit relay hygiene, `18 U.S.C. § 2258A` NCMEC CyberTipline ESP registration, and Play Console Child Safety Point of Contact declaration.
- **Workspace invariants:** uniform `AGPL-3.0-or-later` copyleft across the entire stack (all 15 core crates + Android/Apple/Desktop apps + `LICENSE`); `#![forbid(unsafe_code)]` as the first non-comment line of every pure-Rust crate `src/lib.rs`; root `Cargo.toml` `workspace.members` stays strictly at the 15 core crates (`apps/android/rust-bridge`, `apps/apple/rust-ffi`, and `apps/desktop` are standalone `[workspace]`s); bump versions in all 6 shipping version manifests (`Cargo.toml`, `apps/desktop/Cargo.toml`, `apps/desktop/tauri.conf.json`, `apps/android/app/build.gradle.kts`, `apps/apple/project.yml`, `scripts/ci/package-installers.sh`).

---

## 3. Formal Verification (Verus, Kani, Z3, `cyclecheck`)

- **Two absolute verification laws (CI-enforced by `verification/run_all_proofs.sh`):**
  1. **Never verify code that does not run in production.** Zero shadow proofs anywhere—`verification/{verus,smt,tamarin,anneal_lean4}` and `crates/*/proofs/` are forbidden and fail CI immediately. Every Verus file MUST live in `crates/*/src/` or `apps/*/src/`, be declared as a module in `src/lib.rs` (or `src/main.rs`), and have every exported function called by live production code (zero dead code under Clippy `-D warnings`).
  2. **Verify all pure production logic across all 18 shipping crates & apps.** Prove actual executing production code via the single-AST `dual_consts!` / `dual_verified!` macro pattern (`verus --crate-type=lib` defines `cfg(verus_keep_ghost)`), keeping async/OS/FFI shells as thin adapters over verified kernels + Kani harnesses. In standalone Verus-compiled modules, use `#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]`.
- **Verus macro & runner traps:**
  - Inside `dual_verified!`, use bracketed `:tt` tokens (`[ $($ens:tt)+ ]`), not `:expr` (`==>` and `@` break `:expr` under `rustc`); put `#[cfg(not(verus_keep_ghost))]` *inside* `$( ... )*` repetitions.
  - Never combine `#[verifier::spinoff_prover]` with `#[verifier::nonlinear]`.
  - `verification/run_all_proofs.sh` fails on **any** `warning:` or `error:` in Verus output and requires every file in `MANDATORY_VERUS_SUITES`.
  - Alias `use vstd::prelude::verus as verus_ghost_block;` with a non-Verus no-op macro stub so `cyclecheck` ignores `verus!` blocks.
  - Always invoke `verus` and `cargo-kani` with `env -u RUSTC_WRAPPER -u RUSTUP_TOOLCHAIN` (they wrap their own toolchains and break under `sccache`).
- **Default rule — Kani/CBMC bit-blasting hazard: ALWAYS prefer efficient proof methods that avoid bit-blasting.**
  - Default proof hierarchy (pick the cheapest sound method first; use CBMC bit-blasting only as a last resort on small pure-scalar/state-machine kernels):
    1. **Compile-time exhaustive checks** (`pub const fn` + `const _: () = { ... };`, `~1 ms`) for finite command/dispatch/policy tables.
    2. **Verus + Z3 deductive/inductive proofs** (`by (bit_vector)` single-round step + induction, linear/nonlinear arithmetic, `<50 ms`) for unbounded arithmetic, `u128` math, `GF(2^64)`/`GF(2^8)` algebra, and multi-round protocols.
    3. **Bounded Kani with `#[kani::solver(z3)]`** (or small bounded symbolic windows + deterministic attack vectors) when checking Rust-level memory/panic/control-flow invariants directly—never monolithic SAT bit-blasting.
  - **Known CBMC/CaDiCaL blowups — do NOT hand these to Kani:** unconstrained 64×64 carryless multipliers (`gf64_mul`), arbitrary `u128 / u128` dividers, 512-byte lookup tables + Chien loops, nested ASCII substring scans over long symbolic buffers, or symbolic indexing into string-literal tables (`ALL_CMDS[kani::any()]`).
  - Run `cargo-kani -j --output-format terse` and parallelize Verus across cores. Kani `0.68.0` on `x86_64` hits unsupported `InlineAsm` in `blake3`/`chacha20` CPUID paths—keep Kani harnesses on pure scalar/state-machine kernels.
  - **Keep `KANI_TARGET_DIR` (`$HOME/.cache/cargo_build/kani-pdd` on ZFS—never `/tmp` `tmpfs` or NVMe `target/`) warm** across runs (only delete when `CLEAN_KANI_CACHE=1`; wiping it wastes ~5.5 min rebuilding ~400 crates).
- **`cyclecheck v0.5.2` traps:** inline `pub mod child` calling parent `dual_consts!` macros while re-exported via `pub use child::*` creates a false intra-file cycle—keep `dual_consts!`, `dual_verified!`, and `verus!` blocks flat at module root. Put shared leaf enums in `error.rs` to break `module <-> error.rs` cycles.

---

## 4. CI/CD, GitLab Runners, Containers & Deployments

- **Stream CI logs—never use blind timers.** Monitor jobs via a background `run_command` (`WaitMsBeforeAsync: 1000`, `NotificationTimeoutSeconds: 1500`) running `glab ci trace <job_id>`. It wakes within seconds on `Job succeeded` / `Job failed` and is not canceled by incoming user messages.
- **Cancel superseded pipelines** immediately on re-push so stale `check_test_verify` runs don't starve the runner.
- **Unified `check_test_verify` & optional Kani:** All 89 in-tree Kani invariants are unboundedly proven by the 18-crate single-AST Verus suite (`1,811` items, `~30 s`), so `./verification/run_all_proofs.sh` defaults to `RUN_KANI=0` (Pillar 0 Shadow Gate + Pillar 1 Verus + Pillar 3 `cyclecheck`, `~33 s`) and runs inside the unified CI **`check_test_verify`** job alongside Clippy and `nextest`/tests. Run `RUN_KANI=1 ./verification/run_all_proofs.sh` locally (or trigger the manual `kani_audit` CI job) whenever touching Kani harnesses. Run fast fail-fast checks locally *before* pushing (`cargo +1.100.1-x86_64-unknown-linux-gnu clippy --all-targets -- -D warnings`, `./verification/run_all_proofs.sh`, targeted `cargo test`, `node --check`, Gradle unit tests).
- **Exact-commit tag short-circuit (`scripts/ci/check-prior-green-pipeline.sh`):** On a Git tag for commit hash `H`, `check_test_verify_tag` inspects **only the single most recent prior pipeline for exact commit `H`** (`id < CI_PIPELINE_ID`, sorted `id DESC`, index `[0]`; any 3rd or older pipeline for `H` is strictly ignored). If that single prior pipeline has `status == "success"`, `check_test_verify_tag` skips `verify` entirely, `package_installers_tag` fast-promotes the SHA-256-verified `dist/` artifacts (`scripts/ci/promote-prior-installers.sh`) with `expire_in: never`, and `container_image_tag` fast-promotes `$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA` to `$CI_COMMIT_TAG` via `docker buildx imagetools create`. If `H` has no prior pipeline, differs, failed, or any artifact check fails, CI fails open ("benefit of the doubt") and executes the full verify/package/image suite. Never add `needs:` referencing the manual `kani_audit` job (GitLab DAG trap).
- **Match CI's Rust toolchain (`+1.100.1-x86_64-unknown-linux-gnu`).** Newer Clippy in `rust:1-trixie` catches `needless_range_loop`, `needless_bool`, `unnecessary_cast`, unused `Cargo.toml` deps, and Edition-2024 `unsafe extern "system"` on Windows that older toolchains miss.
- **Offline `Cargo.lock` constraint:** `docker/foundation/Dockerfile` pre-warms `cargo fetch --locked` across all 4 workspaces. Do **not** add external crates not already in `Cargo.lock`, and keep all 4 `Cargo.lock` files synced.
- **GitLab `sccache` hygiene (instance-level `RUSTC_WRAPPER=sccache`, `SCCACHE_REDIS`):**
  - Never start a local `127.0.0.1:4226` daemon or pass `env -u RUSTC_WRAPPER` in packaging scripts (`package-installers.sh` once bypassed Redis for the whole Windows build).
  - Do not set `CARGO_CI_NATIVE_CPU` or global cross-target `CARGO_TARGET_*_LINKER` vars—`sccache` hashes every `CARGO_*` var into cache keys. Scope target linkers inline per cross-build command.
- **Runner & Dockerfile traps:**
  - `gitlab19-default` has a tight **`~512 MiB` `build`-container cgroup** (`OOMKilled` exit `137` compiling `cranelift-codegen`). Run heavy builds in `dind` or `foundation:latest`.
  - Never run a cross-layer `chmod -R` at the end of a `Dockerfile` over toolchains/SDKs (causes 8+ GB OverlayFS copy-up stalling BuildKit 8+ min). Use `umask 022` in each creating `RUN` step (and `umask 000` for `/opt/gradle-cache`).
  - Only tag the manual `foundation_image` job with `tags: [multithreaded]`; putting it on `.dind_buildx` jobs doubles pod CPU requests.
  - **GitLab DAG trap:** `needs: [{ job: foundation_image, optional: true }]` against an in-pipeline `when: manual` job marks downstream jobs `skipped` even with `allow_failure: true`. Use stage ordering after `stage: foundation`.
  - **100 MiB artifact limit (`413 Payload Too Large`):** `strip -s` staged Linux/MinGW binaries and use `xz -9` for `.deb`/`.tar.xz` in `scripts/ci/package-installers.sh`.
  - Allow 1 automatic retry on `container_image` for transient GitLab registry `resumable blob upload invalid` errors.
- **Kubernetes Gateway API:** `UDPRoute` **must** attach to a dedicated UDP-only Gateway (`gateway-udp`); mixing protocols on one Gateway drops traffic.

---

## 5. Host Tooling, Android/Web/Media & Multi-Node Testing

- **Android shell environment (always override both SDK and JDK):**
  ```bash
  export ANDROID_SDK_ROOT="$HOME/Android/Sdk"
  export ANDROID_HOME="$HOME/Android/Sdk"
  export JAVA_HOME=/opt/android-studio/jbr   # JDK 25; system /usr/bin/java is JDK 27 (breaks Gradle 9.6)
  ```
  Host default `/opt/android-sdk` lacks platforms/system-images. AGP `9.4.1` has built-in Kotlin—never apply `org.jetbrains.kotlin.android`. Keep Android offline-buildable (no ZXing/CameraX jars; use `camera2`/`AudioTrack`/`AudioRecord` + Rust JNI).
- **Android runtime traps:**
  - `useLegacyPackaging = true` in `apps/android/app/build.gradle.kts` is **mandatory** so 16 KB-aligned `libffmpeg.so` extracts into `nativeLibraryDir` (`0755`, SELinux-executable).
  - `BluetoothGatt` allows only **1 in-flight write** per connection (gate multi-chunk writes on `onCharacteristicWrite`) + add a `DeadObjectException` circuit breaker. Hold `WifiManager.MulticastLock` on Samsung One UI.
  - Add `.consumeWindowInsets(innerPadding)` after `.padding(innerPadding)` on `Scaffold` content so child `.imePadding()` never double-counts bottom insets.
  - Release keystore lives at `$HOME/.android/mycelium-release.jks` (never commit `.jks`/`.apk`/`.so`); run `chmod 644` if created under `umask 077`.
- **Minimal baked FFmpeg (`/opt/mycelium-ffmpeg/linux-x86_64/ffmpeg`):** audio-free `libwebp` build only (`image2`, `png`, `jpeg`, `image_webp_pipe`—no `lavfi`, `rawvideo`, `ppm`, or `libvpx`). Generate test fixtures in pure Rust (`flate2` PNG / GIF89a) and test against the minimal binary, not `/usr/bin/ffmpeg`.
- **Host RAM & Android emulators:** host has `62 GiB` RAM (~27–35 GiB in use). **Never** launch 5 emulators (~40 GiB triggers `systemd-oomd`, killing the editor). Cap at **2–3 single-display `1080x2400` `medium_phone` AVDs** (`4096 MiB` each for the braided 3-emulator DAG suite `scripts/dev/android-exhaustive-3emu-qa.py`, or `8192 MiB` for 2 AVDs; `QT_QPA_PLATFORM=xcb -gpu swiftshader_indirect`; `foldable_4_3` dual displays crash `libgfxstream_backend.so` and scramble coordinates) + lightweight native Rust/desktop daemons (~50 MiB RSS each) for 5+ node topologies. Braid multi-peer Android UI checks as a partial-order DAG across the 3 emulator worker threads rather than serializing independent steps.
- **Subagent QA & debugging model:** use **`Gemini Helium (xhigh)`** for multi-step emulator UX/visual QA, **`Gemini Neon (high)`** for braided DAG maintenance, and **`Gemini Carbon (medium)`** for concurrency/protocol root-causing.
- **Real-world network candor ("no theatre"):** loopback/virtual-VLAN tests do **not** exercise dual-homed Wi-Fi+5G Android `netd` `fwmark` routing, AP client isolation, or carrier CGNAT. Never claim a simulation verified physical phones—validate Android changes on real attached devices (`adb` + `logcat`) and state clearly what was vs. wasn't tested.
- **Test reliability:** use `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]` for multi-node live UDP/PQ tests (default `current_thread` causes `ResponderFlight` timeouts in CI). Seed negative probabilistic assertions (e.g. Bloom false-positive checks) to prevent random CI flakes.
- **Bounded UDP probes:** every UDP reachability probe MUST have an explicit bounded timeout (prefer `mycelium probe-udp <host:port[#key]> --timeout-ms 1500`; never run blocking `nc -u` or raw Python `recvfrom` without `settimeout` / `timeout`).
- **Web shell & Playwright:** never use `waitUntil: 'networkidle'` (persistent `/api/events` SSE hangs forever); use `domcontentloaded` + `waitForSelector`. Call `form.reset()` instead of clearing `.value = ''` (`:user-invalid`), keep `[hidden] { display: none !important; }`, and enforce Trusted Types CSP (`0` `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`eval`/inline handlers).
- **Local gaps & crate quirks:** `cargo-nextest`, `dpkg-deb`, `tamarin-prover`, `lean`, `webkit2gtk-4.1`, `x86_64-pc-windows-gnu` std, and Python `PIL` (use `magick` instead) are not installed locally. `ruzstd 0.9.1` `CompressionLevel::Default` is `UNIMPLEMENTED` (use `Fastest` or `flate2::Compression::best()`).
