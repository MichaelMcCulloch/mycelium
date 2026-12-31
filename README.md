# Mycelium — One Spacetime Engine: Network-of-Trust Groups, `Local` Proximity Islands, Accountable Pseudonymity & `AirShare`

**Mycelium** is a post-quantum, decentralized, zero-server-required cozy social mesh and end-to-end encrypted messenger built on the **Unified Spacetime Relational-Lattice Engine** (`MYR5` Factorized-6NF Semilattices + `MYC6` Persistent Encrypted Vault + `MYCBAO11` Unified `BaoTransferEngine` + Chained-AEAD WAL + `Datafrog`-style Leapfrog Joins + Micro-DBSP $\mathbb{Z}$-Set Views + **Logarithmic PQ TreeKEM** + **Epoch-Scoped `bLSAG`/`RLN` Accountable Pseudonymity**) over the Two-Engine `SpacetimeBackend` seam. Every device runs an identical pure-Rust core (Rust Edition `2024`, `#![forbid(unsafe_code)]` across every pure-Rust crate) powering native clients across:

- **Android** (`apps/android`): Jetpack Compose UI over a panic-safe JNI bridge (`apps/android/rust-bridge`), with BLE 5 L2CAP CoC, Wi-Fi Aware (NAN), ephemeral `LocalOnlyHotspot` `AirShare`, and `ACTION_SEND` Share Sheet integration.
- **Apple** (`apps/apple`): Universal iOS, iPadOS, and macOS SwiftUI client over a panic-safe C FFI (`apps/apple/rust-ffi`), with CoreBluetooth L2CAP CoC, `MultipeerConnectivity`/AWDL, `NEHotspotConfigurationManager` `joinOnce`, and `UIActivityViewController` Share Sheet integration.
- **Desktop & Web** (`apps/desktop` + `crates/mycelium-ui`): Pure-Rust loopback HTTP/webview host (`axum::Router` + Server-Sent Events) enforcing zero-iframe `X-Frame-Options: DENY` and strict Trusted Types Content Security Policy (`require-trusted-types-for 'script'; trusted-types mycelium-ui-policy`).

Across every surface, **one Rust domain authority** owns identity, cryptographic sealing, spacetime ordering, set reconciliation, routing, search, and notification dispatch.

---

## Architecture: Unified Groups, `Local` Proximity Islands, Accountable Pseudonymity, Negative Trust & `AirShare`

Mycelium unifies social networking, E2EE messaging, proximity mesh boards, nearby file drop, and blind civic moderation inside One Spacetime Engine:
- **Logarithmic PQ TreeKEM Groups ($N = 2 \to 10,000+$)**: Left-balanced binary KEM tree (`O(log2 N)` `Suite 0x03` copath updates), Network-of-Trust `CapGrant` vouching + 1-tap voucher-branch eviction, unified Group Feed + Group Chat + $O(1)$ Group Events, and continuous $O(\log N)$ gossip fanout.
- **`Local` Proximity Islands & Always-On Civic Blind Relay**: Opted-in by default in UI (with pseudonymous posting on by default and 1-tap opt-out that zeroizes the ambient key and purges materialized `Local` records) while `FabricCoreKernel` + `OscCustodyStore` always relay bounded dyadic-padded `ProximityBlindCustody` capsules over physical proximity bearers (`BleProximity`, `WifiProximity`, `LanMulticast`) with Verus-proven unconditional non-leakage on `WanOverlay` and monotonic hop conductance attenuation.
- **Accountable Pseudonymity (`bLSAG` + Prime-Field Shamir `RLN`)**: 1-of-$M$ epoch-scoped ring signatures over `Suite 0x03` Edwards25519 keys with unlinkable daily key images, incentive-compatible min-ring EigenTrust signal energy, sovereign author-only edit/delete, 1-tap persistent `PseudonymPrincipalId` Block & Purge (GPCSSP Gate #2), and zero-server $K+1$ Lagrange flood-slashing.
- **Cross-Platform `AirShare` & Unified `BaoTransferEngine`**: Ephemeral 5-minute rotating-SAS receive windows (`myc://airshare/v1/...`, zero `@handle`/`RootId` leak, zero forced friendship), `16 KiB` `MYCBAO11` incremental Bao verification & resumption, and automatic `LanUdp -> WifiAwareNan/MultipeerAwdl -> EphemeralHotspot -> BleL2cap` bearer escalation.

1. **One Cohesive, Application-Blind Spacetime Backend (`SpacetimeBackend` trait: `MeshSpacetimeBackend` & `ClientServerSpacetimeBackend`)**:
   - **Application Blindness, `FabricCoreKernel` & Chained-AEAD WAL**: Moves, stores, encrypts, reconciles, and garbage-collects opaque `SpacetimeCapsule` records via a pure `FabricCoreKernel` emitting `#[must_use] KernelSideEffects` (persisted via an append-only XChaCha20-Poly1305 Chained-AEAD WAL and encrypted `endpoints.mycenc` / `bridges.mycenc`) and persistent encrypted Content-Addressed Storage (`cas_store` / `MycblobStreamer` with keyed masked filenames and dyadic padding) with zero knowledge of social schemas.
   - **Unified Principal Arena, `PrincipalHello` & Plane-1 Capability Sovereignty**: Every device, relay, or blind box is a first-class `PrincipalId` admitted via `PrincipalHello` and the Verus-proven `admit_principal_session_kernel` over a capability-scoped `SignedDeviceManifest` (`cap_rights: u16` bitmask + `HardwarePostureTier`). Verus-proven kernels enforce `CAP_READ_DECRYPT` (KEM key distribution with typed `ScopeRatchetManager` seeds) and `CAP_AUTHOR_CONTENT` (content/tombstone admission inside `VerifiedRecord` / `AuthorizationGate`) so `CAP_PRESET_BLIND_INFRA_BOX` nodes receive zero `ScopeRatchet` decryption keys and zero authoring authority while remaining eligible for relay transit, blind custody, and CAS pinning.
   - **Explicit `NodeLifecycle` Typestate (`Unconfigured` vs. `Active`)**: All Android, Apple, Desktop, and Web clients boot through `NodeLifecycleManager` (`node_lifecycle_status`, `account_create`, `account_recover`, `mesh_update_endpoints`) with zero placeholder handles, zero client-side relay/onboarding preference stores, and zero vault files written on disk prior to account creation or RAM-only verified recovery.
   - **Plane-2 Adaptive Network Trust (`NetworkTrustPort` + `EigenTrustNetworkPort`)**: Bridges `mycelium-trust` (`Q0.32` Metabolic EigenTrust + DAMP loyalty slashing + `dual_plane_relay_conductance_q16`) directly into live mesh routing, witness election, Kirchhoff anchor selection, BGP spine scoring, wave forwarding, and OSC custody carrier placement, with persisted snapshots in `.mycenc` + WAL and `SystemControlPayload::DampCert` gossip.
   - **Capsule-Bound Zero-Leakage Replication (`ScopePolicy`)**: Enforces visibility and custody boundaries purely via capsule-bound `ScopePolicy` (`SelfOnly`, `Pair`, `CloseContacts`, `AuthorContacts1Hop`, `Contacts2HopFoaf`, `ContactsOrSoftBridge`, `ExplicitRatchetMembers`, `ExplicitRoots`, `SystemControl`, `BlindCustody`).
   - **Unified Control Plane**: Folds control-plane state (`ScopeEpochCommit`, `SignedDeviceManifest`, `DampCert`, `ApkReleaseManifest` quorum gossip) into `SystemControl` capsules inside the unified Rateless IBLT store rather than maintaining separate out-of-band sync protocols.
   - **Uniform Link & Emergent Bridging (`LinkMedium`)**: Treats WAN UDP, multi-slot Home Relay, LAN multicast, and L2/BLE proximity links uniformly (`LinkMedium`), so any device straddling an ISP link and an offline sneakernet acts automatically as an emergent bridge with zero configuration or UI jargon.
2. **One Cohesive, Backend-Agnostic Relational-Lattice Application Engine (`SpacetimeRelStore` + `SovereignUiRuntime` + `domain/social_schema` + 6NF `domain/contacts_view`)**:
   - **Factorized-6NF Semilattice Schema (`MYR5`) & `contacts_view`**: Replaces denormalized records and duplicated handles/avatars/media with 17 normalized 6NF relational attributes and a single-authority 6NF `contacts_view` projection (`ATTR_CONTENT_ANCHOR`, `ATTR_PROFILE_META`, `ATTR_PROFILE_MEDIA`, `ATTR_CHANNEL_META`, `ATTR_REACTION`, `ATTR_RECEIPT_WATERMARK`, `ATTR_EVENT_ANCHOR`, `ATTR_EVENT_VENUE`, `ATTR_EVENT_RSVP`, `ATTR_INTRODUCTION`, `ATTR_FRIENDSHIP_DISSOLUTION`, `ATTR_CAS_BLOB`, and `SelfOnly` user edges/preferences). Every entity references profiles by 32-byte `RootId` and binary media by 32-byte `Cid` (`EDGE_MEDIA_CID`), eliminating update anomalies and deduplicating encrypted blobs on disk with automatic orphan GC.
   - **Indexed Leapfrog Joins & Micro-DBSP $\mathbb{Z}$-Set Views**: Maintains $O(\log N)$ `EAV`, `AVE`, `VAE` (reverse-FK), and `TEA` (causal scope timeline) indexes with `gallop_intersect` leapfrog intersections, total `left_outer_join_with_fallback` identity projections, and `ZSetAccumulator` incremental notification deltas across all 15 categories.
   - **Bidirectional Replaceability**: Any new social or collaborative application can be built from scratch directly atop `SpacetimeBackend`, and the Mycelium frontend runs unmodified on `ClientServerSpacetimeBackend` as well as `MeshSpacetimeBackend`.

### P+T+T-DD (Proof + Type + Test Driven Design) Over `SpacetimeBackend`

Mycelium enforces **P+T+T-DD** guarantees across the `SpacetimeBackend` seam and transport fabric:

- **Zero Untyped Parameters**: Every `SpacetimeBackend` trait method and `fabric/*` engine signature rejects untyped `String`/`&str`, bare integer/float/bool, raw `[u8; N]`/`&[u8]`/`Vec<u8]`, and raw `Path`/`PathBuf` parameters in favor of macro-generated strongly typed domain representations (permanently enforced in CI by `spacetime_backend_enforces_zero_untyped_primitive_parameters`).
- **Unforgeable Cryptographic Verification Typestates**: Scope epoch commits, device manifests, DHT author leases, 5-lock APK quorum witnesses/manifests, equivocation proofs, and AEAD capsule opens construct private-field verification witnesses (`VerifiedScopeCommit`, `VerifiedDeviceManifest`, `VerifiedDhtRecord`, `VerifiedApkWitness`, `VerifiedApkManifest`, `VerifiedEquivocationProof`, `AuthenticatedCapsuleOpen`), making unverified transitions unrepresentable at compile time.
- **Single-AST Verus Seam & Scaling Proofs (`1,811` Verified Items)**: After empirical evaluation of `google/anneal` (`0.2.0-alpha`, Stage 0, which currently rejects external cryptographic/runtime crate dependencies, custom `Drop`/`ZeroizeOnDrop` impls, `#[macro_export]`, and closures/iterators), Mycelium retained and expanded its single-AST Verus + Z3 suite to **`1,811` verified production items**, proving sovereign zero-seed EigenTrust mass conservation, bounded SIP022 decoy draining, Sans-IO multi-slot path validation & bounded probe scheduling, clamped UDP probe timeouts, bilateral cross-dial symmetry, principal session admission (`admit_principal_session_kernel`) and capability sovereignty (`CAP_READ_DECRYPT` / `CAP_AUTHOR_CONTENT` / `CAP_BLIND_CUSTODY`), dual-plane conductance monotonicity, authenticated capsule admission seams, zero-packet quiescent IBLT equilibrium, cumulative `0..N` rateless demand bounds, prefix-trie `<= 128` degree ceilings, Spray-and-Focus `<= 4x` copy bounds, and Little's-Law custody retention bounds.
- **`>= 2:1` Backend Test:Code Ratio**: Permanently enforced in CI by `spacetime_backend_maintains_at_least_two_to_one_test_to_code_ratio` across `src/fabric/*`, core backend substrates, and L0–L5 cryptographic/routing seams.
- **Deterministic Flight-Recorder Capture, 2,000-Peer 3-Axis Deluge Study & Replay (`FabricTraceSink` / `TraceReplayer`)**: `FabricTraceSink` captures causally ordered runtime events in CBOR and JSONL for offline deterministic reconstruction and invariant auditing via `TraceReplayer` (verified over `798,328` zero-drop events across `2,000` heterogeneous peers with `0` violations).

---

## Core Architectural Principles (Unified Spacetime Engine)

### Principle 1 — One Unified Primitive (`SpacetimeCapsule` + Rateless IBLT Anti-Entropy)
Every user-visible entity is encoded as a single encrypted, authenticated **`SpacetimeCapsule`** rather than bespoke per-feature tables or sync protocols:
- **Factorized-6NF Relational Facts (`MYR5` / `RelWireFact`)**: Content anchors (`FeedPost`, `Comment`, `WallNote`, `ChatMsg`), split profile facets (`ProfileMetaFacet` + `ProfileMediaFacet`), channel metadata (`ChannelMetaFacet`), reversible reactions (`ReactionFacet`), monotonic watermarks (`ReceiptWatermark`), tiered gatherings (`EventAnchor` + `EventVenueFacet` + `EventRsvpFacet`), introductions (`IntroductionFacet`), friendship state (`FriendshipDissolutionFacet`), CAS blob transfers (`CasBlobWire`), and `SelfOnly` user edges/preferences live as single-source-of-truth tuples in `SpacetimeRelStore`.
- **Deterministic BLAKE3 Scopes (`SpacetimeScope`)**:
  - `SpacetimeScope::pair(root_a, root_b)` — canonical order-independent 1:1 channel (`dm:<hex>`).
  - `SpacetimeScope::group(genesis_cid, tier)` — group chats, introductions, and tiered gatherings (`tier = 0` invitee metadata, `tier = 1` `Going`-only exact venue).
  - `SpacetimeScope::feed(author_root, ring)` — ring-scoped feeds and profile walls (`VisibilityRing`).
  - `SpacetimeScope::self_root(root_id)` & `SpacetimeScope::self_recovery(secret)` — personal multi-device constellation sync and blind-witness sibling recovery.
- **Canonical Wire & Storage Layout (`152 B` Minimum Footprint)**:
  - `SpacetimeCapsuleHeader` (`96 B`): `scope_id (32 B) || entity_id (32 B) || parent_fold (16 B) || hlc_ms (8 B) || hlc_logical (4 B) || flags (4 B)` (`CAPSULE_FLAG_TOMBSTONE`, `CAPSULE_FLAG_EDITED`).
  - `SenderRatchetEnvelope56` (`56 B`): `epoch_tag (8 B) || ratchet_seq (8 B) || nonce (24 B) || aead_tag (16 B)`.
  - **Absorbing Join-Semilattice**: In-place edits and cryptographic deletions (`into_tombstone`) are pure causal joins in `(hlc_ms, hlc_logical)` spacetime (`decide_capsule_lattice_join`). Deleting a capsule converts it into an absorbing tombstone ($\top$), immediately zeroizes and sheds `encrypted_payload` and `bao_payload_root` (reducing retained size to `152 B`), and propagates universally.
- **$\mathbb{F}_{2^{64}}$ Rateless Peelable IBLT Anti-Entropy (`IncrementalRatelessStore`)**:
  - Maintains a `64`-cell prefix (`SketchCell` / `RatelessCell`: `count`, `id_xor`, and `check_xor`) in $O(1)$ per insert/remove/replace, using a degree-4 Horner Frobenius tag (`gf64_frobenius_tag`) modulo $P(z) = z^{64} + z^4 + z^3 + z + 1$ over each capsule's BLAKE3 `state_digest()`.
  - When differences exceed `64` items, peers stream harmonic extension symbols (`RatelessDemandFrame`) to peel arbitrary delta sizes in one round-trip delta, settling to **zero-packet quiescent equilibrium** when idle.

### Principle 2 — Emergent Mesh Spacetime (`EntangledHlc` + Einstein–Poincaré Radar Offset)
Mycelium has no central NTP or server clock dependency. Every post, reply, message, receipt, edit, and tombstone is totally ordered in one emergent mesh spacetime using `EntangledHlc` (`entangled_hlc_tick_send` and bounded-drift `entangled_hlc_observe_remote`), calibrated across peers by symmetric RTT-compensated Einstein–Poincaré radar offset sampling (`einstein_poincare_radar_sample`).

### Principle 3 — Multi-Device Constellation & Preimage-Ratchet Epoch Authority
- **Sovereign Root & Autonomous Sibling Recovery**: One `UserRootId` (`Suite 0x03` `ML-DSA-87` + `Ed25519` root identity) authorizes sibling devices in a `SignedDeviceManifest` (`MAX_CONSTELLATION_DEVICES` bounded). A new or wiped device recovers autonomously from online siblings via blind-witness `self_recovery` peel probes (`derive_self_recovery_rendezvous_tag`) and a Crockford checksummed recovery key—zero cloud backups required.
- **PQ Epoch & Preimage-Nonce Ratchets**: `ScopeRatchetManager` derives per-epoch keys via PQ KEM commits (`SignedScopeEpochCommit`, `Suite 0x03` `ML-KEM-1024` + `ML-DSA-87`) paired with `4,096`-step `192-bit` BLAKE3 preimage-nonce chains (`SenderRatchetEnvelope56`). Unfriending a peer or revoking a device rotates the affected scope epoch and severs future confidentiality and authenticity without disturbing unrelated scopes.

### Principle 4 — Decouple "What" from "How" (Traits, Macros, Exhaustive `match`, Stateless Functors)
- **Backend & Transport Ignorance (`SpacetimeBackend` & `CapsuleTransport`)**: Application and domain logic (`SovereignUiRuntime` / `UiRuntime`, `domain/*`) depends exclusively on `Arc<dyn SpacetimeBackend>` (`MeshSpacetimeBackend` vs. `ClientServerSpacetimeBackend`), while the mesh engine abstracts link I/O behind **`CapsuleTransport`** (`FrameTransport` + `PeerDirectory` + `MeshEndpointControl`) and **`LinkMedium`**. Swapping P2P UDP (`LiveMeshEngine`) for a centralized or simulated hub (`SpacetimeHubServer` / `InMemoryHubTransport`) requires zero changes to capsules or domain state.
- **Orthogonal Framing & Routing**: Wire framing (**`SecureLinkCodec`**: `StealthLinkCodec` / `mycelium-wire` QUIC & SIP022 stealth framing vs. alternative tunnel codecs) is orthogonal to overlay routing (**`OverlayRouter`**: `BgpOverlayRouter` / `mycelium-bgp` valley-free `fd4d:7963::/32` ULA routing vs. `HubOverlayRouter`).
- **Functional Purity & Single-AST Macros**: Domain projections, lattice joins, and command dispatch favor stateless functional combinators (`filter`, `filter_map`, `map`, `fold`, `try_fold`), exhaustive `match`, and declarative single-AST macros (`dual_consts!`, `dual_verified!`).

### Principle 5 — Physics Over Arbitrary Walls (Empirical 2,021-Node Scaling)
Continuous conservation laws and adaptive estimators replace brittle magic constants:
- **3-Tier Relay Buckets & $O(1)$ Rendezvous**: Per-source relay token buckets separate handshake, register, and forward traffic; dedicated Home Relays scale to `65,536` rendezvous routes (`MAX_RENDEZVOUS_ROUTES_SERVER = 65_536`) and `16,384 pkt/s` aggregate forwarding (`MAX_RELAY_SERVER_AGGREGATE_PKTS_PER_SEC`), while sovereign peer witnesses cap safely (`1,024` routes / `256 pkt/s`).
- **Adaptive PTO, RRC Idle Parking & `IPS_ASSURED` NAT Pinning**: Jacobson–Karels RFC 6298 PTO (`SRTT + 4 * RTTVAR`) and congestion-safe ARQ backoff (`ARQ_MAX_BACKOFF_MS = 30_000`, `12` attempts / `120 s` max age) pair with `DIRECT_CROSSOVER_BYTES = 4_096` witness-vs-DCUtR dispatch and `20 s` zero-keepalive idle parking (`DIRECT_IDLE_PARK_SECS = 20`, sustaining **`0.04%` CPU / `33.4 pps`** quiescent idle across **`2,021` live nodes**). A `2,500 ms` `NAT_ASSURE_STREAM_DELAY_MS` timer clears Linux `nf_conntrack` `2,000 ms` `stream_ts` gates to promote mappings from `30 s` `SEEN_REPLY` to `120 s+` `IPS_ASSURED` without pong loops.
- **Self-Centered Binary-Trie BGP & Kirchhoff Witness Retirement**: `select_prefix_trie_bgp_indices` preserves small-clique full meshing and $O(\log N)$ large-mesh degree; `compute_bootstrap_relay_shortfall` retires hosted bootstrap relays to `0` slots automatically as sovereign peer witnesses form.

### Principle 6 — One Domain Authority: Rust
Handle normalization, canonical ID derivation (`dm:` / `grp:` / `evt:`), deterministic `root_id`-keyed `avatarColorHex`, inbox filtering and sorting, `VisibilityRing` visibility enforcement, recursive thread trees (`feed_thread`), universal search (`feed_search`), and unique-target-only `notification_dispatch` (with persisted deduplication across restarts) execute strictly in Rust (`crates/mycelium-ui/src/domain/`). Android, Apple, and Web clients are thin presenters over Rust DTOs.

### Principle 7 — Consumer UX ("Mycelium Clear")
Zero demo data, zero cryptographic or plumbing jargon in user-facing copy, zero connect/reconnect toasts, unique-target-only push notifications (never broadcast spam; Verus-proven Theorem 36 guarantees zero `GatheringRsvp` notifications), low-friction defaults, and 1:1 behavioral parity across Android, Apple, and Web.

---

## Workspace & Crate Map (Strict Acyclic Stack + Uniform AGPLv3+ Copyleft)

Enforced by `crates/mycelium-node/tests/architecture_invariants.rs` and `cyclecheck`:
- **15 core workspace crates** in [`Cargo.toml`](Cargo.toml) (`edition = "2024"`, `resolver = "2"`), plus **3 standalone app workspaces** (`apps/android/rust-bridge`, `apps/apple/rust-ffi`, `apps/desktop`).
- **License**: Uniform `AGPL-3.0-or-later` copyleft across the entire stack (L0–L7, OS Enclave, Vault, Caps, Node, and Apps; see [`LICENSE`](LICENSE)).

| Tier | Crate / App | License | Safety | Responsibility & Single-AST Proofs |
| :--- | :--- | :--- | :--- | :--- |
| **OS Leaf** | `crates/mycelium-sys-enclave` | `AGPL-3.0-or-later` | Audited `mlock` leaf | OS memory locking & zeroization (`src/verified_enclave.rs` + Kani) |
| **L0: Crypto** | `crates/mycelium-crypto` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Hybrid PQ/T suites `0x01`–`0x03`, ECVRF, Elligator2, LAMPS (`src/verified_crypto.rs` + Kani) |
| **L0: Keystore** | `crates/mycelium-keystore` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Argon2id KDF, OS keystore providers, 7-day Platform CREDs (`src/verified_keystore.rs` + Kani) |
| **Cross: Vault** | `crates/mycelium-vault` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Four-zone encrypted `redb` B-tree & padded `XChaCha20-Bao` CAS (`src/verified_vault.rs` + Kani) |
| **L1: Wire** | `crates/mycelium-wire` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | QUIC mimicry, stealth envelope, SIP022/Shadow-TLS, SomaticGate (`src/verified_wire.rs` + Kani) |
| **L2: NAT** | `crates/mycelium-nat` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Single-socket UDP mux, STUN, Birthday probing, PathManager (`src/verified_nat.rs` + Kani) |
| **L2: DHT** | `crates/mycelium-dht` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | 256-bit S/Kademlia, SybilControl puzzles, UnifiedPush/APNs wake (`src/verified_dht.rs` + Kani) |
| **L3: Trust** | `crates/mycelium-trust` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Fixed-point `Q0.32` Metabolic EigenTrust & DAMP Loyalty slashing (`src/verified_trust.rs` + Kani) |
| **L3: BGP** | `crates/mycelium-bgp` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Valley-free Device-AS BGP, `fd4d:7963::/32` ULA, dual flap damping (`src/verified_bgp.rs` + Kani) |
| **L4: Netstack** | `crates/mycelium-netstack` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | `smoltcp` IPv6 (1,280 B MTU), Woronin ATP septal breaker (`src/verified_netstack.rs` + Kani) |
| **Cross: Caps** | `crates/mycelium-caps` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Delegated capability DAG, LKH, `ScopeRatchetManager`, horizon compact (`src/verified_frontier_caps.rs` + Kani) |
| **L5: Data** | `crates/mycelium-data` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | `SpacetimeCapsule`, `IncrementalRatelessStore`, Loro vacuole, Bao, Exodus (`src/verified_frontier_data.rs` + Kani) |
| **L6: Sandbox** | `crates/mycelium-wasm` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Wasmtime Component Model applet host with fuel tariffs (`src/verified_wasm.rs` + Kani) |
| **L7: UI Core** | `crates/mycelium-ui` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | `SovereignUiRuntime`, `domain/*`, `LiveMeshEngine`, `axum` shell (`src/verified_kernels.rs` + Kani) |
| **Node CLI** | `crates/mycelium-node` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | `mycelium` CLI daemon, relay mode, benchmarks, `cathedral_sim` (`src/verified_node.rs` + Kani) |
| **Android** | `apps/android/rust-bridge` | `AGPL-3.0-or-later` | JNI leaf | Panic-safe JNI bridge for Jetpack Compose (`src/polymorphic.rs`) |
| **Apple** | `apps/apple/rust-ffi` | `AGPL-3.0-or-later` | C-FFI leaf | Panic-safe C-FFI bridge for iOS/macOS SwiftUI (`src/apple_polymorphic.rs`) |
| **Desktop** | `apps/desktop` | `AGPL-3.0-or-later` | `#![forbid(unsafe_code)]` | Pure-Rust loopback HTTP/webview host & multi-VLAN bridge (`src/desktop_polymorphic.rs`) |

```mermaid
flowchart TD
    Clients["Android Compose (JNI) | Apple SwiftUI (C FFI) | Desktop/Web Loopback HTTP"]
    Clients --> UI["Frontend Engine: SovereignUiRuntime + domain/*"]
    UI --> Backend["Arc<dyn SpacetimeBackend> (Opaque Capsules + ScopePolicy + MycblobStreamer)"]
    Backend --> MeshBackend["MeshSpacetimeBackend (Rateless IBLT + SystemControl + LinkMedium)"]
    Backend --> HubBackend["ClientServerSpacetimeBackend"]
    MeshBackend --> CapsData["mycelium-caps (ScopeRatchetManager) + mycelium-data (SpacetimeCapsule / Bao)"]
    MeshBackend --> Port["CapsuleTransport (FrameTransport + PeerDirectory + MeshEndpointControl)"]
    Port --> P2P["LiveMeshEngine (WAN UDP / Home Relay / LAN / BLE)"]
    HubBackend --> Hub["SpacetimeHubServer / InMemoryHubTransport"]
    P2P --> Codec["SecureLinkCodec (StealthLinkCodec / mycelium-wire)"]
    P2P --> Router["OverlayRouter (BgpOverlayRouter / mycelium-bgp)"]
    Hub --> HubRouter["OverlayRouter (HubOverlayRouter)"]
    Codec --> L0["mycelium-crypto + mycelium-keystore + mycelium-vault + mycelium-sys-enclave"]
    Router --> L2["mycelium-nat + mycelium-dht + mycelium-trust + mycelium-netstack"]
```

---

## Formal Verification Architecture (Two Absolute Laws)

[`verification/run_all_proofs.sh`](verification/run_all_proofs.sh) enforces two non-negotiable formal verification laws across the entire repository:

1. **Law 1 — Zero Shadow Proofs (Pillar 0 Gate)**: Never verify code that does not compile and run in production. Any disconnected proof directory fails CI immediately; every Verus module must live inside `crates/*/src/` or `apps/*/src/` and be declared in its crate's `src/lib.rs` or `src/main.rs`.
2. **Law 2 — 100% Single-AST Production Verification Across All 18 Crates & Apps**: Pure decision kernels use the single-AST `dual_consts!` / `dual_verified!` macro pattern so Z3 proves the exact Rust AST compiled by `rustc` (`0` warnings, `0` dead verified functions under `clippy -D warnings`):
   - **Pillar 1 — Verus + Z3 (Default CI Gate)**: **1,811 verified items** across all 18 production modules (`0 errors, 0 warnings`, `~30 s`), unboundedly proving all 89 Kani invariants plus lattice joins, `EntangledHlc` / radar bounds, `ScopeRatchetManager` state transitions, bilateral cross-dial symmetry, authenticated capsule seams, quiescent IBLT silence, Spray-and-Focus & Little's-Law custody bounds, `SomaticGate`, `Q0.32` EigenTrust, valley-free BGP, binary-trie peer selection, Jacobson–Karels PTO, RRC dispatch, and Theorem 36/37 notification invariants.
   - **Pillar 2 — Kani Rust Verifier (Optional On-Demand Audit)**: **89 `#[kani::proof]` bounded model checking harnesses** across all 15 workspace crates remain live in source and runnable via `RUN_KANI=1 ./verification/run_all_proofs.sh` or the manual `kani_audit` CI job. Because all 89 invariants are already subsumed unboundedly by Pillar 1 Verus, default CI folds Verus + `cyclecheck` directly into the unified **`check_test_verify`** job.
   - **Pillar 3 — `cyclecheck`**: Proves **0 module or import cycles** across `crates/` and `apps/` (`~3 s`).

### CI Pipeline Architecture & Tag Short-Circuit Rule

- **Unified `check_test_verify` Job**: Pillar 0 (Zero Shadow Gate), Pillar 1 (18-crate Single-AST Verus), Pillar 3 (`cyclecheck` + GitLab Code Quality JSON), Clippy (`-D warnings`), and `cargo nextest` / `cargo test` across all 4 workspaces run in one consolidated `verify` job (`scripts/ci/run-check-test-verify.sh`), cutting CI verify time from ~7m42s to ~2m45s.
- **Exact-Commit Tag Deduplication (`scripts/ci/check-prior-green-pipeline.sh`)**: When a Git tag (`v*`) triggers a pipeline on commit hash `H`, `check_test_verify_tag` queries GitLab for pipelines on exact SHA `H` and compares **only the current tag pipeline against the single most recent prior pipeline for `H`** (strictly ignoring any 3rd or older pipeline):
  - If that single most recent prior pipeline for `H` finished with `status == "success"`, `check_test_verify_tag` **skips `verify` entirely**, `package_installers_tag` fast-promotes the SHA-256-verified `dist/` bundle (`scripts/ci/promote-prior-installers.sh`, when tag semver matches all 5 packaging manifests) with `expire_in: never`, and `container_image_tag` fast-promotes the already-tested `$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA` manifest to `$CI_REGISTRY_IMAGE:$CI_COMMIT_TAG` via `docker buildx imagetools create`.
  - If no prior pipeline exists for `H`, the commit differs, the most recent prior pipeline did not succeed (`failed`/`canceled`/`running`), or any verification/artifact check fails, CI fails open ("benefit of the doubt") and executes the full verification, packaging, and container build suite.

---

## Quick Start: Building, Testing & Verifying

```bash
# 1. Zero-warning Clippy lint across the 15-crate workspace & 3 standalone app workspaces
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path apps/android/rust-bridge/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path apps/apple/rust-ffi/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path apps/desktop/Cargo.toml --all-targets -- -D warnings

# 2. Run unit, integration, and architecture/license DAG invariant tests
cargo test --workspace
cargo test --manifest-path apps/android/rust-bridge/Cargo.toml
cargo test --manifest-path apps/apple/rust-ffi/Cargo.toml
cargo test --manifest-path apps/desktop/Cargo.toml

# 3. Execute the single-AST formal verification gate (Shadow Gate + 1,811 Verus + cyclecheck, ~33s)
./verification/run_all_proofs.sh
RUN_KANI=1 ./verification/run_all_proofs.sh   # Optional full CBMC audit across all 89 Kani harnesses

# 4. Run benchmarks, 5-actor E2E Cathedral simulation, 2,000-peer heterogeneous deluge study, or live paired nodes
cargo run --release -p mycelium-node -- bench
cargo run --release -p mycelium-node -- simulate-cathedral
cargo run --release -p mycelium-ui --example heterogeneous_2k_study -- --peers 2000 --events 25000 --threads 28 --out-dir /var/tmp/mycelium-2k-study
cargo run --release -p mycelium-node -- ui --listen 127.0.0.1:7963 --udp-bind 127.0.0.1:51820 --handle @alice.myc

# 5. Build Android Rust JNI libraries and run Kotlin Compose unit tests
./apps/android/build-rust-android.sh
(cd apps/android && JAVA_HOME=/opt/android-studio/jbr ./gradlew testDebugUnitTest)

# 6. Package cross-platform release artifacts (Linux, Windows, Apple bundle, Android APK)
./scripts/ci/package-installers.sh dist
```

---

## App Store & Google Play Distribution Compliance: Child Safety Standards Policy (GPCSSP)

> **MANDATORY FOR ANY AGENT OR ENGINEER PUBLISHING MYCELIUM TO GOOGLE PLAY (OR APPLE APP STORE):**
> Because Mycelium is categorized as a **Social / Messaging** application, publishing or updating Mycelium on Google Play **strictly requires** full adherence to the **Google Play Child Safety Standards Policy (GPCSSP)** (as well as `18 U.S.C. § 2258A` NCMEC CyberTipline obligations and Apple App Store Guideline 1.2), regardless of target age group. **Do not submit a Play Console production or open-testing release until all five GPCSSP gates below are verified and declared under `Play Console -> Policy -> App content -> Child Safety Standards`:**

1. **Published Public CSAE / CSAM Prohibition Standards**:
   - Host a publicly reachable, zero-auth web page (referenced identically to the app and developer name on Google Play) explicitly prohibiting Child Sexual Abuse and Exploitation (CSAE) and Child Sexual Abuse Material (CSAM).
2. **In-App User Reporting, Blocking & Local Purge Mechanism**:
   - Maintain an easily accessible in-app **Report / Block & Purge** action on profiles, posts, and messages across all client surfaces. Blocking/reporting a `UserRootId` must immediately tombstone that identity (`revoked_root_ids`), sever capability/routing trust (`DAMP` / `EigenTrust`), and zeroize any locally cached CAS blobs from that author—while preserving end-to-end encryption (never embed client-side pre-encryption hash-scanning backdoors on user devices; follow Signal's recipient-initiated cryptographic report model).
3. **Swift Enforcement & Blind-Conduit Relay Hygiene**:
   - Act immediately upon actual knowledge of CSAM/CSAE. Keep `mycelium-relay` strictly a blind encrypted packet conduit (never a central plaintext media CDN). If an operator ever runs an optional public community directory caching plaintext `RING_PUBLIC` media thumbnails, screen public-only blobs against vetted perceptual-hash feeds (e.g., open-source Meta `PDQ` / `TMK+PDQF` or Microsoft `PhotoDNA` paired with NCMEC / Thorn `Safer` / IWF hash lists).
4. **Statutory Reporting Compliance (`18 U.S.C. § 2258A` / NCMEC CyberTipline)**:
   - Register the publishing entity as an Electronic Service Provider (ESP) with the **National Center for Missing & Exploited Children (NCMEC) CyberTipline** (or applicable regional authority) and maintain a documented workflow to submit confirmed user-reported CSAM incidents.
5. **Designated Child Safety Point of Contact**:
   - Maintain a monitored, designated Child Safety Point of Contact email/representative registered in Google Play Console to respond promptly to Google Play Trust & Safety inquiries.

---

## Cryptographic & Engineering References

1. **Post-Quantum KEMs & Composite Signatures**: NIST FIPS 203 (`ML-KEM-1024`, `libcrux-ml-kem`); NIST FIPS 204 (`ML-DSA-87`, `libcrux-ml-dsa`); NIST FIPS 205 (`SLH-DSA`, `slh-dsa`); ISO/IEC 18033-2 (`FrodoKEM-1344-SHAKE`, `frodo-kem-rs`); `HQC-256` (`hqc-kem`); IRTF CFRG `draft-irtf-cfrg-hybrid-kems`; IETF LAMPS `draft-ietf-lamps-pq-composite-sigs`; `elligator2` & `ECVRF` (RFC 9381); Shamir Secret Sharing (`vsss-rs`).
2. **Spacetime Ordering, Set Reconciliation & Storage**: Hybrid Logical Clocks & Einstein–Poincaré clock synchronization; Eppstein et al. *Invertible Bloom Lookup Tables* & $\mathbb{F}_{2^{64}}$ rateless peelable reconciliation; `BLAKE3` & `bao-tree` (`XChaCha20-Bao`, `chunk_log = 4`); `redb` CoW B-tree; Loro CRDT; Wasmtime Component Model.
3. **Stealth Transport, Traversal & Trust**: IETF RFC 9000/9001/9369 (QUIC v1/v2); SIP022 & Shadow-TLS v3; RFC 5389 (STUN), RFC 6298 (Jacobson–Karels RTO), RFC 8291 (Web Push / UnifiedPush); Baumgart & Mies *S/Kademlia*; Tran et al. *SybilControl*; Valley-free BGP & RFC 2439/7196 Route Flap Damping; `smoltcp` userspace IPv6; Personalized EigenTrust.
4. **Formal Verification**: **Verus + Z3** (single-AST deductive verification), **Kani Rust Verifier** (bounded model checking), and **`cyclecheck`** (module & import DAG acyclicity).
