// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#![allow(unexpected_cfgs, clippy::too_many_arguments)]
//! Layer 7 Sovereign Perceptual UI backend for Mycelium (`mycelium-ui`).
//!
//! Implements:
//! - [`aura`]: Elephant-before-Rider `Q16.16` Perceptual Symbiosis Aura classifier.
//! - [`cap_isolation`]: Tauri v2 zero-iframe Trusted Types CSP & single-capability-per-window verifier.
//! - [`mycblob`]: Verified `XChaCha20-Bao` (`chunk_log = 4`) `mycblob:` HTTP byte-range streamer.
//! - [`runtime`]: Async Tokio-safe `SovereignUiRuntime` integrating Layers 1–6.
//! - [`server`]: Sovereign loopback `axum::Router` web shell with strict CSP/framing headers.

pub mod apk_updater;
pub mod aura;
pub mod cap_isolation;
pub mod constellation;
pub mod domain;
pub mod emoji_catalog;
pub mod error;
pub mod fabric;
pub mod ffi_bridge_common;
pub mod identity_text;
pub mod ipc;
pub mod lifecycle;
pub mod media_webp;
pub mod mycblob;
pub mod net_chaos;
pub mod qr_decode;
pub mod qr_svg;
pub mod reed_solomon;
pub mod runtime;
pub mod server;
pub mod sonic_pair;
pub mod transport;
pub mod transport_port;
pub mod verified_client_fsm;
pub mod verified_fabric_fsm;
pub mod verified_fabric_kernels;
pub mod verified_kernels;
pub mod verified_social_kernels;
pub mod verified_transport_fsm;
pub mod verified_transport_kernels;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use apk_updater::{
    APK_APPLICATION_ID, APK_BAO_CHUNK_GROUP_BYTES, APK_RELEASE_SIG_CTX, APK_WITNESS_SIG_CTX,
    ApkDownloadProgress, ApkEquivocationProof, ApkReleaseManifest, ApkUpdaterState,
    ApkWitnessAttestation, CURRENT_APK_SCHEMA_VERSION, DisjointQuorumEvaluation,
    DisjointQuorumSelection, MAX_APK_SIZE_BYTES, MBML_RECIPROCAL_ONE_Q16, MIN_DISJOINT_WITNESSES,
    MIN_SUITE01_RELEASE_SIGS, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC,
    MigrationOutcome, MigrationReport, PendingUpgradeRecord, PeerTrustLineage,
    REQUIRED_QUORUM_BRANCHES, StagedVerifiedApk, Suite01CouncilSignature, TAU_APEX_SEEDER_Q32,
    TAU_APK_WITNESS_Q32, authorize_apk_install_scalar, complete_or_rollback_post_update_migration,
    compute_apk_hashes_and_outboard, create_pre_update_snapshot, evaluate_disjoint_quorum,
    extract_apk_bao_slice, ip_prefix_bucket_from_socket_addr, is_eligible_apex_seeder,
    is_eligible_checksum_witness, is_valid_4branch_tuple, peers_are_4axis_disjoint,
    select_disjoint_seeder_and_witnesses, verify_apk_bao_slice, write_bytes_atomic_sync,
};
pub use aura::{
    AttestationTier, AuraBadgeState, MBML_DEFECTOR_RATIO_Q16, MBML_GOOD_RATIO_Q16, PeerStanding,
    QuarantineReason, SymbiosisAuraScalar, UntrustedRoomEnvelope, classify_room_card_aura_scalar,
    classify_symbiosis_aura, classify_symbiosis_aura_scalar,
};
pub use cap_isolation::{
    EXPECTED_TAURI_CSP, IpcPermission, MAIN_SHELL_CAP_JSON, MAIN_SHELL_ONLY_PERMISSIONS,
    TAURI_CONF_JSON, VAULT_ADMIN_CAP_JSON, VAULT_ADMIN_ONLY_PERMISSIONS, VerifiedTauriManifests,
    WindowLabel, enforce_window_command_capability, is_window_command_authorized,
    is_window_permission_authorized, required_ipc_permission_for_command,
    required_permission_for_command, verify_embedded_tauri_security_config,
};
pub use domain::visibility::{
    VISIBILITY_POLICIES, VisibilityPolicyDescriptor, VisibilityRing,
};
pub use error::{
    UiError, friendly_pair_error, friendly_recovery_error, sanitize_user_facing_error,
};
pub use constellation::*;
pub use transport::{
    DHT_AUTHOR_SIG_CTX, LinkMedium, LiveMeshEngine, LivePairTicket,
    MAX_SYNC_FRAME_DECOMPRESSED_BYTES, MeshSyncFrame, PeerTrustEntry, RelayTelemetry,
    SignedDhtAuthorRecord, WireDhtContact, dht_key_for_handle, dht_key_for_root,
    resolve_advertised_addr,
};
pub use mycelium_caps::HardwarePostureTier;
pub use mycelium_trust::{DampCert, EigenTrustSnapshot, Standing};
pub use fabric::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
pub use fabric::mesh::MeshSpacetimeBackend;
pub use fabric::{
    AuthorizationGate, AuthorizedRecord, AuthorizedTransition, AuthzDenied, CasStorePort,
    ChainedWalDurabilityPort, ContactPolicyState, DefaultSingleAuthorAdmission, DurabilityPort,
    EigenTrustNetworkPort, EntangledClockPort, EntityPurgeState, EphemeralRecoveryProber,
    FabricEvent, FabricIdentityAnchor, FabricIdentitySnapshot, FabricRecord,
    InfraCapabilityHeld, LocalProfileMetadata, NetworkTrustPort, PrincipalHelloPayload,
    PrincipalPresence, ProvisionDeviceRequest, PutRecordRequest, RecordAdmissionDecision,
    RecordAdmissionHook, RecoveryProbeConfig, SessionAdmitOutcome, SessionDeniedReason,
    SpacetimeBackend, SpacetimeClockPort, SpacetimeRecord, UnverifiedLink, VerifiedAuthor,
    VerifiedPrincipalSession, VerifiedRecord, VerifiedRecoveryBundle, WantManifestRequest,
};
pub use fabric::{
    FabricTraceEvent, FabricTraceKind, FabricTraceSink, TraceReplayReport, TraceReplayer,
    replay_and_audit_trace,
};
pub use mycblob::{
    ByteRange, DEFAULT_BLOB_CAPACITANCE_BYTES, MycblobResponse, MycblobStreamer, MycblobUri,
    RegisteredBlobMeta, infer_safe_mime_for_path, parse_bao_root_hex, parse_http_byte_range,
    parse_http_byte_range_scalar, parse_mycblob_uri, validate_asset_path,
};
pub use qr_svg::{
    EcLevel, QR_MAX_BYTE_CAPACITY_V20_L, QR_MAX_BYTE_CAPACITY_V20_M, QrError, QrMatrix,
    encode_qr_matrix, encode_qr_matrix_with_ec, render_qr_svg, render_qr_svg_with_ec,
    select_version, version_byte_capacity,
};
pub use lifecycle::{NodeLifecycle, NodeLifecycleManager, UnconfiguredNodeContext};
pub use runtime::{FourZoneVaultController, PeerRuntimeRecord, SovereignUiRuntime};
pub use transport_port::{
    BgpOverlayRouter, BoxFuture, CapsuleTransport, FrameTransport, FramedTunnelCodec,
    HubOverlayRouter, MeshEndpointControl, OverlayRouter, PeerDirectory, SecureLinkCodec,
    StealthLinkCodec,
};
pub use server::{APP_JS, INDEX_HTML, IpcHttpRequest, STYLES_CSS, build_lifecycle_router, build_router};
pub use media_webp::{
    DEFAULT_MEDIA_ANIM_TARGET_BYTES, DEFAULT_MEDIA_STILL_TARGET_BYTES, MAX_RAW_UPLOAD_INPUT_BYTES,
    MEDIA_RIFF_FOURCC, MediaTranscodeOutput, MediaWebpMetadata, PreparedAttachment,
    ProcessedUploadMedia, classify_attachment_kind, compressed_wire_size_ok,
    extract_media_webp_metadata, is_prohibited_audio_media, prepare_uploaded_attachment,
    prescrub_image_bytes, resolve_ffmpeg_binary, sanitize_attachment_filename,
    sanitize_webp_and_embed_media_metadata, scrub_or_transcode_image_for_upload,
    set_bundled_ffmpeg_path, transcode_to_media_webp,
};
pub use mycelium_data::{
    L2CustodyBeacon64, RatelessPeelOutcome, ScopePolicy, SketchCell, SpacetimeCapsule,
    peel_rateless_difference,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_symbiosis_aura_classifier_totality_and_thresholds() {
        let att_raw: u8 = kani::any();
        let standing_raw: u8 = kani::any();
        let mbml_ratio_q16: u32 = kani::any();
        let capchain_valid: bool = kani::any();
        let hop_depth: u8 = kani::any();

        let attestation = match att_raw % 3 {
            0 => AttestationTier::HardwareBacked,
            1 => AttestationTier::SelfMeshInherited,
            _ => AttestationTier::SoftwareOnlyUnlinked,
        };
        let standing = match standing_raw % 3 {
            0 => PeerStanding::Good,
            1 => PeerStanding::Probationary,
            _ => PeerStanding::Bad,
        };

        let aura = classify_symbiosis_aura_scalar(
            attestation,
            standing,
            mbml_ratio_q16,
            capchain_valid,
            hop_depth,
        );

        let is_quarantined = matches!(
            aura,
            SymbiosisAuraScalar::AmberQuarantinedDialogGate {
                requires_click_through_dialog: true
            }
        );
        let is_hollow = matches!(aura, SymbiosisAuraScalar::HollowDashedMembrane);
        let is_solid = matches!(aura, SymbiosisAuraScalar::SolidCrystallineRing { .. });
        let is_probationary = matches!(aura, SymbiosisAuraScalar::ProbationarySubtleRing { .. });

        if !capchain_valid || standing == PeerStanding::Bad || mbml_ratio_q16 < MBML_DEFECTOR_RATIO_Q16 {
            assert!(is_quarantined);
        } else if matches!(attestation, AttestationTier::SoftwareOnlyUnlinked) {
            assert!(is_hollow);
        } else if matches!(
            attestation,
            AttestationTier::HardwareBacked | AttestationTier::SelfMeshInherited
        ) && standing == PeerStanding::Good
            && mbml_ratio_q16 >= MBML_GOOD_RATIO_Q16
        {
            assert!(matches!(
                aura,
                SymbiosisAuraScalar::SolidCrystallineRing { show_foaf_voucher_pill }
                if show_foaf_voucher_pill == (hop_depth >= 2)
            ));
        } else {
            assert!(matches!(
                aura,
                SymbiosisAuraScalar::ProbationarySubtleRing { show_foaf_voucher_pill }
                if show_foaf_voucher_pill == (hop_depth >= 2)
            ));
        }

        let env_1 = UntrustedRoomEnvelope {
            room_payload_hash: 0xDEAD_BEEF,
            applet_viewmodel_hash: 0xCAFE_BABE,
            claimed_aura_tag: 0,
        };
        let env_2 = UntrustedRoomEnvelope {
            room_payload_hash: kani::any(),
            applet_viewmodel_hash: kani::any(),
            claimed_aura_tag: kani::any(),
        };
        let card_1 = classify_room_card_aura_scalar(
            attestation,
            standing,
            mbml_ratio_q16,
            capchain_valid,
            hop_depth,
            &env_1,
        );
        let card_2 = classify_room_card_aura_scalar(
            attestation,
            standing,
            mbml_ratio_q16,
            capchain_valid,
            hop_depth,
            &env_2,
        );
        assert_eq!(card_1, aura);
        assert_eq!(card_2, aura);

        kani::cover!(is_quarantined);
        kani::cover!(is_hollow);
        kani::cover!(is_solid);
        kani::cover!(is_probationary);
    }

    #[kani::proof]
    fn prove_window_capability_privilege_isolation() {
        const ALL_CMDS: &[&str] = &crate::cap_isolation::ALL_REGISTERED_IPC_CMDS;

        const ALL_DISJOINT_AND_COMPLETE: bool = {
            let mut i = 0usize;
            while i < ALL_CMDS.len() {
                let cmd = ALL_CMDS[i];
                let main_ok = is_window_command_authorized(WindowLabel::MainShell, cmd);
                let vault_ok = is_window_command_authorized(WindowLabel::VaultAdmin, cmd);
                assert!(!(main_ok && vault_ok));
                assert!(main_ok || vault_ok);
                i += 1;
            }
            assert!(!is_window_command_authorized(WindowLabel::MainShell, "vault_unlock"));
            assert!(!is_window_command_authorized(WindowLabel::MainShell, "vault_lock"));
            assert!(!is_window_command_authorized(WindowLabel::MainShell, "device_revoke"));
            assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "device_revoke"));
            assert!(is_window_command_authorized(WindowLabel::MainShell, "ui_focus_state"));
            assert!(is_window_command_authorized(WindowLabel::MainShell, "feed_thread"));
            assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "ui_focus_state"));
            assert!(!is_window_command_authorized(WindowLabel::MainShell, "unknown_cmd"));
            assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "unknown_cmd"));
            true
        };
        assert!(ALL_DISJOINT_AND_COMPLETE);

        let perm_idx: u8 = kani::any();
        kani::assume(perm_idx < IpcPermission::COUNT);
        let perm = IpcPermission::from_index(perm_idx).expect("valid ordinal");
        let main_ok = is_window_permission_authorized(WindowLabel::MainShell, perm);
        let vault_ok = is_window_permission_authorized(WindowLabel::VaultAdmin, perm);
        assert!(!(main_ok && vault_ok));
        assert!(main_ok || vault_ok);
        if perm_idx < 16 {
            assert!(main_ok && !vault_ok);
        } else {
            assert!(vault_ok && !main_ok);
        }

        kani::cover!(main_ok);
        kani::cover!(vault_ok);
    }

    #[kani::proof]
    fn prove_unique_target_notification_gate() {
        let kind: u8 = kani::any();
        let is_self: bool = kani::any();
        let is_muted: bool = kani::any();
        let already: bool = kani::any();
        let focused: bool = kani::any();
        let targets_local: bool = kani::any();

        let allow = crate::verified_kernels::evaluate_unique_target_notification(
            kind,
            is_self,
            is_muted,
            already,
            focused,
            targets_local,
        );
        if allow {
            assert!(
                !is_self
                    && !is_muted
                    && !already
                    && targets_local
                    && (kind > crate::verified_kernels::NOTIF_KIND_CHAT_REACTION || !focused)
            );
            assert!(kind < crate::verified_kernels::NOTIF_KIND_BROADCAST_POST);
        }
        if kind >= crate::verified_kernels::NOTIF_KIND_BROADCAST_POST {
            assert!(!allow);
        }
        kani::cover!(allow);
        kani::cover!(!allow);
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn prove_http_byte_range_parser_bounds() {
        let raw: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 12);
        let total_len: u64 = kani::any();

        let parsed = parse_http_byte_range_scalar(&raw[..len], total_len);
        if total_len == 0 {
            assert!(parsed.is_none());
        }
        if let Some(r) = parsed {
            assert!(total_len > 0);
            assert!(r.start <= r.end);
            assert!(r.end < total_len);
            assert!(r.len() >= 1);
            assert!(r.len() <= total_len);
        }
        assert!(parse_http_byte_range_scalar(b"bytes=10-20", 100).is_some());
        assert!(parse_http_byte_range_scalar(b"bytes=20-10", 100).is_none());
        assert!(parse_http_byte_range_scalar(b"bytes=0-1,2-3", 100).is_none());
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn prove_qr_svg_version_selection_bounds() {
        let payload_len: usize = kani::any();
        let use_m: bool = kani::any();
        let ec = if use_m { EcLevel::M } else { EcLevel::L };
        let max_cap = if use_m {
            QR_MAX_BYTE_CAPACITY_V20_M
        } else {
            QR_MAX_BYTE_CAPACITY_V20_L
        };

        let res = select_version(payload_len, ec);
        if payload_len <= max_cap {
            let v = *res.as_ref().expect("valid version");
            assert!((1..=20).contains(&v));
            assert!(payload_len <= version_byte_capacity(v, ec));
            if v > 1 {
                assert!(payload_len > version_byte_capacity(v - 1, ec));
            }
        } else {
            assert_eq!(
                res,
                Err(QrError::PayloadTooLarge {
                    len: payload_len,
                    max: max_cap,
                })
            );
        }
    }

    #[kani::proof]
    fn prove_gf256_field_interleaving_and_single_ast_gates() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        assert_eq!(
            crate::reed_solomon::gf_mul(a, b),
            crate::reed_solomon::gf_mul(b, a)
        );
        assert_eq!(
            crate::reed_solomon::gf_mul(a, b ^ c),
            crate::reed_solomon::gf_mul(a, b)
                ^ crate::reed_solomon::gf_mul(a, c)
        );
        let blk1: usize = kani::any();
        let pos1: usize = kani::any();
        let blk2: usize = kani::any();
        let pos2: usize = kani::any();
        kani::assume(blk1 < 2 && blk2 < 2 && pos1 < 1024 && pos2 < 1024);
        let idx1 = crate::verified_kernels::interleaved_byte_index(2, blk1, pos1);
        let idx2 = crate::verified_kernels::interleaved_byte_index(2, blk2, pos2);
        if (blk1, pos1) != (blk2, pos2) {
            assert_ne!(idx1, idx2);
        }
        assert!(!crate::verified_kernels::authorize_pre_decompression_wire_frame(
            false,
            kani::any(),
            65_536
        ));
    }

    #[kani::proof]
    fn prove_sonic_tone_bin_kernel_orthogonality_and_bijection() {
        let sb1: usize = kani::any();
        let n1: u8 = kani::any();
        let sb2: usize = kani::any();
        let n2: u8 = kani::any();
        kani::assume(sb1 < 8 && n1 < 16 && sb2 < 8 && n2 < 16);
        let b1 = crate::verified_kernels::sonic_tone_bin_kernel(sb1, n1);
        let b2 = crate::verified_kernels::sonic_tone_bin_kernel(sb2, n2);
        assert_eq!(
            crate::verified_kernels::demodulate_sonic_tone_bin_kernel(b1),
            Some((sb1, n1))
        );
        if (sb1, n1) != (sb2, n2) {
            assert!(b1.abs_diff(b2) >= 2);
        }
    }

    #[kani::proof]
    fn prove_social_relay_forward_and_million_node_plan() {
        let ttl: u8 = kani::any();
        let max_ttl: u8 = kani::any();
        let already_seen: bool = kani::any();
        let sender_revoked: bool = kani::any();
        if let Some(nt) = crate::verified_kernels::authorize_social_relay_forward(
            ttl,
            max_ttl,
            already_seen,
            sender_revoked,
        ) {
            assert!(nt < ttl && ttl <= max_ttl && !already_seen && !sender_revoked);
        }
        let has_route: bool = kani::any();
        let neighbors: usize = kani::any();
        let tokens: u32 = kani::any();
        kani::assume(tokens <= crate::verified_kernels::MAX_RELAY_PKTS_PER_SEC);
        let (fanout, plan_ttl) = crate::verified_kernels::compute_social_relay_plan(
            has_route,
            neighbors,
            ttl,
            tokens,
            already_seen,
            sender_revoked,
        );
        if has_route {
            assert!(fanout <= 1);
        } else {
            assert!(fanout <= 6);
        }
        if fanout > 0 {
            assert!(plan_ttl < ttl && !already_seen && !sender_revoked && tokens > 0);
        }
    }

    #[kani::proof]
    fn prove_roaming_migration_standing_pairing_and_gibbs_osmotic_equilibrium() {
        let peer_revoked: bool = kani::any();
        let aead_ok: bool = kani::any();
        let replay_fresh: bool = kani::any();
        let roam_ok = crate::verified_kernels::authorize_roaming_addr_migration(
            peer_revoked,
            aead_ok,
            replay_fresh,
        );
        if peer_revoked || !aead_ok || !replay_fresh {
            assert!(!roam_ok);
        }
        let spam_trust: u64 = kani::any();
        let spam_age: u64 = kani::any();
        let anchor_trust: u64 = kani::any();
        let anchor_age: u64 = kani::any();
        kani::assume(
            spam_trust <= crate::verified_kernels::GIBBS_SPAM_MAX_TRUST_Q16
                && spam_age <= 100_000_000u64
                && anchor_trust >= crate::verified_kernels::GIBBS_FRIEND_MIN_TRUST_Q16
                && anchor_trust <= crate::verified_kernels::GIBBS_Q16_ONE
                && anchor_age <= 50_000_000u64,
        );
        let spam_obj = crate::verified_kernels::OsmoticSlotObject {
            object_id: 1,
            has_recovery_counterpart: false,
            trust_q16: spam_trust,
            age_epochs: spam_age,
        };
        let anchor_obj = crate::verified_kernels::OsmoticSlotObject {
            object_id: 2,
            has_recovery_counterpart: true,
            trust_q16: anchor_trust,
            age_epochs: anchor_age,
        };
        let e_spam = crate::verified_kernels::gibbs_binding_energy_exec(&spam_obj);
        let e_anchor = crate::verified_kernels::gibbs_binding_energy_exec(&anchor_obj);
        assert!(e_spam < e_anchor);
    }

    #[kani::proof]
    fn prove_world_relay_stealth_ingress_and_no_ssrf_egress() {
        let requires_relay_key: bool = kani::any();
        let has_valid_relay_mac: bool = kani::any();
        let timestamp_skew_ok: bool = kani::any();
        let is_replay: bool = kani::any();
        let ingress_ok = crate::verified_kernels::authorize_world_relay_ingress(
            requires_relay_key,
            has_valid_relay_mac,
            timestamp_skew_ok,
            is_replay,
        );
        assert_eq!(
            ingress_ok,
            !requires_relay_key || (has_valid_relay_mac && timestamp_skew_ok && !is_replay)
        );
        let relay_server_mode: bool = kani::any();
        let dst_is_invalid_special: bool = kani::any();
        let src_is_public_wan: bool = kani::any();
        let dst_is_private_lan: bool = kani::any();
        let dst_authenticated_with_relay_key: bool = kani::any();
        let egress_ok = crate::verified_kernels::authorize_relay_egress_target(
            relay_server_mode,
            dst_is_invalid_special,
            src_is_public_wan,
            dst_is_private_lan,
            dst_authenticated_with_relay_key,
        );
        if dst_is_invalid_special {
            assert!(!egress_ok);
        }
        if relay_server_mode
            && src_is_public_wan
            && dst_is_private_lan
            && !dst_authenticated_with_relay_key
        {
            assert!(!egress_ok);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tauri_manifests_enforce_capability_isolation_and_strict_csp() {
        let manifests = verify_embedded_tauri_security_config().expect("valid manifests");
        assert!(manifests.csp.contains("require-trusted-types-for 'script'"));
        assert!(!manifests.csp.contains("unsafe-inline"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "ui_focus_state"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "feed_thread"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "privacy_settings_update"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "privacy_settings_update"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "vault_unlock"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "vault_unlock"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "device_revoke"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "device_revoke"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "feed_publish"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "conversation_archive_toggle"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "conversation_archive_toggle"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "conversation_delete"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "conversation_delete"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "gathering_invite"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "gathering_invite"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "emoji_catalog"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "emoji_catalog"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "node_lifecycle_status"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "node_lifecycle_status"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "account_create"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "account_create"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "account_recover"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "account_recover"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "account_backup_export"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "account_backup_export"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "account_backup_import"));
        assert!(is_window_command_authorized(WindowLabel::VaultAdmin, "account_backup_import"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "pair_ticket_rotate"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "friend_invite_accept"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "friend_invite_decline"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "qr_decode_gray"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "gathering_checkin_qr"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "gathering_checkin_scan"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "group_member_induct"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "group_induction_accept"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "group_induction_decline"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "group_invite_mint"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "group_invite_redeem"));
        assert!(!is_window_command_authorized(WindowLabel::MainShell, "group_member_vouch"));
        assert!(is_window_command_authorized(WindowLabel::MainShell, "emoji_preferences_update"));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, "emoji_preferences_update"));
    }

    #[test]
    fn symbiosis_aura_and_qr_version_contracts_hold() {
        let solid = classify_symbiosis_aura(
            AttestationTier::HardwareBacked,
            PeerStanding::Good,
            MBML_GOOD_RATIO_Q16,
            true,
            1,
            None,
        );
        assert!(matches!(solid, AuraBadgeState::SolidCrystallineRing { .. }));

        let leech = classify_symbiosis_aura(
            AttestationTier::HardwareBacked,
            PeerStanding::Good,
            MBML_DEFECTOR_RATIO_Q16 - 1,
            true,
            1,
            None,
        );
        assert!(matches!(
            leech,
            AuraBadgeState::AmberQuarantinedGate {
                reason: QuarantineReason::MetabolicDefector { .. }
            }
        ));

        let matrix = encode_qr_matrix(b"myc://pair/v1/sample").expect("qr encode");
        assert!(matrix.size >= 21);
        let svg = render_qr_svg(b"myc://pair/v1/sample", 4).expect("qr svg");
        assert!(svg.starts_with("<svg "));
    }

    #[test]
    fn http_byte_range_parser_and_notification_gate_behave_accurately() {
        let exact = parse_http_byte_range_scalar(b"bytes=10-20", 100).expect("valid range");
        assert_eq!((exact.start, exact.end, exact.len()), (10, 20, 11));
        assert!(parse_http_byte_range_scalar(b"bytes=20-10", 100).is_none());
        assert!(parse_http_byte_range_scalar(b"bytes=100-110", 100).is_none());

        assert!(crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_DIRECT_MESSAGE,
            false,
            false,
            false,
            false,
            true,
        ));
        assert!(!crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_GROUP_MESSAGE,
            false,
            false,
            false,
            true,
            true,
        ));
        assert!(!crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_EVENT_MESSAGE,
            false,
            false,
            false,
            true,
            true,
        ));
        assert!(!crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_CHAT_REACTION,
            false,
            false,
            false,
            true,
            true,
        ));
        assert!(crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_EVENT_RSVP,
            false,
            false,
            false,
            true,
            true,
        ));
        assert!(!crate::verified_kernels::evaluate_unique_target_notification(
            crate::verified_kernels::NOTIF_KIND_BROADCAST_POST,
            false,
            false,
            false,
            false,
            true,
        ));
    }

    #[test]
    fn constellation_manifest_and_recovery_code_roundtrip() {
        use mycelium_crypto::{SuiteId, substrate_for_suite};
        let secret = generate_recovery_secret().expect("secret");
        let code = encode_recovery_code(&secret);
        let decoded = decode_recovery_code(&code).expect("decode recovery");
        assert_eq!(*decoded, *secret);

        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (root_vk, root_sk) = sub.sig_keygen(&[0x11; 64]).unwrap();
        let root_id = *blake3::hash(&root_vk).as_bytes();
        let (dev_vk, _) = sub.sig_keygen(&[0x22; 64]).unwrap();
        let dev_id = *blake3::hash(&dev_vk).as_bytes();
        let entry = ConstellationDeviceEntry {
            device_id: dev_id,
            device_sig_vk: dev_vk,
            static_kem_ek: vec![0x33; 32],
            preimage_anchor_24: [0x44; 24],
            label: default_device_label(),
            added_hlc_ms: 1_750_000_000_000,
            cap_rights: mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: mycelium_caps::HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        };
        let manifest = SignedDeviceManifest::sign(
            root_id, root_vk, &root_sk, 1, 1_750_000_000_000, vec![entry], Vec::new(),
        ).expect("sign manifest");
        assert!(manifest.verify());
        assert!(manifest.is_device_active(&dev_id));
        assert!(!manifest.is_device_revoked(&dev_id));
    }
}
