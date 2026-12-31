// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 0 hardware-agnostic encrypted keystore, Argon2id key derivation, and

#[allow(unexpected_cfgs)]
pub mod cred;
pub mod error;
pub mod kdf;
pub mod provider;
pub mod verified_keystore;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use cred::{
    AttestationTier, CRED_EPOCH_SECONDS, CredBacking, MAX_CRED_CBOR_BYTES, PLATFORM_CRED_DOMAIN,
    PlatformCredAttestation, PlatformKind, SELF_MESH_VOUCHER_DOMAIN, SelfMeshCoSignVoucher,
    TAU_FULL_ATTESTED_Q32, TAU_UNATTESTED_MISSING_SELF_Q32, epoch_7d_from_unix,
    mint_device_platform_cred, verify_platform_cred, verify_platform_cred_with_gate,
};
pub use error::KeystoreError;
pub use kdf::{
    ARGON2_DEFAULT_P_COST, ARGON2_DEFAULT_T_COST, ARGON2_DESKTOP_M_COST_KIB,
    ARGON2_MIN_M_COST_KIB, ARGON2_MIN_P_COST, ARGON2_MIN_T_COST, ARGON2_MOBILE_M_COST_KIB,
    Argon2Profile, NET_DAEMON_KDF_CONTEXT, VAULT_MASTER_KDF_CONTEXT, derive_net_daemon_key,
    derive_passphrase_key, derive_vault_master_key, derive_vault_master_key_permitted,
};
pub use provider::{
    HardwareAttestedSimProvider, PlatformKeystoreProvider, PresenceMethod,
    SealedHostKeyringProvider, UserPresenceToken,
};
pub use verified_keystore::{
    MAX_FAILED_UNLOCK_ATTEMPTS, SplitKeyMasterPermit, VerifiedCredSeal,
    VerifiedKeystoreGateMachine, VerifiedPresenceSeal,
};

#[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"),
    feature = "os-keyring"
))]
pub use provider::OsSecretServiceProvider;

#[cfg(all(target_os = "linux", feature = "linux-tpm"))]
pub use provider::linux_tpm::{
    LinuxTpm2Detector, TPM_RAW_DEVICE_PATH, TPM_RM_DEVICE_PATH, Tpm2HardwareProvider,
    TpmProbeStatus,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("mycelium-keystore-{label}-{}-{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create test temp dir");
            Self(path)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    #[test]
    fn sealed_host_keyring_argon2_and_reopen_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let dir = TempDirGuard::new("e2e");
        let pin = b"fido2-hmac-secret-or-pin";
        let p1 = SealedHostKeyringProvider::open_or_init_with_binding(dir.path(), b"host-binding", pin).unwrap();
        let d1 = p1.unseal_daemon_secret().unwrap();
        assert!(matches!(p1.unseal_platform_secret(&UserPresenceToken::unverified(PresenceMethod::Pin)), Err(KeystoreError::UserPresenceRequired)));
        assert!(matches!(p1.unseal_platform_secret(&UserPresenceToken::with_secret(PresenceMethod::Pin, b"wrong")), Err(KeystoreError::UserPresenceInvalid)));
        let k_plat = p1.unseal_platform_secret(&UserPresenceToken::with_secret(PresenceMethod::Pin, pin)).unwrap();
        let p2 = SealedHostKeyringProvider::open_or_init_with_binding(dir.path(), b"host-binding", pin).unwrap();
        assert_eq!(&*d1, &*p2.unseal_daemon_secret().unwrap());
        assert_eq!(p1.attestation_verifying_key_sec1().unwrap(), p2.attestation_verifying_key_sec1().unwrap());
        assert!(matches!(SealedHostKeyringProvider::open_or_init_with_binding(dir.path(), b"other", pin), Err(KeystoreError::StorageCorrupted(_))));
        let salt = [0xA5u8; 32];
        let k_pw = derive_passphrase_key(b"correct-horse", &salt, Argon2Profile::Mobile).unwrap();
        let k_vm = derive_vault_master_key(&k_plat, &k_pw);
        assert_ne!(&*k_vm, &*derive_vault_master_key(&k_plat, &[0u8; 32]));
        assert_ne!(&*derive_net_daemon_key(&d1), &*d1);
    }
    #[test]
    fn multi_os_attestation_and_self_mesh_e2e() {
        let now = 1_760_000_000u64;
        let beacon = [0x99u8; 32];
        let dir = TempDirGuard::new("self-mesh");
        let rpi = SealedHostKeyringProvider::open_or_init(dir.path()).unwrap();
        let iphone = HardwareAttestedSimProvider::new(PlatformKind::IosSecureEnclave, 180_300).unwrap();
        let unlinked = rpi.emit_7d_heartbeat(&[0xA1u8; 32], now, &beacon, None).unwrap();
        assert_eq!(verify_platform_cred(&unlinked, now, &beacon).unwrap(), AttestationTier::SoftwareOnlyUnlinked);
        let voucher = iphone.issue_self_mesh_voucher(&[0xB2u8; 32], &[0xA1u8; 32], &[0xC3u8; 32], now, &beacon).unwrap();
        // Hardware-backed provider must reject attaching a self_mesh_voucher.
        assert!(matches!(
            iphone.emit_7d_heartbeat(&[0xB2u8; 32], now, &beacon, Some(voucher.clone())),
            Err(KeystoreError::SelfMeshVoucherInvalid(_))
        ));
        let empty_tok = UserPresenceToken::with_secret(PresenceMethod::Pin, b"");
        assert!(!empty_tok.is_verified());
        assert!(empty_tok.secret_bytes().is_empty());
        let linked = rpi.emit_7d_heartbeat(&[0xA1u8; 32], now, &beacon, Some(voucher)).unwrap();
        let decoded = PlatformCredAttestation::from_cbor_bytes(&linked.to_cbor_bytes().unwrap()).unwrap();
        assert_eq!(verify_platform_cred(&decoded, now, &beacon).unwrap(), AttestationTier::SelfMeshInherited);
        assert_eq!(verify_platform_cred(&decoded, now + CRED_EPOCH_SECONDS, &beacon).unwrap(), AttestationTier::SelfMeshInherited);
        assert!(matches!(verify_platform_cred(&decoded, now + 2 * CRED_EPOCH_SECONDS, &beacon), Err(KeystoreError::AttestationExpired { .. })));
    }
    #[cfg(all(any(target_os = "linux", target_os = "macos", target_os = "windows"), feature = "os-keyring"))]
    #[test]
    fn os_secret_service_provider_graceful_behavior() {
        let account = format!("test-account-{}", std::process::id());
        if let Ok(p) = OsSecretServiceProvider::open_or_init(OsSecretServiceProvider::DEFAULT_SERVICE_NAME, &account) {
            assert!(!p.hardware_backed());
            let _ = p.unseal_daemon_secret().unwrap();
            let _ = p.unseal_platform_secret(&UserPresenceToken::verified(PresenceMethod::PlatformAuth)).unwrap();
            p.delete_entries().unwrap();
        }
    }
    #[cfg(all(target_os = "linux", feature = "linux-tpm"))]
    #[test]
    fn linux_tpm_detector_and_fallback_work_cleanly() {
        let dir = TempDirGuard::new("tpm-detect");
        let p = LinuxTpm2Detector::detect_or_fallback(dir.path()).unwrap();
        let k_d = p.unseal_daemon_secret().unwrap();
        let k_p = p.unseal_platform_secret(&UserPresenceToken::verified(PresenceMethod::PlatformAuth)).unwrap();
        assert_ne!(&*k_p, &*k_d);
        let cred = p.emit_7d_heartbeat(&[0x24u8; 32], 1_760_000_000, &[0x42u8; 32], None).unwrap();
        assert!(verify_platform_cred(&cred, 1_760_000_000, &[0x42u8; 32]).is_ok());
    }
    #[test]
    fn boxed_provider_blanket_delegation_preserves_sealing_and_attestation() {
        fn exercise_generic<P: PlatformKeystoreProvider>(
            p: &P,
            token: &UserPresenceToken,
        ) -> ([u8; 32], [u8; 32], Vec<u8>, PlatformCredAttestation) {
            let d = *p.unseal_daemon_secret().unwrap();
            let k = *p.unseal_platform_secret(token).unwrap();
            let vk = p.attestation_verifying_key_sec1().unwrap();
            let cred = p.emit_7d_heartbeat(&[0x77u8; 32], 1_760_000_000, &[0x88u8; 32], None).unwrap();
            (d, k, vk, cred)
        }

        let dir = TempDirGuard::new("boxed-blanket");
        let secret = b"pin-or-fido2-secret";
        let concrete = SealedHostKeyringProvider::open_or_init_with_binding(dir.path(), b"bind-v1", secret).unwrap();
        let token = UserPresenceToken::with_secret(PresenceMethod::Fido2UserVerification, secret);
        let (d0, k0, vk0, _) = exercise_generic(&concrete, &token);

        let boxed_concrete: Box<SealedHostKeyringProvider> = Box::new(concrete.clone());
        let boxed_dyn: Box<dyn PlatformKeystoreProvider> = Box::new(concrete);
        assert_eq!(boxed_concrete.platform_kind(), boxed_dyn.platform_kind());
        assert_eq!(boxed_concrete.hardware_backed(), boxed_dyn.hardware_backed());

        let (d1, k1, vk1, cred1) = exercise_generic(&boxed_concrete, &token);
        let (d2, k2, vk2, cred2) = exercise_generic(&boxed_dyn, &token);
        assert_eq!((d0, k0, &vk0), (d1, k1, &vk1));
        assert_eq!((d0, k0, &vk0), (d2, k2, &vk2));
        assert!(matches!(
            boxed_dyn.unseal_platform_secret(&UserPresenceToken::unverified(PresenceMethod::Biometric)),
            Err(KeystoreError::UserPresenceRequired)
        ));
        assert_eq!(
            verify_platform_cred(&cred1, 1_760_000_000, &[0x88u8; 32]).unwrap(),
            AttestationTier::SoftwareOnlyUnlinked
        );
        assert_eq!(
            verify_platform_cred(&cred2, 1_760_000_000, &[0x88u8; 32]).unwrap(),
            AttestationTier::SoftwareOnlyUnlinked
        );
    }
    #[test]
    fn mint_device_platform_cred_roundtrips_verify_platform_cred() {
        let device_id = [0x42u8; 32];
        let beacon = [0x9Au8; 32];
        let now = 1_760_500_000u64;
        let seed = [0x7Fu8; 32];

        let hw_cred = mint_device_platform_cred(
            device_id,
            PlatformKind::AndroidStrongBoxTee,
            true,
            now,
            beacon,
            &seed,
        )
        .unwrap();
        assert_eq!(hw_cred.peer_id, device_id);
        assert_eq!(
            verify_platform_cred(&hw_cred, now, &beacon).unwrap(),
            AttestationTier::HardwareBacked
        );
        assert!(matches!(
            verify_platform_cred(&hw_cred, now, &[0x00u8; 32]),
            Err(KeystoreError::BeaconMismatch)
        ));

        let sw_cred = mint_device_platform_cred(
            device_id,
            PlatformKind::LinuxSoftwareKeyring,
            false,
            now,
            beacon,
            &seed,
        )
        .unwrap();
        assert_eq!(
            verify_platform_cred(&sw_cred, now, &beacon).unwrap(),
            AttestationTier::SoftwareOnlyUnlinked
        );
        assert_eq!(hw_cred.ak_public_key_sec1, sw_cred.ak_public_key_sec1);

        // Software keyring claiming hardware_backed == true must fail closed.
        assert!(matches!(
            mint_device_platform_cred(
                device_id,
                PlatformKind::LinuxSoftwareKeyring,
                true,
                now,
                beacon,
                &seed,
            ),
            Err(KeystoreError::HardwareClaimRejected(
                PlatformKind::LinuxSoftwareKeyring
            ))
        ));
    }

    #[test]
    fn keystore_gate_exponential_backoff_cap16_epoch_ratchet_and_split_key_permit() {
        let dir = TempDirGuard::new("gate-four-laws");
        let pin = b"gate-secret-pin";
        let provider =
            SealedHostKeyringProvider::open_or_init_with_binding(dir.path(), b"gate-bind", pin)
                .unwrap();
        assert_eq!(provider.failed_unlock_attempts(), 0);
        assert_eq!(provider.unlock_backoff_until_unix_s(), 0);

        let mut t = 1_760_000_000u64;
        // 20 consecutive wrong PIN attempts: exponential backoff doubles 1s..32768s and caps failed_attempts at 16.
        for i in 1u8..=20u8 {
            let err = provider
                .unseal_platform_secret_at(
                    &UserPresenceToken::with_secret(PresenceMethod::Pin, b"wrong-pin"),
                    t,
                )
                .unwrap_err();
            assert!(matches!(err, KeystoreError::UserPresenceInvalid));
            let expected_attempts = i.min(MAX_FAILED_UNLOCK_ATTEMPTS);
            assert_eq!(provider.failed_unlock_attempts(), expected_attempts);
            let expected_delay =
                VerifiedKeystoreGateMachine::exponential_backoff_seconds(expected_attempts);
            assert_eq!(provider.unlock_backoff_until_unix_s(), t + expected_delay);

            // Unlock attempt 1 second before backoff deadline MUST fail closed with UnlockBackoffActive!
            let cooldown_err = provider
                .unseal_platform_secret_at(
                    &UserPresenceToken::with_secret(PresenceMethod::Pin, pin),
                    t + expected_delay - 1,
                )
                .unwrap_err();
            assert!(matches!(
                cooldown_err,
                KeystoreError::UnlockBackoffActive { .. }
            ));
            t += expected_delay;
        }
        assert_eq!(provider.failed_unlock_attempts(), 16);

        // Law III + Law IV: emit 7d software CRED, reject epoch regression, and mint SplitKeyMasterPermit
        // with Missing-Self ceiling (TAU_UNATTESTED_MISSING_SELF_Q32).
        let peer_id = [0x51u8; 32];
        let beacon = [0x62u8; 32];
        let sw_cred = provider
            .emit_7d_heartbeat(&peer_id, t, &beacon, None)
            .unwrap();
        assert_eq!(provider.ratcheted_cred_epoch_7d(), epoch_7d_from_unix(t));
        assert!(matches!(
            provider.emit_7d_heartbeat(&peer_id, t - CRED_EPOCH_SECONDS, &beacon, None),
            Err(KeystoreError::CredEpochRegression { .. })
        ));

        let fast_8mib = Argon2Profile::BoundedCustom {
            m_cost_kib: ARGON2_MIN_M_COST_KIB,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = [0x33u8; 32];
        let (k_vm, permit) = provider
            .unlock_split_key_master_at(
                UserPresenceToken::with_secret(PresenceMethod::Pin, pin),
                &sw_cred,
                &beacon,
                b"vault-passphrase",
                &salt,
                fast_8mib,
                t,
            )
            .unwrap();
        // Valid unlock resets failed_attempts and backoff to 0!
        assert_eq!(provider.failed_unlock_attempts(), 0);
        assert_eq!(provider.unlock_backoff_until_unix_s(), 0);
        assert_eq!(permit.argon2_m_cost_kib(), ARGON2_MIN_M_COST_KIB);
        assert_eq!(permit.trust_ceiling_q32(), TAU_UNATTESTED_MISSING_SELF_Q32);
        let (_, tier_code, ceiling_q32) =
            derive_vault_master_key_permitted(&[0x11u8; 32], &[0x22u8; 32], permit);
        assert_eq!(
            tier_code,
            verified_keystore::ATTESTATION_TIER_SOFTWARE_UNLINKED
        );
        assert_eq!(ceiling_q32, TAU_UNATTESTED_MISSING_SELF_Q32);
        assert_ne!(&*k_vm, &[0u8; 32]);
    }
}
