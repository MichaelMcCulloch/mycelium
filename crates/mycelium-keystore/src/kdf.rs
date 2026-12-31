// SPDX-License-Identifier: AGPL-3.0-or-later
//! Split-key domain derivations and Argon2id passphrase unsealing (README Section 4.1).

use crate::error::KeystoreError;
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// BLAKE3 context string for deriving the Zone-3 locked-state daemon key `K_net_daemon`.
pub const NET_DAEMON_KDF_CONTEXT: &str = "mycelium-v1-net-daemon";

/// BLAKE3 context string for deriving the Zones 0–2 vault master key `K_vault_master`.
pub const VAULT_MASTER_KDF_CONTEXT: &str = "mycelium-v1-vault-master";

/// Argon2id memory cost for Desktop profiles (256 MiB = 262,144 KiB).
pub use crate::verified_keystore::ARGON2_DESKTOP_M_COST_KIB;

/// Argon2id memory cost for Mobile profiles (64 MiB = 65,536 KiB).
pub use crate::verified_keystore::ARGON2_MOBILE_M_COST_KIB;

/// Default Argon2id iteration count (`t_cost`).
pub use crate::verified_keystore::ARGON2_DEFAULT_T_COST;

/// Default Argon2id parallelism (`p_cost`).
pub use crate::verified_keystore::ARGON2_DEFAULT_P_COST;

/// Minimum allowed Argon2id memory floor (8 MiB = 8,192 KiB).
pub use crate::verified_keystore::ARGON2_MIN_M_COST_KIB;

/// Minimum allowed Argon2id time cost (`t_cost`).
pub use crate::verified_keystore::ARGON2_MIN_T_COST;

/// Minimum allowed Argon2id parallelism (`p_cost`).
pub use crate::verified_keystore::ARGON2_MIN_P_COST;

const _: () = assert!(crate::verified_keystore::ARGON2_MAX_P_COST == Params::MAX_P_COST);

/// Argon2id parameter profile for passphrase key derivation (`K_pw`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Argon2Profile {
    Desktop,
    Mobile,
    BoundedCustom {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl Argon2Profile {
    /// Validates and extracts `(m_cost_kib, t_cost, p_cost)` for this profile.
    pub fn validated_costs(self) -> Result<(u32, u32, u32), KeystoreError> {
        let (profile_kind, m_in, t_in, p_in) = match self {
            Self::Desktop => (
                crate::verified_keystore::ARGON2_PROFILE_DESKTOP,
                ARGON2_DESKTOP_M_COST_KIB,
                ARGON2_DEFAULT_T_COST,
                ARGON2_DEFAULT_P_COST,
            ),
            Self::Mobile => (
                crate::verified_keystore::ARGON2_PROFILE_MOBILE,
                ARGON2_MOBILE_M_COST_KIB,
                ARGON2_DEFAULT_T_COST,
                ARGON2_DEFAULT_P_COST,
            ),
            Self::BoundedCustom { m_cost_kib, t_cost, p_cost } => (
                crate::verified_keystore::ARGON2_PROFILE_CUSTOM,
                m_cost_kib,
                t_cost,
                p_cost,
            ),
        };
        let gate = crate::verified_keystore::VerifiedKeystoreGateMachine::try_new(
            false,
            ARGON2_MIN_M_COST_KIB,
        )
        .ok_or(KeystoreError::WeakArgon2Params {
            m_cost_kib: m_in,
            t_cost: t_in,
            p_cost: p_in,
        })?;
        gate.validate_argon2_costs(profile_kind, m_in, t_in, p_in)
            .ok_or(KeystoreError::WeakArgon2Params {
                m_cost_kib: m_in,
                t_cost: t_in,
                p_cost: p_in,
            })
    }
    /// Converts this profile into validated [`argon2::Params`] with a 32-byte output length.
    pub fn to_argon2_params(self) -> Result<Params, KeystoreError> {
        let (m_cost_kib, t_cost, p_cost) = self.validated_costs()?;
        Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|e| KeystoreError::Argon2(e.to_string()))
    }
}

/// Derives `K_net_daemon` for mounting Zone 3 (always-on locked-state daemon & symbiosome store)
pub fn derive_net_daemon_key(k_daemon_seal: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(NET_DAEMON_KDF_CONTEXT, k_daemon_seal))
}

/// Derives `K_pw` from a user passphrase and 32-byte salt using Argon2id v0x13.
pub fn derive_passphrase_key(
    passphrase: &[u8],
    salt_32: &[u8; 32],
    profile: Argon2Profile,
) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let params = profile.to_argon2_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut k_pw = Zeroizing::new([0u8; 32]);
    argon2.hash_password_into(passphrase, salt_32, &mut *k_pw).map_err(|e| KeystoreError::Argon2(e.to_string()))?;
    Ok(k_pw)
}

/// Derives `K_vault_master` authorized by consuming a move-only [`crate::verified_keystore::SplitKeyMasterPermit`],
/// returning `(k_vault_master, attestation_tier_code, trust_ceiling_q32)`.
#[must_use]
pub fn derive_vault_master_key_permitted(
    k_plat: &[u8; 32],
    k_pw: &[u8; 32],
    permit: crate::verified_keystore::SplitKeyMasterPermit,
) -> (Zeroizing<[u8; 32]>, u8, u32) {
    assert!(
        permit.argon2_m_cost_kib() >= ARGON2_MIN_M_COST_KIB,
        "SplitKeyMasterPermit requires Argon2id m_cost_kib >= 8 MiB"
    );
    let expected_tier = permit.tier_code();
    let expected_tau = permit.trust_ceiling_q32();
    let (tier_code, trust_ceiling_q32) = permit.consume_master_permit();
    debug_assert_eq!(
        (tier_code, trust_ceiling_q32),
        (expected_tier, expected_tau)
    );
    let mut concat = Zeroizing::new([0u8; 64]);
    concat[..32].copy_from_slice(k_plat);
    concat[32..].copy_from_slice(k_pw);
    (
        Zeroizing::new(blake3::derive_key(VAULT_MASTER_KDF_CONTEXT, &*concat)),
        tier_code,
        trust_ceiling_q32,
    )
}

/// Derives `K_vault_master` from the platform-unsealed hardware/keystore secret `K_plat`
/// and Argon2id passphrase secret `K_pw` via the formally verified split-key permit gate.
pub fn derive_vault_master_key(k_plat: &[u8; 32], k_pw: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut gate = crate::verified_keystore::VerifiedKeystoreGateMachine::new_for_platform(false);
    let presence_seal = gate
        .admit_verified_presence_unlock(k_plat.len() == 32, true, 0)
        .expect("split-key vault master derivation requires 32-byte K_plat");
    let cred_seal = gate
        .verify_and_ratchet_cred(true, false, false, false, false, 0, 0)
        .expect("unlinked software baseline seal must succeed");
    let permit = gate
        .mint_split_key_master_permit(
            presence_seal,
            cred_seal,
            k_plat.len() == 32,
            k_pw.len() == 32,
            ARGON2_MIN_M_COST_KIB,
        )
        .expect("split-key vault master derivation requires both 32-byte K_plat and K_pw");
    let (key, _, _) = derive_vault_master_key_permitted(k_plat, k_pw, permit);
    key
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn kani_argon2_weak_floor_enforced() {
        assert_eq!(Argon2Profile::Desktop.validated_costs().ok(), Some((262_144, 3, 4)));
        assert_eq!(Argon2Profile::Mobile.validated_costs().ok(), Some((65_536, 3, 4)));
        let m: u32 = kani::any();
        let t: u32 = kani::any();
        let p: u32 = kani::any();
        let res = Argon2Profile::BoundedCustom { m_cost_kib: m, t_cost: t, p_cost: p }.validated_costs();
        let ok = m >= ARGON2_MIN_M_COST_KIB && t >= ARGON2_MIN_T_COST && (ARGON2_MIN_P_COST..=Params::MAX_P_COST).contains(&p) && m >= p.saturating_mul(8);
        assert_eq!(res.is_ok(), ok);
    }
}
