// SPDX-License-Identifier: AGPL-3.0-or-later
//! Curve25519 8-torsion-dirty Elligator2-X25519 key generation and Diffie-Hellman.

use core::fmt;
use curve25519_dalek::{montgomery::MontgomeryPoint, scalar::clamp_integer};
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng, UnwrapErr};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Length in bytes of a Curve25519 representative, u-coordinate, or scalar.
pub const X25519_LEN: usize = elligator2::LEN;

/// An ephemeral or static Curve25519 keypair whose public key is torsion-dirty
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DirtyX25519Keypair {
    pub clamped_secret: Zeroizing<[u8; X25519_LEN]>,
    #[zeroize(skip)]
    pub wire_representative: [u8; X25519_LEN],
    #[zeroize(skip)]
    pub decoded_u_point: [u8; X25519_LEN],
}

impl fmt::Debug for DirtyX25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirtyX25519Keypair").field("clamped_secret", &"[REDACTED]")
            .field("wire_representative", &hex::encode(self.wire_representative))
            .field("decoded_u_point", &hex::encode(self.decoded_u_point)).finish()
    }
}

impl DirtyX25519Keypair {
    /// Deterministically generate a torsion-dirty Elligator2-X25519 keypair from
    pub fn from_seed(seed_64b: &[u8; 64]) -> Result<Self, CryptoError> {
        let rng_seed = Zeroizing::new(blake3::derive_key("mycelium-v1-dirty-x25519-keygen", seed_64b));
        let mut rng = ChaCha20Rng::from_seed(*rng_seed);
        for _ in 0..16 {
            if let Some(hidden) = elligator2::generate(&mut rng) { return Ok(Self::from_hidden(&hidden)); }
        }
        Err(CryptoError::Elligator2GenerationFailed)
    }
    /// Generate a fresh torsion-dirty Elligator2-X25519 keypair from `rng`.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self, CryptoError> {
        let hidden = elligator2::generate(rng).ok_or(CryptoError::Elligator2GenerationFailed)?;
        Ok(Self::from_hidden(&hidden))
    }
    /// Generate a fresh torsion-dirty Elligator2-X25519 keypair from the OS CSPRNG.
    pub fn generate_os() -> Result<Self, CryptoError> {
        let mut rng = UnwrapErr(SysRng);
        Self::generate(&mut rng)
    }
    fn from_hidden(hidden: &elligator2::HiddenKey) -> Self {
        let clamped_secret = Zeroizing::new(clamp_integer(*hidden.secret_bytes()));
        let wire_representative = *hidden.representative();
        let decoded_u_point = *hidden.point();
        Self { clamped_secret, wire_representative, decoded_u_point }
    }
}

/// Decode a 32-byte wire Elligator2 representative back into its canonical
#[must_use]
pub fn decode_elligator2_representative(rep: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    elligator2::from_representative(rep)
}

/// Perform clamped Curve25519 Diffie-Hellman between `clamped_secret` and a
pub fn dirty_x25519_dh(
    clamped_secret: &[u8; X25519_LEN],
    peer_decoded_u: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; X25519_LEN]>, CryptoError> {
    let ss = Zeroizing::new(MontgomeryPoint(*peer_decoded_u).mul_clamped(*clamped_secret).to_bytes(),
    );
    if bool::from(ss.ct_eq(&[0u8; X25519_LEN])) { return Err(CryptoError::LowOrderPoint); }
    Ok(ss)
}

/// Returns `true` iff `u_bytes` is a valid Curve25519 Montgomery u-coordinate
#[must_use]
pub fn is_montgomery_u(u_bytes: &[u8; X25519_LEN]) -> bool { elligator2::is_montgomery_u(u_bytes) }
