// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for `mycelium-caps`.

use thiserror::Error;

/// Errors returned by capability graph, edge wrap-box, LKH, and batch feed operations.
#[derive(Debug, Error)]
pub enum CapsError {
    #[error("crypto error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("vault error: {0}")] Vault(#[from] mycelium_vault::VaultError),
    #[error("CBOR encode error: {0}")] CborEncode(String),
    #[error("CBOR decode error: {0}")] CborDecode(String),
    #[error("invalid root grant: {0}")] InvalidRootGrant(&'static str),
    #[error("parent grant lacks RIGHT_RESHARE")]
    MissingReshareRight,
    #[error("privilege escalation: child rights {child_rights:#06x} exceed parent {parent_rights:#06x}")]
    PrivilegeEscalation {
        parent_rights: u16,
        child_rights: u16,
    },
    #[error("max_depth exceeded: depth {depth} > max_depth {max_depth}")]
    MaxDepthExceeded {
        depth: u8,
        max_depth: u8,
    },
    #[error("invalid depth: expected {expected}, got {actual}")]
    InvalidDepth {
        expected: u8,
        actual: u8,
    },
    #[error("parent_grant_hash mismatch")]
    InvalidParentLink,
    #[error("issuer_id does not match parent grantee_id")]
    IssuerMismatch,
    #[error("resource_id mismatch")]
    ResourceMismatch,
    #[error("grant expired at {expires_unix_s} (now = {now_unix_s})")]
    GrantExpired {
        expires_unix_s: u64,
        now_unix_s: u64,
    },
    #[error("invalid signature on {0}")] InvalidSignature(&'static str),
    #[error("grant or ancestor revoked: {grant_hash:?}")]
    GrantRevoked {
        grant_hash: [u8; 32],
    },
    #[error("revoker is not an authorized ancestor issuer")]
    UnauthorizedRevoker,
    #[error("empty capability chain proof")]
    EmptyChain,
    #[error("referenced grant not found in CapControlLog")]
    GrantNotFound,
    #[error("unknown verifying key for peer {0:?}")]
    UnknownSignerKey([u8; 32]),
    #[error("EdgeKeyWrapBox decryption failed")]
    WrapBoxDecryptFailed,
    #[error("invalid audience ring byte: {0:#04x}")] InvalidAudienceRing(u8),
    #[error("invalid LKH tree: {0}")] InvalidLkhTree(&'static str),
    #[error("batch mismatch: {0}")] BatchMismatch(&'static str),
    #[error("invalid PQ TreeKEM group: {0}")] InvalidTreeKemGroup(&'static str),
    #[error(
        "PQ TreeKEM base epoch mismatch: expected {expected_base_epoch}, got {got_base_epoch}"
    )]
    TreeKemEpochMismatch {
        expected_base_epoch: u64,
        got_base_epoch: u64,
    },
    #[error("PQ TreeKEM path secret decapsulation failed")]
    TreeKemDecapsFailed,
    #[error("PQ TreeKEM confirmation tag or public key mismatch")]
    TreeKemConfirmationFailed,
    #[error(
        "horizon epoch not monotonic: new {new_horizon_epoch} <= prev {prev_horizon_epoch}"
    )]
    HorizonEpochNotMonotonic {
        prev_horizon_epoch: u64,
        new_horizon_epoch: u64,
    },
    #[error(
        "insufficient horizon quorum: {valid_cosigners} valid co-signers for {member_count} circle members (< 2/3)"
    )]
    InsufficientHorizonQuorum {
        valid_cosigners: usize,
        member_count: usize,
    },
    #[error(
        "sender ratchet preimage chain depth exhausted at {max_depth} messages; rotate scope epoch before sealing"
    )]
    ChainDepthExhausted {
        max_depth: u64,
    },
    #[error("capability/ratchet table capacity exhausted for {collection} (max {max})")]
    CapacityExhausted {
        collection: &'static str,
        max: usize,
    },
}
