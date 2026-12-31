#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Cross-Layer Four-Zone Sovereign Vault for Mycelium (`mycelium-vault`).

pub mod chained_wal;
pub mod engine;
pub mod error;
pub mod page_store;
pub mod verified_vault;
pub mod zone0_enclave;
pub mod zone1_db;
pub mod zone2_cas;
pub mod zone3_daemon;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use chained_wal::{
    ChainedAeadWal, DEFAULT_WAL_MAX_BYTES, DEFAULT_WAL_MAX_FRAMES, MAX_WAL_REPLAY_BYTES,
    MAX_WAL_REPLAY_FRAMES, ReplayedWalToken, WAL_AAD_DOMAIN, WAL_FILE_HEADER_BYTES,
    WAL_FILE_HEADER_MAGIC, WAL_FRAME_HEADER_BYTES, WAL_MAGIC, WAL_TAG_BYTES, sync_parent_dir,
    write_atomic_with_dir_sync, zeroize_and_remove_file,
};
pub use engine::{UnlockReport, VaultEngine};
pub use verified_vault::{
    VaultUnlockWitness, VerifiedChainedWalMachine, VerifiedFourZoneVaultMachine,
    VerifiedVaultMountMode, WAL_MAX_FRAME_PLAINTEXT_BYTES, WAL_MIN_QUANTUM_BYTES,
    Zone012AccessPermit, wal_quantum_padded_len, wal_should_compact, wal_verify_monotonic_seq,
};
pub use error::VaultError;
pub use page_store::{
    EncryptedPageBackend, EncryptedPageHeader, META_PAGE_ID, PAGE_HEADER_BYTES, PAGE_MAGIC,
    PAGE_PAYLOAD_BYTES, PAGE_TAG_BYTES, PageHeaderError, PageRole, VAULT_PAGE_BYTES,
    ZONE1_PAGES_KDF_CONTEXT, derive_zone1_pages_key, open_page, seal_page, verify_raw_vault_file,
};
pub use zone0_enclave::{
    INBOX_KEM_EK_LEN, INBOX_KEM_SUITE, INBOX_ROTATION_PERIOD_SECS, MAX_ZONE0_EDGE_KEYS,
    MAX_ZONE0_SESSION_KEYS, PublicInboxKey, Zone0Enclave, generate_weekly_inbox_keypair,
    generate_weekly_inbox_keypair_from_seed, inbox_epoch_week,
};
pub use zone1_db::{
    ContactEntry, ExternalCasMeta, InlineCasEntry, ResourceId, ZONE1_FTS_KDF_CONTEXT, Zone1Db,
};
pub use zone2_cas::{
    CAS_AEAD_TAG_BYTES, CAS_BAO_CHUNK_LOG, CAS_CHUNK_NONCE_CONTEXT, CAS_CIPHERTEXT_GROUP_BYTES,
    CAS_INLINE_THRESHOLD, CAS_PLAINTEXT_CHUNK_BYTES, CasPutOutcome, ZONE2_FILENAME_MASK_CONTEXT,
    Zone2Cas, cas_chunk_aad, cas_chunk_nonce, encrypt_cas_chunks, next_dyadic_tier,
    verify_and_decrypt_cas_slice,
};
pub use zone3_daemon::{
    ECVRF_AUDIT_DOMAIN, EcvrfAuditResponse, MAX_ZONE3_DRAIN_BATCH, MAX_ZONE3_SPOOL_FILES,
    MYCBAO_HEADER_BYTES, MYCBAO_HEADER_MAGIC, MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_LOG,
    MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC, MYCBAO11_MAX_TOTAL_LEN, SYMBIOSOME_CHUNK_LOG,
    SYMBIOSOME_GROUP_BYTES, SealedDaemonBlob, SealedInbox, SealedInboxEnvelope,
    SymbiosomeShardStore, VerifiedBaoChunkResponse, ZONE3_NODE_IDENTITY_AAD, Zone3DaemonStore,
    build_ecvrf_audit_alpha, decode_mycb_header, encode_mycb_header, seal_envelope_to_inbox,
    verify_bao_chunk_response, verify_ecvrf_audit_response,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_encrypted_page_header_roundtrip() {
        let vault_epoch: u64 = kani::any();
        let page_id: u64 = kani::any();
        let tx_generation: u64 = kani::any();
        let nonce_salt: u64 = kani::any();
        let btree_depth: u8 = kani::any();
        let role_raw: u8 = kani::any();
        let role = match PageRole::from_byte(role_raw) {
            Ok(r) => r,
            Err(_) => {
                let mut bad = EncryptedPageHeader::new(vault_epoch, page_id, tx_generation, nonce_salt,
                    btree_depth, PageRole::Leaf);
                bad.page_role = role_raw;
                let encoded = bad.to_bytes();
                assert!(EncryptedPageHeader::from_bytes(&encoded).is_err());
                return;
            }
        };
        let hdr = EncryptedPageHeader::new(vault_epoch, page_id, tx_generation, nonce_salt, btree_depth, role);
        let bytes = hdr.to_bytes();
        let decoded = EncryptedPageHeader::from_bytes(&bytes).expect("valid header round-trips");
        assert_eq!(hdr, decoded);
    }
    #[kani::proof]
    fn prove_192bit_nonce_uniqueness() {
        let page_id_1: u64 = kani::any();
        let page_id_2: u64 = kani::any();
        let tx_gen_1: u64 = kani::any();
        let tx_gen_2: u64 = kani::any();
        let salt_1: u64 = kani::any();
        let salt_2: u64 = kani::any();
        kani::assume(tx_gen_1 != tx_gen_2);
        let h1 = EncryptedPageHeader::new(1, page_id_1, tx_gen_1, salt_1, 0, PageRole::Leaf);
        let h2 = EncryptedPageHeader::new(1, page_id_2, tx_gen_2, salt_2, 0, PageRole::Leaf);
        assert_ne!(h1.nonce(), h2.nonce());
    }
    #[kani::proof]
    fn prove_next_dyadic_tier_bounds() {
        let len: u64 = kani::any();
        kani::assume(len <= (1u64 << 62));
        let tier = next_dyadic_tier(len);
        assert!(len <= tier);
        assert!(u128::from(tier) <= (u128::from(len) * 3) / 2);
        if len >= 65_536 {
            assert!(tier >= 65_536);
            assert!(tier.is_power_of_two() || (tier % 3 == 0 && (tier / 3).is_power_of_two()));
            assert!((u128::from(tier - len) * 3) <= u128::from(tier));
        }
    }
    #[kani::proof]
    fn prove_mycb_header_roundtrip() {
        let total_len: u64 = kani::any();
        let chunk_log: u8 = kani::any();
        let res = encode_mycb_header(total_len, chunk_log);
        if total_len > ((1u64 << 56) - 1) {
            assert!(res.is_err());
        } else {
            let Ok(hdr) = res else {
                panic!("encode failed");
            };
            let dec = decode_mycb_header(&hdr);
            if chunk_log <= bao_tree::BlockSize::MAX.chunk_log() {
                let Ok((d_len, d_log)) = dec else {
                    panic!("decode failed");
                };
                assert!(d_len == total_len && d_log == chunk_log);
            } else {
                assert!(dec.is_err());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use mycelium_crypto::{EcvrfKeypair, PeerId, UserRootId};
    use mycelium_keystore::{ Argon2Profile, PresenceMethod, SealedHostKeyringProvider, UserPresenceToken };
    use redb::{ReadableDatabase, ReadableTable, TableDefinition};
    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempVaultDir(PathBuf);
    impl TempVaultDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("mycelium-vault-{label}-{}-{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempVaultDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    fn fast_profile() -> Argon2Profile {
        Argon2Profile::BoundedCustom { m_cost_kib: 8_192, t_cost: 1, p_cost: 1 }
    }
    #[test]
    fn encrypted_page_backend_acid_and_tamper_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let dir = TempVaultDir::new("pages");
        let db_path = dir.path().join("vault.redb");
        let k_right = [0x42u8; 32];
        let table_def: TableDefinition<&str, &[u8]> = TableDefinition::new("test_kv");
        {
            let db = redb::Database::builder()
                .create_with_backend(EncryptedPageBackend::open_or_create(&db_path, &k_right, 1).unwrap()).unwrap();
            let wtx = db.begin_write().unwrap();
            {
                let mut t = wtx.open_table(table_def).unwrap();
                for i in 0..32u32 {
                    t.insert(format!("entry-{i:04}").as_str(), vec![(i & 0xFF) as u8; 1_024].as_slice()).unwrap();
                }
            }
            wtx.commit().unwrap();
        }
        assert!(verify_raw_vault_file(&db_path, &k_right, 1).unwrap() >= 3);
        assert!(matches!(EncryptedPageBackend::open_or_create(&db_path, &[0x99; 32], 1), Err(VaultError::PageAuthenticationFailed { .. })));
        assert!(matches!(EncryptedPageBackend::open_or_create(&db_path, &k_right, 2), Err(VaultError::PageEpochMismatch { expected: 2, actual: 1 })));
        {
            let db = redb::Database::builder()
                .create_with_backend(EncryptedPageBackend::open_or_create(&db_path, &k_right, 1).unwrap()).unwrap();
            let rtx = db.begin_read().unwrap();
            let t = rtx.open_table(table_def).unwrap();
            assert_eq!(t.get("entry-0007").unwrap().unwrap().value(), vec![7u8; 1_024].as_slice());
        }
        let swapped = dir.path().join("swapped.redb");
        std::fs::copy(&db_path, &swapped).unwrap();
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&swapped).unwrap();
            let (mut p1, mut p2) = ([0u8; VAULT_PAGE_BYTES], [0u8; VAULT_PAGE_BYTES]);
            f.seek(SeekFrom::Start(VAULT_PAGE_BYTES as u64)).unwrap();
            f.read_exact(&mut p1).unwrap();
            f.read_exact(&mut p2).unwrap();
            f.seek(SeekFrom::Start(VAULT_PAGE_BYTES as u64)).unwrap();
            f.write_all(&p2).unwrap();
            f.write_all(&p1).unwrap();
        }
        assert!(matches!(verify_raw_vault_file(&swapped, &k_right, 1), Err(VaultError::PageAuthenticationFailed { .. })));
    }
    #[test]
    fn four_zone_vault_lifecycle_locked_ecvrf_fts_cas_and_rotation_e2e() {
        let dir = TempVaultDir::new("lifecycle");
        let (ks_dir, vault_dir) = (dir.path().join("ks"), dir.path().join("vault"));
        let (pin, pw, binding) = (b"pin", b"correct-horse-battery", b"host-binding");
        let ks1 = SealedHostKeyringProvider::open_or_init_with_binding(&ks_dir, binding, pin).unwrap();
        let presence = UserPresenceToken::with_secret(PresenceMethod::Pin, pin);
        let t0 = 1_760_000_000u64;
        let ek_inbox = {
            let mut eng = VaultEngine::boot_daemon_only(&vault_dir, ks1).unwrap();
            let rep = eng.unlock_at(&presence, pw, fast_profile(), t0).unwrap();
            let mut root_sk = vec![0xAAu8; 64];
            eng.zone0_mut().unwrap().set_root_signing_key(&mut root_sk).unwrap();
            assert!(root_sk.iter().all(|&b| b == 0));
            eng.zone3().save_transport_identity(b"l1-id").unwrap();
            eng.zone3().save_routing_table(b"rt-blob").unwrap();
            eng.lock_on_screen_off().unwrap();
            rep.public_inbox_key.ek_inbox
        };
        let ks2 = SealedHostKeyringProvider::open_or_init_with_binding(&ks_dir, binding, pin).unwrap();
        let mut eng = VaultEngine::boot_daemon_only(&vault_dir, ks2).unwrap();
        assert!(matches!(eng.zone1(), Err(VaultError::VaultLocked)));
        assert_eq!(eng.zone3().load_transport_identity().unwrap().unwrap().as_slice(), b"l1-id");
        assert_eq!(eng.zone3().load_routing_table().unwrap().unwrap().as_slice(), b"rt-blob");
        let env = seal_envelope_to_inbox(&ek_inbox, b"offline-dm").unwrap();
        eng.spool_inbound_while_locked(&env).unwrap();
        let vrf = EcvrfKeypair::from_device_master_seed(&[0x55u8; 32]);
        let cid = [0x33u8; 32];
        let shard_ct = vec![0x7Eu8; 50_000];
        let root = eng.zone3().symbiosome().store_shard(cid, &shard_ct, None).unwrap();
        let (pi, _) = vrf.prove(&build_ecvrf_audit_alpha(42_000, &cid)).unwrap();
        let audit = eng.answer_ecvrf_audit(vrf.public_key(), 42_000, &cid, &pi).unwrap();
        assert!(!verify_ecvrf_audit_response(vrf.public_key(), &pi, &root, &audit).unwrap().is_empty());
        let unlock_rep = eng.unlock_at(&presence, pw, fast_profile(), t0).unwrap();
        assert_eq!(unlock_rep.drained_messages, vec![b"offline-dm".to_vec()]);
        let z1 = eng.zone1().unwrap();
        let contact = ContactEntry {
            peer_id: PeerId([0xA1; 32]), user_root_id: UserRootId([0xA0; 32]),
            display_name: "Alice".into(), pinned_vk: vec![0x11; 96], suite_id: 0x01,
            friendship_edge_gen: 1, trust_score_q32: 0x4000_0000, metadata_cbor: vec![1],
        };
        z1.put_contact(&contact).unwrap();
        assert_eq!(z1.get_contact(&PeerId([0xA1; 32])).unwrap(), Some(contact));
        z1.index_document(&[0x01; 32], "Alice Wonderland secret garden").unwrap();
        assert_eq!(z1.search_trigrams("wonder").unwrap(), vec![[0x01; 32]]);
        let k_obj = [0x72u8; 32];
        let large_pt: Vec<u8> = (0..80_000usize).map(|i| (i & 0xFF) as u8).collect();
        let out = eng.put_cas_object(&k_obj, &large_pt).unwrap();
        let path = out.disk_path.unwrap();
        assert_eq!(eng.read_cas_verified_range(&out.bao_root, &k_obj, 16_000, 20_000).unwrap().as_slice(), &large_pt[16_000..36_000]);
        let mut raw_cas = std::fs::read(&path).unwrap();
        raw_cas[20_000] ^= 0xFF;
        std::fs::write(&path, &raw_cas).unwrap();
        assert!(eng.read_cas_verified_range(&out.bao_root, &k_obj, 0, 80_000).is_err());
        eng.lock_on_screen_off().unwrap();
        let raw_redb = std::fs::read(vault_dir.join("vault.redb")).unwrap();
        assert!(!raw_redb.windows(5).any(|w| w == b"Alice"));
        let next_wk = t0 + INBOX_ROTATION_PERIOD_SECS + 10;
        let rot = eng.unlock_at(&presence, pw, fast_profile(), next_wk).unwrap();
        assert!(rot.rotated_inbox_key);
        let late_env = seal_envelope_to_inbox(&ek_inbox, b"late").unwrap();
        eng.lock_on_screen_off().unwrap();
        eng.spool_inbound_while_locked(&late_env).unwrap();
        assert_eq!(eng.unlock_at(&presence, pw, fast_profile(), next_wk + 5).unwrap().drained_messages, vec![b"late".to_vec()]);
    }
}
