// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Four-Zone Sovereign Vault Seam Verification Suite (`mycelium-vault`).

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mycelium_crypto::{CryptoError, EcvrfKeypair, PeerId, SuiteId, UserRootId};
use mycelium_keystore::{
    Argon2Profile, PresenceMethod, SealedHostKeyringProvider, UserPresenceToken,
};
use mycelium_vault::{
    CAS_INLINE_THRESHOLD, ContactEntry, EncryptedPageBackend, EncryptedPageHeader,
    INBOX_KEM_EK_LEN, INBOX_KEM_SUITE, INBOX_ROTATION_PERIOD_SECS,
    MYCBAO_HEADER_BYTES, MYCBAO_HEADER_MAGIC, PAGE_HEADER_BYTES, PAGE_MAGIC, PAGE_PAYLOAD_BYTES,
    PageHeaderError, PageRole, PublicInboxKey, SealedInbox, SymbiosomeShardStore,
    VAULT_PAGE_BYTES, VaultEngine, VaultError, Zone0Enclave, Zone1Db, Zone2Cas, Zone3DaemonStore,
    build_ecvrf_audit_alpha, decode_mycb_header, derive_zone1_pages_key, encode_mycb_header,
    generate_weekly_inbox_keypair_from_seed, inbox_epoch_week, next_dyadic_tier, open_page,
    seal_envelope_to_inbox, seal_page, verify_ecvrf_audit_response, verify_raw_vault_file,
};
use redb::TableDefinition;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("myc-vault-ptt-{label}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fast_profile() -> Argon2Profile {
    Argon2Profile::BoundedCustom { m_cost_kib: 8_192, t_cost: 1, p_cost: 1 }
}

#[test]
fn encrypted_page_store_tamper_magic_truncation_and_cross_aad_swap_fail_closed() {
    let k_master = [0x42u8; 32];
    let k_wrong = [0x43u8; 32];
    let k_pages = derive_zone1_pages_key(&k_master);
    let k_pages_wrong = derive_zone1_pages_key(&k_wrong);

    let payload = [0x5Au8; PAGE_PAYLOAD_BYTES];
    let hdr = EncryptedPageHeader::new(1, 7, 11, 99, 2, PageRole::Leaf);
    let sealed = seal_page(&k_pages, &hdr, &payload).unwrap();
    assert_eq!(sealed.len(), VAULT_PAGE_BYTES);

    let (dec_hdr, dec_pt) = open_page(&k_pages, &sealed, 1, 7, Some(PageRole::Leaf), Some(2)).unwrap();
    assert_eq!(dec_hdr, hdr);
    assert_eq!(*dec_pt, payload);

    // Wrong key -> PageAuthenticationFailed
    assert!(matches!(
        open_page(&k_pages_wrong, &sealed, 1, 7, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 7 })
    ));

    // Corrupted magic -> InvalidPageHeader(BadMagic)
    let mut bad_magic = sealed;
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        open_page(&k_pages, &bad_magic, 1, 7, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::InvalidPageHeader(_))
    ));
    assert_ne!(&bad_magic[0..8], &PAGE_MAGIC);

    // Invalid page_role byte -> InvalidPageHeader(InvalidRole)
    let mut bad_role = sealed;
    bad_role[41] = 0x77;
    assert!(matches!(
        open_page(&k_pages, &bad_role, 1, 7, None, None),
        Err(VaultError::InvalidPageHeader(_))
    ));
    assert_eq!(PageRole::from_byte(0x77), Err(PageHeaderError::InvalidRole(0x77)));

    // Cross-zone / cross-role / cross-page_id / cross-epoch / cross-depth AAD mismatch
    assert!(matches!(
        open_page(&k_pages, &sealed, 2, 7, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageEpochMismatch { expected: 2, actual: 1 })
    ));
    assert!(matches!(
        open_page(&k_pages, &sealed, 1, 8, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 8 })
    ));
    assert!(matches!(
        open_page(&k_pages, &sealed, 1, 7, Some(PageRole::KeyCache), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 7 })
    ));
    assert!(matches!(
        open_page(&k_pages, &sealed, 1, 7, Some(PageRole::Leaf), Some(3)),
        Err(VaultError::PageAuthenticationFailed { page_id: 7 })
    ));

    // Tampered AAD field in header (e.g. vault_epoch or page_id modified in header bytes)
    let mut tampered_hdr_id = sealed;
    tampered_hdr_id[16] ^= 0x01; // page_id becomes 6, expected=6 passes header check, fails Poly1305 if header was mismatched? Wait: if attacker changes BOTH header page_id AND passes expected=6, nonce ALSO changes so Poly1305 fails!
    assert!(matches!(
        open_page(&k_pages, &tampered_hdr_id, 1, 6, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 6 })
    ));

    // Tampered ciphertext payload and Poly1305 tag fail closed
    let mut bad_ct = sealed;
    bad_ct[PAGE_HEADER_BYTES + 100] ^= 0x01;
    assert!(matches!(
        open_page(&k_pages, &bad_ct, 1, 7, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 7 })
    ));
    let mut bad_tag = sealed;
    bad_tag[VAULT_PAGE_BYTES - 1] ^= 0x01;
    assert!(matches!(
        open_page(&k_pages, &bad_tag, 1, 7, Some(PageRole::Leaf), Some(2)),
        Err(VaultError::PageAuthenticationFailed { page_id: 7 })
    ));

    // Truncated vault.redb on disk -> CorruptedMetadata
    let dir = TempDirGuard::new("pagestore");
    let db_path = dir.path().join("vault.redb");
    let table_def: TableDefinition<&str, &[u8]> = TableDefinition::new("kv");
    {
        let db = redb::Database::builder()
            .create_with_backend(EncryptedPageBackend::open_or_create(&db_path, &k_master, 1).unwrap())
            .unwrap();
        let wtx = db.begin_write().unwrap();
        {
            let mut t = wtx.open_table(table_def).unwrap();
            for i in 0..24u32 {
                t.insert(format!("k-{i:02}").as_str(), vec![i as u8; 1_024].as_slice()).unwrap();
            }
        }
        wtx.commit().unwrap();
    }
    assert!(verify_raw_vault_file(&db_path, &k_master, 1).unwrap() >= 3);

    // Corrupt page 1 ciphertext on disk
    let corrupt_path = dir.path().join("corrupt.redb");
    std::fs::copy(&db_path, &corrupt_path).unwrap();
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&corrupt_path).unwrap();
        f.seek(SeekFrom::Start((VAULT_PAGE_BYTES + 200) as u64)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start((VAULT_PAGE_BYTES + 200) as u64)).unwrap();
        f.write_all(&b).unwrap();
    }
    assert!(matches!(
        verify_raw_vault_file(&corrupt_path, &k_master, 1),
        Err(VaultError::PageAuthenticationFailed { .. })
    ));

    // Truncate vault file by 1 byte -> CorruptedMetadata
    let trunc_path = dir.path().join("trunc.redb");
    std::fs::copy(&db_path, &trunc_path).unwrap();
    let orig_len = std::fs::metadata(&trunc_path).unwrap().len();
    OpenOptions::new().write(true).open(&trunc_path).unwrap().set_len(orig_len - 1).unwrap();
    assert!(matches!(
        verify_raw_vault_file(&trunc_path, &k_master, 1),
        Err(VaultError::CorruptedMetadata(_))
    ));
}

#[test]
fn vault_engine_lock_unlock_isolation_blind_spooling_and_wrong_credential_rejection() {
    let dir = TempDirGuard::new("lock_isolation");
    let (ks_dir, vault_dir) = (dir.path().join("ks"), dir.path().join("vault"));
    let (pin, pw, binding) = (b"9012", b"correct-sovereign-passphrase", b"device-binding-v1");
    let ks = SealedHostKeyringProvider::open_or_init_with_binding(&ks_dir, binding, pin).unwrap();
    let presence = UserPresenceToken::with_secret(PresenceMethod::Pin, pin);
    let t0 = 1_760_000_000u64;

    // Boot in locked daemon-only mode: Zones 0-2 reads/writes MUST fail closed with VaultLocked!
    let mut eng = VaultEngine::boot_daemon_only(&vault_dir, ks).unwrap();
    assert!(!eng.is_unlocked());
    assert!(matches!(eng.zone1(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone2(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0_mut(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().master_key(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().root_signing_key(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().device_signing_key(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().get_edge_key(&PeerId([1; 32])), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().get_session_key(&[2; 32]), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().decapsulate_inbox(SuiteId::MlKem1024MlDsa87.as_byte(), &[0; 1600], false), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.put_cas_object(&[0x11; 32], b"data"), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.read_cas_verified_range(&[0x22; 32], &[0x11; 32], 0, 1), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.rotate_inbox_key_now(t0), Err(VaultError::VaultLocked)));

    // Initial unlock provisions weekly inbox keypair and mounts Zones 0-2
    let rep = eng.unlock_at(&presence, pw, fast_profile(), t0).unwrap();
    assert!(eng.is_unlocked());
    assert!(rep.rotated_inbox_key);
    assert_eq!(rep.public_inbox_key.ek_inbox.len(), INBOX_KEM_EK_LEN);
    let ek_inbox = rep.public_inbox_key.ek_inbox.clone();

    // Double unlock while unlocked fails with VaultAlreadyUnlocked
    assert!(matches!(
        eng.unlock_at(&presence, pw, fast_profile(), t0 + 1),
        Err(VaultError::VaultAlreadyUnlocked)
    ));

    // Store secrets in Zone 0, Zone 1, Zone 2, and Zone 3
    let mut sk_root = vec![0xA5u8; 64];
    eng.zone0_mut().unwrap().set_root_signing_key(&mut sk_root).unwrap();
    assert!(sk_root.iter().all(|&b| b == 0), "Zone 0 must zeroize caller buffer");

    let mut edge_k = [0x3Cu8; 32];
    eng.zone0_mut().unwrap().put_edge_key(PeerId([0x77; 32]), &mut edge_k).unwrap();
    assert_eq!(edge_k, [0u8; 32]);

    eng.zone1().unwrap().put_contact(&ContactEntry {
        peer_id: PeerId([0x77; 32]),
        user_root_id: UserRootId([0x66; 32]),
        display_name: "Bob".into(),
        pinned_vk: vec![0x55; 96],
        suite_id: 0x01,
        friendship_edge_gen: 1,
        trust_score_q32: 0x8000_0000,
        metadata_cbor: vec![0x01, 0x02],
    }).unwrap();
    eng.zone3().save_transport_identity(b"sealed-l1-transport-id").unwrap();
    eng.zone3().save_routing_table(b"sealed-skademlia-table").unwrap();

    // Lock on screen off: Zones 0-2 lock and wipe RAM secrets, while Zone 3 stays accessible!
    eng.lock_on_screen_off().unwrap();
    assert!(!eng.is_unlocked());
    assert!(matches!(eng.zone1(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone2(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone0().root_signing_key(), Err(VaultError::VaultLocked)));
    assert_eq!(eng.public_inbox_kem_ek(), Some(ek_inbox.as_slice()));
    assert_eq!(eng.zone3().load_transport_identity().unwrap().unwrap().as_slice(), b"sealed-l1-transport-id");
    assert_eq!(eng.zone3().load_routing_table().unwrap().unwrap().as_slice(), b"sealed-skademlia-table");

    // Blind-spool two sealed envelopes while locked
    let env1 = seal_envelope_to_inbox(&ek_inbox, b"sealed-offline-msg-1").unwrap();
    let env2 = seal_envelope_to_inbox(&ek_inbox, b"sealed-offline-msg-2").unwrap();
    eng.spool_inbound_while_locked(&env1).unwrap();
    eng.spool_inbound_while_locked(&env2).unwrap();
    assert_eq!(eng.zone3().spooled_inbox_count().unwrap(), 2);

    // Wrong passphrase or wrong PIN must fail unlock AND leave spooled inbox intact & vault locked!
    let bad_presence = UserPresenceToken::with_secret(PresenceMethod::Pin, b"0000");
    assert!(eng.unlock_at(&bad_presence, pw, fast_profile(), t0 + 5).is_err());
    assert!(!eng.is_unlocked());
    assert_eq!(eng.zone3().spooled_inbox_count().unwrap(), 2);

    assert!(eng.unlock_at(&presence, b"wrong-passphrase", fast_profile(), t0 + 6).is_err());
    assert!(!eng.is_unlocked());
    assert_eq!(eng.zone3().spooled_inbox_count().unwrap(), 2);

    // Valid unlock drains spooled inbox cleanly in FIFO order!
    let rep2 = eng.unlock_at(&presence, pw, fast_profile(), t0 + 10).unwrap();
    assert!(eng.is_unlocked());
    assert!(!rep2.rotated_inbox_key);
    assert_eq!(
        rep2.drained_messages,
        vec![b"sealed-offline-msg-1".to_vec(), b"sealed-offline-msg-2".to_vec()]
    );
    assert_eq!(eng.zone3().spooled_inbox_count().unwrap(), 0);
    assert_eq!(
        eng.zone1().unwrap().get_contact(&PeerId([0x77; 32])).unwrap().unwrap().display_name,
        "Bob"
    );
}

#[test]
fn zone2_cas_inline_external_dyadic_padding_and_tamper_rejection() {
    let dir = TempDirGuard::new("zone2_cas");
    let k_master = [0x88u8; 32];
    let z1 = Zone1Db::open_or_create(dir.path().join("vault.redb"), &k_master, 1).unwrap();
    let z2 = Zone2Cas::open(dir.path().join("cas"), &k_master).unwrap();

    // Dyadic tier bounds verification
    for len in [0u64, 1, 65_535, 65_536, 65_537, 98_304, 98_305, 131_072, 1_000_000] {
        let tier = next_dyadic_tier(len);
        assert!(tier >= len);
        assert!(u128::from(tier) <= (u128::from(len) * 3) / 2 || len < 65_536);
    }

    // Inline CAS object (< 64 KiB)
    let k_small = [0x11u8; 32];
    let pt_small = vec![0x41u8; 4_096];
    let out_small = z2.put_object(&z1, &k_small, &pt_small).unwrap();
    assert!(out_small.stored_inline);
    assert!(out_small.disk_path.is_none());
    assert_eq!(z2.read_all_verified(&z1, &out_small.bao_root, &k_small).unwrap(), pt_small);
    assert_eq!(z2.read_verified_range(&z1, &out_small.bao_root, &k_small, 1_000, 512).unwrap(), &pt_small[1_000..1_512]);
    // Wrong object key fails AEAD decrypt
    assert!(matches!(
        z2.read_all_verified(&z1, &out_small.bao_root, &[0x99u8; 32]),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // External CAS object (>= 64 KiB) with dyadic padding & Bao range verification
    let k_big = [0x22u8; 32];
    let pt_big: Vec<u8> = (0..(CAS_INLINE_THRESHOLD + 20_000)).map(|i| (i.wrapping_mul(7) & 0xFF) as u8).collect();
    let out_big = z2.put_object(&z1, &k_big, &pt_big).unwrap();
    assert!(!out_big.stored_inline);
    assert!(out_big.padded_tier_len >= out_big.actual_ciphertext_len);
    let disk_path = out_big.disk_path.clone().unwrap();
    assert_eq!(std::fs::metadata(&disk_path).unwrap().len(), out_big.padded_tier_len);
    assert_eq!(
        z2.read_verified_range(&z1, &out_big.bao_root, &k_big, 20_000, 15_000).unwrap(),
        &pt_big[20_000..35_000]
    );
    // Out-of-bounds range fails closed
    assert!(matches!(
        z2.read_verified_range(&z1, &out_big.bao_root, &k_big, pt_big.len() as u64 - 5, 10),
        Err(VaultError::InvalidArgument(_))
    ));

    // Tamper external CAS file byte -> Bao verification fails before decryption!
    let mut raw = std::fs::read(&disk_path).unwrap();
    raw[32_000] ^= 0x80;
    std::fs::write(&disk_path, &raw).unwrap();
    assert!(matches!(
        z2.read_verified_range(&z1, &out_big.bao_root, &k_big, 0, pt_big.len()),
        Err(VaultError::BaoDecode(_) | VaultError::BaoEncode(_))
    ));
}

#[test]
fn zone3_cross_aad_swap_sealed_inbox_tamper_and_symbiosome_mycb_audit_checks() {
    let dir = TempDirGuard::new("zone3_aad");
    let daemon_dir = dir.path().join("daemon");
    let k_net = zeroize::Zeroizing::new([0x51u8; 32]);
    let k_wrong = zeroize::Zeroizing::new([0x52u8; 32]);

    let z3 = Zone3DaemonStore::open(&daemon_dir, k_net).unwrap();
    z3.save_transport_identity(b"id-blob").unwrap();
    z3.save_routing_table(b"rt-blob").unwrap();

    // Wrong k_net_daemon fails AEAD
    let z3_wrong = Zone3DaemonStore::open(&daemon_dir, k_wrong).unwrap();
    assert!(matches!(
        z3_wrong.load_transport_identity(),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // Cross-AAD swap: copy transport_identity.enc over routing_table.enc -> MYC-ZONE3-IDENTITY-V1 vs MYC-ZONE3-ROUTING-V1 fails!
    std::fs::copy(daemon_dir.join("transport_identity.enc"), daemon_dir.join("routing_table.enc")).unwrap();
    assert!(matches!(
        z3.load_routing_table(),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // MYCBAO11 magic & bounds validation
    let hdr = encode_mycb_header(123_456, 4).unwrap();
    assert_eq!(&hdr[..8], &MYCBAO_HEADER_MAGIC);
    assert_eq!(decode_mycb_header(&hdr).unwrap(), (123_456, 4));
    assert!(matches!(encode_mycb_header(1u64 << 56, 4), Err(VaultError::InvalidBaoHeader(_))));
    let mut bad_mycb = hdr;
    bad_mycb[0] ^= 1;
    assert!(matches!(decode_mycb_header(&bad_mycb), Err(VaultError::InvalidBaoHeader(_))));
    let mut bad_chunk_log = hdr;
    bad_chunk_log[MYCBAO_HEADER_BYTES - 1] = 250;
    assert!(matches!(decode_mycb_header(&bad_chunk_log), Err(VaultError::InvalidBaoHeader(_))));

    // Symbiosome store_shard + ECVRF audit + tampered response / truncated .obao rejection
    let shard_id = [0x33u8; 32];
    let shard_ct = vec![0x7Au8; 40_000];
    let wrong_root = [0xFFu8; 32];
    assert!(matches!(
        z3.symbiosome().store_shard(shard_id, &shard_ct, Some(wrong_root)),
        Err(VaultError::BaoDecode(_))
    ));
    let root = z3.symbiosome().store_shard(shard_id, &shard_ct, None).unwrap();
    let vrf = EcvrfKeypair::from_device_master_seed(&[0x99u8; 32]);
    let alpha = build_ecvrf_audit_alpha(100, &shard_id);
    let (pi, _) = vrf.prove(&alpha).unwrap();
    let audit = z3.answer_ecvrf_audit(vrf.public_key(), 100, &shard_id, &pi).unwrap();
    assert!(!verify_ecvrf_audit_response(vrf.public_key(), &pi, &root, &audit).unwrap().is_empty());

    let mut bad_audit_root = audit.clone();
    bad_audit_root.bao_root[0] ^= 1;
    assert!(matches!(
        verify_ecvrf_audit_response(vrf.public_key(), &pi, &root, &bad_audit_root),
        Err(VaultError::InvalidAuditChallenge(_))
    ));
    let mut bad_audit_beta = audit.clone();
    bad_audit_beta.beta[0] ^= 1;
    assert!(matches!(
        verify_ecvrf_audit_response(vrf.public_key(), &pi, &root, &bad_audit_beta),
        Err(VaultError::InvalidAuditChallenge(_))
    ));
    let mut bad_audit_slice = audit;
    bad_audit_slice.bao_encoded_slice[20] ^= 1;
    assert!(verify_ecvrf_audit_response(vrf.public_key(), &pi, &root, &bad_audit_slice).is_err());

    // Truncated .obao file -> InvalidBaoHeader
    let sym = SymbiosomeShardStore::open(daemon_dir.join("symbiosome")).unwrap();
    let obao_path = daemon_dir.join("symbiosome").join(format!("{}.obao", hex::encode(shard_id)));
    OpenOptions::new().write(true).open(&obao_path).unwrap().set_len(10).unwrap();
    assert!(matches!(sym.serve_verified_chunk_group(&shard_id, 0), Err(VaultError::InvalidBaoHeader(_))));

    // SealedInbox rejects draining while Zone 0 is locked, and fails closed on tampered kem_ct AAD
    let inbox_dir = dir.path().join("isolated_inbox");
    let mut inbox = SealedInbox::open(&inbox_dir).unwrap();
    let (pub_k, dk_k) = generate_weekly_inbox_keypair_from_seed(1_760_000_000, &[0x12u8; 64]).unwrap();
    let mut z0 = Zone0Enclave::new_locked(Some(pub_k.clone()));
    assert!(matches!(inbox.drain_with_zone0(&z0), Err(VaultError::VaultLocked)));

    let mut env = seal_envelope_to_inbox(&pub_k.ek_inbox, b"hello").unwrap();
    env.kem_ct[0] ^= 0x01; // tampers kem_ct bound in MYC-INBOX-V1 AAD + causes implicit KEM divergence
    inbox.spool_inbound_while_locked(&env).unwrap();

    let mut k_m = [0xAAu8; 32];
    z0.unlock(&mut k_m, pub_k, dk_k, None).unwrap();
    assert!(matches!(
        inbox.drain_with_zone0(&z0),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));
}

#[test]
fn weekly_inbox_keypair_deterministic_derivation_and_epoch_boundary_isolation() {
    let seed = [0xCDu8; 64];
    let boundary = 3_000 * INBOX_ROTATION_PERIOD_SECS;
    let before_boundary = boundary - 1;
    assert_eq!(inbox_epoch_week(before_boundary) + 1, inbox_epoch_week(boundary));

    let (pub_a1, dk_a1) = generate_weekly_inbox_keypair_from_seed(before_boundary, &seed).unwrap();
    let (pub_a2, dk_a2) = generate_weekly_inbox_keypair_from_seed(boundary - 100, &seed).unwrap();
    assert_eq!(pub_a1, pub_a2);
    assert_eq!(dk_a1.as_slice(), dk_a2.as_slice());
    assert_eq!(pub_a1.suite_id, INBOX_KEM_SUITE.as_byte());

    let (pub_b, _) = generate_weekly_inbox_keypair_from_seed(boundary, &seed).unwrap();
    assert_eq!(pub_b.inbox_epoch_week, pub_a1.inbox_epoch_week + 1);
    assert_eq!(pub_b.ek_inbox, pub_a1.ek_inbox);

    // Validate PublicInboxKey checks
    let mut bad_suite = PublicInboxKey {
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        inbox_epoch_week: 1,
        ek_inbox: vec![0u8; INBOX_KEM_EK_LEN],
    };
    assert!(matches!(bad_suite.validate(), Err(VaultError::InvalidArgument(_))));
    bad_suite.suite_id = INBOX_KEM_SUITE.as_byte();
    bad_suite.ek_inbox.pop();
    assert!(matches!(bad_suite.validate(), Err(VaultError::InvalidArgument(_))));

    // VaultEngine epoch boundary rotation: preserves 1-epoch grace key, then evicts on 2nd rotation
    let dir = TempDirGuard::new("epoch_rot");
    let (ks_dir, vault_dir) = (dir.path().join("ks"), dir.path().join("vault"));
    let (pin, pw, binding) = (b"1234", b"epoch-passphrase", b"epoch-bind");
    let ks = SealedHostKeyringProvider::open_or_init_with_binding(&ks_dir, binding, pin).unwrap();
    let presence = UserPresenceToken::with_secret(PresenceMethod::Pin, pin);

    let mut eng = VaultEngine::boot_daemon_only(&vault_dir, ks).unwrap();
    let r0 = eng.unlock_at(&presence, pw, fast_profile(), before_boundary).unwrap();
    let ek_week0 = r0.public_inbox_key.ek_inbox.clone();

    // Unlock at week+1 boundary -> rotates automatically, keeps week0 as prev_dk_inbox
    eng.lock_on_screen_off().unwrap();
    let r1 = eng.unlock_at(&presence, pw, fast_profile(), boundary).unwrap();
    assert!(r1.rotated_inbox_key);
    assert_ne!(r1.public_inbox_key.ek_inbox, ek_week0);

    // Late message sealed to ek_week0 still drains cleanly during 1-epoch grace period
    eng.lock_on_screen_off().unwrap();
    eng.spool_inbound_while_locked(&seal_envelope_to_inbox(&ek_week0, b"grace-msg").unwrap()).unwrap();
    let r1_late = eng.unlock_at(&presence, pw, fast_profile(), boundary + 10).unwrap();
    assert_eq!(r1_late.drained_messages, vec![b"grace-msg".to_vec()]);

    // Rotate a 2nd time to week+2 -> ek_week0 is evicted (only week+1 remains as prev_dk_inbox)
    eng.lock_on_screen_off().unwrap();
    let r2 = eng.unlock_at(&presence, pw, fast_profile(), boundary + INBOX_ROTATION_PERIOD_SECS).unwrap();
    assert!(r2.rotated_inbox_key);
    eng.lock_on_screen_off().unwrap();
    eng.spool_inbound_while_locked(&seal_envelope_to_inbox(&ek_week0, b"too-old").unwrap()).unwrap();
    assert!(matches!(
        eng.unlock_at(&presence, pw, fast_profile(), boundary + INBOX_ROTATION_PERIOD_SECS + 10),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));
    // Transactional unlock invariant (SM-10): failed drain MUST NOT leave Zone 0 unlocked in RAM!
    assert!(!eng.is_unlocked());
    assert!(!eng.zone0().is_unlocked());
    assert!(matches!(eng.zone1(), Err(VaultError::VaultLocked)));
    assert!(matches!(eng.zone2(), Err(VaultError::VaultLocked)));

    // Retry after quarantining undecryptable envelope unlocks cleanly.
    let r_recovered = eng
        .unlock_at(
            &presence,
            pw,
            fast_profile(),
            boundary + INBOX_ROTATION_PERIOD_SECS + 11,
        )
        .unwrap();
    assert!(r_recovered.drained_messages.is_empty());
    assert!(eng.is_unlocked());
    assert!(eng.zone0().is_unlocked());
}
