#![forbid(unsafe_code)]
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use mycelium_caps::CapControlLog;
use mycelium_crypto::PeerId;
use mycelium_keystore::{
    ARGON2_MIN_M_COST_KIB, ARGON2_MIN_P_COST, ARGON2_MIN_T_COST, Argon2Profile,
};
use mycelium_node::{
    CircadianPhase, MAX_NODE_CAP_LOGS, MyceliumDeviceAs, NodeError, PersistedNodeIdentity,
    Zone3AutonomicDuty, detect_platform_keystore, run_cathedral_e2e_simulation,
};
use mycelium_vault::{VaultEngine, seal_envelope_to_inbox};

fn unique_test_dir(label: &str) -> std::path::PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "mycelium-node-int-{label}-{}-{ns}",
        std::process::id()
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cathedral_e2e_simulation_passes_all_8_layers() {
    let r = run_cathedral_e2e_simulation()
        .await
        .expect("fabric E2E simulation");
    assert!(r.mesh_3node_paired && r.mesh_multihop_delivered);
    assert_eq!(r.zone3_locked_inbox_spooled, 1);
    assert!(r.zone3_ecvrf_audit_verified && r.zone3_unlocked_inbox_drained_matches);
    assert_eq!(r.woronin_reversible_reclaimed_frames, 8);
    assert!(
        r.woronin_permanent_plug_triggered && r.wasm_fuel_consumed > 0 && r.wasm_unauthorized_blocked
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_circadian_lifecycle_and_zone3_autonomy() {
    let dir = unique_test_dir("circadian");
    let profile = Argon2Profile::BoundedCustom {
        m_cost_kib: ARGON2_MIN_M_COST_KIB,
        t_cost: ARGON2_MIN_T_COST,
        p_cost: ARGON2_MIN_P_COST,
    };
    let mut node = MyceliumDeviceAs::init(&dir, b"test-pw", profile)
        .await
        .unwrap();
    assert!(
        node.circadian_phase() == CircadianPhase::InteractiveUnlocked
            && node.is_unlocked()
            && node.check_invariant()
    );
    let ek_inbox = node.public_inbox_kem_ek().unwrap().to_vec();

    // Enforce bounded MAX_NODE_CAP_LOGS (256) hard-cap across public getters/transitions.
    let creator = node.user_root_id().0;
    for i in 0..MAX_NODE_CAP_LOGS {
        let mut rid = [0u8; 32];
        rid[..2].copy_from_slice(&(i as u16).to_le_bytes());
        node.insert_cap_log(rid, CapControlLog::new(rid, creator))
            .unwrap();
    }
    assert_eq!(node.cap_logs_len(), MAX_NODE_CAP_LOGS);
    let extra_rid = [0xEEu8; 32];
    assert!(matches!(
        node.insert_cap_log(extra_rid, CapControlLog::new(extra_rid, creator)),
        Err(NodeError::CapLogCapacityExceeded(MAX_NODE_CAP_LOGS))
    ));

    node.lock_on_screen_off().unwrap();
    assert!(
        node.circadian_phase() == CircadianPhase::ScreenOffLocked
            && !node.is_unlocked()
            && node.unlocked_secrets().is_none()
            && node.is_zone0_zeroized()
            && !node.is_zone1_mounted()
            && !node.is_zone2_mounted()
            && node
                .read_cas_verified_range(&[0u8; 32], &[0u8; 32], 0, 16)
                .is_err()
            && node.is_zone3_online()
            && node.is_duty_operational(Zone3AutonomicDuty::SybilControlHeartbeat)
            && node.check_invariant()
    );

    // Wrong-passphrase unlock must reject cleanly without split-brain.
    assert!(node.unlock(b"wrong-pw", profile).is_err());
    assert!(!node.is_unlocked());
    assert!(node.unlocked_secrets().is_none());
    assert!(!node.ceremony_pending());
    assert_eq!(node.circadian_phase(), CircadianPhase::ScreenOffLocked);
    assert!(node.check_invariant());

    let before = node.human_ceremony_count();
    node.run_zone3_autonomic_tick(Zone3AutonomicDuty::SybilControlHeartbeat, 1_700_100_000)
        .unwrap();
    assert!(node.latest_sybil_heartbeat().is_some());
    node.spool_inbound_while_locked(
        &seal_envelope_to_inbox(&ek_inbox, b"locked-inbox-msg").unwrap(),
    )
    .unwrap();
    node.run_zone3_autonomic_tick(Zone3AutonomicDuty::SealedInboxSpooler, 1_700_100_001)
        .unwrap();
    assert_eq!(node.tracked_spool_count(), 1);
    assert_eq!((node.human_ceremony_count(), node.manual_chores()), (before, 0));

    assert_eq!(
        node.unlock(b"test-pw", profile).unwrap(),
        vec![b"locked-inbox-msg".to_vec()]
    );
    assert!(
        node.circadian_phase() == CircadianPhase::InteractiveUnlocked
            && node.tracked_spool_count() == 0
            && node.autonomous_work_units() == 0
            && node.check_invariant()
    );

    let shutdown = Arc::new(Notify::new());
    let sd = Arc::clone(&shutdown);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        sd.notify_one();
    });
    assert_ne!(
        node.run_daemon("127.0.0.1:0", shutdown)
            .await
            .unwrap()
            .port(),
        0
    );
    assert_ne!(node.peer_id(), PeerId([0u8; 32]));
    drop(node);

    // Transactional post-unlock CAS failure rollback (SM-10): seal a corrupted `secrets_bao_root_hex`
    // into `node_identity.mycenc` on disk, boot locked, and unlock with the valid passphrase so
    // `vault.unlock_at` succeeds and CAS read fails — `MyceliumDeviceAs` MUST re-lock atomically!
    let enc_path = dir.join("node_identity.mycenc");
    let orig_enc = std::fs::read(&enc_path).unwrap();
    {
        let ks = detect_platform_keystore(&dir.join("keystore")).unwrap();
        let tmp_vault = VaultEngine::boot_daemon_only(dir.join("vault"), ks).unwrap();
        let pt = tmp_vault.zone3().open_node_identity_bytes(&orig_enc).unwrap();
        let mut tampered_id: PersistedNodeIdentity = ciborium::from_reader(pt.as_slice()).unwrap();
        tampered_id.secrets_bao_root_hex = "ff".repeat(32);
        let mut cbor_out = Vec::new();
        ciborium::into_writer(&tampered_id, &mut cbor_out).unwrap();
        let resealed = tmp_vault.zone3().seal_node_identity_bytes(&cbor_out).unwrap();
        std::fs::write(&enc_path, &resealed).unwrap();
    }
    let mut bad_cas_node = MyceliumDeviceAs::boot_locked(&dir).await.unwrap();
    assert_eq!(bad_cas_node.circadian_phase(), CircadianPhase::BootDaemonOnly);
    assert!(bad_cas_node.unlock(b"test-pw", profile).is_err());
    assert!(!bad_cas_node.is_unlocked());
    assert!(bad_cas_node.unlocked_secrets().is_none());
    assert!(!bad_cas_node.ceremony_pending());
    assert_eq!(bad_cas_node.circadian_phase(), CircadianPhase::BootDaemonOnly);
    assert!(bad_cas_node.check_invariant());
    drop(bad_cas_node);
    std::fs::write(&enc_path, &orig_enc).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_binary_subcommands_init_status_probe_udp_and_cohort_rejection() {
    let bin = env!("CARGO_BIN_EXE_mycelium");
    let (alice_dir, bob_dir) = (unique_test_dir("cli-alice"), unique_test_dir("cli-bob"));
    let (a_s, b_s) = (alice_dir.to_str().unwrap(), bob_dir.to_str().unwrap());

    let help_out =
        String::from_utf8_lossy(&Command::new(bin).arg("--help").output().unwrap().stdout)
            .into_owned();
    assert!(help_out.contains("simulate-cathedral") && help_out.contains("probe-udp"));
    assert!(
        !help_out.contains("myc://cohort/"),
        "unsupported cohort URI must not be advertised in --help"
    );
    assert!(
        String::from_utf8_lossy(&Command::new(bin).arg("--version").output().unwrap().stdout)
            .contains("mycelium")
    );
    assert!(
        Command::new(bin)
            .args(["init", "--data-dir", a_s, "--passphrase", "alice-pw"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let st: serde_json::Value = serde_json::from_slice(
        &Command::new(bin)
            .args(["status", "--data-dir", a_s])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        st["zone3_online"] == true
            && st["vault_unlocked"] == false
            && st["ula_ipv6"].as_str().unwrap().starts_with("fd4d:7963:")
    );

    // Bounded probe-udp against an unresponsive loopback UDP socket exits cleanly with ok=false.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let bh_target = blackhole.local_addr().unwrap().to_string();
    let probe = Command::new(bin)
        .args(["probe-udp", &bh_target, "--timeout-ms", "150"])
        .output()
        .unwrap();
    assert!(!probe.status.success());
    let probe_json: serde_json::Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(probe_json["ok"], false);
    assert_eq!(probe_json["target"], bh_target);
    drop(blackhole);

    // Unsupported cohort CLI commands fail cleanly with explicit errors.
    let mint = Command::new(bin)
        .args([
            "cohort",
            "mint",
            "--data-dir",
            a_s,
            "--passphrase",
            "alice-pw",
            "--name",
            "CLI Room",
            "--max-redemptions",
            "3",
        ])
        .output()
        .unwrap();
    assert!(!mint.status.success());
    assert!(String::from_utf8_lossy(&mint.stderr).contains("cohort invites are not supported"));

    assert!(
        Command::new(bin)
            .args(["init", "--data-dir", b_s, "--passphrase", "bob-pw"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let join = Command::new(bin)
        .args([
            "cohort",
            "join",
            "--data-dir",
            b_s,
            "--passphrase",
            "bob-pw",
            "--uri",
            "myc://cohort/unsupported",
        ])
        .output()
        .unwrap();
    assert!(!join.status.success());
    assert!(String::from_utf8_lossy(&join.stderr).contains("cohort invites are not supported"));

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_identity_is_encrypted_at_rest_and_rejects_plaintext_or_tampered() {
    use mycelium_crypto::derive_key;
    let dir = unique_test_dir("identity-enc");
    let profile = Argon2Profile::BoundedCustom {
        m_cost_kib: ARGON2_MIN_M_COST_KIB,
        t_cost: ARGON2_MIN_T_COST,
        p_cost: ARGON2_MIN_P_COST,
    };
    let node = MyceliumDeviceAs::init(&dir, b"enc-pw", profile)
        .await
        .unwrap();
    let json_path = dir.join("node_identity.json");
    let enc_path = dir.join("node_identity.mycenc");
    assert!(
        !json_path.exists(),
        "plaintext node_identity.json must not exist"
    );
    assert!(
        enc_path.exists(),
        "encrypted node_identity.mycenc must exist"
    );
    let raw_enc = std::fs::read(&enc_path).unwrap();
    assert!(
        !raw_enc
            .windows(b"peer_id_hex".len())
            .any(|w| w == b"peer_id_hex")
    );
    assert!(
        !raw_enc
            .windows(node.identity().peer_id_hex.len())
            .any(|w| w == node.identity().peer_id_hex.as_bytes())
    );
    assert!(
        !raw_enc
            .windows(node.identity().ula_ipv6.len())
            .any(|w| w == node.identity().ula_ipv6.as_bytes())
    );
    assert_eq!(node.identity().version, 2);

    // Public peer_id-derived key must NOT decrypt the CAS secrets object.
    let secrets_root: [u8; 32] = hex::decode(&node.identity().secrets_bao_root_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let wrong_key = derive_key("wrong-node-identity-secrets-cas", &node.peer_id().0);
    assert!(
        node.read_cas_verified_range(
            &secrets_root,
            &wrong_key,
            0,
            node.identity().secrets_plaintext_len
        )
        .is_err()
    );
    let saved_identity = node.identity().clone();
    drop(node);

    // Re-boot locked + unlock succeeds cleanly from encrypted node_identity.mycenc.
    let mut reopened = MyceliumDeviceAs::boot_locked(&dir).await.unwrap();
    assert_eq!(reopened.identity().version, 2);
    assert_eq!(reopened.circadian_phase(), CircadianPhase::BootDaemonOnly);
    let _ = reopened.unlock(b"enc-pw", profile).unwrap();
    assert!(reopened.unlocked_secrets().is_some());
    assert!(reopened.check_invariant());
    drop(reopened);

    // Plaintext node_identity.json without node_identity.mycenc is rejected.
    let saved_enc = std::fs::read(&enc_path).unwrap();
    std::fs::remove_file(&enc_path).unwrap();
    std::fs::write(&json_path, serde_json::to_vec_pretty(&saved_identity).unwrap()).unwrap();
    assert!(MyceliumDeviceAs::boot_locked(&dir).await.is_err());
    std::fs::remove_file(&json_path).unwrap();

    // Tampered node_identity.mycenc fails closed.
    let mut tampered = saved_enc;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(&enc_path, &tampered).unwrap();
    assert!(MyceliumDeviceAs::boot_locked(&dir).await.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
