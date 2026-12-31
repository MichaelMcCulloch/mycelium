#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Top-level Unified Device-AS Node Daemon orchestration, benchmark runner, and

pub mod bench;
pub mod error;
pub mod fabric_sim;
pub mod lifecycle;
pub mod node;
pub mod verified_node;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use bench::{BenchmarkReport, run_benchmarks};
pub use error::NodeError;
pub use fabric_sim::{FabricSimReport, run_cathedral_e2e_simulation};
pub use lifecycle::{
    AutonomicAction, CircadianPhase, CliCommand, CliCommandRef, CliParseError,
    DEFAULT_COHORT_MAX_REDEMPTIONS, DEFAULT_RELAY_DATA_DIR, DEFAULT_RELAY_HEALTH_LISTEN,
    DEFAULT_RELAY_UDP_BIND, DEFAULT_UDP_BIND, DEFAULT_UDP_PROBE_TIMEOUT_MS, DEFAULT_UI_LISTEN,
    DaemonUnlockWitness, HumanCeremonyTrigger, MAX_CLI_ARG_LEN, MAX_CLI_ARGS, MAX_NODE_CAP_LOGS,
    MAX_UDP_PROBE_PACKETS, MAX_UDP_PROBE_TIMEOUT_MS, MIN_UDP_PROBE_TIMEOUT_MS, PersonalZone,
    ProbeUdpEmitPermit, UdpProbeReport, VerifiedDeviceAsMachine, Zone3AutonomicDuty,
    clamp_udp_probe_timeout_ms, is_relay_udp_socket_ready, parse_cli_args, parse_cli_args_ref,
    parse_u32_strict, parse_u32_strict_bytes, parse_u64_strict, parse_u64_strict_bytes,
    parse_udp_probe_target, probe_udp_target, resolve_required_passphrase,
};
pub use node::{
    DEFAULT_CLI_ARGON2_PROFILE, DEFAULT_NODE_UDP_PORT, JoinedRoomRecord, MyceliumDeviceAs,
    NodeStatusReport, PersistedNodeIdentity, UnlockedIdentitySecrets, detect_platform_keystore,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    fn any_zone3_duty() -> Zone3AutonomicDuty {
        match kani::any::<u8>() % 5 {
            0 => Zone3AutonomicDuty::SomaticHandshakeGate,
            1 => Zone3AutonomicDuty::SybilControlHeartbeat,
            2 => Zone3AutonomicDuty::SymbiosomeEcvrfAuditResponder,
            3 => Zone3AutonomicDuty::SealedInboxSpooler,
            _ => Zone3AutonomicDuty::SelfMeshRelay,
        }
    }
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_zero_ceremony_vault_circadian_state_machine() {
        let mut st = VerifiedDeviceAsMachine::boot_daemon_only(0);
        let mut vault_open = false;
        let mut secrets_open = false;
        let mut cap_len = 0usize;
        assert!(st.check_runtime_coupling(vault_open, secrets_open, cap_len));
        assert!(st.all_zone3_duties_online());
        assert!(!st.is_unlocked());
        assert!(st.is_zone0_zeroized());
        assert!(!st.is_zone1_mounted());
        assert!(!st.is_zone2_mounted());
        assert_eq!(st.poll_daemon_tick_work(), 0);
        let mut saw_unlocked = false;
        let mut saw_screen_off = false;
        let mut saw_spooled = false;
        for _ in 0..4 {
            let prev_ceremonies = st.human_ceremony_count();
            let op: u8 = kani::any::<u8>() % 9;
            match op {
                0 => {
                    let v_ok: bool = kani::any();
                    let k_ok: bool = kani::any();
                    if st.begin_unlock_ceremony() {
                        if let Some(w) = VerifiedDeviceAsMachine::mint_unlock_witness(v_ok, k_ok) {
                            assert!(v_ok && k_ok);
                            if st.transition_unlock(w) {
                                vault_open = true;
                                secrets_open = true;
                            }
                        } else {
                            let _ = st.abort_unlock_ceremony();
                        }
                    }
                }
                1 => {
                    let _ = st.record_human_ceremony(HumanCeremonyTrigger::SocialPairOrRevoke);
                }
                2 => {
                    let _ = st.record_human_ceremony(
                        HumanCeremonyTrigger::QuarantinedDefectorDialogClick,
                    );
                }
                3 => {
                    assert!(!st.record_human_ceremony(HumanCeremonyTrigger::VaultUnlock));
                }
                4 => {
                    let _ = st.step_autonomic(AutonomicAction::RunZone3Duty(any_zone3_duty()));
                }
                5 => {
                    if !st.is_unlocked() {
                        let next_sp = st.zone3_spool_count().saturating_add(1);
                        let _ = st.sync_locked_spool_count(next_sp);
                    }
                }
                6 => {
                    let already: bool = kani::any();
                    if st.admit_cap_log_insert(already) && !already {
                        cap_len += 1;
                    }
                }
                7 => {
                    let _ = st.step_autonomic(AutonomicAction::EigenTrustEpochStep);
                }
                _ => {
                    if st.is_unlocked() {
                        secrets_open = false;
                        vault_open = false;
                        assert!(st.transition_lock_screen_off(true, true));
                    }
                }
            }
            assert!(st.check_runtime_coupling(vault_open, secrets_open, cap_len));
            assert!(st.all_zone3_duties_online());
            assert_eq!(st.manual_chores(), 0);
            assert_eq!(
                st.is_personal_zone_accessible(PersonalZone::Zone0Enclave),
                st.is_unlocked()
            );
            assert_eq!(
                st.is_personal_zone_accessible(PersonalZone::Zone1Db),
                st.is_unlocked()
            );
            assert_eq!(
                st.is_personal_zone_accessible(PersonalZone::Zone2Cas),
                st.is_unlocked()
            );
            if st.human_ceremony_count() > prev_ceremonies {
                assert!(matches!(op, 0..=2));
            }
            if matches!(st.phase(), CircadianPhase::ScreenOffLocked) {
                assert!(st.is_zone0_zeroized());
                assert!(!st.is_zone1_mounted());
                assert!(!st.is_zone2_mounted());
                assert!(st.is_zone3_online());
                saw_screen_off = true;
            }
            if matches!(st.phase(), CircadianPhase::InteractiveUnlocked) {
                saw_unlocked = true;
            }
            if st.zone3_spool_count() > 0 {
                saw_spooled = true;
            }
        }
        kani::cover!(saw_unlocked);
        kani::cover!(saw_screen_off);
        kani::cover!(saw_spooled);
    }
    #[kani::proof]
    #[kani::unwind(20)] fn prove_cli_arg_parser_panic_freedom_and_bounds() {
        let mode: u8 = kani::any::<u8>() % 19;
        let parsed = match mode {
            0 => parse_cli_args_ref(&["init", "--data-dir", "/tmp/n", "--passphrase", "pw"]),
            1 => parse_cli_args_ref(&["init"]), 2 => parse_cli_args_ref(&["status", "--data-dir", "/tmp/n"]),
            3 => parse_cli_args_ref(&[
                "cohort",
                "mint",
                "--data-dir",
                "/tmp/n",
                "--name",
                "room",
                "--max-redemptions",
                "4",
            ]),
            4 => parse_cli_args_ref(&[ "cohort", "mint", "--data-dir", "/tmp/n", "--max-redemptions", "0", ]),
            5 => parse_cli_args_ref(&["cohort", "join", "--data-dir", "/tmp/n", "--uri", "myc://x"]),
            6 => parse_cli_args_ref(&["ui", "--listen", "127.0.0.1:7963", "--handle", "@alice.myc"]),
            7 => parse_cli_args_ref(&["daemon", "--data-dir", "/tmp/n", "--udp-bind", "127.0.0.1:51820"]),
            8 => parse_cli_args_ref(&["bench"]), 9 => parse_cli_args_ref(&["simulate-cathedral"]),
            10 => parse_cli_args_ref(&["--help"]), 11 => parse_cli_args_ref(&["--version"]),
            12 => parse_cli_args_ref(&[]), 13 => parse_cli_args_ref(&["cohort", "bad"]),
            14 => parse_cli_args_ref(&["init", "--bad"]),
            15 => parse_cli_args_ref(&["exodus", "--platform", "sample_instagram"]),
            16 => parse_cli_args_ref(&[
                "relay",
                "--data-dir",
                "/var/lib/mycelium",
                "--udp-bind",
                "[::]:42819",
                "--health-listen",
                "0.0.0.0:8080",
                "--relay-key",
                "K7gNU3sdo-OL0wNhqoVWhr",
            ]),
            17 => parse_cli_args_ref(&["probe-udp", "127.0.0.1:42819", "--timeout-ms", "500"]),
            _ => {
                let tok = match kani::any::<u8>() % 4 { 0 => "bad-cmd", 1 => "--unknown", 2 => "-x", _ => "" };
                let count: usize = kani::any();
                kani::assume(count <= 3);
                let arr = [tok, "--bad", ""];
                parse_cli_args_ref(&arr[..count])
            },
        };
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Init { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Status { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::CohortMint { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::CohortJoin { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Ui { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Exodus { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Daemon { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Relay { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::ProbeUdp { .. })));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::Bench)));
        kani::cover!(matches!(parsed, Ok(CliCommandRef::SimulateCathedral)));
        kani::cover!(parsed.is_err());
        let requested_ms: u64 = kani::any();
        let clamped_ms = clamp_udp_probe_timeout_ms(requested_ms);
        assert!(clamped_ms >= MIN_UDP_PROBE_TIMEOUT_MS && clamped_ms <= MAX_UDP_PROBE_TIMEOUT_MS);
        let too_many = ["--help"; MAX_CLI_ARGS + 1];
        assert_eq!(parse_cli_args_ref(&too_many),
            Err(CliParseError::TooManyArgs)
        );
        let mut raw_bytes = [b'0'; 11];
        let len: usize = kani::any();
        kani::assume(len <= 11);
        raw_bytes[0] = kani::any();
        raw_bytes[1] = kani::any();
        let num = parse_u32_strict_bytes(&raw_bytes[..len]);
        if len == 0 || len > 10 { assert!(num.is_none()); }
        kani::cover!(num.is_some());
        kani::cover!(num.is_none());
        assert!(parse_u32_strict("4294967296").is_none());
        assert_eq!(parse_u32_strict("4294967295"), Some(u32::MAX));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crate_metadata_and_cli_smoke() {
        assert!(!CRATE_VERSION.is_empty());
        assert_eq!(parse_cli_args(&[]), Ok(CliCommand::Help));
        assert_eq!(parse_cli_args(&["--help"]), Ok(CliCommand::Help));
        assert_eq!(parse_cli_args(&["--version"]), Ok(CliCommand::Version));
        assert_eq!(parse_cli_args(&["bench"]), Ok(CliCommand::Bench));
        assert_eq!(parse_cli_args(&["simulate-cathedral"]), Ok(CliCommand::SimulateCathedral));
        assert!(matches!(parse_cli_args(&["init", "--data-dir", "/tmp/n", "--passphrase", "pw"]), Ok(CliCommand::Init { .. })));
        assert!(matches!(parse_cli_args(&["status", "--data-dir", "/tmp/n"]), Ok(CliCommand::Status { .. })));
        assert!(matches!(parse_cli_args(&["cohort", "mint", "--data-dir", "/tmp/n", "--max-redemptions", "12"]), Ok(CliCommand::CohortMint { max_redemptions: 12, .. })));
        assert!(matches!(parse_cli_args(&["cohort", "join", "--data-dir", "/tmp/n", "--uri", "myc://cohort/a"]), Ok(CliCommand::CohortJoin { .. })));
        assert!(matches!(parse_cli_args(&["ui"]), Ok(CliCommand::Ui { .. })));
        assert!(matches!(parse_cli_args(&["ui", "--demo"]), Err(CliParseError::UnknownFlag)));
        assert!(matches!(parse_cli_args(&["exodus", "--platform", "sample_instagram"]), Ok(CliCommand::Exodus { .. })));
        assert!(matches!(parse_cli_args(&["daemon", "--data-dir", "/tmp/n"]), Ok(CliCommand::Daemon { .. })));
        assert!(matches!(parse_cli_args(&["relay"]), Ok(CliCommand::Relay { relay_key: None, .. })));
        assert_eq!(
            parse_cli_args(&["probe-udp", "127.0.0.1:42819"]),
            Ok(CliCommand::ProbeUdp {
                target: "127.0.0.1:42819".into(),
                timeout_ms: DEFAULT_UDP_PROBE_TIMEOUT_MS,
            })
        );
        assert_eq!(
            parse_cli_args(&["probe-udp", "127.0.0.1:42819", "--timeout-ms", "500"]),
            Ok(CliCommand::ProbeUdp {
                target: "127.0.0.1:42819".into(),
                timeout_ms: 500,
            })
        );
        assert_eq!(
            parse_cli_args(&["probe-udp", "127.0.0.1:42819", "--timeout-ms", "0"]),
            Ok(CliCommand::ProbeUdp {
                target: "127.0.0.1:42819".into(),
                timeout_ms: MIN_UDP_PROBE_TIMEOUT_MS,
            })
        );
        assert_eq!(
            parse_cli_args(&["probe-udp", "127.0.0.1:42819", "--timeout-ms", "999999"]),
            Ok(CliCommand::ProbeUdp {
                target: "127.0.0.1:42819".into(),
                timeout_ms: MAX_UDP_PROBE_TIMEOUT_MS,
            })
        );
        for bad in [
            &["relay", "--unknown"][..],
            &["unknown"],
            &["init"],
            &["cohort", "mint", "--data-dir", "/tmp/n", "--max-redemptions", "0"],
            &["probe-udp"],
            &["probe-udp", "127.0.0.1:42819", "--timeout-ms", "not-a-number"],
        ] {
            assert!(parse_cli_args(bad).is_err());
        }
    }

    #[test]
    fn sm10_verified_device_as_machine_derives_zone_predicates_and_witness_gating() {
        let mut st = VerifiedDeviceAsMachine::boot_daemon_only(0);
        assert_eq!(st.phase(), CircadianPhase::BootDaemonOnly);
        assert!(st.check_runtime_coupling(false, false, 0));
        assert!(!st.is_unlocked());
        assert!(st.is_zone0_zeroized());
        assert!(!st.is_zone1_mounted());
        assert!(!st.is_zone2_mounted());
        assert!(st.is_zone3_online());
        assert!(st.all_zone3_duties_online());
        assert_eq!(st.poll_daemon_tick_work(), 0);
        for duty in [
            Zone3AutonomicDuty::SomaticHandshakeGate,
            Zone3AutonomicDuty::SybilControlHeartbeat,
            Zone3AutonomicDuty::SymbiosomeEcvrfAuditResponder,
            Zone3AutonomicDuty::SealedInboxSpooler,
            Zone3AutonomicDuty::SelfMeshRelay,
        ] {
            assert!(st.is_duty_operational(duty));
        }

        // Cannot bypass DaemonUnlockWitness via record_human_ceremony or incomplete witness.
        assert!(!st.record_human_ceremony(HumanCeremonyTrigger::VaultUnlock));
        assert!(VerifiedDeviceAsMachine::mint_unlock_witness(true, false).is_none());
        assert!(VerifiedDeviceAsMachine::mint_unlock_witness(false, true).is_none());

        assert!(st.begin_unlock_ceremony());
        assert!(st.ceremony_pending());
        assert_eq!(st.poll_daemon_tick_work(), 1);
        let witness = VerifiedDeviceAsMachine::mint_unlock_witness(true, true).unwrap();
        assert!(st.transition_unlock(witness));
        assert_eq!(st.phase(), CircadianPhase::InteractiveUnlocked);
        assert!(st.check_runtime_coupling(true, true, 0));
        assert!(st.is_unlocked());
        assert!(!st.is_zone0_zeroized());
        assert!(st.is_zone1_mounted());
        assert!(st.is_zone2_mounted());
        assert!(st.is_personal_zone_accessible(PersonalZone::Zone0Enclave));
        assert!(st.is_personal_zone_accessible(PersonalZone::Zone1Db));
        assert!(st.is_personal_zone_accessible(PersonalZone::Zone2Cas));
        assert_eq!(st.poll_daemon_tick_work(), 0);

        // ScreenOffLock requires both secrets zeroized and vault locked.
        assert!(!st.transition_lock_screen_off(false, true));
        assert!(!st.transition_lock_screen_off(true, false));
        assert!(st.transition_lock_screen_off(true, true));
        assert_eq!(st.phase(), CircadianPhase::ScreenOffLocked);
        assert!(st.check_runtime_coupling(false, false, 0));
        assert!(!st.is_unlocked());
        assert!(st.is_zone0_zeroized());
        assert!(!st.is_zone1_mounted());
        assert!(!st.is_zone2_mounted());
        assert!(st.is_zone3_online());

        // ProbeUdpEmitPermit single-shot linear permit bounds packets to 1 and clamps timeout.
        let p_low = ProbeUdpEmitPermit::issue(1);
        assert_eq!(p_low.packet_budget(), MAX_UDP_PROBE_PACKETS);
        assert_eq!(p_low.consume_single_packet(), MIN_UDP_PROBE_TIMEOUT_MS);
        let p_high = ProbeUdpEmitPermit::issue(u64::MAX);
        assert_eq!(p_high.consume_single_packet(), MAX_UDP_PROBE_TIMEOUT_MS);
    }

    #[test]
    fn passphrase_resolution_rejects_missing_and_empty_without_default_fallback() {
        let err = resolve_required_passphrase(None, None).expect_err("missing passphrase must fail");
        assert!(err.contains("--passphrase") && err.contains("MYCELIUM_PASSPHRASE"));
        assert!(resolve_required_passphrase(Some(String::new()), Some(String::new())).is_err());
        assert_eq!(
            resolve_required_passphrase(Some("cli-secret".into()), Some("env-secret".into())),
            Ok("cli-secret".into())
        );
        assert_eq!(
            resolve_required_passphrase(None, Some("env-secret".into())),
            Ok("env-secret".into())
        );
    }

    #[test]
    fn probe_target_parsing_strips_relay_key_and_validates_port() {
        assert_eq!(
            parse_udp_probe_target("127.0.0.1:42819"),
            Ok(("127.0.0.1:42819".into(), None))
        );
        assert_eq!(
            parse_udp_probe_target("relay.example.com:42819#deadbeef0123"),
            Ok((
                "relay.example.com:42819".into(),
                Some("deadbeef0123".into()),
            ))
        );
        assert_eq!(
            parse_udp_probe_target("[::1]:42819#K7gNU3sdo-OL0wNhqoVWhr"),
            Ok((
                "[::1]:42819".into(),
                Some("K7gNU3sdo-OL0wNhqoVWhr".into()),
            ))
        );
        assert!(parse_udp_probe_target("127.0.0.1:0").is_err());
        assert!(parse_udp_probe_target("no-port-host").is_err());
        assert!(parse_udp_probe_target("").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn probe_udp_blackhole_times_out_within_bounded_budget() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind blackhole");
        let target = blackhole.local_addr().expect("blackhole local_addr").to_string();
        let started = std::time::Instant::now();
        let report = probe_udp_target(&target, 150).await;
        let elapsed = started.elapsed();
        assert!(!report.ok);
        assert_eq!(report.target, target);
        assert!(report.rtt_ms.is_none());
        assert!(report.reflexive_addr.is_none());
        assert!(
            report.error.as_deref().is_some_and(|e| e.contains("timed out after 150ms")),
            "unexpected error: {:?}",
            report.error
        );
        assert!(
            elapsed <= std::time::Duration::from_millis(400),
            "blackhole probe exceeded bounded timeout: {elapsed:?}"
        );
        drop(blackhole);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn probe_udp_succeeds_against_live_unkeyed_and_keyed_loopback_relays() {
        use mycelium_crypto::{SuiteId, substrate_for_suite};
        use mycelium_ui::LiveMeshEngine;

        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
        let (vk1, sk1) = sub03.sig_keygen(&[0x31u8; 64]).expect("keygen 1");
        let (unkeyed_relay, _rx1) =
            LiveMeshEngine::bind("127.0.0.1:0", [0x31u8; 32], "@probe-relay.myc".into(), vk1, sk1)
                .await
                .expect("bind unkeyed relay");
        unkeyed_relay.set_relay_server_mode(true);
        let unkeyed_target = unkeyed_relay.local_addr().to_string();
        let rep1 = probe_udp_target(&unkeyed_target, 1_000).await;
        assert!(rep1.ok, "unkeyed probe failed: {rep1:?}");
        assert!(rep1.rtt_ms.is_some());
        assert!(rep1.reflexive_addr.as_deref().is_some_and(|a| a.starts_with("127.0.0.1:")));

        let (vk2, sk2) = sub03.sig_keygen(&[0x32u8; 64]).expect("keygen 2");
        let (keyed_relay, _rx2) =
            LiveMeshEngine::bind("127.0.0.1:0", [0x32u8; 32], "@keyed-probe-relay.myc".into(), vk2, sk2)
                .await
                .expect("bind keyed relay");
        let secret = "K7gNU3sdo-OL0wNhqoVWhr";
        keyed_relay.set_relay_server_mode(true);
        keyed_relay.set_required_inbound_relay_key(Some(secret));
        let keyed_target = format!("{}#{secret}", keyed_relay.local_addr());
        let rep2 = probe_udp_target(&keyed_target, 1_000).await;
        assert!(rep2.ok, "keyed probe failed: {rep2:?}");
        assert!(rep2.rtt_ms.is_some());
        assert!(rep2.reflexive_addr.as_deref().is_some_and(|a| a.starts_with("127.0.0.1:")));
    }
}
