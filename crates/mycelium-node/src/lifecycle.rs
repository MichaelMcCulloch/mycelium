// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-Ceremony Delegation, Circadian Node Lifecycle State Machine, and

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mycelium_ui::transport::{
    WIRE_DISCOVERY, WIRE_RELAY_AUTH_ENVELOPE, build_rendezvous_register_wire,
    decode_discovery_stun_pong, derive_relay_access_key, open_relay_auth_envelope,
    open_whitened_wire_frame, seal_relay_auth_envelope, unwrap_quic_mimic_datagram,
};
use rand_core::{TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

pub use crate::verified_node::{
    AutonomicAction, CircadianPhase, DEFAULT_COHORT_MAX_REDEMPTIONS, DEFAULT_UDP_PROBE_TIMEOUT_MS,
    DaemonUnlockWitness, HumanCeremonyTrigger, MAX_CLI_ARG_LEN, MAX_CLI_ARGS, MAX_NODE_CAP_LOGS,
    MAX_UDP_PROBE_PACKETS, MAX_UDP_PROBE_TIMEOUT_MS, MIN_UDP_PROBE_TIMEOUT_MS, PersonalZone,
    ProbeUdpEmitPermit, VerifiedDeviceAsMachine, Zone3AutonomicDuty, clamp_udp_probe_timeout_ms,
    is_relay_udp_socket_ready,
};

/// Default loopback UI listen address.
pub const DEFAULT_UI_LISTEN: &str = "127.0.0.1:7963";

/// Default UDP mux bind address.
pub const DEFAULT_UDP_BIND: &str = "127.0.0.1:51820";

/// Default headless Home Relay data directory.
pub const DEFAULT_RELAY_DATA_DIR: &str = "/var/lib/mycelium";

/// Default headless Home Relay dual-stack UDP bind address.
pub const DEFAULT_RELAY_UDP_BIND: &str = "[::]:42819";

/// Default headless Home Relay health-check HTTP listen address.
pub const DEFAULT_RELAY_HEALTH_LISTEN: &str = "0.0.0.0:8080";

/// Parsed CLI subcommand for `mycelium`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    Help,
    Version,
    Init { data_dir: String, passphrase: Option<String> },
    Status { data_dir: String },
    CohortMint { data_dir: String, passphrase: Option<String>, name: String, max_redemptions: u32 },
    CohortJoin { data_dir: String, passphrase: Option<String>, uri: String },
    Ui { listen: String, data_dir: Option<String>, udp_bind: String, handle: String },
    Exodus { platform: String, input: Option<String> },
    Daemon { data_dir: String, udp_bind: String },
    Relay { data_dir: String, udp_bind: String, health_listen: String, relay_key: Option<String> },
    ProbeUdp { target: String, timeout_ms: u64 },
    Bench,
    SimulateCathedral,
}

/// Zero-allocation borrowed CLI subcommand representation for formal verification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CliCommandRef<'a> {
    Help,
    Version,
    Init { data_dir: &'a str, passphrase: Option<&'a str> },
    Status { data_dir: &'a str },
    CohortMint { data_dir: &'a str, passphrase: Option<&'a str>, name: &'a str, max_redemptions: u32 },
    CohortJoin { data_dir: &'a str, passphrase: Option<&'a str>, uri: &'a str },
    Ui { listen: &'a str, data_dir: Option<&'a str>, udp_bind: &'a str, handle: &'a str },
    Exodus { platform: &'a str, input: Option<&'a str> },
    Daemon { data_dir: &'a str, udp_bind: &'a str },
    Relay { data_dir: &'a str, udp_bind: &'a str, health_listen: &'a str, relay_key: Option<&'a str> },
    ProbeUdp { target: &'a str, timeout_ms: u64 },
    Bench,
    SimulateCathedral,
}

impl CliCommandRef<'_> {
    /// Materialize owned strings after validation.
    #[must_use]
    pub fn into_owned(self) -> CliCommand {
        match self {
            Self::Help => CliCommand::Help,
            Self::Version => CliCommand::Version,
            Self::Init {
                data_dir,
                passphrase,
            } => CliCommand::Init { data_dir: data_dir.to_owned(), passphrase: passphrase.map(str::to_owned) },
            Self::Status { data_dir } => CliCommand::Status { data_dir: data_dir.to_owned() },
            Self::CohortMint {
                data_dir,
                passphrase,
                name,
                max_redemptions,
            } => CliCommand::CohortMint {
                data_dir: data_dir.to_owned(), passphrase: passphrase.map(str::to_owned),
                name: name.to_owned(),
                max_redemptions,
            },
            Self::CohortJoin {
                data_dir,
                passphrase,
                uri,
            } => CliCommand::CohortJoin {
                data_dir: data_dir.to_owned(), passphrase: passphrase.map(str::to_owned),
                uri: uri.to_owned(),
            },
            Self::Ui {
                listen,
                data_dir,
                udp_bind,
                handle,
            } => CliCommand::Ui {
                listen: listen.to_owned(), data_dir: data_dir.map(str::to_owned),
                udp_bind: udp_bind.to_owned(), handle: handle.to_owned(),
            },
            Self::Exodus { platform, input } => CliCommand::Exodus {
                platform: platform.to_owned(), input: input.map(str::to_owned),
            },
            Self::Daemon { data_dir, udp_bind } => CliCommand::Daemon {
                data_dir: data_dir.to_owned(), udp_bind: udp_bind.to_owned(),
            },
            Self::Relay {
                data_dir,
                udp_bind,
                health_listen,
                relay_key,
            } => CliCommand::Relay {
                data_dir: data_dir.to_owned(), udp_bind: udp_bind.to_owned(),
                health_listen: health_listen.to_owned(), relay_key: relay_key.map(str::to_owned),
            },
            Self::ProbeUdp { target, timeout_ms } => CliCommand::ProbeUdp {
                target: target.to_owned(),
                timeout_ms,
            },
            Self::Bench => CliCommand::Bench,
            Self::SimulateCathedral => CliCommand::SimulateCathedral,
        }
    }
}

/// Structured CLI argument parse failure (zero-allocation error codes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CliParseError {
    TooManyArgs,
    ArgTooLong,
    UnknownCommand,
    UnknownFlag,
    MissingFlagValue(&'static str), MissingRequiredFlag(&'static str),
    InvalidNumber(&'static str),
}

impl core::fmt::Display for CliParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooManyArgs => write!(f, "too many CLI arguments (max {MAX_CLI_ARGS})"),
            Self::ArgTooLong => write!(f, "CLI argument exceeds {MAX_CLI_ARG_LEN} bytes"),
            Self::UnknownCommand => write!(f, "unknown subcommand"),
            Self::UnknownFlag => write!(f, "unknown flag"),
            Self::MissingFlagValue(flag) => write!(f, "missing value for flag {flag}"),
            Self::MissingRequiredFlag(flag) => write!(f, "missing required flag {flag}"),
            Self::InvalidNumber(flag) => write!(f, "invalid integer value for flag {flag}"),
        }
    }
}

/// Bounded, zero-allocation, panic-free CLI argument parser.
pub fn parse_cli_args_ref<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    if !crate::verified_node::cli_arg_count_within_bounds(args.len()) {
        return Err(CliParseError::TooManyArgs);
    }
    for &arg in args {
        if !crate::verified_node::cli_arg_len_within_bounds(arg.len()) {
            return Err(CliParseError::ArgTooLong);
        }
    }
    let Some(&first) = args.first() else {
        return Ok(CliCommandRef::Help);
    };
    match first {
        "-h" | "--help" | "help" => Ok(CliCommandRef::Help),
        "-V" | "--version" | "version" => Ok(CliCommandRef::Version),
        "bench" => {
            if let Some(&extra) = args.get(1) {
                if extra == "--help" || extra == "-h" { return Ok(CliCommandRef::Help); }
                return Err(CliParseError::UnknownFlag);
            }
            Ok(CliCommandRef::Bench)
        },
        "simulate-cathedral" => {
            if let Some(&extra) = args.get(1) {
                if extra == "--help" || extra == "-h" { return Ok(CliCommandRef::Help); }
                return Err(CliParseError::UnknownFlag);
            }
            Ok(CliCommandRef::SimulateCathedral)
        },
        "init" => parse_init(&args[1..]), "status" => parse_status(&args[1..]),
        "cohort" => parse_cohort(&args[1..]), "ui" => parse_ui(&args[1..]),
        "exodus" => parse_exodus(&args[1..]), "daemon" => parse_daemon(&args[1..]),
        "relay" => parse_relay(&args[1..]), "probe-udp" => parse_probe_udp(&args[1..]),
        _ => Err(CliParseError::UnknownCommand),
    }
}

/// Bounded, panic-free, dependency-free CLI argument parser.
pub fn parse_cli_args(args: &[&str]) -> Result<CliCommand, CliParseError> {
    parse_cli_args_ref(args).map(CliCommandRef::into_owned)
}

fn next_flag_val<'a>(args: &[&'a str], idx: &mut usize, flag: &'static str) -> Result<&'a str, CliParseError> {
    let next = args.get(*idx + 1).ok_or(CliParseError::MissingFlagValue(flag))?;
    if next.is_empty() { return Err(CliParseError::MissingFlagValue(flag)); }
    *idx += 1;
    Ok(*next)
}

fn scan_flags<'a>(args: &[&'a str],
    mut handle: impl FnMut(&str, &[&'a str], &mut usize) -> Result<bool, CliParseError>) -> Result<bool, CliParseError> {
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "-h" | "--help" => return Ok(true),
            flag => {
                if !handle(flag, args, &mut i)? { return Err(CliParseError::UnknownFlag); }
            },
        }
        i += 1;
    }
    Ok(false)
}

fn req<'a>(v: Option<&'a str>, flag: &'static str) -> Result<&'a str, CliParseError> {
    v.ok_or(CliParseError::MissingRequiredFlag(flag))
}

fn parse_init<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut data_dir, mut passphrase) = (None, None);
    if scan_flags(args, |f, a, i| {
        match f {
            "--data-dir" => data_dir = Some(next_flag_val(a, i, "--data-dir")?),
            "--passphrase" => passphrase = Some(next_flag_val(a, i, "--passphrase")?), _ => return Ok(false),
        }
        Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Init { data_dir: req(data_dir, "--data-dir")?, passphrase })
}

fn parse_status<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let mut data_dir = None;
    if scan_flags(args, |f, a, i| match f {
        "--data-dir" => { data_dir = Some(next_flag_val(a, i, "--data-dir")?); Ok(true) },
        _ => Ok(false),
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Status { data_dir: req(data_dir, "--data-dir")? })
}

fn parse_cohort<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let Some(&sub) = args.first() else {
        return Err(CliParseError::MissingRequiredFlag("cohort <mint|join>"));
    };
    let rest = &args[1..];
    match sub {
        "mint" => {
            let (mut data_dir, mut passphrase, mut name) = (None, None, "Cozy Mycelium Room");
            let mut max_redemptions = DEFAULT_COHORT_MAX_REDEMPTIONS;
            if scan_flags(rest, |f, a, i| {
                match f {
                    "--data-dir" => data_dir = Some(next_flag_val(a, i, "--data-dir")?),
                    "--passphrase" => passphrase = Some(next_flag_val(a, i, "--passphrase")?),
                    "--name" => name = next_flag_val(a, i, "--name")?,
                    "--max-redemptions" => {
                        let raw = next_flag_val(a, i, "--max-redemptions")?;
                        max_redemptions = parse_u32_strict(raw)
                            .filter(|&x| crate::verified_node::cohort_max_redemptions_valid(x))
                            .ok_or(CliParseError::InvalidNumber("--max-redemptions"))?;
                    },
                    _ => return Ok(false), } Ok(true)
            })? {
                return Ok(CliCommandRef::Help);
            }
            Ok(CliCommandRef::CohortMint {
                data_dir: req(data_dir, "--data-dir")?, passphrase, name, max_redemptions, })
        },
        "join" => {
            let (mut data_dir, mut passphrase, mut uri) = (None, None, None);
            if scan_flags(rest, |f, a, i| {
                match f {
                    "--data-dir" => data_dir = Some(next_flag_val(a, i, "--data-dir")?),
                    "--passphrase" => passphrase = Some(next_flag_val(a, i, "--passphrase")?),
                    "--uri" => uri = Some(next_flag_val(a, i, "--uri")?), _ => return Ok(false),
                }
                Ok(true)
            })? {
                return Ok(CliCommandRef::Help);
            }
            Ok(CliCommandRef::CohortJoin {
                data_dir: req(data_dir, "--data-dir")?, passphrase, uri: req(uri, "--uri")?, })
        },
        "-h" | "--help" => Ok(CliCommandRef::Help), _ => Err(CliParseError::UnknownCommand),
    }
}

fn parse_ui<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut listen, mut data_dir, mut udp_bind, mut handle) =
        (DEFAULT_UI_LISTEN, None, "127.0.0.1:0", "@local-node.myc");
    if scan_flags(args, |f, a, i| {
        match f {
            "--listen" => listen = next_flag_val(a, i, "--listen")?,
            "--data-dir" => data_dir = Some(next_flag_val(a, i, "--data-dir")?),
            "--udp-bind" => udp_bind = next_flag_val(a, i, "--udp-bind")?,
            "--handle" => handle = next_flag_val(a, i, "--handle")?,
            _ => return Ok(false), } Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Ui { listen, data_dir, udp_bind, handle })
}

fn parse_exodus<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut platform, mut input) = ("sample_instagram", None);
    if scan_flags(args, |f, a, i| {
        match f {
            "--platform" => platform = next_flag_val(a, i, "--platform")?,
            "--input" => input = Some(next_flag_val(a, i, "--input")?), _ => return Ok(false),
        }
        Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Exodus { platform, input })
}

fn parse_daemon<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut data_dir, mut udp_bind) = (None, DEFAULT_UDP_BIND);
    if scan_flags(args, |f, a, i| {
        match f {
            "--data-dir" => data_dir = Some(next_flag_val(a, i, "--data-dir")?),
            "--udp-bind" => udp_bind = next_flag_val(a, i, "--udp-bind")?, _ => return Ok(false),
        }
        Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Daemon { data_dir: req(data_dir, "--data-dir")?, udp_bind })
}

fn parse_relay<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut data_dir, mut udp_bind, mut health_listen, mut relay_key) =
        (DEFAULT_RELAY_DATA_DIR, DEFAULT_RELAY_UDP_BIND, DEFAULT_RELAY_HEALTH_LISTEN, None);
    if scan_flags(args, |f, a, i| {
        match f {
            "--data-dir" => data_dir = next_flag_val(a, i, "--data-dir")?,
            "--udp-bind" => udp_bind = next_flag_val(a, i, "--udp-bind")?,
            "--health-listen" => health_listen = next_flag_val(a, i, "--health-listen")?,
            "--relay-key" => relay_key = Some(next_flag_val(a, i, "--relay-key")?), _ => return Ok(false),
        }
        Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::Relay { data_dir, udp_bind, health_listen, relay_key })
}

fn parse_probe_udp<'a>(args: &[&'a str]) -> Result<CliCommandRef<'a>, CliParseError> {
    let (mut target, mut timeout_ms) = (None, DEFAULT_UDP_PROBE_TIMEOUT_MS);
    if scan_flags(args, |f, a, i| {
        match f {
            "--timeout-ms" => {
                let raw = next_flag_val(a, i, "--timeout-ms")?;
                let parsed = parse_u64_strict(raw)
                    .ok_or(CliParseError::InvalidNumber("--timeout-ms"))?;
                timeout_ms = clamp_udp_probe_timeout_ms(parsed);
            },
            tok if !tok.is_empty() && !tok.starts_with('-') && target.is_none() => {
                target = Some(a[*i]);
            },
            _ => return Ok(false),
        }
        Ok(true)
    })? {
        return Ok(CliCommandRef::Help);
    }
    Ok(CliCommandRef::ProbeUdp { target: req(target, "<target>")?, timeout_ms })
}

/// Overflow-safe ASCII decimal `u32` parser over raw bytes, suitable for both runtime and Kani.
#[must_use]
pub fn parse_u32_strict_bytes(bytes: &[u8]) -> Option<u32> {
    if !crate::verified_node::cli_u32_len_valid(bytes.len()) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = crate::verified_node::cli_u32_decimal_digit_step(acc, b)?;
    }
    Some(acc)
}

/// Overflow-safe ASCII decimal `u32` parser suitable for both runtime and Kani.
#[must_use]
pub fn parse_u32_strict(raw: &str) -> Option<u32> { parse_u32_strict_bytes(raw.as_bytes()) }

/// Overflow-safe ASCII decimal `u64` parser over raw bytes, suitable for both runtime and Kani.
#[must_use]
pub fn parse_u64_strict_bytes(bytes: &[u8]) -> Option<u64> {
    if !crate::verified_node::cli_u64_len_valid(bytes.len()) {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        acc = crate::verified_node::cli_u64_decimal_digit_step(acc, b)?;
    }
    Some(acc)
}

/// Overflow-safe ASCII decimal `u64` parser suitable for both runtime and Kani.
#[must_use]
pub fn parse_u64_strict(raw: &str) -> Option<u64> { parse_u64_strict_bytes(raw.as_bytes()) }

/// Resolve a mandatory vault passphrase from `--passphrase` or `MYCELIUM_PASSPHRASE`.
/// Never falls back to any hardcoded default passphrase.
pub fn resolve_required_passphrase(
    cli_passphrase: Option<String>,
    env_passphrase: Option<String>,
) -> Result<String, &'static str> {
    cli_passphrase
        .filter(|s| !s.is_empty())
        .or_else(|| env_passphrase.filter(|s| !s.is_empty()))
        .ok_or("--passphrase or MYCELIUM_PASSPHRASE is required")
}

/// Structured JSON outcome emitted by `mycelium probe-udp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpProbeReport {
    pub ok: bool,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reflexive_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UdpProbeReport {
    fn failure(target: &str, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            target: target.to_owned(),
            rtt_ms: None,
            reflexive_addr: None,
            error: Some(error.into()),
        }
    }
}

/// Parse `<host:port>` for `probe-udp`, optionally stripping `udp://`/`myc://` and `#<key>`.
pub fn parse_udp_probe_target(raw: &str) -> Result<(String, Option<String>), &'static str> {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("UDP://"))
        .or_else(|| s.strip_prefix("myc://"))
        .or_else(|| s.strip_prefix("MYC://"))
    {
        s = rest.trim();
    }
    s = s.trim_end_matches('/');
    if s.is_empty() {
        return Err("UDP probe target is empty");
    }
    let (host_part, secret_opt) = match s.split_once('#') {
        Some((h, sec_raw)) => {
            let sec = sec_raw.trim();
            let key = (!sec.is_empty()).then(|| sec.to_owned());
            (h.trim().trim_end_matches('/'), key)
        },
        None => (s, None),
    };
    if let Ok(sa) = host_part.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err("UDP probe target port must be non-zero");
        }
        return Ok((sa.to_string(), secret_opt));
    }
    if host_part.starts_with('[') {
        let Some((inner, port_str)) = host_part.strip_prefix('[').and_then(|r| r.split_once("]:")) else {
            return Err("UDP probe target must be <host:port>");
        };
        let v6: Ipv6Addr = inner.parse().map_err(|_| "invalid IPv6 UDP probe target")?;
        let port: u16 = port_str.parse().map_err(|_| "invalid UDP probe target port")?;
        if port == 0 {
            return Err("UDP probe target port must be non-zero");
        }
        return Ok((format!("[{v6}]:{port}"), secret_opt));
    }
    let Some((host, port_str)) = host_part.rsplit_once(':') else {
        return Err("UDP probe target must be <host:port>");
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains('[')
        || host.contains(']')
        || host.contains('/')
        || host.chars().any(char::is_whitespace)
    {
        return Err("invalid host in UDP probe target");
    }
    let port: u16 = port_str.parse().map_err(|_| "invalid UDP probe target port")?;
    if port == 0 {
        return Err("UDP probe target port must be non-zero");
    }
    Ok((format!("{host}:{port}"), secret_opt))
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn build_probe_datagram(secret_opt: Option<&str>, now_s: u64) -> Result<(Vec<u8>, Option<[u8; 32]>), &'static str> {
    let mut ephem_seed = [0u8; 64];
    UnwrapErr(rand::rngs::SysRng)
        .try_fill_bytes(&mut ephem_seed)
        .map_err(|_| "CSPRNG failure generating UDP probe seed")?;
    let mut rvz_master = [0u8; 32];
    let mut blinded_target_tag = [0u8; 32];
    rvz_master.copy_from_slice(&ephem_seed[..32]);
    blinded_target_tag.copy_from_slice(&ephem_seed[32..]);
    let inner_wire = build_rendezvous_register_wire(&rvz_master, blinded_target_tag, now_s, true)
        .ok_or("failed to seal whitened Ed25519-PoP UDP probe frame")?;
    if let Some(secret) = secret_opt {
        let relay_key = derive_relay_access_key(secret);
        let wrapped = seal_relay_auth_envelope(&relay_key, now_s, &inner_wire)
            .ok_or("failed to seal keyed relay probe envelope")?;
        Ok((wrapped, Some(relay_key)))
    } else {
        Ok((inner_wire, None))
    }
}

/// Execute a strictly time-bounded Mycelium UDP reachability probe (`RendezvousRegister` -> `PeerStunPong`).
///
/// Law II (Passivity): Mints a move-only single-shot [`ProbeUdpEmitPermit`] bounding wire emission
/// strictly to `1` UDP packet and clamping `timeout_ms` into `[100 ms, 10_000 ms]`.
pub async fn probe_udp_target(raw_target: &str, timeout_ms: u64) -> UdpProbeReport {
    let permit = ProbeUdpEmitPermit::issue(timeout_ms);
    debug_assert_eq!(permit.packet_budget(), MAX_UDP_PROBE_PACKETS);
    let clamped_ms = permit.clamped_timeout_ms();
    let deadline = Instant::now() + Duration::from_millis(clamped_ms);
    let timeout_err = || format!("udp reachability probe timed out after {clamped_ms}ms");

    let (host_port, secret_opt) = match parse_udp_probe_target(raw_target) {
        Ok(parts) => parts,
        Err(msg) => return UdpProbeReport::failure(raw_target, msg),
    };

    let resolved: Vec<SocketAddr> = if let Ok(sa) = host_port.parse::<SocketAddr>() {
        vec![sa]
    } else {
        match timeout_at(deadline, tokio::net::lookup_host(&host_port)).await {
            Err(_) => return UdpProbeReport::failure(raw_target, timeout_err()),
            Ok(Err(e)) => {
                return UdpProbeReport::failure(
                    raw_target,
                    format!("failed to resolve UDP probe target '{host_port}': {e}"),
                );
            },
            Ok(Ok(iter)) => iter.collect(),
        }
    };
    if resolved.is_empty() {
        return UdpProbeReport::failure(
            raw_target,
            format!("no socket addresses resolved for '{host_port}'"),
        );
    }

    let now_s = unix_now_secs();
    let (wire, relay_key_opt) = match build_probe_datagram(secret_opt.as_deref(), now_s) {
        Ok(pair) => pair,
        Err(msg) => return UdpProbeReport::failure(raw_target, msg),
    };

    let mut bound_pair: Option<(UdpSocket, SocketAddr)> = None;
    let mut last_err: Option<String> = None;
    for candidate in resolved {
        let bind_addr = match candidate {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(format!("failed to bind ephemeral UDP socket: {e}"));
                continue;
            },
        };
        match timeout_at(deadline, sock.send_to(&wire, candidate)).await {
            Err(_) => return UdpProbeReport::failure(raw_target, timeout_err()),
            Ok(Err(e)) => {
                last_err = Some(format!("failed to send UDP probe to {candidate}: {e}"));
                continue;
            },
            Ok(Ok(_)) => {
                let consumed_ms = permit.consume_single_packet();
                debug_assert_eq!(consumed_ms, clamped_ms);
                bound_pair = Some((sock, candidate));
                break;
            },
        }
    }

    let Some((sock, target_addr)) = bound_pair else {
        return UdpProbeReport::failure(
            raw_target,
            last_err.unwrap_or_else(|| "failed to transmit UDP reachability probe".to_owned()),
        );
    };
    let send_started = Instant::now();
    let target_ip = unmap_ip(target_addr.ip());
    let target_port = target_addr.port();
    let mut buf = [0u8; 2048];

    loop {
        match timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Err(_) => return UdpProbeReport::failure(raw_target, timeout_err()),
            Ok(Err(e)) => {
                return UdpProbeReport::failure(
                    raw_target,
                    format!("udp reachability probe receive error: {e}"),
                );
            },
            Ok(Ok((n, src))) => {
                if unmap_ip(src.ip()) != target_ip || src.port() != target_port {
                    continue;
                }
                let unwrapped = unwrap_quic_mimic_datagram(&buf[..n]);
                let Some((outer_tag, outer_body)) = open_whitened_wire_frame(unwrapped) else {
                    continue;
                };
                let (inner_tag, inner_body) = if outer_tag == WIRE_RELAY_AUTH_ENVELOPE {
                    let Some(ref rk) = relay_key_opt else {
                        continue;
                    };
                    let Some((_skew_ok, _tok, inner_pkt)) =
                        open_relay_auth_envelope(rk, unix_now_secs(), &outer_body)
                    else {
                        continue;
                    };
                    let Some(opened) = open_whitened_wire_frame(&inner_pkt) else {
                        continue;
                    };
                    opened
                } else {
                    (outer_tag, outer_body)
                };
                if inner_tag != WIRE_DISCOVERY {
                    continue;
                }
                if let Some(observed_addr) = decode_discovery_stun_pong(&inner_body) {
                    let rtt_ms = send_started.elapsed().as_millis() as u64;
                    return UdpProbeReport {
                        ok: true,
                        target: raw_target.to_owned(),
                        rtt_ms: Some(rtt_ms),
                        reflexive_addr: Some(observed_addr),
                        error: None,
                    };
                }
            },
        }
    }
}
