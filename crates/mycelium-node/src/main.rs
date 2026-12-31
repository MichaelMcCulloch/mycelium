#![forbid(unsafe_code)]
// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
//! `mycelium` unified Device-AS node daemon CLI entry point.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::Notify;

use mycelium_node::{
    CRATE_VERSION, CliCommand, DEFAULT_CLI_ARGON2_PROFILE, MyceliumDeviceAs, NodeError,
    is_relay_udp_socket_ready, parse_cli_args, probe_udp_target, resolve_required_passphrase,
    run_benchmarks, run_cathedral_e2e_simulation,
};
use mycelium_ui::{SovereignUiRuntime, WindowLabel, build_router};

const LEGAL_NOTICE_SUMMARY: &str = concat!(
    "Copyright (c) 2026 Michael McCulloch and Mycelium Contributors\n",
    "License: GNU AGPL-3.0-or-later <https://www.gnu.org/licenses/agpl-3.0.html>\n",
    "This program comes with ABSOLUTELY NO WARRANTY.\n",
    "Source: https://gitlab.semanticallyinvalid.net/mycelium/mycelium"
);

const HELP_TEXT: &str = concat!(
    "mycelium - Post-Quantum Sovereign Device-AS Overlay Node & Simulator\n\n",
    "USAGE: mycelium <SUBCOMMAND> [OPTIONS]\n",
    "  init --data-dir <dir> [--passphrase <pw>]   (or MYCELIUM_PASSPHRASE)\n",
    "  status --data-dir <dir>\n",
    "  ui [--listen 127.0.0.1:7963] [--data-dir <dir>] [--udp-bind 127.0.0.1:0] [--handle @alice.myc]\n",
    "  exodus [--platform sample_instagram|instagram|whatsapp|mastodon] [--input <file>]\n",
    "  daemon --data-dir <dir> [--udp-bind 127.0.0.1:51820]\n",
    "  relay [--data-dir /var/lib/mycelium] [--udp-bind [::]:42819] [--health-listen 0.0.0.0:8080] [--relay-key <secret>]\n",
    "  probe-udp <host:port[#key]> [--timeout-ms 1500]\n",
    "  bench | simulate-cathedral | --help (-h) | --version (-V)\n"
);

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let cli_bounds = (
        arg_refs.len(),
        arg_refs.iter().copied().map(str::len).max().unwrap_or(0),
    );
    let cmd = match parse_cli_args(&arg_refs) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}\n\n{HELP_TEXT}");
            return ExitCode::from(2);
        },
    };
    match dispatch_command_with_bounds(cmd, cli_bounds).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        },
    }
}

#[cfg(test)]
async fn dispatch_command(cmd: CliCommand) -> Result<ExitCode, NodeError> {
    dispatch_command_with_bounds(cmd, (0, 0)).await
}

async fn dispatch_command_with_bounds(
    cmd: CliCommand,
    (argc, max_arg_len): (usize, usize),
) -> Result<ExitCode, NodeError> {
    match cmd {
        CliCommand::Help => println!("{HELP_TEXT}"),
        CliCommand::Version => println!("mycelium {CRATE_VERSION}\n{LEGAL_NOTICE_SUMMARY}"),
        CliCommand::Init { data_dir, passphrase } => {
            let pw = resolve_required_passphrase(
                passphrase,
                std::env::var("MYCELIUM_PASSPHRASE").ok(),
            )
            .map_err(|msg| NodeError::Cli(msg.to_owned()))?;
            let mut node = MyceliumDeviceAs::init(&data_dir, pw.as_bytes(), DEFAULT_CLI_ARGON2_PROFILE).await?;
            node.record_cli_invocation(argc, max_arg_len)?;
            println!("{}", serde_json::to_string_pretty(&node.status())?);
        },
        CliCommand::Status { data_dir } => {
            let mut node = MyceliumDeviceAs::boot_locked(&data_dir).await?;
            node.record_cli_invocation(argc, max_arg_len)?;
            println!("{}", serde_json::to_string_pretty(&node.status())?);
        },
        CliCommand::CohortMint { data_dir, passphrase, name, max_redemptions } => {
            let pw = resolve_required_passphrase(
                passphrase,
                std::env::var("MYCELIUM_PASSPHRASE").ok(),
            )
            .map_err(|msg| NodeError::Cli(msg.to_owned()))?;
            let mut node = MyceliumDeviceAs::boot_locked(&data_dir).await?;
            node.record_cli_invocation(argc, max_arg_len)?;
            let _ = node.unlock(pw.as_bytes(), DEFAULT_CLI_ARGON2_PROFILE)?;
            let addr: SocketAddr = "127.0.0.1:51820".parse().expect("valid loopback addr");
            println!("{}", node.mint_cohort_invite(&name, max_redemptions, addr)?);
        },
        CliCommand::CohortJoin { data_dir, passphrase, uri } => {
            let mut node = MyceliumDeviceAs::boot_locked(&data_dir).await?;
            node.record_cli_invocation(argc, max_arg_len)?;
            let effective_pw = passphrase
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("MYCELIUM_PASSPHRASE").ok().filter(|s| !s.is_empty()));
            if let Some(pw) = effective_pw {
                let _ = node.unlock(pw.as_bytes(), DEFAULT_CLI_ARGON2_PROFILE)?;
            }
            println!("{}", serde_json::to_string_pretty(&node.join_cohort_invite(&uri)?)?);
        },
        CliCommand::Ui { listen, data_dir, udp_bind, handle } => {
            let dir = match data_dir {
                Some(d) => std::path::PathBuf::from(d),
                None => {
                    let t = std::env::temp_dir().join(format!("mycelium-ui-clean-{}", std::process::id()));
                    let _ = std::fs::remove_dir_all(&t);
                    std::fs::create_dir_all(&t)?;
                    t
                },
            };
            let runtime = Arc::new(
                SovereignUiRuntime::new_in_dir_with_options(dir, &udp_bind, &handle).await?,
            );
            let udp_bound = runtime.udp_listen_addr();
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            println!("Mycelium Sovereign UI ({handle}) listening on http://{}/ (UDP: {udp_bound})", listener.local_addr()?);
            axum::serve(listener, build_router(runtime)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
        },
        CliCommand::Exodus { platform, input } => {
            let content = match input { Some(path) => std::fs::read_to_string(path)?, None => String::new() };
            let runtime = SovereignUiRuntime::new_temp("cli-exodus").await?;
            let result = runtime.dispatch_ipc(WindowLabel::MainShell, "exodus_import", serde_json::json!({
                "platform": platform, "content": content, "contactHandles": []
            })).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        },
        CliCommand::Daemon { data_dir, udp_bind } => {
            let mut node = MyceliumDeviceAs::boot_locked(&data_dir).await?;
            node.record_cli_invocation(argc, max_arg_len)?;
            let shutdown = Arc::new(Notify::new());
            let sig_sd = Arc::clone(&shutdown);
            tokio::spawn(async move { let _ = tokio::signal::ctrl_c().await; sig_sd.notify_one(); });
            println!("Mycelium Device-AS daemon on UDP {udp_bind} (ULA {})", node.ula_ipv6());
            let _ = node.run_daemon(&udp_bind, shutdown).await?;
        },
        CliCommand::Relay { data_dir, udp_bind, health_listen, relay_key } => {
            let effective_key = relay_key.or_else(|| std::env::var("MYCELIUM_RELAY_KEY").ok())
                .map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if !mycelium_node::verified_node::admit_relay_daemon_config(
                !data_dir.trim().is_empty(),
                !udp_bind.trim().is_empty(),
                !health_listen.trim().is_empty(),
                effective_key.as_ref().map(String::len),
            ) {
                return Err(NodeError::Cli(format!(
                    "invalid relay configuration (data-dir/udp-bind/health-listen required, relay key <= {} bytes)",
                    mycelium_node::verified_node::RELAY_MAX_KEY_LEN
                )));
            }
            std::fs::create_dir_all(&data_dir)?;
            let runtime = Arc::new(SovereignUiRuntime::new_relay_in_dir(std::path::PathBuf::from(&data_dir), &udp_bind, "@relay.myc").await?);
            if let Some(ref secret) = effective_key {
                runtime.live_mesh().set_required_inbound_relay_key(Some(secret));
            }
            let listener = tokio::net::TcpListener::bind(&health_listen).await?;
            println!("Mycelium Home Relay UDP {} (health: http://{}/healthz)", runtime.udp_listen_addr(), listener.local_addr()?);
            let started_at = std::time::Instant::now();
            let has_hmac_key = effective_key.is_some();
            let live_mesh = Arc::clone(runtime.live_mesh());
            let live_mesh_metrics = Arc::clone(&live_mesh);
            let udp_probe_fn: Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync> = Arc::new(move || {
                #[cfg(unix)]
                let _ = live_mesh.udp_socket_fds().0?;
                Some(live_mesh.local_addr())
            });
            let render_metrics_fn: Arc<dyn Fn(bool) -> String + Send + Sync> =
                Arc::new(move |udp_ready| {
                    live_mesh_metrics.render_prometheus_relay_metrics(
                        has_hmac_key,
                        udp_ready,
                        started_at.elapsed().as_secs(),
                    )
                });
            let health_router =
                build_relay_health_router(has_hmac_key, udp_probe_fn, render_metrics_fn);
            axum::serve(listener, health_router).with_graceful_shutdown(relay_shutdown_signal()).await?;
        },
        CliCommand::ProbeUdp { target, timeout_ms } => {
            let report = probe_udp_target(&target, timeout_ms).await;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                return Ok(ExitCode::FAILURE);
            }
        },
        CliCommand::Bench => println!("{}", run_benchmarks().await?.format_table()),
        CliCommand::SimulateCathedral => println!("{}", run_cathedral_e2e_simulation().await?.format_summary()),
    }
    Ok(ExitCode::SUCCESS)
}

fn build_relay_health_router(
    stealth_hmac: bool,
    probe_udp_local_addr: Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>,
    render_metrics: Arc<dyn Fn(bool) -> String + Send + Sync>,
) -> axum::Router {
    let health_probe = Arc::clone(&probe_udp_local_addr);
    let health_handler = move || {
        let probe = Arc::clone(&health_probe);
        async move {
            let addr_opt = probe();
            let port = addr_opt.map_or(0u16, |a| a.port());
            axum::Json(serde_json::json!({
                "ok": true,
                "mode": "relay",
                "version": CRATE_VERSION,
                "udpListenAddr": addr_opt.map(|a| a.to_string()),
                "udpPort": port,
                "stealthHmac": stealth_hmac,
            }))
        }
    };
    let ready_probe = Arc::clone(&probe_udp_local_addr);
    let ready_handler = move || {
        let probe = Arc::clone(&ready_probe);
        async move {
            let addr_opt = probe();
            let port = addr_opt.map_or(0u16, |a| a.port());
            if is_relay_udp_socket_ready(addr_opt.is_some(), port) {
                (
                    axum::http::StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "mode": "relay",
                        "version": CRATE_VERSION,
                        "udpListenAddr": addr_opt.map(|a| a.to_string()),
                        "udpPort": port,
                        "stealthHmac": stealth_hmac,
                    })),
                )
            } else {
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({
                        "ok": false,
                        "mode": "relay",
                        "version": CRATE_VERSION,
                        "udpListenAddr": addr_opt.map(|a| a.to_string()),
                        "udpPort": 0u16,
                        "stealthHmac": stealth_hmac,
                        "error": "relay UDP socket is not bound to a valid non-zero port",
                    })),
                )
            }
        }
    };
    let metrics_probe = probe_udp_local_addr;
    let metrics_handler = move || {
        let probe = Arc::clone(&metrics_probe);
        let render = Arc::clone(&render_metrics);
        async move {
            let addr_opt = probe();
            let port = addr_opt.map_or(0u16, |a| a.port());
            let udp_ready = is_relay_udp_socket_ready(addr_opt.is_some(), port);
            let body = render(udp_ready);
            (
                axum::http::StatusCode::OK,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
        }
    };
    axum::Router::new()
        .route("/healthz", axum::routing::get(health_handler))
        .route("/readyz", axum::routing::get(ready_handler))
        .route("/metrics", axum::routing::get(metrics_handler))
}

async fn relay_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async { if let Some(ref mut s) = sigterm { s.recv().await; } else { std::future::pending::<()>().await; } } => {}
        }
    }
    #[cfg(not(unix))]
    { let _ = tokio::signal::ctrl_c().await; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_ui::RelayTelemetry;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }
    #[tokio::test]
    async fn relay_health_router_serves_only_healthz_and_readyz() {
        let bound: SocketAddr = "[::]:42819".parse().unwrap();
        let telemetry = Arc::new(RelayTelemetry::new());
        let tel_c = Arc::clone(&telemetry);
        let router = build_relay_health_router(
            true,
            Arc::new(move || Some(bound)),
            Arc::new(move |ready| tel_c.render_prometheus_metrics(true, ready, 42)),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, router).await; });
        for path in ["/healthz", "/readyz"] {
            let raw = http_get(addr, path).await;
            assert!(
                raw.starts_with("HTTP/1.1 200 OK")
                    && raw.contains("\"mode\":\"relay\"")
                    && raw.contains("\"stealthHmac\":true")
                    && raw.contains("\"udpPort\":42819"),
                "unexpected {path} response: {raw}"
            );
        }
        let metrics_raw = http_get(addr, "/metrics").await;
        assert!(metrics_raw.starts_with("HTTP/1.1 200 OK"));
        assert!(http_get(addr, "/license").await.starts_with("HTTP/1.1 404"));
        assert!(http_get(addr, "/api/ipc").await.starts_with("HTTP/1.1 404"));
        srv.abort();
    }

    #[tokio::test]
    async fn relay_metrics_endpoint_returns_valid_zero_pii_prometheus_series() {
        let bound: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let telemetry = Arc::new(RelayTelemetry::new());
        telemetry.record_udp_rx(512);
        telemetry.record_udp_tx(256);
        telemetry.record_udp_authenticated();
        telemetry.record_auth_drop("replay");
        telemetry.record_auth_drop("too_short");
        telemetry.record_social_forwarded();
        telemetry.record_rendezvous_admitted();
        telemetry.record_stun_pong();
        telemetry.set_active_rendezvous_tags(3);

        let tel_c = Arc::clone(&telemetry);
        let router = build_relay_health_router(
            true,
            Arc::new(move || Some(bound)),
            Arc::new(move |ready| tel_c.render_prometheus_metrics(true, ready, 99)),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, router).await; });

        let raw = http_get(addr, "/metrics").await;
        assert!(raw.starts_with("HTTP/1.1 200 OK"), "unexpected status: {raw}");
        assert!(
            raw.to_ascii_lowercase()
                .contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "missing Prometheus content-type header: {raw}"
        );
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        for expected in [
            "# TYPE mycelium_relay_udp_socket_ready gauge",
            "mycelium_relay_udp_socket_ready 1",
            "mycelium_relay_stealth_hmac_enabled 1",
            "mycelium_relay_uptime_seconds 99",
            "mycelium_relay_active_rendezvous_tags 3",
            "mycelium_relay_udp_rx_packets_total 1",
            "mycelium_relay_udp_rx_bytes_total 512",
            "mycelium_relay_udp_tx_packets_total 1",
            "mycelium_relay_udp_tx_bytes_total 256",
            "mycelium_relay_udp_authenticated_packets_total 1",
            "mycelium_relay_auth_drops_total{reason=\"replay\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"missing_auth_envelope\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"mac_mismatch\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"clock_skew\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"inner_frame_invalid\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"nested_relay_auth\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"malformed\"} 1",
            "mycelium_relay_social_packets_total{outcome=\"forwarded\"} 1",
            "mycelium_relay_social_packets_total{outcome=\"absorbed_no_route\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"absorbed_rate_or_ttl\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"delivered_local\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"dropped_invalid\"} 0",
            "mycelium_relay_rendezvous_registrations_total{outcome=\"admitted\"} 1",
            "mycelium_relay_rendezvous_registrations_total{outcome=\"rejected\"} 0",
            "mycelium_relay_stun_pongs_total 1",
        ] {
            assert!(body.contains(expected), "missing `{expected}` in:\n{body}");
        }
        // Zero PII: bound IP / port / handles / hex tags must never appear in `/metrics` body.
        assert!(!body.contains("198.51.100.77"));
        assert!(!body.contains("@relay"));
        assert!(http_get(addr, "/api/ipc").await.starts_with("HTTP/1.1 404"));
        srv.abort();
    }

    #[tokio::test]
    async fn relay_readyz_returns_503_when_udp_socket_unbound_or_zero_port() {
        for probe_addr in [None, Some("127.0.0.1:0".parse().unwrap())] {
            let telemetry = Arc::new(RelayTelemetry::new());
            let router = build_relay_health_router(
                false,
                Arc::new(move || probe_addr),
                Arc::new(move |ready| telemetry.render_prometheus_metrics(false, ready, 0)),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move { let _ = axum::serve(listener, router).await; });
            let ready_raw = http_get(addr, "/readyz").await;
            assert!(
                ready_raw.starts_with("HTTP/1.1 503")
                    && ready_raw.contains("\"ok\":false")
                    && ready_raw.contains("\"udpPort\":0"),
                "expected 503 for {probe_addr:?}, got: {ready_raw}"
            );
            let health_raw = http_get(addr, "/healthz").await;
            assert!(health_raw.starts_with("HTTP/1.1 200 OK"));
            srv.abort();
        }
    }

    #[tokio::test]
    async fn dispatch_init_rejects_missing_passphrase_and_cohort_commands_fail() {
        if std::env::var_os("MYCELIUM_PASSPHRASE").is_none() {
            let init_err = dispatch_command(CliCommand::Init {
                data_dir: "/tmp/mycelium-test-missing-pw-init".into(),
                passphrase: None,
            })
            .await
            .expect_err("init without passphrase must fail");
            assert!(init_err.to_string().contains("--passphrase or MYCELIUM_PASSPHRASE is required"));

            let mint_err = dispatch_command(CliCommand::CohortMint {
                data_dir: "/tmp/mycelium-test-missing-pw-mint".into(),
                passphrase: None,
                name: "room".into(),
                max_redemptions: 4,
            })
            .await
            .expect_err("cohort mint without passphrase must fail");
            assert!(mint_err.to_string().contains("--passphrase or MYCELIUM_PASSPHRASE is required"));
        }
        assert!(!HELP_TEXT.contains("myc://cohort/"));
    }
}
