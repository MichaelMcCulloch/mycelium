#![forbid(unsafe_code)]
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Multi-platform Mycelium Desktop Host & Always-On Multi-VLAN Home Bridge Launcher.

use std::path::PathBuf;
use std::process::ExitCode;

use mycelium_desktop::{
    DesktopHostRuntime, DesktopLaunchConfig, verify_desktop_security_manifests_at_startup,
};

const HELP_TEXT: &str = concat!(
    "mycelium-desktop — Mycelium Desktop & Always-On Home Bridge (Windows, macOS, Linux)\n\n",
    "USAGE:\n",
    "  mycelium-desktop [OPTIONS]\n\n",
    "OPTIONS:\n",
    "  --listen <HOST:PORT>     Loopback UI bind address (default: 127.0.0.1:7963)\n",
    "  --udp-bind <HOST:PORT>   Direct LAN/Multi-VLAN UDP bind address (default: 0.0.0.0:0)\n",
    "  --data-dir <PATH>        Vault data directory\n",
    "  --handle <@HANDLE>       Optional local profile handle hint\n",
    "  --home-bridge            Enable Always-On Multi-VLAN Home Bridge & 5-Lock Update Seeder (default)\n",
    "  --no-home-bridge         Disable background Home Bridge appliance role\n",
    "  --status-json            Boot, print polymorphic hardware & multi-VLAN JSON status, and exit\n",
    "  --verify-only            Verify zero-iframe Trusted Types CSP & capability isolation and exit\n",
    "  --help, -h               Print this help message\n",
    "  --version, -V            Print version\n"
);

#[derive(Debug, PartialEq, Eq)]
enum DesktopCliAction {
    Help,
    Version,
    VerifyOnly,
    Run {
        config: DesktopLaunchConfig,
        status_json_only: bool,
    },
}

fn parse_args(args: &[String]) -> Result<DesktopCliAction, String> {
    let mut cfg = DesktopLaunchConfig::default();
    let mut status_json_only = false;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => return Ok(DesktopCliAction::Help),
            "--version" | "-V" => return Ok(DesktopCliAction::Version),
            "--verify-only" => return Ok(DesktopCliAction::VerifyOnly),
            "--status-json" => {
                status_json_only = true;
                idx += 1;
            }
            "--home-bridge" => {
                cfg.home_bridge_mode = true;
                idx += 1;
            }
            "--no-home-bridge" => {
                cfg.home_bridge_mode = false;
                idx += 1;
            }
            "--listen" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for `--listen`".to_string())?;
                cfg.listen_addr.clone_from(val);
                idx += 2;
            }
            "--udp-bind" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for `--udp-bind`".to_string())?;
                cfg.udp_bind_addr.clone_from(val);
                idx += 2;
            }
            "--data-dir" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for `--data-dir`".to_string())?;
                cfg.data_dir = PathBuf::from(val);
                idx += 2;
            }
            "--handle" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for `--handle`".to_string())?;
                cfg.handle.clone_from(val);
                idx += 2;
            }
            unknown => return Err(format!("unrecognized option `{unknown}`")),
        }
    }

    Ok(DesktopCliAction::Run {
        config: cfg,
        status_json_only,
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(sig) => {
                        sig.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_args(&raw_args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\n{HELP_TEXT}");
            return ExitCode::from(2);
        }
    };

    match action {
        DesktopCliAction::Help => {
            println!("{HELP_TEXT}");
            ExitCode::SUCCESS
        }
        DesktopCliAction::Version => {
            println!(
                "mycelium-desktop {}\nCopyright (c) 2026 Michael McCulloch and Mycelium Contributors\nLicense: GNU AGPL-3.0-or-later <https://www.gnu.org/licenses/agpl-3.0.html>\nThis program comes with ABSOLUTELY NO WARRANTY.\nSource: https://gitlab.semanticallyinvalid.net/mycelium/mycelium",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        DesktopCliAction::VerifyOnly => match verify_desktop_security_manifests_at_startup() {
            Ok((manifests, csp_permit)) => {
                let csp_ok = csp_permit.consume_verified();
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": csp_ok,
                        "csp": manifests.csp,
                        "windows": ["main-shell", "vault-admin"],
                    })
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("CSP/capability verification failed: {e}");
                ExitCode::FAILURE
            }
        },
        DesktopCliAction::Run {
            config,
            status_json_only,
        } => {
            let listen_addr = config.listen_addr.clone();
            let host = match DesktopHostRuntime::boot(config).await {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("failed to boot Mycelium Desktop: {e}");
                    return ExitCode::FAILURE;
                }
            };

            if status_json_only {
                let status = host.appliance_status_json().await;
                match serde_json::to_string_pretty(&status) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("serialization error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                return ExitCode::SUCCESS;
            }

            let listener = match tokio::net::TcpListener::bind(&listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("failed to bind loopback shell on `{listen_addr}`: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let bound_http = match listener.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("failed to inspect bound address: {e}");
                    return ExitCode::FAILURE;
                }
            };

            println!(
                "Mycelium Desktop ready at http://{bound_http}/ (Home Bridge: {}, {})",
                if host.home_bridge_mode() {
                    "active"
                } else {
                    "off"
                },
                host.calm_protection_label()
            );

            let router = host.build_loopback_router();
            if let Err(e) = axum::serve(listener, router)
                .with_graceful_shutdown(wait_for_shutdown_signal())
                .await
            {
                eprintln!("Mycelium Desktop server exited with error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_argument_parsing_covers_all_modes() {
        assert_eq!(parse_args(&["--help".into()]), Ok(DesktopCliAction::Help));
        assert_eq!(
            parse_args(&["--version".into()]),
            Ok(DesktopCliAction::Version)
        );
        assert_eq!(
            parse_args(&["--verify-only".into()]),
            Ok(DesktopCliAction::VerifyOnly)
        );

        let parsed = parse_args(&[
            "--listen".into(),
            "127.0.0.1:8123".into(),
            "--handle".into(),
            "@maya.myc".into(),
            "--status-json".into(),
        ])
        .expect("valid CLI flags");
        match parsed {
            DesktopCliAction::Run {
                config,
                status_json_only,
            } => {
                assert_eq!(config.listen_addr, "127.0.0.1:8123");
                assert_eq!(config.handle, "@maya.myc");
                assert!(config.home_bridge_mode);
                assert!(status_json_only);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        assert!(parse_args(&["--unknown-flag".into()]).is_err());
    }
}
