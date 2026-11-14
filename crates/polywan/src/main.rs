//! Command-line interface (SPEC.md §9).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use polywan::args::{Cli, Command};
use polywan::{cleanup, config, daemon, nft, state};
use tracing::error;

fn init_logging() {
    let level = match std::env::var("POLYWAN_LOG").as_deref() {
        Ok("trace") => tracing::Level::TRACE,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("warn") => tracing::Level::WARN,
        Ok("error") => tracing::Level::ERROR,
        _ => tracing::Level::INFO,
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_max_level(level)
        .with_target(false)
        .init();
}

fn main() -> ExitCode {
    // DIST-1, FR-GRP-2: the systemd generator is this binary under another
    // name; it parses no options and never fails the manager's reload.
    let mut args = std::env::args();
    if args
        .next()
        .as_deref()
        .and_then(|a| std::path::Path::new(a).file_name()?.to_str().map(str::to_owned))
        .as_deref()
        == Some(polywan::groups::generator::NAME)
    {
        polywan::groups::generator::run(&args.collect::<Vec<_>>());
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    init_logging();
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            error!("cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match cli.command {
            Command::Run {
                config,
                dry_run,
                reset_state,
            } => {
                daemon::run(daemon::Options {
                    config,
                    dry_run,
                    reset_state,
                    lock: cli.lock,
                })
                .await
            }
            // §9: status 1 when a finding has severity `error`.
            Command::CheckConfig { config, offline, json } => {
                polywan::cli::check_config(&config, offline, json, &cli.lock).await
            }
            Command::GenerateConfig => {
                polywan::cli::write_stdout(format_args!("{}", config::EXAMPLE), false);
                Ok(())
            }
            Command::ExportNft { config } => {
                let cfg = polywan::cli::load_resolved(&config)?;
                // The system as observed when it runs (FR-FW-2, FR-FW-5):
                // no daemon is needed, so that the table can be loaded
                // before the first start; the overlays derived now give
                // their transports.
                let snapshot = polywan::daemon::observe_snapshot(&cfg).await?;
                let table = nft::generate(&cfg, &snapshot);
                let now = state::boottime_ms()?;
                polywan::cli::write_stdout(format_args!("{}", table.render(now)), false);
                Ok(())
            }
            Command::Cleanup { config } => {
                let cfg = polywan::cli::load_trusted(&config)?;
                let _lock = state::InstanceLock::acquire(&cli.lock)?;
                let dir = state::StateDir {
                    path: cfg.state_dir.clone(),
                };
                cleanup::run(&cfg, &dir).await
            }
            Command::RemoveOffload => polywan::offload::remove::command(&cli.lock).await,
            Command::Forget {
                kind,
                name,
                json,
                socket,
                config,
            } => polywan::cli::forget(&socket, kind, &name, json, &config, &cli.lock).await,
            Command::ResetUdpFlows {
                uplink,
                dry_run,
                json,
                socket,
            } => polywan::cli::reset_udp_flows(&socket, uplink.as_deref(), dry_run, json).await,
            Command::Reload {
                socket,
                if_digest,
                json,
            } => polywan::cli::reload(&socket, if_digest.as_deref(), json).await,
            Command::NotifyTest {
                socket,
                offline,
                json,
                config,
            } => {
                if offline {
                    polywan::cli::notify_test_offline(&config, &cli.lock).await
                } else {
                    polywan::cli::notify_test(&socket, json).await
                }
            }
            Command::Status { json, details, socket } => polywan::cli::status(&socket, json, details).await,
            Command::Interfaces { json, config } => polywan::interfaces::run(&config, json).await,
            Command::Applications { json, socket } => polywan::groups::applications::run(&socket, json).await,
            Command::Drain {
                name,
                force,
                json,
                socket,
            } => polywan::cli::drain(&socket, &name, true, force, json).await,
            Command::Undrain { name, json, socket } => polywan::cli::drain(&socket, &name, false, false, json).await,
            Command::PortalLogin {
                uplink,
                length,
                end,
                json,
                socket,
            } => polywan::cli::portal_login(&socket, &uplink, length.as_deref(), end, json).await,
            Command::Events { follow, json, socket } => polywan::cli::events(&socket, follow, json).await,
            Command::BugReport {
                output,
                keep_addresses,
                config,
                socket,
            } => {
                let mut given = Vec::new();
                if let Some(o) = &output {
                    given.push(format!("--output {}", o.display()));
                }
                if keep_addresses {
                    given.push("--keep-addresses".to_owned());
                }
                if let Some(c) = &config {
                    given.push(format!("--config {}", c.display()));
                }
                if let Some(s) = &socket {
                    given.push(format!("--socket {}", s.display()));
                }
                polywan::report::run(polywan::report::Options {
                    output,
                    keep_addresses,
                    config: config.unwrap_or_else(|| config::DEFAULT_PATH.into()),
                    socket: socket.unwrap_or_else(|| config::DEFAULT_STATUS_SOCKET.into()),
                    lock: cli.lock.clone(),
                    given,
                })
                .await
            }
            Command::Attach {
                name,
                unit,
                pid,
                fail_closed,
                json,
                socket,
            } => match (unit, name, pid) {
                (Some(unit), _, _) => {
                    if polywan::groups::handshake::client(&socket, &unit, fail_closed, json).await {
                        Ok(())
                    } else {
                        Err(polywan::cli::Rejected.into())
                    }
                }
                (None, Some(name), Some(pid)) => polywan::cli::attach_launcher(&socket, &name, pid, json).await,
                _ => unreachable!("clap requires --unit or NAME with --pid"),
            },
            Command::Launch { name, socket, program } => {
                Err(polywan::groups::launch::run(&socket, &name, &program).await.into())
            }
            Command::Internal {
                command: polywan::args::Internal::GroupTest { bpf_only, mask, value },
            } => {
                polywan::groups::avail::child(bpf_only, mask.zip(value));
                Ok(())
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Already reported by the command's output.
        Err(e) if e.downcast_ref::<polywan::cli::Rejected>().is_some() => ExitCode::FAILURE,
        Err(e) => {
            // The launcher reported it on standard error.
            if let Some(x) = e.downcast_ref::<polywan::groups::launch::Exit>() {
                return ExitCode::from(x.0);
            }
            error!("{e:#}");
            // §9: only `run` refuses a configuration with its own status.
            if e.downcast_ref::<daemon::ConfigRefused>().is_some() {
                ExitCode::from(78)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
