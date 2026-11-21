//! `polywan-testbed`: manual control of the namespace test topology, and the
//! agents that the harness runs inside namespaces.

#![forbid(unsafe_code)]

use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use testbed::{Downlink, LineB, Node, Options, Topology, agent, topology};

#[derive(Parser)]
#[command(
    name = "polywan-testbed",
    version,
    about = "Network namespace test topology for PolyWAN 2.0"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a topology and leave it running; prints the run identifier.
    Up {
        /// Run identifier (1-12 alphanumeric characters); random by default.
        #[arg(long)]
        run_id: Option<String>,
        /// Skip IPv6 on the providers.
        #[arg(long)]
        no_ipv6: bool,
        /// Skip provider C (PPPoE).
        #[arg(long)]
        no_pppoe: bool,
        /// Working directory root (default /var/lib/polywan-testbed or POLYWAN_TESTBED_DIR).
        #[arg(long)]
        work_root: Option<PathBuf>,
        /// Host mode: the router namespace stands for a host that is not a
        /// router (no LAN, no client, no forwarding).
        #[arg(long, conflicts_with = "bridge")]
        host_mode: bool,
        /// Bridge downlink: `lan` is a bridge with a client port and a
        /// container namespace.
        #[arg(long)]
        bridge: bool,
        /// Do not install the IPv6 leak sink (device leak6 and its default route).
        #[arg(long)]
        no_leak_sink: bool,
        /// The kind of line B's device `wanb`.
        #[arg(long, value_enum, default_value = "veth")]
        line_b: LineB,
    },
    /// Destroy one run, or every run with --all.
    Down {
        run_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        work_root: Option<PathBuf>,
    },
    /// List the runs present on this host.
    List,
    /// Run a command in a node of a run (inet, ispa, ispb, ispc, router, client, container).
    Exec {
        run_id: String,
        node: Node,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// The vm test level's machines (`POLYWAN_VM_CONFIG`).
    Vm {
        #[command(subcommand)]
        vm: VmCommand,
    },
    /// Test agents (used by the harness inside namespaces).
    #[command(hide = true)]
    Agent {
        #[command(subcommand)]
        agent: AgentCommand,
    },
}

#[derive(Subcommand)]
enum VmCommand {
    /// The level's machines through the API, read-only: status,
    /// snapshots, the node's free memory.
    Status,
    /// Acquires TARGET through a lease, prints `ready RUN BOOT_ID`, and
    /// holds it until standard input ends; then releases it.
    Hold {
        target: String,
        #[arg(long, default_value = "hold")]
        case: String,
        /// The testbed binary for the guest (the static build of its
        /// architecture); this one by default.
        #[arg(long)]
        guest_bin: Option<std::path::PathBuf>,
    },
    /// A guest operation (in the guest): the request on standard input,
    /// one reply line on standard output.
    Op { name: String },
    /// The lease service (started by the driver through systemd-run).
    #[command(hide = true)]
    Lease(testbed::machine::lease::ServeArgs),
    /// The fixture's supervisor (in the guest, as
    /// polywan-testbed-fixture.service).
    #[command(hide = true)]
    Fixture {
        #[command(subcommand)]
        fixture: FixtureCommand,
    },
}

#[derive(Subcommand)]
enum FixtureCommand {
    /// Builds the fixture, notifies systemd once its probes pass, and
    /// watches its helpers (the service's main process).
    Run,
    /// Destroys the fixture's run (the service's `ExecStop=`).
    Stop,
    /// The simulated Wi-Fi's radio medium (a helper of the fixture):
    /// carries mac80211_hwsim's frames between its first RADIOS radios.
    Medium { radios: u8 },
}

#[derive(Subcommand)]
enum AgentCommand {
    Serve {
        #[arg(long)]
        log: Option<String>,
    },
    Connect {
        #[arg(long, default_value_t = 1)]
        count: usize,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 32)]
        parallel: usize,
        #[arg(long)]
        udp: bool,
        /// Source address to bind.
        #[arg(long)]
        bind: Option<std::net::IpAddr>,
        /// Interface to bind (SO_BINDTODEVICE).
        #[arg(long)]
        device: Option<String>,
        /// Creates the sockets at once, prints `ready`, and connects them
        /// one after another after a line on standard input.
        #[arg(long)]
        later: bool,
        #[arg(required = true)]
        dst: Vec<SocketAddr>,
    },
    Flow {
        #[arg(long, default_value_t = 50)]
        interval_ms: u64,
        #[arg(long)]
        duration_ms: Option<u64>,
        dst: SocketAddr,
    },
    Bulk {
        #[arg(long, default_value_t = 300_000)]
        bytes: usize,
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u64,
        dst: SocketAddr,
    },
    /// Router Advertisements (RFC 4861 §4.2) to all nodes, from the
    /// interface's link-local address, without options unless a prefix or
    /// a NAT64 prefix is given.
    SendRa {
        #[arg(long)]
        device: String,
        /// Router lifetime in seconds.
        #[arg(long)]
        lifetime: u16,
        /// The flags byte (managed 0x80, other configuration 0x40).
        #[arg(long, default_value_t = 0)]
        flags: u8,
        /// A /64 announced for SLAAC (prefix information, on-link and
        /// autonomous, 120 s lifetimes).
        #[arg(long)]
        prefix: Option<Ipv6Addr>,
        /// A NAT64 /96 announced with the PREF64 option (RFC 8781).
        #[arg(long)]
        pref64: Option<Ipv6Addr>,
        /// Advertisements to send (a flood), `interval_us` apart.
        #[arg(long, default_value_t = 1)]
        count: u32,
        #[arg(long, default_value_t = 0)]
        interval_us: u64,
    },
    /// Connections held at once (AS-51): each sends HEAD, then DRIP one
    /// byte a second, until the server closes it or SECONDS pass; prints
    /// `ready` once they are open, then one JSON line per connection.
    Hold {
        socket: PathBuf,
        #[arg(long, default_value_t = 1)]
        count: usize,
        #[arg(long, default_value = "")]
        head: String,
        #[arg(long, default_value = "")]
        drip: String,
        #[arg(long, default_value_t = 15)]
        seconds: u64,
    },
    /// COUNT requests `GET PATH`, PARALLEL at a time; prints `ready` once
    /// each connection had its first answer, then the responses per status
    /// code as JSON (0: none).
    Flood {
        socket: PathBuf,
        path: String,
        #[arg(long, default_value_t = 100)]
        count: usize,
        #[arg(long, default_value_t = 4)]
        parallel: usize,
    },
    /// One HTTP/1.1 request on a Unix socket; prints the status code, then
    /// the body.
    Http {
        socket: PathBuf,
        method: String,
        path: String,
        #[arg(long, default_value = "")]
        body: String,
    },
    /// The test SMTP server of AS-34 (`testbed::smtp`): its certificate,
    /// key and password in DIR, its events appended to DIR/events.
    Smtp { dir: PathBuf },
    /// Frames of the given interfaces (every one when none is given) as
    /// JSON lines in OUT (`testbed::capture`); `sync` on standard input is
    /// answered by `synced DROPS` once every earlier frame is written.
    Capture {
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "iface")]
        ifaces: Vec<String>,
        #[arg(long, default_value = "in")]
        direction: testbed::capture::Direction,
        /// What frame times count from (CLOCK_MONOTONIC nanoseconds).
        #[arg(long)]
        epoch_ns: u64,
    },
    UdpSend {
        #[arg(long)]
        src: Option<std::net::IpAddr>,
        #[arg(long)]
        src_port: u16,
        #[arg(long, default_value_t = 1)]
        ports: u16,
        #[arg(long, default_value_t = 10)]
        count: u32,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
        /// Send from `src` although it is not this node's address.
        #[arg(long)]
        transparent: bool,
        dst: SocketAddr,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("polywan-testbed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn work_root(o: Option<PathBuf>) -> PathBuf {
    o.unwrap_or_else(|| Options::default().work_root)
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Up {
            run_id,
            no_ipv6,
            no_pppoe,
            work_root: root,
            host_mode,
            bridge,
            no_leak_sink,
            line_b,
        } => {
            let base = if host_mode { Options::host() } else { Options::default() };
            let opts = Options {
                run_id,
                ipv6: !no_ipv6,
                pppoe: !no_pppoe,
                work_root: work_root(root),
                downlink: if bridge { Downlink::Bridge } else { base.downlink },
                ipv6_leak_sink: !no_leak_sink,
                line_b,
                ..base
            };
            let topo = Topology::build(opts)?;
            let dir = topo.dir().display().to_string();
            let id = topo.keep();
            println!("{id}");
            eprintln!("run {id} is up; namespaces {}*, files in {dir}", topology::prefix(&id));
        }
        Command::Down {
            run_id,
            all,
            work_root: root,
        } => {
            let root = work_root(root);
            let ids = match (run_id, all) {
                (Some(id), false) => vec![id],
                (None, true) => topology::runs()?,
                _ => bail!("give either a run identifier or --all"),
            };
            for id in ids {
                topology::destroy(&id, &root)?;
                eprintln!("run {id} destroyed");
            }
        }
        Command::List => {
            for id in topology::runs()? {
                println!("{id}");
            }
        }
        Command::Exec { run_id, node, command } => {
            let ns = testbed::Ns::new(format!("{}{}", topology::prefix(&run_id), node.short()));
            let status = ns
                .command(&command[0])
                .args(&command[1..])
                .status()
                .context("spawning command")?;
            if !status.success() {
                bail!("command exited with {status}");
            }
        }
        Command::Vm { vm } => vm_command(vm)?,
        Command::Agent { agent: a } => match a {
            AgentCommand::Serve { log } => agent::serve(log.as_deref())?,
            AgentCommand::Connect {
                count,
                timeout_ms,
                parallel,
                udp,
                bind,
                device,
                later,
                dst,
            } => {
                let binding = agent::Binding { source: bind, device };
                let timeout = Duration::from_millis(timeout_ms);
                let r = if later {
                    agent::connect_later(&dst, count, udp, timeout, &binding)?
                } else {
                    agent::connect(&dst, count, udp, timeout, parallel, &binding)
                };
                println!("{}", serde_json::to_string(&r)?);
            }
            AgentCommand::Flow {
                interval_ms,
                duration_ms,
                dst,
            } => {
                let r = agent::flow(
                    dst,
                    Duration::from_millis(interval_ms),
                    duration_ms.map(Duration::from_millis),
                    || println!("{}", agent::READY),
                );
                println!("{}", serde_json::to_string(&r)?);
            }
            AgentCommand::Bulk { bytes, timeout_ms, dst } => {
                let r = agent::bulk(dst, bytes, Duration::from_millis(timeout_ms));
                println!("{}", serde_json::to_string(&r)?);
            }
            AgentCommand::SendRa {
                device,
                lifetime,
                flags,
                prefix,
                pref64,
                count,
                interval_us,
            } => agent::send_ra(
                &device,
                &agent::Advertisement {
                    lifetime,
                    flags,
                    prefix,
                    pref64,
                },
                count,
                Duration::from_micros(interval_us),
            )?,
            AgentCommand::Hold {
                socket,
                count,
                head,
                drip,
                seconds,
            } => {
                // Escapes in arguments: \r and \n.
                let unescape = |t: &str| t.replace("\\r", "\r").replace("\\n", "\n");
                let ready = || println!("{}", agent::READY);
                for h in agent::hold(&socket, count, &unescape(&head), &unescape(&drip), seconds, ready) {
                    println!("{}", serde_json::to_string(&h)?);
                }
            }
            AgentCommand::Flood {
                socket,
                path,
                count,
                parallel,
            } => {
                let codes = agent::flood(&socket, &path, count, parallel, || println!("{}", agent::READY));
                println!("{}", serde_json::to_string(&codes)?);
            }
            AgentCommand::Http {
                socket,
                method,
                path,
                body,
            } => {
                let (code, text) = agent::http(&socket, &method, &path, &body)?;
                println!("{code}\n{text}");
            }
            AgentCommand::Smtp { dir } => testbed::smtp::serve(&dir)?,
            AgentCommand::Capture {
                out,
                ifaces,
                direction,
                epoch_ns,
            } => testbed::capture::agent(&out, &ifaces, direction, epoch_ns)?,
            AgentCommand::UdpSend {
                src,
                src_port,
                ports,
                count,
                interval_ms,
                transparent,
                dst,
            } => {
                let sent = agent::udp_send(
                    dst,
                    src,
                    src_port,
                    ports,
                    count,
                    Duration::from_millis(interval_ms),
                    transparent,
                )?;
                println!("{sent}");
            }
        },
    }
    Ok(())
}

fn vm_command(vm: VmCommand) -> Result<()> {
    use testbed::machine::{self, Config, Lease};
    match vm {
        VmCommand::Status => print!(
            "{}",
            machine::proxmox::report(&Config::load(&Config::path_from_env()?)?)?
        ),
        VmCommand::Hold {
            target,
            case,
            guest_bin,
        } => {
            let me = std::env::current_exe()?;
            let guest = guest_bin.unwrap_or_else(|| me.clone());
            let l = Lease::acquire(&Config::path_from_env()?, &target, &case, &me, &guest)?;
            println!("ready {} {}", l.run_id(), l.boot_id().unwrap_or_default());
            use std::io::Write as _;
            std::io::stdout().flush()?;
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
                let _ = tx.send(());
            });
            while rx.try_recv().is_err() {
                l.sleep(Duration::from_secs(1));
            }
            let r = l.release()?;
            eprintln!("released: {}", r.reason);
            if !r.errors.is_empty() {
                bail!("{}", r.errors.join("; "));
            }
        }
        VmCommand::Op { name } => machine::op::main(&name)?,
        VmCommand::Lease(args) => machine::lease::serve(args)?,
        VmCommand::Fixture { fixture } => match fixture {
            FixtureCommand::Run => machine::fixture::run()?,
            FixtureCommand::Stop => machine::fixture::stop()?,
            FixtureCommand::Medium { radios } => machine::medium::run(radios)?,
        },
    }
    Ok(())
}
