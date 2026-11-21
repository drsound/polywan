//! Typed guest operations (PK8-D5): `polywan-testbed vm op NAME` runs in
//! the guest with a [`Request`] (the run and the input, JSON) on standard
//! input and prints one [`Reply`] line (the operation, the run, the boot it
//! ran in, and the output or the error). The driver calls them with
//! [`super::Machine::op`], which checks the run and the boot.
//!
//! Operations are registered by name in [`dispatch`]; the packages that
//! write `vm` cases add theirs there, with their input and output types in
//! this module or their own.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{capabilities, case, lines, wifi};

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub run: String,
    pub input: Value,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok(Value),
    Err(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Reply {
    pub op: String,
    pub run: String,
    pub boot_id: String,
    pub result: Outcome,
}

/// The guest side of `polywan-testbed vm op NAME`.
pub fn main(name: &str) -> Result<()> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let request: Request = serde_json::from_str(&text).context("the operation's request")?;
    // A degraded fixture fails the case at its next step (PK8-D13).
    let result = match super::fixture::gate(name).and_then(|()| dispatch(name, request.input)) {
        Ok(v) => Outcome::Ok(v),
        Err(e) => Outcome::Err(format!("{e:#}")),
    };
    let reply = Reply {
        op: name.to_owned(),
        run: request.run,
        boot_id: boot_id()?,
        result,
    };
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", serde_json::to_string(&reply)?)?;
    Ok(())
}

/// Runs operation `name` ([`main`] first passes every operation but the
/// fixture's own, `fixture.*` and `case.*`, through
/// [`super::fixture::gate`]).
pub fn dispatch(name: &str, input: Value) -> Result<Value> {
    match name {
        "vm.identity" => call(identity, input),
        "vm.nics" => call(nics, input),
        "vm.clocks" => call(clocks, input),
        "vm.permanent_address" => call(permanent_address, input),
        "vm.durable_write" => call(durable_write, input),
        "vm.read" => call(read, input),
        "vm.fail" => call(fail, input),
        "vm.control_group" => call(control_group, input),
        "vm.traffic" => call(case::traffic, input),
        "vm.egress" => call(case::egress, input),
        "vm.udp_egress" => call(case::udp_egress, input),
        "fixture.dns" => call(case::dns, input),
        "fixture.wg_peer" => call(case::wg_peer, input),
        "fixture.ppp_vpn" => call(case::ppp_vpn, input),
        "vm.provider_tcp" => call(case::provider_tcp, input),
        "fixture.install" => call(case::install_fixture, input),
        "fixture.status" => call(case::fixture_status, input),
        "fixture.wait" => call(case::fixture_wait, input),
        "fixture.pppoe_reset" => call(case::pppoe_reset, input),
        "lines.configure" => call(lines::configure, input),
        "installed.install" => call(case::install_package, input),
        "installed.require_fixture" => call(case::require_fixture, input),
        "installed.configure" => call(case::configure, input),
        "installed.status" => call(case::service_status, input),
        "case.teardown" => call(case::teardown, input),
        "caps.check" => call(capabilities::check, input),
        "caps.pppoe" => call(capabilities::pppoe_session, input),
        "wifi.station" => call(wifi::station, input),
        "wifi.tx_power" => call(wifi::tx_power, input),
        "wifi.roam" => call(wifi::roam, input),
        "wifi.carrier_loss" => call(wifi::carrier_loss, input),
        _ => bail!("no guest operation {name}"),
    }
}

fn call<I: DeserializeOwned, O: Serialize>(f: fn(I) -> Result<O>, input: Value) -> Result<Value> {
    let i = serde_json::from_value(input).context("the operation's input")?;
    Ok(serde_json::to_value(f(i)?)?)
}

pub fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned())
}

/// A small file's content, trimmed; `None` when it cannot be read.
pub(crate) fn read_trimmed(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    crate::netns::host(program, args)
}

/// What the machine is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub boot_id: String,
    /// `uname -r`.
    pub kernel: String,
    /// `PRETTY_NAME` of os-release.
    pub os: String,
    /// The target's environment record, written at provisioning.
    pub environment: Option<Value>,
    /// SELinux's mode, where SELinux is.
    pub selinux: Option<String>,
    /// `/sys/power/mem_sleep`.
    pub mem_sleep: Option<String>,
    /// The console log level (the first of `kernel.printk`): 0 sends
    /// nothing to any console, netconsole included.
    pub console_loglevel: Option<u32>,
    /// `nft --version`.
    pub nft: Option<String>,
}

fn identity(_: ()) -> Result<Identity> {
    let os = fs::read_to_string("/etc/os-release")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_owned())
        .unwrap_or_default();
    Ok(Identity {
        boot_id: boot_id()?,
        kernel: read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_default(),
        os,
        environment: fs::read_to_string("/etc/polywan-vmlevel-environment.json")
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok()),
        selinux: read_trimmed("/sys/fs/selinux/enforce")
            .map(|v| if v == "1" { "enforcing" } else { "permissive" }.into()),
        mem_sleep: read_trimmed("/sys/power/mem_sleep"),
        console_loglevel: read_trimmed("/proc/sys/kernel/printk")
            .and_then(|p| p.split_whitespace().next().and_then(|v| v.parse().ok())),
        nft: output("nft", &["--version"]).ok().map(|v| v.trim().to_owned()),
    })
}

/// A network interface of the guest's root namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicInfo {
    pub name: String,
    /// Lower case.
    pub address: String,
    /// `IFLA_PERM_ADDRESS`, where the kernel shows it apart from the
    /// address (iproute2 prints it only when they differ).
    pub permaddr: Option<String>,
    /// 0 permanent, 1 random, 2 stolen, 3 set.
    pub addr_assign_type: Option<u8>,
    pub operstate: String,
    /// The carrier, unknown while the interface is down.
    pub carrier: Option<bool>,
    /// The PCI address of its device (the slot decides the name).
    pub pci: Option<String>,
}

impl NicInfo {
    /// Whether `mac` (any case) is its address or its permanent address.
    pub fn has_mac(&self, mac: &str) -> bool {
        let m = mac.to_ascii_lowercase();
        self.address == m || self.permaddr.as_deref() == Some(m.as_str())
    }
}

pub(crate) fn nics(_: ()) -> Result<Vec<NicInfo>> {
    let links: Value = serde_json::from_str(&output("ip", &["-j", "link", "show"])?)?;
    let mut v = Vec::new();
    for l in links.as_array().into_iter().flatten() {
        let name = l.get("ifname").and_then(Value::as_str).unwrap_or_default().to_owned();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let sys = Path::new("/sys/class/net").join(&name);
        let lower = |k: &str| l.get(k).and_then(Value::as_str).map(str::to_ascii_lowercase);
        v.push(NicInfo {
            address: lower("address").unwrap_or_default(),
            permaddr: lower("permaddr"),
            addr_assign_type: read_trimmed(sys.join("addr_assign_type")).and_then(|t| t.parse().ok()),
            operstate: read_trimmed(sys.join("operstate")).unwrap_or_default(),
            carrier: read_trimmed(sys.join("carrier")).map(|c| c == "1"),
            pci: fs::read_link(sys.join("device"))
                .ok()
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned())),
            name,
        });
    }
    Ok(v)
}

/// The guest's clocks, in seconds.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Clocks {
    pub boottime: f64,
    pub monotonic: f64,
    pub realtime: f64,
}

impl Clocks {
    /// The time spent suspended since boot.
    pub fn sleep(&self) -> f64 {
        self.boottime - self.monotonic
    }
}

fn clocks(_: ()) -> Result<Clocks> {
    use rustix::time::{ClockId, clock_gettime};
    let s = |c: ClockId| {
        let t = clock_gettime(c);
        t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
    };
    // Monotonic first: boottime read after it can only be larger.
    let monotonic = s(ClockId::Monotonic);
    Ok(Clocks {
        boottime: s(ClockId::Boottime),
        monotonic,
        realtime: s(ClockId::Realtime),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Mac {
    pub mac: String,
}

/// A NIC's permanent address against a veth's (D8 2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PermanentAddress {
    pub name: String,
    pub addr_assign_type: Option<u8>,
    /// The permanent address once the address was changed (and then
    /// restored).
    pub permaddr_after_change: Option<String>,
    pub veth_addr_assign_type: Option<u8>,
    pub veth_permaddr_after_change: Option<String>,
}

fn permaddr_after_change(name: &str) -> Result<Option<String>> {
    let original = read_trimmed(Path::new("/sys/class/net").join(name).join("address")).context("address")?;
    output("ip", &["link", "set", "dev", name, "address", "02:00:5e:10:00:fe"])?;
    let shown = output("ip", &["-j", "link", "show", "dev", name]);
    output("ip", &["link", "set", "dev", name, "address", &original])?;
    let shown: Value = serde_json::from_str(&shown?)?;
    Ok(shown
        .pointer("/0/permaddr")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase))
}

fn permanent_address(m: Mac) -> Result<PermanentAddress> {
    let nic = nics(())?
        .into_iter()
        .find(|n| n.has_mac(&m.mac))
        .with_context(|| format!("no interface with {}", m.mac))?;
    let after = permaddr_after_change(&nic.name)?;
    // A veth for contrast: random address, no permanent one. Named with the
    // prefix the targets' network managers leave alone (PK8-D18).
    let _ = output("ip", &["link", "del", "tbxperm0"]);
    output(
        "ip",
        &["link", "add", "tbxperm0", "type", "veth", "peer", "name", "tbxperm1"],
    )?;
    let veth = (|| -> Result<(Option<u8>, Option<String>)> {
        let t = read_trimmed("/sys/class/net/tbxperm0/addr_assign_type").and_then(|t| t.parse().ok());
        Ok((t, permaddr_after_change("tbxperm0")?))
    })();
    output("ip", &["link", "del", "tbxperm0"])?;
    let (veth_type, veth_perm) = veth?;
    Ok(PermanentAddress {
        name: nic.name,
        addr_assign_type: nic.addr_assign_type,
        permaddr_after_change: after,
        veth_addr_assign_type: veth_type,
        veth_permaddr_after_change: veth_perm,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Unit {
    pub unit: String,
}

/// A system unit's control group, seen by the system manager and by this
/// program (D8 7, AS-88's 32-bit kernel).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlGroup {
    pub unit: String,
    /// The unit's control group as the system manager reports it.
    pub path: String,
    /// The kernel's full control group ID as the system manager reports it
    /// (`ControlGroupId`, read from the directory's file handle): on a
    /// 32-bit kernel its upper half is a generation, at least 1.
    pub id: u64,
    /// The directory's inode number as `stat` gives it here: the ID's
    /// lower half on a 32-bit kernel.
    pub inode: u64,
    /// This program's pointer width: 32 on a 32-bit userland.
    pub pointer_bits: u32,
    /// `uname -m`.
    pub machine: String,
}

fn control_group(u: Unit) -> Result<ControlGroup> {
    use std::os::unix::fs::MetadataExt;
    let shown = output(
        "systemctl",
        &["show", "--property=ControlGroup,ControlGroupId", &u.unit],
    )?;
    let get = |k: &str| {
        shown
            .lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::to_owned)
    };
    let path = get("ControlGroup")
        .filter(|p| !p.is_empty())
        .with_context(|| format!("{}: no control group (not running?): {shown}", u.unit))?;
    let id = get("ControlGroupId")
        .context("no ControlGroupId (systemd 250 or later reports it)")?
        .parse()
        .context("ControlGroupId")?;
    let dir = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
    let inode = fs::metadata(&dir).with_context(|| format!("{}", dir.display()))?.ino();
    Ok(ControlGroup {
        unit: u.unit,
        path,
        id,
        inode,
        pointer_bits: usize::BITS,
        machine: output("uname", &["-m"])?.trim().to_owned(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FileWrite {
    pub path: String,
    pub content: String,
}

/// Writes a file, `fsync`s it and its directory (the power cut case).
fn durable_write(w: FileWrite) -> Result<()> {
    let path = Path::new(&w.path);
    let mut f = fs::File::create(path).with_context(|| format!("creating {}", w.path))?;
    f.write_all(w.content.as_bytes())?;
    f.sync_all()?;
    fs::File::open(path.parent().context("the file's directory")?)?.sync_all()?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PathInput {
    pub path: String,
}

fn read(p: PathInput) -> Result<Option<String>> {
    match fs::read_to_string(&p.path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", p.path)),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Message {
    pub message: String,
}

/// Always fails: the machinery's own failure case.
fn fail(m: Message) -> Result<()> {
    bail!("{}", m.message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_operations_and_bad_inputs_fail() {
        assert!(dispatch("vm.nope", Value::Null).is_err());
        assert!(dispatch("vm.read", serde_json::json!({ "file": "x" })).is_err());
        let e = dispatch("vm.fail", serde_json::json!({ "message": "on purpose" })).unwrap_err();
        assert_eq!(e.to_string(), "on purpose");
    }

    #[test]
    fn read_and_durable_write_round_trip() {
        let dir = std::env::temp_dir().join(format!("tb-op-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f").display().to_string();
        assert_eq!(
            dispatch("vm.read", serde_json::json!({ "path": path })).unwrap(),
            Value::Null
        );
        dispatch(
            "vm.durable_write",
            serde_json::json!({ "path": path, "content": "kept" }),
        )
        .unwrap();
        assert_eq!(
            dispatch("vm.read", serde_json::json!({ "path": path })).unwrap(),
            "kept"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clocks_order_and_replies_serialise() {
        let c: Clocks = serde_json::from_value(dispatch("vm.clocks", Value::Null).unwrap()).unwrap();
        assert!(c.sleep() >= 0.0, "{c:?}");
        let r = Reply {
            op: "vm.fail".into(),
            run: "r".into(),
            boot_id: "b".into(),
            result: Outcome::Err("x".into()),
        };
        let text = serde_json::to_string(&r).unwrap();
        assert_eq!(text, r#"{"op":"vm.fail","run":"r","boot_id":"b","result":{"err":"x"}}"#);
    }

    #[test]
    fn nics_match_by_address_or_permanent_address() {
        let n = NicInfo {
            name: "wana".into(),
            address: "02:00:5e:10:00:fe".into(),
            permaddr: Some("bc:24:11:f8:0b:01".into()),
            addr_assign_type: Some(3),
            operstate: "UP".into(),
            carrier: Some(true),
            pci: None,
        };
        assert!(n.has_mac("BC:24:11:F8:0B:01") && n.has_mac("02:00:5e:10:00:fe") && !n.has_mac("bc:24:11:f8:0b:02"));
    }
}
