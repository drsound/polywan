//! The Proxmox backend: a persistent virtual machine per target, in a pool
//! that holds only the test machines, driven through an API token whose
//! role covers that pool, the test bridge and the node's status, nothing
//! else (no creation, destruction, disk, CPU or memory changes).
//!
//! Every action is a task: the call returns once the task stopped with
//! `OK`, and then checks the state the action promises (the status, the
//! configuration's NIC, the snapshot the machine is back on, nothing left
//! pending). A failed task's log comes back in the error.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::https::{self, Client, Pin};
use super::{Backend, Config, Heartbeat, MANAGEMENT_SLOT, Nic, ProxmoxConfig};

/// A Proxmox target.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub vmid: u32,
    /// The clean snapshot every acquisition restores.
    pub snapshot: String,
    /// The slots setup preflighted for hot-plug (PK8-D11).
    #[serde(default)]
    pub hotplug_slots: Vec<String>,
    /// The target's firewall limits new SSH connections.
    #[serde(default)]
    pub ssh_rate_limited: bool,
}

/// Whether `s` names a test NIC's slot (`netN`, not management's).
pub fn is_test_slot(s: &str) -> bool {
    s != MANAGEMENT_SLOT
        && s.strip_prefix("net")
            .is_some_and(|n| !n.is_empty() && n.len() <= 2 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// How long a task may run.
const TASK_TIMEOUT: Duration = Duration::from_secs(180);

/// The API, as the token sees it.
pub struct Api {
    http: Client,
    node: String,
    auth: String,
    /// Beaten while tasks run.
    beat: Heartbeat,
}

#[derive(Deserialize)]
struct Token {
    #[serde(rename = "full-tokenid")]
    id: String,
    value: String,
}

impl Api {
    pub fn new(c: &ProxmoxConfig, beat: Heartbeat) -> Result<Api> {
        let token: Token = serde_json::from_str(
            &std::fs::read_to_string(&c.token_file).with_context(|| format!("reading {}", c.token_file.display()))?,
        )
        .with_context(|| format!("{}: full-tokenid and value", c.token_file.display()))?;
        Ok(Api::with(
            Client::new(&c.url, Pin::parse(&c.pubkey)?, Duration::from_secs(30))?,
            &c.node,
            &token,
            beat,
        ))
    }

    fn with(http: Client, node: &str, token: &Token, beat: Heartbeat) -> Api {
        Api {
            http,
            node: node.to_owned(),
            auth: format!("PVEAPIToken={}={}", token.id, token.value),
            beat,
        }
    }

    /// One call: `params` in the query of a GET or DELETE, in the form body
    /// otherwise; the response's `data`.
    pub fn call(&self, method: &str, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        let mut target = format!("/api2/json{path}");
        let body = if matches!(method, "GET" | "DELETE") {
            if !params.is_empty() {
                target = format!("{target}?{}", https::form(params));
            }
            None
        } else {
            Some(https::form(params))
        };
        let r = self
            .http
            .request(method, &target, &[("Authorization", &self.auth)], body.as_deref())?;
        let json: Value = match serde_json::from_slice(&r.body) {
            Ok(j) => j,
            Err(e) if r.status == 200 => bail!("{method} {path}: not JSON: {e}"),
            Err(_) => Value::Null,
        };
        if r.status != 200 {
            let message = json
                .get("message")
                .and_then(Value::as_str)
                .map_or_else(|| r.reason.clone(), |m| m.trim().to_owned());
            let errors = json.get("errors").map(|e| format!(" {e}")).unwrap_or_default();
            bail!("{method} {path}: {} {message}{errors}", r.status);
        }
        Ok(json.get("data").cloned().unwrap_or(Value::Null))
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.call("GET", path, &[])
    }

    fn vm(&self, vmid: u32) -> String {
        format!("/nodes/{}/qemu/{vmid}", self.node)
    }

    /// Runs a call that starts a task and waits for the task's end.
    pub fn task(&self, method: &str, path: &str, params: &[(&str, &str)]) -> Result<()> {
        match self.call(method, path, params)? {
            Value::String(upid) => self.wait(&upid).with_context(|| format!("{method} {path}")),
            // A configuration change with nothing to do starts no task.
            Value::Null => Ok(()),
            other => bail!("{method} {path}: not a task: {other}"),
        }
    }

    /// Waits for a task to stop; an error unless it ended `OK`, with the
    /// task's last log lines.
    pub fn wait(&self, upid: &str) -> Result<()> {
        let path = format!("/nodes/{}/tasks/{}", self.node, https::encode(upid));
        let end = Instant::now() + TASK_TIMEOUT;
        loop {
            let s = self.get(&format!("{path}/status"))?;
            if s.get("status").and_then(Value::as_str) == Some("stopped") {
                let exit = s.get("exitstatus").and_then(Value::as_str).unwrap_or("(none)");
                // A task that logged warnings completed too.
                if exit == "OK" || exit.starts_with("WARNINGS") {
                    return Ok(());
                }
                // The last lines: the error is at the end.
                let log = self
                    .call("GET", &format!("{path}/log"), &[("limit", "1000")])
                    .ok()
                    .and_then(|l| {
                        l.as_array().map(|a| {
                            let lines: Vec<&str> =
                                a.iter().filter_map(|e| e.get("t").and_then(Value::as_str)).collect();
                            lines[lines.len().saturating_sub(20)..].join("\n")
                        })
                    })
                    .unwrap_or_default();
                bail!("task {upid} ended with {exit}\n{log}");
            }
            ensure!(
                Instant::now() < end,
                "task {upid} still running after {} s",
                TASK_TIMEOUT.as_secs()
            );
            self.beat.sleep(Duration::from_millis(300));
        }
    }

    pub fn status(&self, vmid: u32) -> Result<String> {
        let s = self.get(&format!("{}/status/current", self.vm(vmid)))?;
        Ok(s.get("status").and_then(Value::as_str).unwrap_or_default().to_owned())
    }

    pub fn config(&self, vmid: u32) -> Result<serde_json::Map<String, Value>> {
        match self.get(&format!("{}/config", self.vm(vmid)))? {
            Value::Object(m) => Ok(m),
            other => bail!("VM {vmid}'s configuration: {other}"),
        }
    }

    /// The configuration keys with a change not applied yet (a failed
    /// hot-plug leaves its change pending).
    pub fn pending(&self, vmid: u32) -> Result<Vec<String>> {
        let p = self.get(&format!("{}/pending", self.vm(vmid)))?;
        Ok(p.as_array()
            .into_iter()
            .flatten()
            .filter(|e| e.get("pending").is_some() || e.get("delete").is_some())
            .filter_map(|e| e.get("key").and_then(Value::as_str).map(str::to_owned))
            .collect())
    }

    pub fn snapshots(&self, vmid: u32) -> Result<Vec<String>> {
        let s = self.get(&format!("{}/snapshot", self.vm(vmid)))?;
        Ok(s.as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e.get("name").and_then(Value::as_str))
            .filter(|n| *n != "current")
            .map(str::to_owned)
            .collect())
    }

    /// The pool's machines: identifier and name (the listing's status comes
    /// from the cluster's status cache, seconds behind a stop: ask
    /// [`Api::status`]).
    pub fn pool(&self, pool: &str) -> Result<Vec<(u32, String)>> {
        let p = self.call("GET", "/pools", &[("poolid", pool)])?;
        let members = p
            .as_array()
            .and_then(|a| a.first())
            .and_then(|p| p.get("members"))
            .and_then(Value::as_array)
            .with_context(|| format!("pool {pool} is not visible to the token"))?;
        Ok(members
            .iter()
            .filter(|m| m.get("type").and_then(Value::as_str) == Some("qemu"))
            .filter_map(|m| {
                let id = u32::try_from(m.get("vmid")?.as_u64()?).ok()?;
                let name = m.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
                Some((id, name))
            })
            .collect())
    }

    /// The node's free memory (the ZFS ARC counts as used: conservative).
    pub fn free_mib(&self) -> Result<u64> {
        let s = self.get(&format!("/nodes/{}/status", self.node))?;
        let free = s
            .pointer("/memory/free")
            .and_then(Value::as_u64)
            .context("the node's memory.free")?;
        Ok(free / (1024 * 1024))
    }
}

/// A NIC as a configuration value holds it: `virtio=MAC,bridge=B,tag=V`
/// and options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NicValue {
    pub model: String,
    pub mac: String,
    pub bridge: String,
    pub tag: Option<u16>,
    pub link_down: bool,
    /// Every other option, kept as written.
    pub rest: Vec<String>,
}

impl NicValue {
    pub fn parse(v: &str) -> Result<NicValue> {
        let mut n = NicValue::default();
        for (i, part) in v.split(',').enumerate() {
            let (k, val) = part.split_once('=').unwrap_or((part, ""));
            match k {
                "virtio" | "e1000" | "e1000e" | "rtl8139" | "vmxnet3" if i == 0 => {
                    n.model = k.to_owned();
                    n.mac = val.to_ascii_uppercase();
                }
                "bridge" => n.bridge = val.to_owned(),
                "tag" => n.tag = Some(val.parse().with_context(|| format!("NIC tag in {v:?}"))?),
                "link_down" => n.link_down = val == "1",
                _ => n.rest.push(part.to_owned()),
            }
        }
        ensure!(!n.model.is_empty() && !n.mac.is_empty(), "not a NIC value: {v:?}");
        Ok(n)
    }

    pub fn to_value(&self) -> String {
        let mut s = format!("{}={},bridge={}", self.model, self.mac, self.bridge);
        if let Some(t) = self.tag {
            s.push_str(&format!(",tag={t}"));
        }
        for r in &self.rest {
            s.push(',');
            s.push_str(r);
        }
        if self.link_down {
            s.push_str(",link_down=1");
        }
        s
    }
}

pub struct Proxmox {
    api: Api,
    vmid: u32,
    snapshot: String,
    pool: String,
    bridge: String,
}

impl Proxmox {
    /// The pool's machines that are not stopped (admission of a machine of
    /// another backend).
    pub fn pool_running(c: &ProxmoxConfig) -> Result<Vec<String>> {
        pool_running(&Api::new(c, Heartbeat::new(None))?, &c.pool, None)
    }

    pub fn new(c: &ProxmoxConfig, t: &Target, beat: Heartbeat) -> Result<Proxmox> {
        Ok(Proxmox::with(Api::new(c, beat)?, c, t))
    }

    fn with(api: Api, c: &ProxmoxConfig, t: &Target) -> Proxmox {
        Proxmox {
            api,
            vmid: t.vmid,
            snapshot: t.snapshot.clone(),
            pool: c.pool.clone(),
            bridge: c.bridge.clone(),
        }
    }

    fn path(&self, rest: &str) -> String {
        format!("{}/{rest}", self.api.vm(self.vmid))
    }

    fn expect_status(&self, want: &str) -> Result<()> {
        let s = self.api.status(self.vmid)?;
        ensure!(s == want, "VM {} is {s}, not {want}, after the task", self.vmid);
        Ok(())
    }

    fn test_slot(slot: &str) -> Result<()> {
        ensure!(
            is_test_slot(slot),
            "{slot} is not a test NIC slot: the management NIC ({MANAGEMENT_SLOT}) is never changed"
        );
        Ok(())
    }

    fn nic_value(&self, slot: &str) -> Result<Option<NicValue>> {
        self.api
            .config(self.vmid)?
            .get(slot)
            .and_then(Value::as_str)
            .map(NicValue::parse)
            .transpose()
    }

    /// Applies a NIC change and checks the configuration holds `want`
    /// (absent for an unplug) with nothing pending; a change left pending
    /// (a failed hot-plug) is reverted and reported.
    fn change_nic(&self, slot: &str, params: &[(&str, &str)], want: Option<&NicValue>) -> Result<()> {
        // A hot-plug failure may end the task with an error or with OK:
        // either way a change left pending is reverted first.
        let task = self.api.task("POST", &self.path("config"), params);
        if self.api.pending(self.vmid)?.iter().any(|k| k == slot) {
            let _ = self.api.task("POST", &self.path("config"), &[("revert", slot)]);
            let why = task.err().map(|e| format!(": {e:#}")).unwrap_or_default();
            bail!(
                "VM {}: the change of {slot} was not applied to the running machine (left pending, reverted){why}",
                self.vmid
            );
        }
        task?;
        let now = self.nic_value(slot)?;
        ensure!(
            now.as_ref() == want,
            "VM {}: {slot} is {:?} after the change, not {:?}",
            self.vmid,
            now.map(|n| n.to_value()),
            want.map(NicValue::to_value)
        );
        Ok(())
    }
}

impl Backend for Proxmox {
    fn describe(&self) -> String {
        format!("Proxmox VM {}", self.vmid)
    }

    fn memory_mib(&self) -> Result<u64> {
        let c = self.api.config(self.vmid)?;
        let m = c.get("memory").context("the VM's memory")?;
        // A string in the configuration ("4096"), a number in older APIs.
        m.as_u64()
            .or_else(|| m.as_str().and_then(|s| s.parse().ok()))
            .with_context(|| format!("the VM's memory: {m}"))
    }

    fn free_memory_mib(&self) -> Result<u64> {
        self.api.free_mib()
    }

    fn others_running(&self) -> Result<Vec<String>> {
        pool_running(&self.api, &self.pool, Some(self.vmid))
    }

    fn running(&self) -> Result<bool> {
        Ok(self.api.status(self.vmid)? != "stopped")
    }

    fn rollback(&self) -> Result<()> {
        let snaps = self.api.snapshots(self.vmid)?;
        ensure!(
            snaps.contains(&self.snapshot),
            "VM {} has no snapshot {} (its snapshots: {})",
            self.vmid,
            self.snapshot,
            snaps.join(", ")
        );
        self.expect_status("stopped")?;
        self.api.task(
            "POST",
            &self.path(&format!("snapshot/{}/rollback", https::encode(&self.snapshot))),
            &[],
        )?;
        let c = self.api.config(self.vmid)?;
        let parent = c.get("parent").and_then(Value::as_str).unwrap_or_default();
        ensure!(
            parent == self.snapshot,
            "VM {} is on snapshot {parent:?} after the rollback, not {}",
            self.vmid,
            self.snapshot
        );
        ensure!(
            self.api.pending(self.vmid)?.is_empty(),
            "VM {}: changes pending after the rollback",
            self.vmid
        );
        self.expect_status("stopped")
    }

    fn start(&self) -> Result<()> {
        self.api.task("POST", &self.path("status/start"), &[])?;
        self.expect_status("running")
    }

    fn stop(&self) -> Result<()> {
        self.api.task("POST", &self.path("status/stop"), &[])?;
        self.expect_status("stopped")
    }

    fn reset(&self) -> Result<()> {
        self.api.task("POST", &self.path("status/reset"), &[])?;
        self.expect_status("running")
    }

    fn nic(&self, slot: &str) -> Result<Option<Nic>> {
        Ok(self.nic_value(slot)?.map(|n| Nic {
            mac: n.mac,
            vlan: n.tag.unwrap_or(0),
        }))
    }

    fn plug(&self, slot: &str, nic: &Nic) -> Result<()> {
        Self::test_slot(slot)?;
        ensure!(self.nic_value(slot)?.is_none(), "VM {}: {slot} is in use", self.vmid);
        let want = NicValue {
            model: "virtio".into(),
            mac: nic.mac.clone(),
            bridge: self.bridge.clone(),
            tag: Some(nic.vlan),
            ..NicValue::default()
        };
        self.change_nic(slot, &[(slot, &want.to_value())], Some(&want))
    }

    fn unplug(&self, slot: &str) -> Result<()> {
        Self::test_slot(slot)?;
        ensure!(self.nic_value(slot)?.is_some(), "VM {}: {slot} is empty", self.vmid);
        self.change_nic(slot, &[("delete", slot)], None)
    }

    fn set_link(&self, slot: &str, up: bool) -> Result<()> {
        Self::test_slot(slot)?;
        let mut v = self
            .nic_value(slot)?
            .with_context(|| format!("VM {}: {slot} is empty", self.vmid))?;
        v.link_down = !up;
        self.change_nic(slot, &[(slot, &v.to_value())], Some(&v))
    }
}

/// A read-only report of the level's machines (`polywan-testbed vm
/// status`): status, snapshots, configured memory, and the node's free
/// memory.
pub fn report(cfg: &Config) -> Result<String> {
    let c = cfg.proxmox.as_ref().context("no [proxmox] section")?;
    let targets: Vec<(&str, u32)> = cfg
        .targets
        .iter()
        .filter_map(|(n, t)| match t {
            super::Target::Proxmox(p) => Some((n.as_str(), p.vmid)),
            super::Target::Qemu(_) => None,
        })
        .collect();
    let api = Api::new(c, Heartbeat::new(None))?;
    let mut out = format!("node {} free memory {} MiB\n", c.node, api.free_mib()?);
    let pool = api.pool(&c.pool)?;
    for (id, name) in &pool {
        let status = api.status(*id).unwrap_or_else(|e| format!("({e})"));
        let target = targets.iter().find(|(_, v)| v == id).map_or("-", |(t, _)| t);
        let snaps = api
            .snapshots(*id)
            .map(|s| s.join(","))
            .unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("{id} {name} {status} target={target} snapshots={snaps}\n"));
    }
    for (t, id) in &targets {
        if !pool.iter().any(|(p, _)| p == id) {
            out.push_str(&format!("{id} target={t}: not in pool {}\n", c.pool));
        }
    }
    Ok(out)
}

/// The machines of `pool` but `except` that are not stopped.
fn pool_running(api: &Api, pool: &str, except: Option<u32>) -> Result<Vec<String>> {
    let mut on = Vec::new();
    for (id, name) in api.pool(pool)? {
        if Some(id) == except {
            continue;
        }
        let status = api.status(id)?;
        if status != "stopped" {
            on.push(format!("{id} {name} ({status})"));
        }
    }
    Ok(on)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::https::tests::{Seen, Server};
    use std::sync::{Arc, Mutex};

    fn api(server: &Server) -> Api {
        let token = Token {
            id: "u@pve!t".into(),
            value: "secret".into(),
        };
        Api::with(server.client(), "pve", &token, Heartbeat::new(None))
    }

    fn proxmox(server: &Server) -> Proxmox {
        let c = ProxmoxConfig {
            url: server.url.clone(),
            node: "pve".into(),
            pubkey: server.pin.to_string(),
            token_file: "/nonexistent".into(),
            pool: "ftr".into(),
            bridge: "vmbr980".into(),
        };
        let t = Target {
            vmid: 9211,
            snapshot: "clean".into(),
            hotplug_slots: vec!["net9".into()],
            ssh_rate_limited: false,
        };
        Proxmox::with(api(server), &c, &t)
    }

    /// A fake host's state: the VM's status, its NIC value of net9, and
    /// how the next tasks end.
    #[derive(Default)]
    struct Host {
        status: String,
        net9: Option<String>,
        pending: bool,
        task_exit: Vec<&'static str>,
        task_polls: u32,
    }

    fn fake(host: Arc<Mutex<Host>>) -> Server {
        Server::start(move |s: &Seen| {
            let mut h = host.lock().unwrap();
            let p = s.target.trim_start_matches("/api2/json");
            let ok = |data: Value| (200, serde_json::json!({ "data": data }).to_string());
            if !s.headers.contains("Authorization: PVEAPIToken=u@pve!t=secret") {
                return (401, "{\"data\":null,\"message\":\"no ticket\"}".into());
            }
            match (s.method.as_str(), p) {
                ("GET", "/nodes/pve/qemu/9211/status/current") => ok(serde_json::json!({ "status": h.status })),
                ("GET", "/nodes/pve/qemu/9212/status/current") => ok(serde_json::json!({ "status": "running" })),
                // The pool's cache says running, the machine is stopped.
                ("GET", "/nodes/pve/qemu/9213/status/current") => ok(serde_json::json!({ "status": "stopped" })),
                ("GET", "/nodes/pve/qemu/9211/config") => {
                    let mut c = serde_json::json!({ "memory": "4096", "parent": "clean", "net0": "virtio=BC:24:11:F8:0A:02,bridge=vmbr980,tag=10" });
                    if let Some(v) = &h.net9 {
                        c["net9"] = Value::String(v.clone());
                    }
                    ok(c)
                }
                ("GET", "/nodes/pve/qemu/9211/pending") => {
                    let mut v = vec![serde_json::json!({ "key": "memory", "value": "4096" })];
                    if h.pending {
                        v.push(serde_json::json!({ "key": "net9", "pending": "virtio=X" }));
                    }
                    ok(Value::Array(v))
                }
                ("GET", "/nodes/pve/qemu/9211/snapshot") => {
                    ok(serde_json::json!([{ "name": "clean" }, { "name": "current" }]))
                }
                ("POST", "/nodes/pve/qemu/9211/status/start") => {
                    h.status = "running".into();
                    ok("UPID:pve:1:start".into())
                }
                ("POST", "/nodes/pve/qemu/9211/status/stop") => {
                    // The task ends, the state does not follow (a broken host).
                    ok("UPID:pve:1:stop".into())
                }
                ("POST", "/nodes/pve/qemu/9211/snapshot/clean/rollback") => ok("UPID:pve:1:rollback".into()),
                ("POST", "/nodes/pve/qemu/9211/config") => {
                    if s.body.starts_with("net9=") {
                        let v = s
                            .body
                            .trim_start_matches("net9=")
                            .replace("%3D", "=")
                            .replace("%3A", ":")
                            .replace("%2C", ",");
                        if h.pending {
                            return ok("UPID:pve:1:config".into());
                        }
                        h.net9 = Some(v);
                    } else if s.body == "delete=net9" {
                        h.net9 = None;
                    } else if s.body == "revert=net9" {
                        h.pending = false;
                    } else if s.body.starts_with("net1=") {
                        return (403, "{\"data\":null,\"message\":\"Permission check failed (/sdn/zones/localnetwork/vmbr0, SDN.Use)\\n\"}".into());
                    }
                    ok("UPID:pve:1:config".into())
                }
                ("GET", t) if t.starts_with("/nodes/pve/tasks/") && t.ends_with("/status") => {
                    h.task_polls += 1;
                    if h.task_polls % 2 == 1 {
                        return ok(serde_json::json!({ "status": "running" }));
                    }
                    let exit = if h.task_exit.is_empty() {
                        "OK"
                    } else {
                        h.task_exit.remove(0)
                    };
                    ok(serde_json::json!({ "status": "stopped", "exitstatus": exit }))
                }
                ("GET", t) if t.starts_with("/nodes/pve/tasks/") && t.contains("/log") => {
                    ok(serde_json::json!([{ "n": 1, "t": "error on hot-unplugging device 'net9'" }]))
                }
                ("GET", "/pools?poolid=ftr") => ok(serde_json::json!([{ "members": [
                    { "type": "qemu", "vmid": 9211, "name": "a", "status": h.status },
                    { "type": "qemu", "vmid": 9212, "name": "b", "status": "running" },
                    { "type": "qemu", "vmid": 9213, "name": "d", "status": "running" },
                    { "type": "lxc", "vmid": 300, "name": "c", "status": "running" },
                ]}])),
                ("GET", "/nodes/pve/status") => ok(serde_json::json!({ "memory": { "free": 6u64 << 30 } })),
                _ => (501, format!("{{\"message\":\"unexpected {} {p}\"}}", s.method)),
            }
        })
    }

    fn setup(status: &str) -> (Arc<Mutex<Host>>, Server) {
        let host = Arc::new(Mutex::new(Host {
            status: status.into(),
            ..Host::default()
        }));
        let server = fake(host.clone());
        (host, server)
    }

    #[test]
    fn tasks_are_waited_for_and_the_state_checked() {
        let (host, server) = setup("stopped");
        let p = proxmox(&server);
        p.rollback().unwrap();
        p.start().unwrap();
        assert!(p.running().unwrap());
        // The stop task ends OK, the machine still runs: refused.
        let e = p.stop().unwrap_err();
        assert!(format!("{e:#}").contains("is running, not stopped"), "{e:#}");
        // Polled until stopped: one "running" answer before each end.
        assert!(host.lock().unwrap().task_polls >= 6);
        let seen = server.seen.lock().unwrap();
        assert!(seen.iter().any(|s| {
            s.target
                .starts_with("/api2/json/nodes/pve/tasks/UPID%3Apve%3A1%3Astart/status")
        }));
    }

    #[test]
    fn a_failed_task_reports_its_log() {
        let (host, server) = setup("stopped");
        host.lock().unwrap().task_exit.push("unable to rollback");
        let e = proxmox(&server).rollback().unwrap_err();
        let text = format!("{e:#}");
        assert!(
            text.contains("unable to rollback") && text.contains("hot-unplugging"),
            "{text}"
        );
    }

    #[test]
    fn rollback_needs_a_stopped_machine_and_the_snapshot() {
        let (_, server) = setup("running");
        assert!(format!("{:#}", proxmox(&server).rollback().unwrap_err()).contains("not stopped"));
        let mut p = proxmox(&server);
        p.snapshot = "clean-v9".into();
        let e = format!("{:#}", p.rollback().unwrap_err());
        assert!(e.contains("no snapshot clean-v9") && e.contains("clean"), "{e}");
    }

    #[test]
    fn nics_are_verified_and_management_untouched() {
        let (host, server) = setup("running");
        let p = proxmox(&server);
        let nic = Nic::router(15);
        p.plug("net9", &nic).unwrap();
        assert_eq!(p.nic("net9").unwrap(), Some(nic.clone()));
        p.set_link("net9", false).unwrap();
        assert!(host.lock().unwrap().net9.as_deref().unwrap().ends_with(",link_down=1"));
        p.set_link("net9", true).unwrap();
        p.unplug("net9").unwrap();
        assert_eq!(p.nic("net9").unwrap(), None);
        assert!(format!("{:#}", p.plug("net0", &nic).unwrap_err()).contains("management"));
        assert!(p.set_link("net0", false).is_err());
        // A hot-plug the running machine did not take: reverted, refused.
        host.lock().unwrap().pending = true;
        let e = format!("{:#}", p.plug("net9", &nic).unwrap_err());
        assert!(e.contains("left pending, reverted"), "{e}");
        assert!(!host.lock().unwrap().pending);
    }

    #[test]
    fn refusals_carry_the_hosts_message() {
        let (_, server) = setup("running");
        let p = proxmox(&server);
        let e = format!(
            "{:#}",
            p.api
                .task("POST", &p.path("config"), &[("net1", "virtio,bridge=vmbr0")])
                .unwrap_err()
        );
        assert!(e.contains("403") && e.contains("SDN.Use"), "{e}");
        let bad = Api::with(
            server.client(),
            "pve",
            &Token {
                id: "x".into(),
                value: "y".into(),
            },
            Heartbeat::new(None),
        );
        assert!(format!("{:#}", bad.status(9211).unwrap_err()).contains("401"));
    }

    #[test]
    fn admission_reads_the_pool_and_the_node() {
        let (_, server) = setup("stopped");
        let p = proxmox(&server);
        assert_eq!(p.others_running().unwrap(), vec!["9212 b (running)".to_owned()]);
        assert_eq!(p.free_memory_mib().unwrap(), 6 * 1024);
        assert_eq!(p.memory_mib().unwrap(), 4096);
    }

    #[test]
    fn nic_values_round_trip() {
        let v = "virtio=bc:24:11:f8:0b:01,bridge=vmbr980,firewall=0,tag=11,link_down=1";
        let n = NicValue::parse(v).unwrap();
        assert_eq!(
            (n.mac.as_str(), n.tag, n.link_down),
            ("BC:24:11:F8:0B:01", Some(11), true)
        );
        assert_eq!(
            n.to_value(),
            "virtio=BC:24:11:F8:0B:01,bridge=vmbr980,tag=11,firewall=0,link_down=1"
        );
        assert!(NicValue::parse("bridge=vmbr0").is_err());
        assert!(is_test_slot("net10") && !is_test_slot("net0") && !is_test_slot("net") && !is_test_slot("scsi0"));
    }
}
