//! tailscaled's local interface (design note 9 D15, as amended in round 1:
//! Codex Q8, PK9-F13): `GET /localapi/v0/status?peers=false` and
//! `/localapi/v0/prefs` on its Unix socket (the packaged default path),
//! within a 2 s deadline, response bodies bounded at 1 MiB, read every 5 s
//! only while a Tailscale overlay is declared and the kill switch is on.
//! Only the fields PolyWAN uses are kept, bounded; an unknown or unreadable
//! answer raises nothing. Its uses: the bootstrap window of a Tailscale
//! overlay (FR-KS-10: open while tailscaled needs to log in or is
//! starting, closed when it runs) and `tailscale_not_connected` (FR-KS-9).
//! The answers depend on tailscaled's version (tested: 1.104.1, §15).

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use http_body_util::Empty;
use hyper::body::Bytes;
use serde_json::Value;

use crate::api::client;

/// tailscaled's socket where its packages put it.
pub const SOCKET: &str = "/var/run/tailscale/tailscaled.sock";

/// How often tailscaled is asked.
pub const EVERY: Duration = Duration::from_secs(5);

const DEADLINE: Duration = Duration::from_secs(2);
const BODY: usize = 1 << 20;

/// How long tailscaled may not run under the kill switch before the
/// status says so (FR-KS-9).
pub const NOT_RUNNING: Duration = Duration::from_secs(60);

/// At most this many health messages of this many bytes are kept.
const HEALTH: usize = 8;
const TEXT_BYTES: usize = 256;

/// What tailscaled reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// `BackendState`: `NeedsLogin`, `NeedsMachineAuth`, `Starting`,
    /// `Running`, `Stopped`, `NoState`.
    pub backend: String,
    /// Its own health messages.
    pub health: Vec<String>,
    /// Its control server, `HOST:PORT`, from its preferences.
    pub control: Option<(String, u16)>,
}

impl State {
    pub fn running(&self) -> bool {
        self.backend == "Running"
    }

    /// FR-KS-10: tailscaled needs a name resolved to come up.
    pub fn starting(&self) -> bool {
        matches!(self.backend.as_str(), "NeedsLogin" | "Starting")
    }

    /// The control server's address, when its URL gives one, and the TCP
    /// ports counted as tailscaled's there (night decision 35): the URL's
    /// own and both ports of its Noise dial whatever the scheme, 80 for the
    /// plain-HTTP upgrade (tried first, also for an `https://` URL) and 443
    /// for the TLS fallback (1.104.1's control/ts2021 and controlhttp leave
    /// out one of them for some URLs; the attribution does not follow each
    /// version's choice). An IPv4-mapped address is dialled over IPv4.
    pub fn control_address(&self) -> Option<(IpAddr, [u16; 3])> {
        let (host, port) = self.control.as_ref()?;
        Some((host.parse::<IpAddr>().ok()?.to_canonical(), [*port, 80, 443]))
    }
}

/// Printable text, bounded.
fn bounded(s: &str) -> String {
    crate::doc::printable(s, TEXT_BYTES)
}

/// The host and port of a control URL (`https://` defaults to 443,
/// `http://` to 80).
pub fn control_of(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let default = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        (h, after.strip_prefix(':').map(str::parse).transpose().ok()?)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p.parse().ok()?)),
            None => (authority, None),
        }
    };
    (!host.is_empty()).then(|| (bounded(host), port.unwrap_or(default)))
}

/// The state from tailscaled's status and preferences documents.
pub fn parse(status: &Value, prefs: Option<&Value>) -> Option<State> {
    let backend = status.get("BackendState")?.as_str()?;
    if backend.is_empty() || backend.len() > 32 || !backend.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let health = status
        .get("Health")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(HEALTH)
        .map(bounded)
        .collect();
    let control = prefs
        .and_then(|p| p.get("ControlURL"))
        .and_then(Value::as_str)
        .and_then(control_of);
    Some(State {
        backend: backend.to_owned(),
        health,
        control,
    })
}

/// One `GET` on tailscaled's socket, through the API client's exchange
/// (its texts but for the connection's, `connecting: …`).
async fn get(socket: &Path, path: &str) -> Result<Value, String> {
    let text = |e: client::Error| match e {
        client::Error::Connect(e) => format!("connecting: {e}"),
        client::Error::Exchange(e) => e,
    };
    let mut sender = client::connect(socket).await.map_err(text)?;
    let req = hyper::Request::builder()
        .uri(path)
        .header(hyper::header::HOST, "local-tailscaled.sock")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    // The status before the body: a refusal is not waited for (Codex SF-1).
    let res = client::head(&mut sender, req).await.map_err(text)?;
    if !res.status().is_success() {
        return Err(format!("status {}", res.status().as_u16()));
    }
    let body = client::body(res, BODY).await.map_err(text)?;
    serde_json::from_slice(&body).map_err(|e| format!("JSON: {e}"))
}

/// Asks tailscaled on `socket` within the deadline.
pub async fn read(socket: &Path) -> Result<State, String> {
    let exchange = async {
        let status = get(socket, "/localapi/v0/status?peers=false").await?;
        let prefs = get(socket, "/localapi/v0/prefs").await.ok();
        parse(&status, prefs.as_ref()).ok_or_else(|| "an unknown answer".to_owned())
    };
    tokio::time::timeout(DEADLINE, exchange)
        .await
        .map_err(|_| format!("no answer within {DEADLINE:?}"))?
}

/// A duration as the texts write it.
fn duration(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 120 {
        format!("{} minutes", s / 60)
    } else {
        format!("{s} seconds")
    }
}

/// What `tailscale_not_connected` says beside tailscaled's state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// tailscaled's rejected packets, and the uplinks they were to leave
    /// through, by name.
    pub rejected: u64,
    pub uplinks: Vec<String>,
    /// A rejection before PolyWAN derived the overlay (the element's whole
    /// possible last-update interval before the derivation, PK9-D20).
    pub before_derivation: bool,
}

/// `tailscale_not_connected`'s summary and detail (FR-KS-9) for overlay
/// `overlay`, not running for `since`.
pub fn texts(overlay: &str, s: &State, since: Duration, e: &Evidence) -> (String, String) {
    let mut detail = Vec::new();
    let health = if s.health.is_empty() {
        String::new()
    } else {
        format!(": {}", s.health.join("; "))
    };
    if let Some((host, port)) = s.control.as_ref().filter(|(_, p)| *p != 443 && e.rejected > 0) {
        let when = if e.before_derivation {
            " while PolyWAN was recognising it"
        } else {
            ""
        };
        detail.push(format!(
            "Tailscale has not connected for {}. Restart it: systemctl restart tailscaled. Why: a connection from Tailscale was blocked{when}, and with this Tailscale version a blocked connection while it contacts its control server ({host}:{port}) can make it retry on port 443 only. Serving the control server on port 443 avoids it.",
            duration(since)
        ));
    }
    detail.push(format!(
        "tailscaled reports {}{health} ({} of its packets rejected by the kill switch).",
        s.backend, e.rejected
    ));
    detail.push(portal_hint(match e.uplinks.as_slice() {
        [one] => Some(one.as_str()),
        _ => None,
    }));
    (
        format!(
            "{overlay}: tailscaled has not connected for {} ({})",
            duration(since),
            s.backend
        ),
        detail.join(" "),
    )
}

/// What a material change of `tailscale_not_connected` compares (FR-EV-1):
/// its texts without the age and the rejected count.
pub fn substance(overlay: &str, s: &State, e: &Evidence) -> String {
    let e = Evidence {
        rejected: e.rejected.min(1),
        ..e.clone()
    };
    let (summary, detail) = texts(overlay, s, Duration::ZERO, &e);
    format!("{summary}\n{detail}")
}

/// The portal-login hint of FR-KS-9 and FR-KS-13, naming the line when one
/// is known.
pub fn portal_hint(line: Option<&str>) -> String {
    match line {
        Some(l) => format!(
            "If {l}'s network needs a login (hotel, airport), run polywan portal-login {l}, then open an ordinary http:// page in a browser that no terminal local policy covers."
        ),
        None => "If the network you are on needs a login (hotel, airport), run polywan portal-login with the line's name, then open an ordinary http:// page in a browser that no terminal local policy covers.".to_owned(),
    }
}

/// tailscaled's state over time: since when it does not run.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    pub state: Option<State>,
    not_running: Option<SystemTime>,
}

impl Watch {
    /// A reading: `None` when tailscaled did not answer (unknown).
    pub fn read(&mut self, now: SystemTime, state: Option<State>) {
        match &state {
            Some(s) if !s.running() => {
                self.not_running.get_or_insert(now);
            }
            _ => self.not_running = None,
        }
        self.state = state;
    }

    /// How long it has not run, once more than [`NOT_RUNNING`].
    pub fn not_connected(&self, now: SystemTime) -> Option<Duration> {
        let d = now.duration_since(self.not_running?).ok()?;
        (d > NOT_RUNNING).then_some(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codex SF-1: a refused preferences answer whose body never comes is
    /// not waited for: the status read before it stands, without a control
    /// server (collecting the body first spent the whole deadline and lost
    /// the status).
    #[tokio::test]
    async fn a_refused_answer_is_not_waited_for() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A directory of its own, created atomically (Codex SF-3).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("polywan-tailscale-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let socket = dir.join("sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut buf, mut n) = (vec![0u8; 4096], 0);
                    while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf[n..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(r) => n += r,
                        }
                    }
                    let answer = if String::from_utf8_lossy(&buf[..n]).contains("/status") {
                        let body = r#"{"BackendState":"NeedsLogin"}"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n".to_owned()
                    };
                    let _ = s.write_all(answer.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                });
            }
        });
        let state = read(&socket).await.expect("the status without the preferences");
        assert_eq!(state.backend, "NeedsLogin");
        assert!(state.control.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_and_prefs_read_their_fields_only() {
        let status = serde_json::json!({"BackendState": "NeedsLogin", "Health": ["not connected to the control server", "x\u{7}y"], "Self": {"PublicKey": "k"}});
        let prefs =
            serde_json::json!({"ControlURL": "http://hs.example.org:8080/", "Persist": {"PrivateNodeKey": "secret"}});
        let s = parse(&status, Some(&prefs)).unwrap();
        assert!(s.starting() && !s.running());
        assert_eq!(s.health[1], "x y");
        assert_eq!(
            bounded("a\u{202e}b\u{200b}c"),
            "a b c",
            "reordering and zero-width characters"
        );
        assert_eq!(s.control, Some(("hs.example.org".into(), 8080)));
        assert_eq!(
            control_of("https://controlplane.tailscale.com"),
            Some(("controlplane.tailscale.com".into(), 443))
        );
        assert_eq!(
            control_of("http://[2001:db8::1]:8080"),
            Some(("2001:db8::1".into(), 8080))
        );
        assert!(parse(&serde_json::json!({"BackendState": "a b"}), None).is_none());
        assert_eq!(s.control_address(), None, "a name gives no address");
        let at = |url: &str| {
            State {
                control: control_of(url),
                ..s.clone()
            }
            .control_address()
        };
        assert_eq!(
            at("http://198.51.100.252:8080"),
            Some(("198.51.100.252".parse().unwrap(), [8080, 80, 443]))
        );
        assert_eq!(
            at("https://[2001:db8::1]/"),
            Some(("2001:db8::1".parse().unwrap(), [443, 80, 443]))
        );
        assert_eq!(
            at("http://[::ffff:198.51.100.252]:8080"),
            Some(("198.51.100.252".parse().unwrap(), [8080, 80, 443]))
        );
    }

    #[test]
    fn not_connected_after_a_minute_and_the_texts() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut w = Watch::default();
        let s = State {
            backend: "Starting".into(),
            health: vec!["no control".into()],
            control: Some(("hs.example.org".into(), 8080)),
        };
        w.read(t0, Some(s.clone()));
        w.read(t0 + Duration::from_secs(30), Some(s.clone()));
        assert!(w.not_connected(t0 + Duration::from_secs(60)).is_none());
        assert!(w.not_connected(t0 + Duration::from_secs(61)).is_some());
        w.read(t0 + Duration::from_secs(62), None);
        assert!(
            w.not_connected(t0 + Duration::from_secs(90)).is_none(),
            "unknown raises nothing"
        );
        let e = Evidence {
            rejected: 3,
            uplinks: vec!["wifi".into()],
            before_derivation: true,
        };
        let (summary, detail) = texts("tailscale0", &s, Duration::from_secs(125), &e);
        assert_eq!(
            summary,
            "tailscale0: tailscaled has not connected for 2 minutes (Starting)"
        );
        assert!(detail.starts_with("Tailscale has not connected for 2 minutes. Restart it: systemctl restart tailscaled. Why: a connection from Tailscale was blocked while PolyWAN was recognising it, and with this Tailscale version a blocked connection while it contacts its control server (hs.example.org:8080) can make it retry on port 443 only. Serving the control server on port 443 avoids it."), "{detail}");
        assert!(detail.ends_with("run polywan portal-login wifi, then open an ordinary http:// page in a browser that no terminal local policy covers."), "{detail}");
        let (_, plain) = texts(
            "tailscale0",
            &State {
                control: Some(("c".into(), 443)),
                ..s
            },
            Duration::from_secs(61),
            &Evidence::default(),
        );
        assert!(
            plain.starts_with("tailscaled reports Starting: no control (0 of its packets"),
            "{plain}"
        );
        assert!(plain.contains("the network you are on"));
    }
}
