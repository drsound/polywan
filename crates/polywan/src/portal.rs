//! The portal-login window (SPEC.md FR-PORTAL-1 to FR-PORTAL-3; design note
//! 12 D10 as amended by PK12-D11 and Fable PK12-F8). `polywan portal-login
//! UPLINK [--for DURATION]` opens a window during which the default stage
//! sends new connections through that uplink first (B + 579, table T + 96,
//! one route per family while the family's path is ready), so that a
//! browser reaches a captive portal's login page on that line. At most one
//! window: a request for its uplink extends it (never shortens it), one for
//! another uplink is refused. Its end is measured on `CLOCK_BOOTTIME`, so a
//! suspend counts; with the kill switch on in managed mode, the set element
//! `portal_ID` authorises the line's direct traffic for the remaining time
//! (FR-KS-4), the kernel's backstop. The window is runtime state, never
//! persisted: a start removes what a crashed run left (IMPL-7).

use std::time::Duration;

use crate::config::{FirewallMode, Resolved};
use crate::doc::{PortalEndReason, PortalStartReason};
use crate::events::{EventBody, NewEvent, rfc3339};
use crate::model::UplinkId;
use crate::nft::{Window as NftWindow, WindowKind};

/// The default length of a window (FR-PORTAL-1).
pub const DEFAULT: Duration = Duration::from_secs(300);
/// The shortest and the longest window.
pub const MIN: Duration = Duration::from_secs(10);
pub const MAX: Duration = Duration::from_secs(1800);

/// A request's length: `text` as the configuration writes durations, or
/// the default; from 10 s to 30 min (FR-PORTAL-1, `invalid_duration`).
pub fn length(text: Option<&str>) -> Result<Duration, String> {
    let d = match text {
        None => DEFAULT,
        Some(t) => crate::duration::parse(t).map_err(|e| format!("for: {e}"))?,
    };
    if d < MIN || d > MAX {
        return Err(format!(
            "for: {} is outside the window's range, from 10s to 30m",
            crate::duration::format(d)
        ));
    }
    Ok(d)
}

/// The open window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// The uplink's name, which a reload keeps (FR-PORTAL-1), and its id
    /// in the running configuration.
    pub uplink: String,
    pub id: UplinkId,
    /// Its end on `CLOCK_BOOTTIME` (milliseconds, `state::boottime_ms`).
    pub end_ms: u64,
    /// The deadline of the kill switch's authorisation last seen installed
    /// (F8, Codex PK12C-C1, C11): an extension does not move it.
    pub authorised_until: Option<u64>,
}

/// Why a request is refused before any change (FR-PORTAL-1, FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No uplink has the name.
    NotFound,
    /// The uplink is drained.
    Drained,
    /// The kill switch is on in external firewall mode (FR-FW-2).
    External,
    /// Another uplink's window is open: its name.
    WindowOpen(String),
}

/// Whether `cfg`, with `drained`, admits a window on uplink `name`: its id,
/// or why not. The one rule for opening a window and for keeping one
/// across a reload (FR-PORTAL-1, FR-PORTAL-2).
pub fn admit(cfg: &Resolved, drained: &std::collections::BTreeSet<UplinkId>, name: &str) -> Result<UplinkId, Refusal> {
    let id = cfg.uplinks.iter().find(|u| u.name == name).ok_or(Refusal::NotFound)?.id;
    if drained.contains(&id) {
        Err(Refusal::Drained)
    } else if refused_by(cfg) {
        Err(Refusal::External)
    } else {
        Ok(id)
    }
}

/// The wall-clock time of `ms` on `CLOCK_BOOTTIME`, seen at `now_ms`, as
/// RFC 3339.
pub fn wall(ms: u64, now_ms: u64) -> String {
    rfc3339(crate::bootstrap::wall(ms, now_ms))
}

/// Whether the configuration refuses a window: the kill switch on in
/// external firewall mode (FR-FW-2), whose authorisation PolyWAN cannot
/// write.
pub fn refused_by(cfg: &Resolved) -> bool {
    cfg.routing.overlay_kill_switch && cfg.firewall.mode == FirewallMode::External
}

/// Whether the window carries the kill switch's authorisation: the kill
/// switch on in managed mode (FR-KS-4).
pub fn authorises(cfg: &Resolved) -> bool {
    cfg.routing.overlay_kill_switch && cfg.firewall.mode == FirewallMode::Managed
}

/// The State's portal-login window: at most one.
#[derive(Debug, Default)]
pub struct Portal {
    open: Option<Window>,
}

impl Portal {
    pub fn window(&self) -> Option<&Window> {
        self.open.as_ref()
    }

    /// The uplink of the open window.
    pub fn uplink(&self) -> Option<UplinkId> {
        self.open.as_ref().map(|w| w.id)
    }

    /// Opens or extends the window on `uplink` for `length` from the
    /// request's time `at_ms` (its receipt), at `now_ms`: the event, or the
    /// refusal when another uplink's window is open. An extension's end is
    /// the request's time plus its length, never earlier than the current
    /// end.
    pub fn request(
        &mut self,
        uplink: &str,
        id: UplinkId,
        length: Duration,
        at_ms: u64,
        now_ms: u64,
    ) -> Result<NewEvent, Refusal> {
        let end_ms = at_ms.saturating_add(u64::try_from(length.as_millis()).unwrap_or(u64::MAX));
        let (reason, previous, verb) = match &mut self.open {
            Some(w) if w.uplink != uplink => return Err(Refusal::WindowOpen(w.uplink.clone())),
            Some(w) => {
                let previous = w.end_ms;
                w.end_ms = w.end_ms.max(end_ms);
                (PortalStartReason::Extended, Some(wall(previous, now_ms)), "extended")
            }
            None => {
                self.open = Some(Window {
                    uplink: uplink.to_owned(),
                    id,
                    end_ms,
                    authorised_until: None,
                });
                (PortalStartReason::Started, None, "open")
            }
        };
        let end = wall(self.next_deadline().unwrap_or(end_ms), now_ms);
        tracing::info!(uplink, %end, previous = ?previous, "portal-login window {verb}");
        Ok(NewEvent::new(
            EventBody::PortalLoginStarted {
                reason: Some(reason),
                previous_end: previous,
                end: Some(end.clone()),
            },
            format!("portal-login window on {uplink} {verb} until {end}"),
        )
        .uplink(uplink))
    }

    /// Ends the window, if one is open, with `reason`: its event.
    pub fn end(&mut self, reason: PortalEndReason) -> Option<NewEvent> {
        let w = self.open.take()?;
        tracing::info!(uplink = %w.uplink, reason = reason.as_str(), "portal-login window ended");
        Some(
            NewEvent::new(
                EventBody::PortalLoginEnded { reason: Some(reason) },
                format!("portal-login window on {} ended ({})", w.uplink, reason.as_str()),
            )
            .uplink(&w.uplink),
        )
    }

    /// Ends the window on `uplink` (`--end`, a drain), if it is the open
    /// one.
    pub fn end_on(&mut self, uplink: &str, reason: PortalEndReason) -> Option<NewEvent> {
        if self.open.as_ref().is_some_and(|w| w.uplink == uplink) {
            self.end(reason)
        } else {
            None
        }
    }

    /// The window's end once `now_ms` reaches it (FR-PORTAL-2).
    pub fn expire(&mut self, now_ms: u64) -> Option<NewEvent> {
        if self.open.as_ref().is_some_and(|w| now_ms >= w.end_ms) {
            self.end(PortalEndReason::Expired)
        } else {
            None
        }
    }

    /// A reload to `new`, with the uplinks drained after it: the window
    /// ends (`config`) when its uplink is gone or drained, or when the new
    /// configuration refuses windows; otherwise it stays, its id that of
    /// the uplink of the same name (FR-PORTAL-1, FR-PORTAL-2).
    pub fn reload(&mut self, new: &Resolved, drained: &std::collections::BTreeSet<UplinkId>) -> Option<NewEvent> {
        let w = self.open.as_mut()?;
        match admit(new, drained, &w.uplink) {
            Ok(id) => {
                if w.id != id {
                    w.authorised_until = None;
                }
                w.id = id;
                None
            }
            Err(_) => self.end(PortalEndReason::Config),
        }
    }

    /// The window for the table: the authorisation's element with the
    /// window's end as its deadline, while the kill switch is on in managed
    /// mode (FR-KS-4). The element's timeout is the longest window, so that
    /// an extension changes only its deadline.
    pub fn nft_window(&self, cfg: &Resolved) -> Option<NftWindow> {
        let w = self.open.as_ref().filter(|_| authorises(cfg))?;
        Some(NftWindow {
            kind: WindowKind::Portal(w.id),
            timeout_ms: u64::try_from(MAX.as_millis()).unwrap_or(u64::MAX),
            deadline_ms: w.end_ms,
        })
    }

    /// Whether the open window's authorisation last seen installed lasts
    /// at `now_ms`.
    pub fn authorised(&self, now_ms: u64) -> bool {
        self.open
            .as_ref()
            .and_then(|w| w.authorised_until)
            .is_some_and(|until| until > now_ms)
    }

    /// The authorisation's deadline as last seen installed, `None` absent.
    pub fn set_authorised(&mut self, until: Option<u64>) {
        if let Some(w) = &mut self.open {
            w.authorised_until = until;
        }
    }

    /// The next deadline on `CLOCK_BOOTTIME`.
    pub fn next_deadline(&self) -> Option<u64> {
        self.open.as_ref().map(|w| w.end_ms)
    }
}

/// `portal_detected`'s summary and detail (FR-PORTAL-3).
pub fn detected_texts(uplink: &str) -> (String, String) {
    (
        format!("{uplink} is behind a login page: run polywan portal-login {uplink}"),
        format!(
            "Run polywan portal-login {uplink}, then open an ordinary http:// page in a browser (one that no terminal local policy covers) to reach the login page. Why: {uplink} is behind a login page (captive portal); until you log in, connections through it fail."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> UplinkId {
        UplinkId::new(n).unwrap()
    }

    #[test]
    fn admission_follows_the_configuration() {
        let text = "[[uplink]]\nname = \"wifi\"\ninterface = \"wlan0\"\npriority = 1\n[uplink.ipv4]\nnat = \"masquerade\"\n[[downlink]]\ninterface = \"lan\"\n";
        let cfg = crate::config::resolved(text);
        let wifi = cfg.uplinks[0].id;
        assert_eq!(admit(&cfg, &Default::default(), "wifi"), Ok(wifi));
        assert_eq!(admit(&cfg, &Default::default(), "lte"), Err(Refusal::NotFound));
        assert_eq!(admit(&cfg, &[wifi].into(), "wifi"), Err(Refusal::Drained));
    }

    #[test]
    fn lengths_are_checked() {
        assert_eq!(length(None), Ok(DEFAULT));
        assert_eq!(length(Some("10s")), Ok(MIN));
        assert_eq!(length(Some("30m")), Ok(MAX));
        assert!(length(Some("9s")).is_err());
        assert!(length(Some("30m1s")).is_err());
        assert!(length(Some("five")).is_err());
    }

    /// AS-84: one window at a time, never shortened by an extension.
    #[test]
    fn one_window_extended_never_shortened() {
        let mut p = Portal::default();
        p.request("wifi", id(2), Duration::from_secs(300), 1_000, 1_000)
            .unwrap();
        assert_eq!(p.next_deadline(), Some(301_000));
        assert_eq!(
            p.request("fiber", id(1), Duration::from_secs(60), 2_000, 2_000).err(),
            Some(Refusal::WindowOpen("wifi".into()))
        );
        let e = p.request("wifi", id(2), Duration::from_secs(10), 2_000, 2_000).unwrap();
        assert!(matches!(
            e.body,
            EventBody::PortalLoginStarted {
                reason: Some(PortalStartReason::Extended),
                ..
            }
        ));
        assert_eq!(p.next_deadline(), Some(301_000), "a shorter extension keeps the end");
        p.request("wifi", id(2), Duration::from_secs(600), 2_000, 2_000)
            .unwrap();
        assert_eq!(p.next_deadline(), Some(602_000));
        assert!(p.expire(601_999).is_none());
        let e = p.expire(602_000).unwrap();
        assert!(matches!(
            e.body,
            EventBody::PortalLoginEnded {
                reason: Some(PortalEndReason::Expired)
            }
        ));
        assert!(p.window().is_none());
        assert!(p.end(PortalEndReason::Ended).is_none(), "nothing to end");
    }

    #[test]
    fn ends_follow_their_uplink_and_the_reload() {
        let cfg = crate::config::resolved(
            "[[uplink]]\nname = \"wifi\"\ninterface = \"wlan0\"\npriority = 1\n[uplink.ipv4]\nnat = \"masquerade\"\n[[downlink]]\ninterface = \"lan\"\n",
        );
        let wifi = cfg.uplinks[0].id;
        let mut p = Portal::default();
        p.request("wifi", wifi, DEFAULT, 0, 0).unwrap();
        assert!(p.end_on("fiber", PortalEndReason::Drained).is_none());
        assert!(
            p.reload(&cfg, &Default::default()).is_none(),
            "kept by a reload that keeps wifi"
        );
        assert!(p.nft_window(&cfg).is_none(), "no authorisation without the kill switch");
        let drained = [wifi].into();
        assert!(p.reload(&cfg, &drained).is_some(), "ended when drained by the reload");
        p.request("wifi", wifi, DEFAULT, 0, 0).unwrap();
        let gone = crate::config::resolved(
            "[[uplink]]\nname = \"fiber\"\ninterface = \"eth1\"\npriority = 1\n[uplink.ipv4]\nnat = \"masquerade\"\n[[downlink]]\ninterface = \"lan\"\n",
        );
        let e = p.reload(&gone, &Default::default()).unwrap();
        assert!(matches!(
            e.body,
            EventBody::PortalLoginEnded {
                reason: Some(PortalEndReason::Config)
            }
        ));
    }
}
