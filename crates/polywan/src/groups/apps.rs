//! Application unit names (FR-GRP-4, FR-CFG-15, design note 16 D3, C3):
//! which scopes and services of a user manager are applications, with
//! which id, parsed on the unit name before any unescaping.
//!
//! The shapes, split on `-` only (systemd writes a `-` inside a part as
//! `\x2d`, which never splits):
//!
//! - `app-ID-RANDOM.scope`, `app-LAUNCHER-ID-RANDOM.scope`;
//! - `app-ID[@RANDOM].service`, `app-LAUNCHER-ID[@RANDOM].service` (the
//!   instance stripped first);
//! - `dbus-BUS-ID@N.service`, `BUS` a unique bus name such as `:1.9`;
//! - Snap's `snap.NAME.APP-UUID.scope`, id `snap.NAME.APP`, the UUID
//!   (8-4-4-4-12 hexadecimal digits) cut from the end (a Snap name may hold
//!   `-`).
//!
//! The id is then unescaped (systemd's `\xNN`). Every part is non-empty
//! and made of the characters systemd allows in a unit name; an escape is
//! `\x` and two hexadecimal digits; the decoded id is UTF-8 without NUL or
//! `/`. Anything else that starts like an application (`app-`, `dbus-`,
//! `snap.`) is [`Parsed::Unparsed`]: never attached, listed as "not an
//! application id". A plain `mkdir` in a user's delegated subtree can make
//! any name, so nothing here trusts one (the ids are labels, FR-GRP-4).

/// The highest PID a kernel can give (`PID_MAX_LIMIT` on 64-bit systems).
const PID_MAX_LIMIT: u32 = 4_194_304;

/// Who wrote the unit name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// systemd's scheme, written by a desktop or a launcher.
    Systemd,
    /// `app-flatpak-ID-NUMBER.scope`: the number is not a PID (measured
    /// on Fedora 44: `app-flatpak-io.neovim.nvim-155856213.scope` for PID
    /// 2503).
    Flatpak,
    /// `snap.NAME.APP-UUID.scope`.
    Snap,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Systemd => "systemd",
            Kind::Flatpak => "flatpak",
            Kind::Snap => "snap",
        }
    }
}

/// The unit's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnitType {
    Scope,
    Service,
}

/// An application unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// The id an `application` selector compares, unescaped.
    pub id: String,
    pub kind: Kind,
    pub unit: UnitType,
    /// The PID a scope's last part names (Chromium's `app-ID-PID.scope`):
    /// a candidate for following only, never proof (D5). Never Flatpak's.
    pub pid: Option<u32>,
}

impl App {
    /// A scope following can judge (D5): one that names a PID, or Snap's
    /// or Flatpak's, whose processes are judged instead.
    pub fn followable(&self) -> bool {
        self.unit == UnitType::Scope && (self.pid.is_some() || matches!(self.kind, Kind::Snap | Kind::Flatpak))
    }
}

/// What a unit name is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    App(App),
    /// It starts like an application but does not follow the scheme.
    Unparsed,
    /// Not an application's unit (a slice, `init.scope`, a launch scope).
    Other,
}

/// The unit name `name` (a control group directory's last component).
pub fn parse(name: &str) -> Parsed {
    let (stem, unit) = if let Some(s) = name.strip_suffix(".scope") {
        (s, UnitType::Scope)
    } else if let Some(s) = name.strip_suffix(".service") {
        (s, UnitType::Service)
    } else {
        return Parsed::Other;
    };
    let shaped = if stem.starts_with("snap.") {
        if unit != UnitType::Scope {
            return Parsed::Other;
        }
        snap(stem)
    } else if stem.starts_with("app-") {
        match unit {
            UnitType::Scope => app_scope(stem),
            UnitType::Service => app_service(stem),
        }
    } else if stem.starts_with("dbus-") && unit == UnitType::Service {
        dbus_service(stem)
    } else {
        return Parsed::Other;
    };
    // An id no `application` key can hold (C11): never a selector.
    match shaped {
        Some(a) if selectable(&a.id) => Parsed::App(a),
        _ => Parsed::Unparsed,
    }
}

/// Whether `id` can be written as an `application` key: 1 to 255 bytes,
/// no control, whitespace or invisible character (the configuration's own
/// rule; an id the listing would show changed is none, Codex R2-7).
pub fn selectable(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_whitespace) && crate::doc::printable(id, 255) == id
}

/// Whether every character is one systemd allows in a unit name's part
/// (`-` and `@` are structure, checked by the callers), and every `\` is a
/// valid `\xNN` escape.
fn valid_part(p: &str) -> bool {
    !p.is_empty()
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'\\'))
        && unescape(p).is_some()
}

/// systemd's unescaping (`\xNN`); `None` for an invalid escape, a result
/// that is not UTF-8 or holds NUL or `/`.
pub fn unescape(p: &str) -> Option<String> {
    let b = p.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if b.get(i + 1) != Some(&b'x') {
                return None;
            }
            let hex = p.get(i + 2..i + 4)?;
            if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.is_empty() && !s.contains(['\0', '/'])).then_some(s)
}

/// A PID as a scope names it: decimal, no sign or leading zero, at least 1
/// and at most the kernel's limit.
fn pid(p: &str) -> Option<u32> {
    if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<u32>().ok().filter(|n| *n <= PID_MAX_LIMIT)
}

fn app_scope(stem: &str) -> Option<App> {
    let parts: Vec<&str> = stem.split('-').collect();
    if !parts.iter().all(|p| valid_part(p)) {
        return None;
    }
    let (launcher, id, random) = match parts[..] {
        [_, id, random] => (None, id, random),
        [_, launcher, id, random] => (Some(launcher), id, random),
        _ => return None,
    };
    let kind = kind(launcher);
    Some(App {
        id: unescape(id)?,
        kind,
        unit: UnitType::Scope,
        pid: if kind == Kind::Flatpak { None } else { pid(random) },
    })
}

fn app_service(stem: &str) -> Option<App> {
    let base = instance_stripped(stem)?;
    let parts: Vec<&str> = base.split('-').collect();
    if !parts.iter().all(|p| valid_part(p)) {
        return None;
    }
    let (launcher, id) = match parts[..] {
        [_, id] => (None, id),
        [_, launcher, id] => (Some(launcher), id),
        _ => return None,
    };
    Some(App {
        id: unescape(id)?,
        kind: kind(launcher),
        unit: UnitType::Service,
        pid: None,
    })
}

fn dbus_service(stem: &str) -> Option<App> {
    let (base, instance) = stem.split_once('@')?;
    if !valid_part(instance) {
        return None;
    }
    let parts: Vec<&str> = base.split('-').collect();
    if !parts.iter().all(|p| valid_part(p)) {
        return None;
    }
    match parts[..] {
        [_, bus, id] if bus.starts_with(':') => Some(App {
            id: unescape(id)?,
            kind: Kind::Systemd,
            unit: UnitType::Service,
            pid: None,
        }),
        _ => None,
    }
}

/// The name without its instance (`@RANDOM`, which must be valid when
/// present).
fn instance_stripped(stem: &str) -> Option<&str> {
    match stem.split_once('@') {
        Some((base, instance)) => valid_part(instance).then_some(base),
        None => Some(stem),
    }
}

fn kind(launcher: Option<&str>) -> Kind {
    if launcher == Some("flatpak") {
        Kind::Flatpak
    } else {
        Kind::Systemd
    }
}

fn snap(stem: &str) -> Option<App> {
    const UUID: usize = 36;
    let cut = stem.len().checked_sub(UUID + 1)?;
    let (head, uuid) = (stem.get(..cut)?, stem.get(cut + 1..)?);
    if stem.as_bytes()[cut] != b'-' || !is_uuid(uuid) {
        return None;
    }
    let rest = head.strip_prefix("snap.")?;
    let (name, app) = rest.split_once('.')?;
    // The name and the app, each of letters, digits and hyphens (escapes
    // allowed); a hook's scope (`snap.NAME.hook.HOOK-UUID`) is no app.
    let ok = |p: &str| p.split('-').all(|q| !q.contains('.') && valid_part(q));
    if !ok(name) || !ok(app) {
        return None;
    }
    let id = format!("snap.{}.{}", unescape(name)?, unescape(app)?);
    Some(App {
        id,
        kind: Kind::Snap,
        unit: UnitType::Scope,
        pid: None,
    })
}

fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str, kind: Kind, unit: UnitType, pid: Option<u32>) -> Parsed {
        Parsed::App(App {
            id: id.into(),
            kind,
            unit,
            pid,
        })
    }

    #[test]
    fn d3_scopes() {
        use Kind::*;
        use UnitType::Scope;
        // A Hyprland binding (S7c) and an escaped hyphen inside the id.
        assert_eq!(
            parse("app-Hyprland-org.test.App-a1b2c3.scope"),
            app("org.test.App", Systemd, Scope, None)
        );
        assert_eq!(
            parse(r"app-test-foo\x2dbar-1234.scope"),
            app("foo-bar", Systemd, Scope, Some(1234))
        );
        // Chromium's moved browser process: the PID candidate.
        assert_eq!(
            parse("app-chromium-4242.scope"),
            app("chromium", Systemd, Scope, Some(4242))
        );
        assert_eq!(
            parse("app-flatpak-org.mozilla.firefox-889.scope"),
            app("org.mozilla.firefox", Flatpak, Scope, None)
        );
        // Flatpak's number is no PID: its processes are judged.
        let a = app_of("app-flatpak-io.neovim.nvim-155856213.scope");
        assert!(a.kind == Kind::Flatpak && a.pid.is_none() && a.followable());
        // No PID: a leading zero, zero, over the kernel's limit, not digits.
        for random in ["0123", "0", "4194305", "99999999999", "ab12"] {
            assert_eq!(
                parse(&format!("app-x-{random}.scope")),
                app("x", Systemd, Scope, None),
                "{random}"
            );
        }
        assert!(app_of("app-chromium-4242.scope").followable());
        assert!(!app_of("app-Hyprland-x-abc.scope").followable());
    }

    fn app_of(name: &str) -> App {
        match parse(name) {
            Parsed::App(a) => a,
            p => panic!("{name}: {p:?}"),
        }
    }

    #[test]
    fn d3_services() {
        use Kind::*;
        use UnitType::Service;
        assert_eq!(
            parse("app-org.test.App.service"),
            app("org.test.App", Systemd, Service, None)
        );
        assert_eq!(
            parse("app-org.test.App@x1.service"),
            app("org.test.App", Systemd, Service, None)
        );
        assert_eq!(
            parse("app-gnome-org.test.App@autostart.service"),
            app("org.test.App", Systemd, Service, None)
        );
        // N4: a D-Bus-activated application (its slice is not one).
        assert_eq!(
            parse("dbus-:1.9-org.test.App@0.service"),
            app("org.test.App", Systemd, Service, None)
        );
        assert_eq!(parse(r"app-dbus\x2d:1.9\x2dorg.test.App.slice"), Parsed::Other);
        assert!(!app_of("app-org.test.App.service").followable());
    }

    #[test]
    fn d3_snap() {
        let a = app_of("snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope");
        assert_eq!(a.id, "snap.firefox.firefox");
        assert_eq!(a.kind, Kind::Snap);
        assert!(a.followable() && a.pid.is_none());
        let a = app_of("snap.code-insiders.code-insiders-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope");
        assert_eq!(a.id, "snap.code-insiders.code-insiders");
        // A hook, a short UUID, no app, a service: not applications.
        for n in [
            "snap.firefox.hook.configure-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope",
            "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5.scope",
            "snap.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope",
            "snap.firefox..-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope",
        ] {
            assert_eq!(parse(n), Parsed::Unparsed, "{n}");
        }
        assert_eq!(parse("snap.firefox.firefox.service"), Parsed::Other);
    }

    #[test]
    fn d3_unparsed_and_other() {
        for n in [
            // Five parts, empty parts, an invalid escape, a NUL or a slash
            // decoded, a character systemd does not allow, a bad bus name.
            "app-a-b-c-d.scope",
            "app--x.scope",
            "app-x-.scope",
            "app-x.scope",
            r"app-fo\x2-1.scope",
            r"app-fo\y41-1.scope",
            r"app-a\x00b-1.scope",
            r"app-a\x2fb-1.scope",
            r"app-\xff-1.scope",
            "app-a b-1.scope",
            "app-x@.service",
            "app-a-b-c.service",
            "dbus-org.test.App@0.service",
            "dbus-1.9-org.test.App@0.service",
            "dbus-:1.9-org.test.App.service",
            // Ids no `application` key can hold (C11): a space, a control
            // character.
            r"app-a\x20b-1.scope",
            r"app-a\x1bb-1.scope",
            r"app-a\xe2\x80\x8bb-1.scope",
        ] {
            assert_eq!(parse(n), Parsed::Unparsed, "{n}");
        }
        for n in [
            "init.scope",
            "polywan-web-0a1b2c3d.scope",
            "app.slice",
            "session-3.scope",
            "dbus.service",
            "dbus-x.scope",
            "app-x-1",
        ] {
            assert_eq!(parse(n), Parsed::Other, "{n}");
        }
        // An escape decoding to UTF-8 across bytes is valid.
        assert_eq!(app_of(r"app-caf\xc3\xa9-1.scope").id, "café");
    }
}
