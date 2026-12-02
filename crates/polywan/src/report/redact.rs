//! FR-API-9's redaction: one context for the whole report (the
//! placeholders, the configured secrets, the host and server names), text
//! redacted by every rule matched on the original input, the union of
//! overlapping matches replaced by the placeholder of the rule listed first,
//! JSON redacted as values.
//!
//! The rules, in their order (FR-API-9 (a) to (g)): credentials (a PEM block
//! first), hook arguments, mail addresses, server names, host names, IP
//! addresses, hardware addresses.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::Value;

/// The placeholder of a credential's value.
pub const CREDENTIAL: &str = "<credential removed>";
/// The placeholder of a PEM block.
pub const PRIVATE_KEY: &str = "<private key removed>";
/// The placeholder of a hook argument.
pub const ARGUMENT: &str = "<argument removed>";
/// The placeholder of a host name.
pub const HOSTNAME: &str = "<hostname>";
/// The placeholder of a USB device's serial number.
pub const SERIAL: &str = "<serial number>";

/// The labels whose value is a credential (case-insensitive).
const LABELS: [&str; 8] = [
    "privatekey",
    "presharedkey",
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
];

/// The label whose value is the rest of its quoted string or line.
const AUTHORIZATION: &str = "authorization";

/// systemd's unit types: `NAME@INSTANCE.TYPE` is a unit, not a mail address.
const UNIT_TYPES: [&str; 11] = [
    "service",
    "scope",
    "slice",
    "socket",
    "target",
    "timer",
    "mount",
    "path",
    "device",
    "swap",
    "automount",
];

/// The longest text of an address or a hardware address that the lexer
/// reads (the 20-byte InfiniBand form, 59 characters).
const LONGEST: usize = 60;

/// What a match stands for; the order is the rules' (FR-API-9): the first
/// of overlapping matches gives the placeholder.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    PrivateKey,
    Credential,
    Argument,
    Email(String),
    Server(String),
    Host,
    V4(Ipv4Addr),
    /// An IPv4-mapped IPv6 address, classified and named by its IPv4.
    Mapped(Ipv4Addr),
    V6(Ipv6Addr),
    /// A non-public IPv6 address whose interface identifier embeds a
    /// hardware address (EUI-64): its prefix kept, the hardware address
    /// named like the same address elsewhere.
    Eui64(Ipv6Addr),
    Mac([u8; 20], usize),
    /// A USB device's serial number (the fixed-name advice of
    /// `interfaces`): a hardware identifier, like a hardware address.
    Serial,
}

impl Kind {
    /// The rule's rank: lower wins an overlap.
    fn rank(&self) -> u8 {
        match self {
            Kind::PrivateKey => 0,
            Kind::Credential => 1,
            Kind::Argument => 2,
            Kind::Email(_) => 3,
            Kind::Server(_) => 4,
            Kind::Host => 5,
            Kind::V4(_) | Kind::Mapped(_) | Kind::V6(_) => 6,
            // A hardware address: redacted also with --keep-addresses.
            Kind::Eui64(_) | Kind::Mac(..) | Kind::Serial => 7,
        }
    }
}

#[derive(Clone, Debug)]
struct Hit {
    start: usize,
    end: usize,
    kind: Kind,
}

/// Which rules a text gets: all, or only those that can concern the bare
/// syntax of a TOML document (keys, numbers, dates, punctuation): host
/// names and addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rules {
    All,
    Bare,
}

/// The redaction context of one report.
#[derive(Debug, Default)]
pub struct Redactor {
    keep_addresses: bool,
    /// Lowercase, without a terminal dot, longest first.
    hosts: Vec<String>,
    servers: Vec<String>,
    /// The configured mail addresses, lowercase.
    emails: Vec<String>,
    /// The hook arguments, as configured.
    arguments: Vec<String>,
    places: Places,
}

#[derive(Debug, Default)]
struct Places {
    v4: HashMap<Ipv4Addr, usize>,
    v6: HashMap<Ipv6Addr, usize>,
    mac: HashMap<Vec<u8>, usize>,
    email: HashMap<String, usize>,
    name: HashMap<String, usize>,
}

/// The number of `key` in `map`, given at its first sight.
fn number<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: K) -> usize {
    let next = map.len() + 1;
    *map.entry(key).or_insert(next)
}

/// A name as matched: DNS case and the terminal dot do not count.
pub fn normalise_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Redactor {
    pub fn new(keep_addresses: bool) -> Redactor {
        Redactor {
            keep_addresses,
            ..Redactor::default()
        }
    }

    /// Adds a host name (FR-API-9 (e)), with its short form.
    pub fn host(&mut self, name: &str) {
        let n = normalise_name(name);
        if n.is_empty() || is_localhost(&n) {
            return;
        }
        if let Some((short, _)) = n.split_once('.')
            && !short.is_empty()
            && !is_localhost(short)
        {
            push_unique(&mut self.hosts, short.to_owned());
        }
        push_unique(&mut self.hosts, n);
    }

    /// Adds a server name (FR-API-9 (d)); Tailscale's default control
    /// server is kept.
    pub fn server(&mut self, name: &str) {
        let n = normalise_name(name);
        if n.is_empty()
            || n == "controlplane.tailscale.com"
            || n == "login.tailscale.com"
            || n.parse::<std::net::IpAddr>().is_ok()
        {
            return;
        }
        push_unique(&mut self.servers, n);
    }

    /// Adds a configured mail address (FR-API-9 (c)).
    pub fn email(&mut self, address: &str) {
        let a = address.trim().to_ascii_lowercase();
        if !a.is_empty() {
            push_unique(&mut self.emails, a);
        }
    }

    /// Adds a hook argument (FR-API-9 (b)).
    pub fn argument(&mut self, argument: &str) {
        if !argument.is_empty() && !self.arguments.iter().any(|a| a == argument) {
            self.arguments.push(argument.to_owned());
            self.arguments.sort_by_key(|a| std::cmp::Reverse(a.len()));
        }
    }

    pub fn keeps_addresses(&self) -> bool {
        self.keep_addresses
    }

    /// The host names, for the report's header (never printed: their
    /// number only).
    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    /// `text` redacted by every rule.
    pub fn text(&mut self, text: &str) -> String {
        self.redact(text, Rules::All)
    }

    /// `text` redacted by the given rules.
    pub fn redact(&mut self, text: &str, rules: Rules) -> String {
        let mut hits = Vec::new();
        if rules == Rules::All {
            pem(text, &mut hits);
            credentials(text, &mut hits);
            for a in &self.arguments {
                arguments(text, a, &mut hits);
            }
            for e in &self.emails {
                occurrences(text, e, |_, _| true, Kind::Email(e.clone()), &mut hits);
            }
            emails(text, &mut hits);
            for s in &self.servers {
                names(text, s, Kind::Server(s.clone()), false, &mut hits);
            }
        }
        for h in &self.hosts {
            names(text, h, Kind::Host, true, &mut hits);
        }
        serials(text, &mut hits);
        enx_names(text, &mut hits);
        addresses(text, self.keep_addresses, &mut hits);
        self.apply(text, hits)
    }

    /// Replaces each cluster of overlapping hits by the placeholder of its
    /// first-ranked member.
    fn apply(&mut self, text: &str, mut hits: Vec<Hit>) -> String {
        if hits.is_empty() {
            return text.to_owned();
        }
        hits.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end)));
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        let mut i = 0;
        while i < hits.len() {
            let (start, mut end) = (hits[i].start, hits[i].end);
            let mut top = i;
            let mut j = i + 1;
            while j < hits.len() && hits[j].start < end {
                end = end.max(hits[j].end);
                if (hits[j].kind.rank(), hits[j].start) < (hits[top].kind.rank(), hits[top].start) {
                    top = j;
                }
                j += 1;
            }
            out.push_str(&text[done..start]);
            let kind = hits[top].kind.clone();
            out.push_str(&self.placeholder(&kind));
            done = end;
            i = j;
        }
        out.push_str(&text[done..]);
        out
    }

    fn placeholder(&mut self, kind: &Kind) -> String {
        let p = &mut self.places;
        match kind {
            Kind::PrivateKey => PRIVATE_KEY.to_owned(),
            Kind::Credential => CREDENTIAL.to_owned(),
            Kind::Argument => ARGUMENT.to_owned(),
            Kind::Serial => SERIAL.to_owned(),
            Kind::Host => HOSTNAME.to_owned(),
            Kind::Email(e) => format!("<email-{}>", number(&mut p.email, e.clone())),
            Kind::Server(s) => format!("<name-{}>", number(&mut p.name, s.clone())),
            Kind::V4(a) => format!("<ipv4-{}>", number(&mut p.v4, *a)),
            Kind::Mapped(a) => format!("::ffff:<ipv4-{}>", number(&mut p.v4, *a)),
            Kind::V6(a) => format!("<ipv6-{}>", number(&mut p.v6, *a)),
            Kind::Eui64(a) => {
                let s = a.segments();
                let prefix = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
                let [a0, a1] = s[4].to_be_bytes();
                let [b0, _] = s[5].to_be_bytes();
                let [_, c1] = s[6].to_be_bytes();
                let [d0, d1] = s[7].to_be_bytes();
                // The universal/local bit is inverted in the identifier.
                let mac = vec![a0 ^ 0x02, a1, b0, c1, d0, d1];
                format!("{prefix}<mac-{}>", number(&mut p.mac, mac))
            }
            Kind::Mac(bytes, n) => format!("<mac-{}>", number(&mut p.mac, bytes[..*n].to_vec())),
        }
    }

    /// A JSON value redacted as values: every string (keys included), never
    /// numbers; two keys that become equal keep both, the later suffixed.
    /// Each key's next suffix is remembered, so that many keys that become
    /// one cost a linear number of suffix probes.
    pub fn json(&mut self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(a) => Value::Array(a.iter().map(|e| self.json(e)).collect()),
            Value::Object(o) => {
                let mut out = serde_json::Map::new();
                let mut next: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
                for (k, e) in o {
                    let mut key = self.text(k);
                    if out.contains_key(&key) {
                        let base = key.clone();
                        let n = next.entry(base.clone()).or_insert(2);
                        while out.contains_key(&key) {
                            key = format!("{base}~{n}");
                            *n += 1;
                        }
                    }
                    let value = match e {
                        Value::String(s) if !s.is_empty() && is_label(k) => Value::String(CREDENTIAL.to_owned()),
                        _ => self.json(e),
                    };
                    out.insert(key, value);
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

/// Whether a key (JSON or TOML) is a credential's label (rule (a)).
pub fn is_label(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    LABELS.contains(&k.as_str()) || k == AUTHORIZATION
}

fn push_unique(list: &mut Vec<String>, s: String) {
    if !list.contains(&s) {
        list.push(s);
        list.sort_by_key(|n| std::cmp::Reverse(n.len()));
    }
}

/// The `localhost` names of `/etc/hosts`, which identify no machine.
fn is_localhost(name: &str) -> bool {
    matches!(
        name,
        "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "localdomain"
    )
}

/// A byte of a word: ASCII letters, digits and `_` (other bytes, non-ASCII
/// included, are boundaries, so that a match errs on the side of removal).
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Every occurrence of `needle` (ASCII case-insensitive) accepted by
/// `fits(start, end)`.
fn occurrences(text: &str, needle: &str, fits: impl Fn(usize, usize) -> bool, kind: Kind, hits: &mut Vec<Hit>) {
    let (h, n) = (text.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return;
    }
    let first = n[0].to_ascii_lowercase();
    let mut i = 0;
    while i + n.len() <= h.len() {
        if h[i].to_ascii_lowercase() == first && h[i..i + n.len()].eq_ignore_ascii_case(n) && fits(i, i + n.len()) {
            hits.push(Hit {
                start: i,
                end: i + n.len(),
                kind: kind.clone(),
            });
            i += n.len();
        } else {
            i += 1;
        }
    }
}

/// A USB device's serial number where udev's property gives it (the
/// interfaces' fixed-name advice, `ID_SERIAL_SHORT=` and its value): the
/// whole value, never the same characters elsewhere, which a short serial
/// number would match in unrelated text.
fn serials(text: &str, hits: &mut Vec<Hit>) {
    const KEY: &str = "ID_SERIAL_SHORT=";
    let h = text.as_bytes();
    for (at, _) in text.match_indices(KEY) {
        // The property's own name, not the end of a longer one.
        if at > 0 && (h[at - 1].is_ascii_alphanumeric() || h[at - 1] == b'_') {
            continue;
        }
        // Its whole value, up to the end of the line, a space or a quote.
        let start = at + KEY.len();
        let end = start
            + h[start..]
                .iter()
                .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\''))
                .count();
        if end > start {
            hits.push(Hit {
                start,
                end,
                kind: Kind::Serial,
            });
        }
    }
}

/// (g): an interface name that systemd formed from a hardware address,
/// `enx` followed by its twelve hexadecimal digits (the name USB network
/// devices get from 73-usb-net-by-mac.link): the digits, named like the
/// same address elsewhere (`enx<mac-1>`), the name otherwise kept. Any
/// byte but a letter or a digit delimits it, an underscore included, so
/// that the name is found inside other names too (`wan_enx<mac-1>_v4`).
fn enx_names(text: &str, hits: &mut Vec<Hit>) {
    let h = text.as_bytes();
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    for (at, _) in text.match_indices("enx") {
        let (start, end) = (at + 3, at + 15);
        if (at > 0 && alnum(h[at - 1])) || end > h.len() || (end < h.len() && alnum(h[end])) {
            continue;
        }
        if !h[start..end].iter().all(|b| is_hex(*b)) {
            continue;
        }
        let mut m = [0u8; 20];
        for (g, byte) in m.iter_mut().enumerate().take(6) {
            let i = start + 2 * g;
            *byte = u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_default();
        }
        hits.push(Hit {
            start,
            end,
            kind: Kind::Mac(m, 6),
        });
    }
}

/// (b): `argument` as a whole token, exactly (case-sensitive): a word byte
/// at its edge must not continue a word around it.
fn arguments(text: &str, argument: &str, hits: &mut Vec<Hit>) {
    let (h, a) = (text.as_bytes(), argument.as_bytes());
    let (first_word, last_word) = (word(a[0]), word(a[a.len() - 1]));
    for (start, _) in text.match_indices(argument) {
        let end = start + a.len();
        let before = start == 0 || !first_word || !word(h[start - 1]);
        let after = end == h.len() || !last_word || !word(h[end]);
        if before && after {
            hits.push(Hit {
                start,
                end,
                kind: Kind::Argument,
            });
        }
    }
}

/// A byte of a DNS label.
fn label(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// (d), (e): `name` as a host name: not inside a longer label nor after a
/// dot (another name's label). A host name also takes the labels that
/// follow it (`myhost.example.org`); a server name is exact.
fn names(text: &str, name: &str, kind: Kind, dotted_suffix: bool, hits: &mut Vec<Hit>) {
    let h = text.as_bytes();
    let n = name.len();
    let mut found = Vec::new();
    occurrences(
        text,
        name,
        |s, e| {
            let before = s == 0 || !(label(h[s - 1]) || h[s - 1] == b'.');
            let after = e == h.len() || !label(h[e]);
            // A dot that continues the name with another label makes it
            // another host's name, unless the host's own labels follow.
            let continued = e + 1 < h.len() && h[e] == b'.' && label(h[e + 1]);
            before && after && (dotted_suffix || !continued)
        },
        kind,
        &mut found,
    );
    for mut f in found {
        if dotted_suffix {
            let mut e = f.start + n;
            while e + 1 < h.len() && h[e] == b'.' && label(h[e + 1]) {
                e += 1;
                while e < h.len() && label(h[e]) {
                    e += 1;
                }
            }
            f.end = e;
        }
        hits.push(f);
    }
}

/// The characters of a mail address's local part that the rule reads (the
/// dot-atom's, without quotes, `=`, braces and `|`, which delimit values).
fn local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&*+/?^_`~.-".contains(&b)
}

/// (c): `LOCAL@DOMAIN` tokens with a dotted domain, systemd units excepted.
fn emails(text: &str, hits: &mut Vec<Hit>) {
    let h = text.as_bytes();
    for (at, _) in text.match_indices('@') {
        let mut s = at;
        while s > 0 && local_char(h[s - 1]) {
            s -= 1;
        }
        while s < at && h[s] == b'.' {
            s += 1;
        }
        let mut e = at + 1;
        while e < h.len() && (h[e].is_ascii_alphanumeric() || h[e] == b'-' || h[e] == b'.') {
            e += 1;
        }
        while e > at + 1 && matches!(h[e - 1], b'.' | b'-') {
            e -= 1;
        }
        if s == at || e == at + 1 || in_userinfo(text, at) {
            continue;
        }
        let domain = &text[at + 1..e];
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
            continue;
        }
        let last = labels[labels.len() - 1].to_ascii_lowercase();
        if UNIT_TYPES.contains(&last.as_str()) {
            continue;
        }
        hits.push(Hit {
            start: s,
            end: e,
            kind: Kind::Email(text[s..e].to_ascii_lowercase()),
        });
    }
}

/// Whether the `@` at `at` ends a URL's user information
/// (`SCHEME://USERINFO@`), which rule (a) removes, keeping the host.
fn in_userinfo(text: &str, at: usize) -> bool {
    let h = text.as_bytes();
    let mut s = at;
    while s > 0
        && !h[s - 1].is_ascii_whitespace()
        && !matches!(h[s - 1], b'/' | b'?' | b'#' | b'@' | b'"' | b'\'' | b'<' | b'>')
    {
        s -= 1;
    }
    s >= 3 && &h[s - 3..s] == b"://"
}

/// Whether a PEM block of a key is open after `text`, given whether one
/// was open before it: every key's BEGIN and every END, in order
/// (FR-API-9 (a): a block written over several records).
pub fn pem_open_after(text: &str, mut open: bool) -> bool {
    let mut i = 0;
    loop {
        if open {
            match text[i..].find("-----END ") {
                Some(k) => {
                    i += k + "-----END ".len();
                    open = false;
                }
                None => return true,
            }
        } else {
            let Some(k) = text[i..].find("-----BEGIN ") else {
                return false;
            };
            let after = i + k + "-----BEGIN ".len();
            let line_end = text[after..].find('\n').map_or(text.len(), |n| after + n);
            open = text[after..line_end]
                .find("-----")
                .is_some_and(|m| text[after..after + m].trim_end().ends_with("KEY"));
            i = after;
        }
    }
}

/// A PEM block of a key: from `-----BEGIN … KEY-----` to the end of its
/// `-----END …-----` line, or to the end of the input.
fn pem(text: &str, hits: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(i) = text[from..].find("-----BEGIN ") {
        let start = from + i;
        let after = start + "-----BEGIN ".len();
        let line_end = text[after..].find('\n').map_or(text.len(), |n| after + n);
        let is_key = text[after..line_end]
            .find("-----")
            .is_some_and(|k| text[after..after + k].trim_end().ends_with("KEY"));
        if !is_key {
            from = after;
            continue;
        }
        let end = match text[after..].find("-----END ") {
            Some(k) => {
                let e = after + k + "-----END ".len();
                match text[e..].find("-----") {
                    Some(m) if !text[e..e + m].contains('\n') => e + m + 5,
                    _ => text[e..].find('\n').map_or(text.len(), |n| e + n),
                }
            }
            None => text.len(),
        };
        hits.push(Hit {
            start,
            end,
            kind: Kind::PrivateKey,
        });
        from = end;
    }
}

/// (a): labelled values, URL user information, `Bearer` tokens and
/// WireGuard-style keys.
fn credentials(text: &str, hits: &mut Vec<Hit>) {
    let h = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let push = |hits: &mut Vec<Hit>, start: usize, end: usize| {
        if end > start {
            hits.push(Hit {
                start,
                end,
                kind: Kind::Credential,
            });
        }
    };
    for l in LABELS.iter().chain([&AUTHORIZATION]) {
        // A label inside a value already taken is part of that value.
        let mut taken = 0;
        for (i, _) in lower.match_indices(l) {
            let end = i + l.len();
            if i < taken
                || (i > 0 && h[i - 1].is_ascii_alphanumeric())
                || (end < h.len() && h[end].is_ascii_alphanumeric())
            {
                continue;
            }
            if let Some((s, e)) = labelled_value(text, end, *l == AUTHORIZATION) {
                push(hits, s, e);
                taken = e;
            }
        }
    }
    // URL user information: `SCHEME://USERINFO@`.
    for (i, _) in text.match_indices("://") {
        let mut s = i;
        while s > 0 && (h[s - 1].is_ascii_alphanumeric() || matches!(h[s - 1], b'+' | b'.' | b'-')) {
            s -= 1;
        }
        if s == i || !h[s].is_ascii_alphabetic() {
            continue;
        }
        let from = i + 3;
        let mut e = from;
        while e < h.len()
            && !matches!(h[e], b'/' | b'?' | b'#' | b'@' | b'"' | b'\'' | b'<' | b'>')
            && !h[e].is_ascii_whitespace()
        {
            e += 1;
        }
        if e < h.len() && h[e] == b'@' {
            push(hits, from, e);
        }
    }
    // `Bearer TOKEN`.
    for (i, _) in lower.match_indices("bearer") {
        let mut e = i + 6;
        if (i > 0 && h[i - 1].is_ascii_alphanumeric()) || e >= h.len() || !matches!(h[e], b' ' | b'\t') {
            continue;
        }
        while e < h.len() && matches!(h[e], b' ' | b'\t') {
            e += 1;
        }
        let s = e;
        while e < h.len() && !h[e].is_ascii_whitespace() && !matches!(h[e], b'"' | b'\'') {
            e += 1;
        }
        push(hits, s, e);
    }
    // 43 base64 characters and `=`, alone (a WireGuard key).
    let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    let mut i = 0;
    while i < h.len() {
        if !b64(h[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i < h.len() && b64(h[i]) {
            i += 1;
        }
        if i - s == 43 && i < h.len() && h[i] == b'=' && (i + 1 == h.len() || !(b64(h[i + 1]) || h[i + 1] == b'=')) {
            push(hits, s, i + 1);
        }
    }
}

/// The value after a label ending at `at`: an optional closing quote,
/// blanks, then `=` or `:` (or a blank alone), blanks, then a quoted
/// string's contents or the token up to the next blank; `rest_of_line`
/// takes the rest of the quoted string or of the line.
fn labelled_value(text: &str, at: usize, rest_of_line: bool) -> Option<(usize, usize)> {
    let h = text.as_bytes();
    let mut i = at;
    if i < h.len() && matches!(h[i], b'"' | b'\'') {
        i += 1;
    }
    let blank = |b: u8| b == b' ' || b == b'\t';
    let blanks_from = i;
    while i < h.len() && blank(h[i]) {
        i += 1;
    }
    if i < h.len() && matches!(h[i], b'=' | b':') {
        i += 1;
        while i < h.len() && blank(h[i]) {
            i += 1;
        }
    } else if i == blanks_from {
        return None;
    }
    if i >= h.len() {
        return None;
    }
    if matches!(h[i], b'"' | b'\'') {
        let quote = h[i];
        let s = i + 1;
        let mut e = s;
        while e < h.len() && h[e] != quote && h[e] != b'\n' {
            if h[e] == b'\\' && quote == b'"' && e + 1 < h.len() && h[e + 1] != b'\n' {
                e += 1;
            }
            e += 1;
        }
        return Some((s, e.min(h.len())));
    }
    let s = i;
    let mut e = i;
    if rest_of_line {
        while e < h.len() && h[e] != b'\n' && h[e] != b'\r' {
            e += 1;
        }
        while e > s && blank(h[e - 1]) {
            e -= 1;
        }
    } else {
        while e < h.len() && !h[e].is_ascii_whitespace() {
            e += 1;
        }
    }
    Some((s, e))
}

/// Whether an IPv4 address is public (FR-API-9 (f)'s kept list).
pub fn public_v4(a: Ipv4Addr) -> bool {
    let [x, y, z, w] = a.octets();
    let kept = x == 0
        || x == 10
        || (x == 100 && (64..128).contains(&y))
        || x == 127
        || (x == 169 && y == 254)
        || (x == 172 && (16..32).contains(&y))
        || (x == 192 && y == 0 && z == 0 && w != 9 && w != 10)
        || (x == 192 && y == 0 && z == 2)
        || (x == 192 && y == 168)
        || (x == 198 && (y == 18 || y == 19))
        || (x == 198 && y == 51 && z == 100)
        || (x == 203 && y == 0 && z == 113)
        || x >= 224;
    !kept
}

/// Whether an IPv6 address is public (an IPv4-mapped one is classified by
/// its IPv4 address by the caller).
pub fn public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let kept = a.is_unspecified()
        || a.is_loopback()
        || a.is_unicast_link_local()
        || a.is_unique_local()
        || (s[0] & 0xff00) == 0xff00
        || (s[0] == 0x2001 && s[1] == 0x0db8);
    !kept
}

/// What a candidate text is: an address (public or not) or a hardware
/// address; `None` when it is neither.
fn classify(core: &str) -> Option<Option<Kind>> {
    if let Some(m) = mac(core) {
        let (bytes, n) = m;
        let kept = bytes[..n].iter().all(|b| *b == 0) || bytes[..n].iter().all(|b| *b == 0xff);
        return Some((!kept).then_some(Kind::Mac(bytes, n)));
    }
    let b = core.as_bytes();
    if b.iter().all(|c| c.is_ascii_digit() || *c == b'.') {
        if !(7..=15).contains(&b.len()) || b.iter().filter(|c| **c == b'.').count() != 3 {
            return None;
        }
        let a: Ipv4Addr = core.parse().ok()?;
        return Some(public_v4(a).then_some(Kind::V4(a)));
    }
    if !(2..=45).contains(&b.len()) || !b.contains(&b':') {
        return None;
    }
    let a: Ipv6Addr = core.parse().ok()?;
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(public_v4(v4).then_some(Kind::Mapped(v4)));
    }
    if public_v6(a) {
        return Some(Some(Kind::V6(a)));
    }
    let s = a.segments();
    let eui64 = s[5] & 0x00ff == 0x00ff && s[6] & 0xff00 == 0xfe00 && !a.is_loopback() && !a.is_unspecified();
    Some(eui64.then_some(Kind::Eui64(a)))
}

/// A hardware address: six groups of two hexadecimal digits separated by
/// colons or hyphens, three groups of four separated by dots, or twenty
/// colon-separated groups (InfiniBand); its bytes and their number.
fn mac(core: &str) -> Option<([u8; 20], usize)> {
    let b = core.as_bytes();
    let mut out = [0u8; 20];
    let pairs = |sep: u8, groups: usize| -> Option<([u8; 20], usize)> {
        if b.len() != groups * 3 - 1 {
            return None;
        }
        let mut o = [0u8; 20];
        for (g, byte) in o.iter_mut().enumerate().take(groups) {
            let i = g * 3;
            if (g + 1 < groups && b[i + 2] != sep) || !is_hex(b[i]) || !is_hex(b[i + 1]) {
                return None;
            }
            *byte = u8::from_str_radix(core.get(i..i + 2)?, 16).ok()?;
        }
        Some((o, groups))
    };
    if let Some(m) = pairs(b':', 6).or_else(|| pairs(b'-', 6)).or_else(|| pairs(b':', 20)) {
        return Some(m);
    }
    if b.len() == 14 && b[4] == b'.' && b[9] == b'.' {
        for (g, chunk) in [&core[0..4], &core[5..9], &core[10..14]].iter().enumerate() {
            if !chunk.bytes().all(is_hex) {
                return None;
            }
            let v = u16::from_str_radix(chunk, 16).ok()?;
            out[g * 2] = (v >> 8) as u8;
            out[g * 2 + 1] = v as u8;
        }
        return Some((out, 6));
    }
    None
}

/// (f), (g): the address lexer. A candidate starts where the previous byte
/// is not a word byte, at a hexadecimal digit or `:`; it is read up to at
/// most three ends (the run of address characters, the run without its
/// trailing `:` and `.`, an IPv4 address before the first `:`), so that the
/// work stays linear; the byte after it must not continue a word. A
/// candidate that is an address or a hardware address is skipped whole,
/// kept or replaced; suffixes (`/LEN`, `%ZONE`, `]:PORT`, `:PORT`) stay as
/// they are.
fn addresses(text: &str, keep_addresses: bool, hits: &mut Vec<Hit>) {
    let h = text.as_bytes();
    let run_char = |b: u8| is_hex(b) || b == b':' || b == b'.';
    let ends_word = |e: usize| e < h.len() && word(h[e]);
    let mut i = 0;
    while i < h.len() {
        let c = h[i];
        if !(is_hex(c) || c == b':') || (i > 0 && word(h[i - 1])) {
            i += 1;
            continue;
        }
        // The hyphenated hardware address.
        if i + 17 <= h.len() && (i == 0 || h[i - 1] != b'-') {
            let e = i + 17;
            if !(ends_word(e) || (e < h.len() && h[e] == b'-'))
                && let Some(Some(kind)) = text.get(i..e).filter(|t| t.as_bytes()[2] == b'-').and_then(classify)
            {
                hits.push(Hit { start: i, end: e, kind });
                i = e;
                continue;
            }
        }
        let mut run = i;
        while run < h.len() && run - i < LONGEST && run_char(h[run]) {
            run += 1;
        }
        let mut trimmed = run;
        while trimmed > i && matches!(h[trimmed - 1], b':' | b'.') {
            trimmed -= 1;
        }
        let colon = text[i..run]
            .find(':')
            .map(|k| i + k)
            .filter(|k| text[i..*k].contains('.'));
        let mut found = None;
        for e in [Some(run), Some(trimmed), colon].into_iter().flatten() {
            if e <= i || (e == run && ends_word(e)) || (e < run && is_hex(h[e])) {
                continue;
            }
            if let Some(kind) = classify(&text[i..e]) {
                found = Some((e, kind));
                break;
            }
        }
        match found {
            Some((e, kind)) => {
                if let Some(kind) = kind
                    && !(keep_addresses && kind.rank() == 6)
                {
                    hits.push(Hit { start: i, end: e, kind });
                }
                i = e;
            }
            None => i += 1,
        }
    }
}

#[cfg(test)]
mod tests;
