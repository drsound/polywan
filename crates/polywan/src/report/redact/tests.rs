use super::*;

fn r() -> Redactor {
    Redactor::new(false)
}

/// The text of `input` after redaction by a fresh context.
fn red(input: &str) -> String {
    r().text(input)
}

#[test]
fn kept_ranges_at_their_boundaries() {
    let public = [
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.0.9",
        "192.0.0.10",
        "192.0.1.0",
        "192.0.3.1",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "8.8.8.8",
        "1.1.1.1",
    ];
    let kept = [
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.0.0",
        "169.254.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.0",
        "192.0.0.8",
        "192.0.0.11",
        "192.0.0.255",
        "192.0.2.0",
        "192.0.2.255",
        "192.168.0.0",
        "192.168.255.255",
        "198.18.0.0",
        "198.19.255.255",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.255",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
    ];
    for a in public {
        assert_eq!(red(&format!("x {a} y")), "x <ipv4-1> y", "{a} is public");
    }
    for a in kept {
        assert_eq!(red(&format!("x {a} y")), format!("x {a} y"), "{a} is kept");
    }
    let public6 = [
        "2001:db9::1",
        "2001:db7:ffff::1",
        "2a00:1450:4001:806::200e",
        "fe00::1",
        "fec0::1",
        "fbff::1",
        "64:ff9b::a00:1",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "2002:a00:1::1",
        "2001::1",
        "::1.2.3.4",
        "::2",
    ];
    let kept6 = [
        "::",
        "::1",
        "fe80::1",
        "febf:ffff::1",
        "fc00::1",
        "fdff:ffff::1",
        "ff02::1",
        "ff00::",
        "2001:db8::1",
        "2001:db8:ffff:ffff::1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
    ];
    for a in public6 {
        assert_eq!(red(&format!("x {a} y")), "x <ipv6-1> y", "{a} is public");
    }
    for a in kept6 {
        assert_eq!(red(&format!("x {a} y")), format!("x {a} y"), "{a} is kept");
    }
}

#[test]
fn placeholders_are_stable_and_canonical() {
    let mut c = r();
    assert_eq!(c.text("8.8.8.8 and 1.1.1.1"), "<ipv4-1> and <ipv4-2>");
    assert_eq!(c.text("again 1.1.1.1, 8.8.8.8"), "again <ipv4-2>, <ipv4-1>");
    // Equivalent IPv6 spellings share one placeholder; the mapped form
    // is its IPv4 address.
    assert_eq!(
        c.text("2a00:1450:4001:0806:0000:0000:0000:200e 2A00:1450:4001:806::200E"),
        "<ipv6-1> <ipv6-1>"
    );
    assert_eq!(c.text("::ffff:8.8.8.8"), "::ffff:<ipv4-1>");
}

#[test]
fn suffixes_stay() {
    assert_eq!(red("8.8.8.8/32 8.8.4.0/24"), "<ipv4-1>/32 <ipv4-2>/24");
    assert_eq!(red("[2a00::1]:51820 8.8.4.4:53"), "[<ipv6-1>]:51820 <ipv4-1>:53");
    assert_eq!(red("fe80::1%eth0 2a00::1%eth0"), "fe80::1%eth0 <ipv6-1>%eth0");
    assert_eq!(red("[2a00::1%wg0]:51820"), "[<ipv6-1>%wg0]:51820");
    assert_eq!(red("via 8.8.8.8 dev eth0."), "via <ipv4-1> dev eth0.");
    assert_eq!(red("reached 8.8.8.8."), "reached <ipv4-1>.");
    assert_eq!(red("to 2a00::1: refused"), "to <ipv6-1>: refused");
    assert_eq!(red("8.8.8.8-8.8.4.4"), "<ipv4-1>-<ipv4-2>");
    assert_eq!(red("{\"a\":\"8.8.8.8\"}"), "{\"a\":\"<ipv4-1>\"}");
    assert_eq!(red("(8.8.8.8);'1.1.1.1'=x"), "(<ipv4-1>);'<ipv4-2>'=x");
}

#[test]
fn an_address_after_a_word_and_a_colon_is_still_read() {
    assert_eq!(red("addr:8.8.8.8"), "addr:<ipv4-1>");
    assert_eq!(red("inbound:8.8.8.8"), "inbound:<ipv4-1>");
    assert_eq!(red("deadbeef:8.8.8.8"), "deadbeef:<ipv4-1>");
    assert_eq!(red("src=2a00::1"), "src=<ipv6-1>");
}

#[test]
fn what_is_not_an_address_is_kept() {
    for t in [
        "2026-11-14T20:27:28.123Z",
        "12:34:56",
        "at 20:27:28.123",
        "nft 1.1.7",
        "v1.2.3.4",
        "x8.8.8.8",
        "8.8.8.8abc",
        "fwmark 0xff000000/0xff000000",
        "handle 42",
        "deadbeef cafe 0123456789abcdef",
        "Code::Name std::fmt::Display",
        "1.5 seconds, 100.0%",
        "6.1.0-28-amd64",
        "a:b:c",
        "1:2",
    ] {
        assert_eq!(red(t), t, "{t}");
    }
}

#[test]
fn hardware_addresses() {
    let mut c = r();
    assert_eq!(
        c.text("link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff"),
        "link/ether <mac-1> brd ff:ff:ff:ff:ff:ff"
    );
    assert_eq!(c.text("AA-BB-CC-DD-EE-FF aabb.ccdd.eeff"), "<mac-1> <mac-1>");
    assert_eq!(
        c.text("00:00:00:00:00:00 0000.0000.0000 ffff.ffff.ffff"),
        "00:00:00:00:00:00 0000.0000.0000 ffff.ffff.ffff"
    );
    assert_eq!(c.text("02:11:22:33:44:55"), "<mac-2>");
    let ib = "80:00:02:08:fe:80:00:00:00:00:00:00:00:02:c9:03:00:01:23:45";
    assert_eq!(c.text(&format!("infiniband {ib} brd")), "infiniband <mac-3> brd");
    // Not hardware addresses: an IPv6 address, a date, eight groups (an
    // IPv6 address).
    assert_eq!(c.text("fe80::aa:bb:cc:dd 2026-11-14"), "fe80::aa:bb:cc:dd 2026-11-14");
    assert_eq!(c.text("aa:bb:cc:dd:ee:ff:00:11"), "<ipv6-1>");
    assert_eq!(c.text("aa-bb-cc-dd-ee-ff-00"), "aa-bb-cc-dd-ee-ff-00");
    // --keep-addresses keeps IP addresses, never hardware addresses.
    let mut k = Redactor::new(true);
    assert_eq!(k.text("8.8.8.8 aa:bb:cc:dd:ee:ff 2a00::1"), "8.8.8.8 <mac-1> 2a00::1");
    // A link-local or unique local address formed from the
    // hardware address names it like the hardware address, also with
    // --keep-addresses.
    let mut c = r();
    assert_eq!(
        c.text("link/ether 52:54:00:12:34:56 inet6 fe80::5054:ff:fe12:3456/64 fd00:1::5054:ff:fe12:3456"),
        "link/ether <mac-1> inet6 fe80::<mac-1>/64 fd00:1::<mac-1>"
    );
    assert_eq!(k.text("fe80::5054:ff:fe12:3456"), "fe80::<mac-2>");
    assert_eq!(c.text("fe80::1 fe80::aa:bb:cc:dd"), "fe80::1 fe80::aa:bb:cc:dd");
}

#[test]
fn mail_addresses() {
    let mut c = r();
    c.email("ops@corp");
    c.email("Alerts@Example.org");
    assert_eq!(
        c.text("to ops@corp and alerts@example.ORG"),
        "to <email-1> and <email-2>"
    );
    assert_eq!(c.text("from bob.smith+tag@mail.example.co.uk"), "from <email-3>");
    assert_eq!(c.text("'carol@example.net'"), "'<email-4>'");
    // Units and single-label domains not configured are kept.
    assert_eq!(
        c.text("user@1000.service getty@tty1.service"),
        "user@1000.service getty@tty1.service"
    );
    assert_eq!(c.text("root@localhost"), "root@localhost");
    assert_eq!(c.text("a@b.c."), "<email-5>.");
    assert_eq!(c.text("@example.org x@ y@.org"), "@example.org x@ y@.org");
}

#[test]
fn credentials() {
    for (input, want) in [
        ("password=hunter2 next", "password=<credential removed> next"),
        ("PASSWORD='two words' next", "PASSWORD='<credential removed>' next"),
        ("\"password\": \"two words\"", "\"password\": \"<credential removed>\""),
        (
            "{\"token\":\"a\\\"b\",\"x\":1}",
            "{\"token\":\"<credential removed>\",\"x\":1}",
        ),
        ("token: abc def", "token: <credential removed> def"),
        ("api_key abc", "api_key <credential removed>"),
        ("X-Auth-Token: abc", "X-Auth-Token: <credential removed>"),
        (
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization: <credential removed>",
        ),
        (
            "authorization: \"Bearer a b\" x",
            "authorization: \"<credential removed>\" x",
        ),
        (
            "curl https://user:pass@host.example/x",
            "curl https://<credential removed>@host.example/x",
        ),
        (
            "https://ops:pw@mail.example.org/",
            "https://<credential removed>@mail.example.org/",
        ),
        (
            "authorization authorization authorization x",
            "authorization <credential removed>",
        ),
        ("git+ssh://tok@host/x", "git+ssh://<credential removed>@host/x"),
        ("Bearer xyz.abc", "Bearer <credential removed>"),
        (
            "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
            "PrivateKey = <credential removed>",
        ),
        (
            "key yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= end",
            "key <credential removed> end",
        ),
        ("passwords tokens secretary", "passwords tokens secretary"),
        ("password=", "password="),
        ("https://host.example/path", "https://host.example/path"),
        // 44 characters but no `=`, or a longer run: not a key.
        (
            "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkk",
            "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkk",
        ),
    ] {
        assert_eq!(red(input), want, "{input}");
    }
}

#[test]
fn pem_blocks_are_removed_whole() {
    let block = "a\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----\nz";
    assert_eq!(red(block), "a\n<private key removed>\nz");
    // Without its end line (or cut by a bound): to the end.
    assert_eq!(
        red("a\n-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB"),
        "a\n<private key removed>"
    );
    // A certificate is not a key.
    let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    assert_eq!(red(cert), cert);
}

#[test]
fn hook_arguments_are_whole_tokens_of_any_length() {
    let mut c = r();
    c.argument("s3cr3t-T0ken");
    c.argument("on");
    c.argument("-v");
    c.argument("https://hooks.example.com/T0/B1/xyz");
    assert_eq!(
        c.text("ran hook s3cr3t-T0ken; on the line, connection on."),
        "ran hook <argument removed>; <argument removed> the line, connection <argument removed>."
    );
    assert_eq!(c.text("-v -vv x-v"), "<argument removed> -vv x<argument removed>");
    assert_eq!(
        c.text("curl https://hooks.example.com/T0/B1/xyz"),
        "curl <argument removed>"
    );
    assert_eq!(c.text("xs3cr3t-T0ken"), "xs3cr3t-T0ken");
}

/// An interface name systemd formed from a hardware address (enx and its
/// twelve digits) keeps enx, its digits named like the address elsewhere,
/// also when the addresses are kept; other names around it are left alone.
#[test]
fn interface_names_formed_from_a_hardware_address() {
    for keep in [false, true] {
        let mut c = Redactor::new(keep);
        assert_eq!(
            c.text("2: enxd037450a1b2c: <BROADCAST> link/ether d0:37:45:0a:1b:2c"),
            "2: enx<mac-1>: <BROADCAST> link/ether <mac-1>"
        );
        assert_eq!(
            c.text("enxd037450a1b2c.20 wanenxd037450a1b2c enxd037450a1b2ca enx0123 enxzz37450a1b2c"),
            "enx<mac-1>.20 wanenxd037450a1b2c enxd037450a1b2ca enx0123 enxzz37450a1b2c"
        );
        assert_eq!(
            c.text("\"interface\": \"enx02a178602b71\""),
            "\"interface\": \"enx<mac-2>\""
        );
        // Inside other names: nftables names join with underscores.
        assert_eq!(
            c.text("set wan_enxD037450A1B2C_v4 _enx02a178602b71"),
            "set wan_enx<mac-1>_v4 _enx<mac-2>"
        );
    }
}

/// Many keys that become one keep every value, with a linear number of
/// suffix probes: the case
/// spellings of one enx name all become the same placeholder.
#[test]
fn colliding_json_keys_keep_every_value() {
    let digits = "abcdefabcdef";
    let mut o = serde_json::Map::new();
    for bits in 0..1u32 << 12 {
        let key: String = digits
            .chars()
            .enumerate()
            .map(|(i, ch)| {
                if bits >> i & 1 == 1 {
                    ch.to_ascii_uppercase()
                } else {
                    ch
                }
            })
            .collect();
        o.insert(format!("enx{key}"), Value::from(bits));
    }
    let mut c = Redactor::new(false);
    let t = std::time::Instant::now();
    let out = c.json(&Value::Object(o));
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
    let out = out.as_object().unwrap();
    assert_eq!(out.len(), 1 << 12);
    assert!(out.contains_key("enx<mac-1>") && out.contains_key("enx<mac-1>~4096"));
    let mut values: Vec<u64> = out.values().map(|v| v.as_u64().unwrap()).collect();
    values.sort_unstable();
    assert!(values.iter().copied().eq(0..1u64 << 12));
}

/// A USB serial number of the interfaces' fixed-name advice is redacted,
/// also when the addresses are kept: the property's whole value, never the
/// same characters elsewhere (a serial number "0" leaves phone0 and the
/// table numbers alone).
#[test]
fn serial_numbers_are_redacted() {
    for keep in [false, true] {
        let mut c = Redactor::new(keep);
        assert_eq!(
            c.text("Property=ID_SERIAL_SHORT=4A161FDAQ000XY\nName=phone0\n4A161FDAQ000XY"),
            "Property=ID_SERIAL_SHORT=<serial number>\nName=phone0\n4A161FDAQ000XY"
        );
        assert_eq!(
            c.text("Property=ID_SERIAL_SHORT=0\nName=phone0, table 1000"),
            "Property=ID_SERIAL_SHORT=<serial number>\nName=phone0, table 1000"
        );
        assert_eq!(c.text("ID_SERIAL_SHORT=\n"), "ID_SERIAL_SHORT=\n");
        assert_eq!(
            c.text("E: ID_SERIAL_SHORT=AB+123 \"ID_SERIAL_SHORT=x/y\""),
            "E: ID_SERIAL_SHORT=<serial number> \"ID_SERIAL_SHORT=<serial number>\""
        );
        assert_eq!(c.text("OTHER_ID_SERIAL_SHORT=0"), "OTHER_ID_SERIAL_SHORT=0");
    }
}

#[test]
fn overlapping_matches_remove_the_union() {
    let mut c = r();
    c.host("corp");
    c.argument("abc corp.lan xyz");
    c.argument("q corp");
    // The host name inside an argument (with its dotted labels running
    // past the argument's end) cannot leave part of it.
    assert_eq!(c.text("arg abc corp.lan xyz end"), "arg <argument removed> end");
    assert_eq!(c.text("arg q corp.lan end"), "arg <argument removed> end");
    // A credential that contains an address: one placeholder.
    assert_eq!(c.text("password=8.8.8.8x"), "password=<credential removed>");
    let mut c = r();
    c.email("ops@myhost.example.org");
    c.host("myhost");
    assert_eq!(c.text("mail to ops@myhost.example.org"), "mail to <email-1>");
    assert_eq!(c.text("myhost.example.org"), "<hostname>");
}

#[test]
fn host_names() {
    let mut c = r();
    c.host("MyHost.example.org.");
    c.host("localhost");
    assert_eq!(
        c.text("myhost: myhost.example.org MYHOST.lan x.myhost notmyhost my-myhost myhost-2 localhost"),
        "<hostname>: <hostname> <hostname> x.myhost notmyhost my-myhost myhost-2 localhost"
    );
    assert_eq!(c.host_count(), 2, "the name and its short form");
    // The host name wins over an interface name that the report keeps.
    assert_eq!(c.text("dev myhost"), "dev <hostname>");
    // In a link-local address's zone.
    assert_eq!(c.text("fe80::1%myhost"), "fe80::1%<hostname>");
}

#[test]
fn server_names() {
    let mut c = r();
    c.server("VPN.Example.Org.");
    c.server("controlplane.tailscale.com");
    c.server("login.tailscale.com");
    c.server("8.8.8.8");
    assert_eq!(c.server_count(), 1);
    assert_eq!(
        c.text("https://vpn.example.org:51820/x vpn.example.org. sub.vpn.example.org vpn.example.org.evil"),
        "https://<name-1>:51820/x <name-1>. sub.vpn.example.org vpn.example.org.evil"
    );
    assert_eq!(c.text("controlplane.tailscale.com"), "controlplane.tailscale.com");
}

#[test]
fn json_is_redacted_as_values() {
    let mut c = r();
    c.argument("1000");
    let v: Value =
        serde_json::from_str(r#"{"a":"8.8.8.8","n":1000,"list":["1000","x"],"8.8.4.4":{"password":"p"},"b":true}"#)
            .unwrap();
    let out = c.json(&v);
    let text = serde_json::to_string(&out).unwrap();
    let back: Value = serde_json::from_str(&text).unwrap();
    assert!(back["a"].as_str().unwrap().starts_with("<ipv4-"), "{text}");
    assert_eq!(back["n"], 1000, "numbers are not touched");
    assert_eq!(back["list"][0], "<argument removed>");
    let (k, inner) = back
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k.starts_with("<ipv4-"))
        .unwrap();
    assert_ne!(k, back["a"].as_str().unwrap());
    assert_eq!(inner["password"], CREDENTIAL, "a labelled key's value");
    assert_eq!(back["b"], true);
    // Keys that become equal keep both.
    let v: Value = serde_json::from_str(r#"{"8.8.8.8":1,"<ipv4-1>":2}"#).unwrap();
    let out = c.json(&v);
    assert_eq!(out.as_object().unwrap().len(), 2);
}

#[test]
fn adversarial_inputs_stay_linear() {
    let flood = ":.".repeat(1 << 20);
    let t = std::time::Instant::now();
    assert_eq!(red(&flood), flood);
    let hex = "a".repeat(2 << 20);
    assert_eq!(red(&hex), hex);
    let colons = "1:".repeat(1 << 20);
    // Only its tail holds a valid address (`1:1:1:1:1:1:1:1`).
    assert!(red(&colons).starts_with(&colons[..colons.len() - 64]));
    let ats = "a@".repeat(1 << 18);
    assert_eq!(red(&ats), ats);
    assert!(t.elapsed() < std::time::Duration::from_secs(20), "{:?}", t.elapsed());
}

#[test]
fn non_ascii_text_keeps_its_characters() {
    let mut c = r();
    c.host("hôte");
    c.argument("clé");
    assert_eq!(
        c.text("é8.8.8.8 hôte clé ünd"),
        "é<ipv4-1> <hostname> <argument removed> ünd"
    );
}

/// A control character written out in a finding's summary
/// leaves what follows it to the address rule: `\u{a}` ends with a
/// character that is not a word character.
#[test]
fn escaped_control_characters_leave_addresses_found() {
    let summary = crate::doc::finding::one_line("path /x\n8.8.8.8\t2001:4860::8888 is missing".to_owned());
    let out = red(&summary);
    assert!(!out.contains("8.8.8.8") && !out.contains("2001:4860::8888"), "{out}");
    assert!(
        out.contains("\\u{a}<ipv4-1>") && out.contains("\\u{9}<ipv6-1>"),
        "{out}"
    );
    let mut r = r();
    r.host("myhost");
    let out = r.text(&crate::doc::finding::one_line("seen on\nmyhost".to_owned()));
    assert!(!out.contains("myhost") && out.contains("<hostname>"), "{out}");
}
