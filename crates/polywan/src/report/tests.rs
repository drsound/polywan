use super::*;

#[test]
fn the_default_name_is_the_time_in_utc() {
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_682_190);
    assert_eq!(default_name(t), "polywan-report-20261114-184950.txt");
}

#[test]
fn the_file_is_created_exclusively_with_mode_0600() {
    let dir = std::env::temp_dir().join(format!("polywan-report-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let p = dir.join("r.txt");
    drop(create(&p).unwrap());
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777, 0o600);
    std::fs::write(&p, "kept").unwrap();
    let e = create(&p).unwrap_err().to_string();
    assert!(e.contains("already exists") && e.contains("--output"), "{e}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "kept");
    // A symbolic link, dangling or not, is never followed.
    let target = dir.join("target");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(create(&link).is_err());
    assert!(!target.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keys_of_the_schema() {
    for k in [
        "uplink[0].ipv4.gateway",
        "routing",
        "routing.table_base",
        "notify.hook[3]",
        "notify.hook[3].command",
        "state_dir",
    ] {
        assert!(schema_key(k), "{k}");
    }
    for k in ["bogus", "uplink[0].bogus", "rout", "routing.table", "8.8.8.8"] {
        assert!(!schema_key(k), "{k}");
    }
    let d = Diagnostic::invalid(Some(3), "uplink[0].bogus", "unknown key `bogus`");
    assert_eq!(diagnostic_line(&d), "line 3, key <unknown key>");
    let d = Diagnostic::invalid(None, "uplink[1].ipv4.gateway", "x");
    assert_eq!(diagnostic_line(&d), "key uplink[1].ipv4.gateway");
}

#[test]
fn control_characters_are_written_out() {
    assert_eq!(shown("a\nb\r\tc\u{1b}[2J\u{202e}d"), "a\\nb\\r\tc\\u{1b}[2J\\u{202e}d");
}

const CONFIG: &str = "# office router, ops@example.org\n[[uplink]]\nname = \"fiber\"\ninterface = \"eth0\"\n[uplink.ipv4]\ngateway = \"8.8.8.1\"\n\n[notify.email]\nto = [\"ops@example.org\"]\n\n[[notify.hook]]\ncommand = [\"/usr/local/bin/hook\", \"s3cr3t-T0ken\"]\n";

/// The server names are read from the texts the producers write: a
/// change of wording there must fail here, not silently stop the
/// redaction (FR-API-9 (d)).
#[test]
fn server_names_are_found_in_the_producers_texts() {
    let named = crate::endpoints::Named {
        overlay: "wg0".into(),
        host: "vpn.example.org".into(),
        file: "/etc/wireguard/wg0.conf".into(),
    };
    let (summary, detail) = crate::endpoints::texts(&named);
    let state = crate::tailscale::State {
        backend: "Starting".into(),
        health: Vec::new(),
        control: Some(("hs.example.net".into(), 8080)),
    };
    let evidence = crate::tailscale::Evidence {
        rejected: 1,
        ..crate::tailscale::Evidence::default()
    };
    let (_, control) = crate::tailscale::texts("tailscale0", &state, std::time::Duration::from_secs(90), &evidence);
    for (text, name) in [
        (&summary, "vpn.example.org"),
        (&detail, "vpn.example.org"),
        (&control, "hs.example.net"),
    ] {
        let mut found = Vec::new();
        collect::names_in_texts(text, &mut found);
        assert!(found.iter().any(|n| n == name), "{name} not found in {text}");
    }
}

fn collected() -> Collected {
    let capture = Capture {
        bytes: CONFIG.as_bytes().to_vec(),
        digest: crate::config::digest(CONFIG.as_bytes()),
    };
    let status = serde_json::json!({
        "daemon": {"config_digest": capture.digest, "version": "2.1.0"},
        "status": {"summary": "degraded: fiber via 8.8.8.1 on myhost"},
        "findings": {"entries": [{"code": "wireguard_endpoint_name", "summary": "wg0's server vpn.example.org is given by name, which the kill switch keeps from resolving", "detail": "s3cr3t-T0ken"}]},
    });
    let tree = conf::parse(CONFIG).unwrap();
    let mut servers = Vec::new();
    collect::names_in_texts(&status.to_string(), &mut servers);
    Collected {
        now: std::time::UNIX_EPOCH,
        root: false,
        secrets: Ok(conf::secrets(tree.get_ref())),
        check: Some((
            true,
            vec![Diagnostic::invalid(Some(6), "uplink[0].bogus", "unknown key `bogus` near 8.8.4.4 s3cr3t")],
        )),
        config: ConfigFile::Read {
            capture,
            size: CONFIG.len() as u64,
            modified: None,
        },
        status: Ok(status),
        events: Ok(collect::Events {
            instance: "ab".into(),
            events: vec![
                serde_json::json!({"seq": 1, "time": "2026-11-14T00:00:00.000Z", "type": "path_state_changed", "old": "8.8.8.1", "new": "vpn.example.org."}),
            ],
            left_out: 3,
            truncated: true,
            incomplete: false,
            names: Vec::new(),
        }),
        versions: vec![("PolyWAN".into(), "2.1.0".into())],
        interfaces: (
            crate::interfaces::Listing {
                interfaces: vec![],
                config: crate::interfaces::ConfigRead::Read,
            },
            vec!["more ipv4 routes omitted, count unknown (at most 5000)".into()],
        ),
        rules: collect::Dump {
            lines: vec!["ipv4 1000:\tfrom all fwmark 0x1000000/0xff000000 lookup 1001 proto 249".into()],
            stopped: None,
        },
        routes: collect::Dump {
            lines: vec!["ipv4 default via 8.8.8.1 dev eth0 proto 249 table 1001".into(), "ipv4 192.168.1.0/24 dev lan0 proto kernel table main".into()],
            stopped: Some("more ipv6 routes omitted, count unknown (at most 5000 per family)".into()),
        },
        nft: Err("permission denied: run it with sudo".into()),
        journal: Journal::Read {
            lines: vec!["2026-11-14T00:00:00.000Z info hook ran with s3cr3t-T0ken on myhost.lan\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".into()],
            left_out: 7,
            warnings: vec![],
        },
        hosts: vec!["myhost".into()],
        servers,
    }
}

fn options() -> Options {
    Options {
        output: None,
        keep_addresses: false,
        config: "/etc/polywan/config.toml".into(),
        socket: "/run/polywan/status.sock".into(),
        lock: "/run/polywan/lock".into(),
        given: vec![],
    }
}

/// The text of the section `name`.
fn section_of<'a>(report: &'a str, name: &str) -> &'a str {
    let start = report
        .find(&format!("== {name} =="))
        .unwrap_or_else(|| panic!("{name}"));
    let rest = &report[start + 1..];
    &report[start..start + 1 + rest.find("\n== ").unwrap_or(rest.len())]
}

#[test]
fn the_report_redacts_every_section_with_one_context() {
    let c = collected();
    let mut r = context(&c, false);
    let (report, sudo) = render_all(&options(), &c, &mut r);
    assert!(sudo, "not run as root");
    for gone in [
        "8.8.8.1",
        "8.8.4.4",
        "ops@example.org",
        "s3cr3t",
        "myhost",
        "vpn.example.org",
        "AAAA",
        "office router",
        "bogus",
    ] {
        assert!(!report.contains(gone), "{gone} in\n{report}");
    }
    for name in [
        "Report",
        "Versions",
        "Status",
        "Recent events",
        "Configuration check",
        "Configuration",
        "Interfaces",
        "Rules and routes",
        "nftables",
        "Journal",
    ] {
        assert!(report.contains(&format!("== {name} ==\n")), "{name}");
    }
    // One address, one placeholder, in every section.
    for name in ["Status", "Recent events", "Configuration", "Rules and routes"] {
        assert!(section_of(&report, name).contains("<ipv4-1>"), "{name}:\n{report}");
    }
    assert!(section_of(&report, "Status").contains("<name-1>"));
    assert!(section_of(&report, "Recent events").contains("<name-1>"));
    assert!(
        report.contains("192.168.1.0/24 dev lan0"),
        "private addresses and interface names kept"
    );
    assert!(report.contains("line 6, key <unknown key>"));
    assert!(report.contains("the daemon runs this configuration"));
    assert!(report.contains("3 older events read and left out"));
    assert!(report.contains("truncated"));
    assert!(report.contains("(7 older lines left out)"));
    assert!(report.contains("more ipv6 routes omitted, count unknown"));
    assert!(section_of(&report, "Interfaces").contains("(more ipv4 routes omitted, count unknown (at most 5000))"));
    assert!(report.contains("permission denied: run it with sudo"));
    assert!(report.contains("<private key removed>"));
    // The journal's record stays one line.
    let journal = section_of(&report, "Journal");
    assert_eq!(journal.lines().filter(|l| !l.is_empty()).count(), 3, "{journal}");
    // The JSON blocks are valid JSON.
    let status = section_of(&report, "Status");
    let json = &status[status.find("```json\n").unwrap() + 8..status.rfind("\n```").unwrap()];
    let v: Value = serde_json::from_str(json).unwrap();
    assert_eq!(v["findings"]["entries"][0]["detail"], "<argument removed>");
    let events = section_of(&report, "Recent events");
    let line = events.lines().find(|l| l.starts_with('{')).unwrap();
    let e: Value = serde_json::from_str(line).unwrap();
    assert_eq!(e["seq"], 1);
    // The header's fixed text survives the redaction.
    assert!(report.contains(
        "hook arguments <argument removed>, credentials and keys <credential removed> and <private key removed>;"
    ));
    // The configuration keeps its line numbers.
    let conf = section_of(&report, "Configuration");
    let body = &conf[conf.find("```toml\n").unwrap() + 8..];
    let gateway = body.lines().position(|l| l.starts_with("gateway")).unwrap() + 1;
    assert_eq!(gateway, 6);
}

/// An interface name formed from a hardware address, in every section and
/// whatever its case or the form of the address, becomes one placeholder,
/// also with the addresses kept (FR-API-9 (g)).
#[test]
fn interface_names_formed_from_a_hardware_address_in_every_section() {
    const NAME: &str = "enxA0CEC8123456";
    let mut c = collected();
    let config = CONFIG.replace("eth0", NAME);
    c.config = ConfigFile::Read {
        capture: Capture {
            bytes: config.as_bytes().to_vec(),
            digest: crate::config::digest(config.as_bytes()),
        },
        size: config.len() as u64,
        modified: None,
    };
    c.status = Ok(serde_json::json!({
        "uplinks": {"enxa0cec8123456": {"interface": NAME, "mac": "a0:ce:c8:12:34:56"}},
    }));
    c.routes
        .lines
        .push(format!("ipv4 default via 192.168.8.1 dev {NAME} proto dhcp table main"));
    c.nft = Ok(format!(
        "table inet polywan {{\n\tset wan_{}_v4 {{\n\t\ttype ipv4_addr\n\t}}\n\tflowtable ft {{\n\t\tdevices = {{ {NAME}.10 }}\n\t}}\n}}",
        NAME.to_lowercase()
    ));
    c.journal = Journal::Read {
        lines: vec![format!(
            "2026-11-14T00:00:00.000Z info carrier of /sys/class/net/{NAME}/carrier is 1"
        )],
        left_out: 0,
        warnings: vec![],
    };
    for keep in [false, true] {
        let mut r = context(&c, keep);
        let (report, _) = render_all(&options(), &c, &mut r);
        let lower = report.to_lowercase();
        for gone in ["a0cec8123456", "a0:ce:c8:12:34:56"] {
            assert!(!lower.contains(gone), "{gone} in\n{report}");
        }
        for name in ["Status", "Configuration", "Rules and routes", "nftables", "Journal"] {
            assert!(section_of(&report, name).contains("enx<mac-1>"), "{name}:\n{report}");
        }
        assert!(
            section_of(&report, "Status").contains("\"mac\": \"<mac-1>\""),
            "{report}"
        );
        assert!(
            section_of(&report, "nftables").contains("wan_enx<mac-1>_v4"),
            "{report}"
        );
        assert!(section_of(&report, "nftables").contains("enx<mac-1>.10"), "{report}");
        // Within the status, the key and the value name it alike.
        let status = section_of(&report, "Status");
        let json = &status[status.find("```json\n").unwrap() + 8..status.rfind("\n```").unwrap()];
        let v: Value = serde_json::from_str(json).unwrap();
        assert_eq!(v["uplinks"]["enx<mac-1>"]["interface"], "enx<mac-1>", "{json}");
        assert_eq!(v["uplinks"]["enx<mac-1>"]["mac"], "<mac-1>", "{json}");
    }
}

#[test]
fn keep_addresses_keeps_public_addresses_only() {
    let c = collected();
    let mut r = context(&c, true);
    let (report, _) = render_all(&options(), &c, &mut r);
    assert!(report.contains("8.8.8.1"));
    for gone in ["ops@example.org", "s3cr3t", "myhost", "vpn.example.org"] {
        assert!(!report.contains(gone), "{gone}");
    }
}

#[test]
fn sections_that_cannot_be_produced_say_why() {
    let mut c = collected();
    c.config = ConfigFile::Unreadable(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    c.check = None;
    c.secrets = Err(conf::Omitted::Unchecked("not read"));
    c.status = Err("the daemon is not answering on /run/polywan/status.sock (Connection refused)".into());
    c.events = Err("the daemon is not answering on /run/polywan/status.sock (Connection refused)".into());
    c.journal =
        Journal::Unavailable("permission denied: the journal is not readable by this user; run it with sudo".into());
    let mut r = context(&c, false);
    let (report, sudo) = render_all(&options(), &c, &mut r);
    assert!(sudo);
    assert!(section_of(&report, "Configuration").contains("permission denied: run it with sudo"));
    assert!(section_of(&report, "Status").contains("not answering"));
    assert!(section_of(&report, "Journal").contains("permission denied"));
    // An oversized file is neither shown nor checked.
    c.config = ConfigFile::TooLarge(2 << 20);
    let (report, _) = render_all(&options(), &c, &mut context(&c, false));
    assert!(section_of(&report, "Configuration").contains("larger than 1 MiB"));
    assert!(section_of(&report, "Configuration check").contains("not checked"));
    assert!(!report.contains("digest:"));
}

#[test]
fn the_closing_note() {
    let s = closing(Some(Path::new("polywan-report-x.txt")), true);
    assert!(s.starts_with("The report is in polywan-report-x.txt.\nRead it before sharing"));
    assert!(s.contains("sudo") && s.ends_with("PolyWAN never sends this report anywhere."));
    assert!(!closing(None, false).contains("sudo"));
}

#[test]
fn a_key_written_over_several_journal_records_is_removed() {
    let record = |m: &str| {
        serde_json::json!({"__REALTIME_TIMESTAMP": "1794682190000000", "PRIORITY": "6", "MESSAGE": m}).to_string()
    };
    let mut j = collect::JournalRecords::default();
    for m in [
        "starting",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "b3BlbnNzaC1rZXktdjEAAAAA",
        // An end and, in the same message, another key's start.
        "QUJD -----END OPENSSH PRIVATE KEY----- then -----BEGIN RSA PRIVATE KEY-----",
        "TUlJRXB=",
        "-----END RSA PRIVATE KEY-----",
        "done",
    ] {
        j.record(Some(record(m).as_bytes()));
    }
    j.record(Some(b"not json"));
    let lines: Vec<&str> = j
        .lines
        .iter()
        .map(|l| l.split_once(' ').unwrap().1.split_once(' ').unwrap().1)
        .collect();
    assert_eq!(
        lines,
        [
            "starting",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "<private key removed>",
            "<private key removed>",
            "<private key removed>",
            "<private key removed>",
            "done",
        ]
    );
    assert_eq!(j.left_out, 1, "the unreadable record");
    let mut r = Redactor::new(false);
    assert!(r.text(&j.lines[1]).ends_with(" info <private key removed>"));
    // The state is followed before older records are left out: a block
    // whose start goes out of the retained tail still hides its lines.
    let mut j = collect::JournalRecords::default();
    j.record(Some(record("-----BEGIN PRIVATE KEY-----").as_bytes()));
    j.record(Some(record("S2V5TGluZQ==").as_bytes()));
    j.record(Some(record("-----END PRIVATE KEY-----").as_bytes()));
    let filler = "x".repeat(collect::OUTPUT / 2 - 64);
    j.record(Some(record(&filler).as_bytes()));
    j.record(Some(record(&filler).as_bytes()));
    assert!(j.left_out >= 1, "the start is no longer kept: {}", j.left_out);
    assert!(!j.lines.iter().any(|l| l.contains("BEGIN PRIVATE KEY")));
    assert!(j.lines.iter().all(|l| !l.contains("S2V5TGluZQ")), "the key's line");
    assert!(!redact::pem_open_after("a -----BEGIN CERTIFICATE----- b", false));
    assert!(redact::pem_open_after("-----BEGIN EC PRIVATE KEY-----\nAAA", false));
    assert!(!redact::pem_open_after("AAA -----END EC PRIVATE KEY-----", true));
}

/// A record too large for the report (its line dropped by the reader)
/// may hold a key's start: the records after it are hidden up to an end;
/// an unreadable record's delimiters still count.
#[tokio::test]
async fn a_dropped_record_hides_what_could_be_a_key() {
    let record = |m: &str| {
        serde_json::json!({"__REALTIME_TIMESTAMP": "1794682190000000", "PRIORITY": "6", "MESSAGE": m}).to_string()
    };
    let big = format!(
        "{{\"MESSAGE\":\"-----BEGIN PRIVATE KEY-----{}\"}}",
        "A".repeat(collect::OUTPUT + 10)
    );
    let input = [
        record("start"),
        big,
        record("S2V5TGluZQ=="),
        record("-----END PRIVATE KEY-----"),
        record("after"),
        "{not json -----BEGIN RSA PRIVATE KEY-----".to_owned(),
        record("TUlJRQ=="),
        record("-----END RSA PRIVATE KEY----- done"),
    ]
    .join("\n");
    let mut j = collect::JournalRecords::default();
    let mut run = collect::Run::default();
    let mut sink = |l: Option<&[u8]>| j.record(l);
    collect::read_out(input.as_bytes(), &mut collect::Out::Lines(&mut sink), &mut run)
        .await
        .unwrap();
    let text: Vec<&String> = j.lines.iter().collect();
    assert!(
        text.iter().all(|l| !l.contains("S2V5") && !l.contains("TUlJRQ")),
        "{text:?}"
    );
    assert!(
        text.iter().any(|l| l.ends_with(" start")) && text.iter().any(|l| l.ends_with(" after")),
        "{text:?}"
    );
    assert!(j.hidden_after_unknown);
    assert_eq!(j.left_out, 2, "the large record and the unreadable one");
    assert_eq!(run.dropped_lines, 1);
}
