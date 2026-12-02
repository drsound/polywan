//! The JSON Schema of FR-API-5 (SPEC.md §14.4): generated from the types
//! that produce the documents, written to the documentation, and checked:
//! equal to the committed file, valid against the 2020-12 meta-schema, its
//! enumerations equal in both directions to the registries generated from
//! SPEC.md, and the documentation's examples valid against it. Also the
//! configuration keys the parser accepts against §11.2, equal in both
//! directions (impl-2.1 plan, principle 3).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, bail};
use serde_json::{Value, json};

pub const OUTPUT: &str = "docs/api/schema.json";

pub fn run(root: &Path, check: bool) -> anyhow::Result<()> {
    let schema = polywan::doc::document::schema();
    let text = serde_json::to_string_pretty(&schema)? + "\n";
    let path = root.join(OUTPUT);
    let mut failures = Vec::new();
    if check {
        let committed = fs::read_to_string(&path).unwrap_or_default();
        if committed != text {
            failures.push(format!(
                "{OUTPUT} differs from the schema of the types: run `cargo xtask schema`"
            ));
        }
    } else {
        fs::create_dir_all(path.parent().context("no parent")?)?;
        fs::write(&path, &text).with_context(|| format!("{}", path.display()))?;
    }
    if let Err(e) = jsonschema::draft202012::meta::validate(&schema) {
        failures.push(format!("the schema is not valid JSON Schema 2020-12: {e}"));
    }
    failures.extend(enumerations(&schema));
    failures.extend(examples(root, &schema)?);
    failures.extend(config_keys());
    if failures.is_empty() {
        println!("schema: equal to the committed one, valid, enumerations equal to the registries, examples valid");
        return Ok(());
    }
    for f in &failures {
        eprintln!("{f}");
    }
    bail!("{} schema check failures", failures.len())
}

/// The values of `enum` and `const` under `v`, without following `$ref`.
fn words(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(c)) = m.get("const") {
                out.insert(c.clone());
            }
            if let Some(Value::Array(e)) = m.get("enum") {
                out.extend(e.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            for (k, child) in m {
                if k != "$ref" {
                    words(child, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|c| words(c, out)),
        _ => {}
    }
}

/// The values of the `type` property under `v` (the event types of the
/// `Event` definition's variants).
fn type_words(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(t) = m.get("properties").and_then(|p| p.get("type")) {
                words(t, out);
            }
            m.values().for_each(|c| type_words(c, out));
        }
        Value::Array(a) => a.iter().for_each(|c| type_words(c, out)),
        _ => {}
    }
}

/// Every registered enumeration has a definition of the same name whose
/// words are the registry's, both ways; the event types are the `type`
/// values of the `Event` definition.
fn enumerations(schema: &Value) -> Vec<String> {
    let defs = &schema["$defs"];
    let mut failures = Vec::new();
    for (name, registry) in polywan::doc::ENUMERATIONS {
        let mut found = BTreeSet::new();
        if *name == "EventType" {
            type_words(&defs["Event"], &mut found);
        } else if let Some(def) = defs.get(*name) {
            words(def, &mut found);
        } else {
            failures.push(format!(
                "enumeration {name}: no definition in the schema (no document uses it)"
            ));
            continue;
        }
        let registry: BTreeSet<String> = registry.iter().map(|w| (*w).to_owned()).collect();
        let missing: Vec<_> = registry.difference(&found).collect();
        let extra: Vec<_> = found.difference(&registry).collect();
        if !missing.is_empty() || !extra.is_empty() {
            failures.push(format!(
                "enumeration {name}: in the registry only {missing:?}; in the schema only {extra:?}"
            ));
        }
    }
    failures
}

/// Every ```` ```json ```` fence of the documentation names its definition
/// (```` ```json polywan:NAME ````) or says it is none
/// (```` ```json polywan:none ````: a request body, a configuration
/// fragment); a named one validates against its definition.
fn examples(root: &Path, schema: &Value) -> anyhow::Result<Vec<String>> {
    let mut failures = Vec::new();
    let mut files = Vec::new();
    collect_markdown(&root.join("docs"), &mut files)?;
    files.sort();
    for file in files {
        let text = fs::read_to_string(&file)?;
        let rel = file.strip_prefix(root).unwrap_or(&file).display().to_string();
        let mut lines = text.lines().enumerate();
        while let Some((n, line)) = lines.next() {
            let Some(info) = line.trim_start().strip_prefix("```json") else {
                continue;
            };
            let body: Vec<&str> = lines
                .by_ref()
                .map(|(_, l)| l)
                .take_while(|l| l.trim_start() != "```")
                .collect();
            let target = match info.trim().strip_prefix("polywan:") {
                Some("none") => continue,
                Some(name) => name.to_owned(),
                None => {
                    failures.push(format!(
                        "{rel}:{}: a ```json example must say `polywan:DEFINITION` or `polywan:none`",
                        n + 1
                    ));
                    continue;
                }
            };
            if schema["$defs"].get(&target).is_none() {
                failures.push(format!("{rel}:{}: no definition {target} in the schema", n + 1));
                continue;
            }
            let instance: Value = match serde_json::from_str(&body.join("\n")) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{rel}:{}: not JSON: {e}", n + 1));
                    continue;
                }
            };
            let validator = validator(schema, &target)?;
            for e in validator.iter_errors(&instance) {
                failures.push(format!("{rel}:{}: {target}: {e} at {}", n + 1, e.instance_path()));
            }
        }
    }
    Ok(failures)
}

/// A validator of the definition `name` of the schema.
fn validator(schema: &Value, name: &str) -> anyhow::Result<jsonschema::Validator> {
    let wrapper = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/$defs/{name}"),
        "$defs": schema["$defs"],
    });
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .build(&wrapper)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn collect_markdown(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("{}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect_markdown(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
    Ok(())
}

/// The key paths the configuration's parser accepts, from the schema of
/// its raw types: tables, leaves, `[]` for an array of tables.
fn key_paths(schema: &Value) -> BTreeSet<String> {
    fn resolve<'a>(root: &'a Value, v: &'a Value) -> &'a Value {
        match v.get("$ref").and_then(Value::as_str) {
            Some(r) => resolve(root, &root["$defs"][r.trim_start_matches("#/$defs/")]),
            None => match v.get("anyOf").or_else(|| v.get("oneOf")).and_then(Value::as_array) {
                // Option<T>: the branch that is not null.
                Some(branches) => branches
                    .iter()
                    .map(|b| resolve(root, b))
                    .find(|b| b.get("type") != Some(&Value::from("null")))
                    .unwrap_or(v),
                None => v,
            },
        }
    }
    fn walk(root: &Value, v: &Value, prefix: &str, out: &mut BTreeSet<String>) {
        let v = resolve(root, v);
        let Some(props) = v.get("properties").and_then(Value::as_object) else {
            return;
        };
        for (k, child) in props {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            let c = resolve(root, child);
            let items = c.get("items").map(|i| resolve(root, i));
            match items {
                Some(i) if i.get("properties").is_some() => {
                    out.insert(format!("{path}[]"));
                    walk(root, i, &format!("{path}[]"), out);
                }
                _ => {
                    out.insert(path.clone());
                    walk(root, c, &path, out);
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(schema, schema, "", &mut out);
    out
}

fn config_keys() -> Vec<String> {
    let parsed = key_paths(&polywan::config::raw_schema());
    // `uplink[].health` overrides any `health` key (§11.2).
    let parsed: BTreeSet<String> = parsed
        .into_iter()
        .map(|k| match k.strip_prefix("uplink[].health.") {
            Some(rest) => format!("health.{rest}"),
            None => k,
        })
        .collect();
    let spec: BTreeSet<String> = polywan::doc::CONFIG_KEYS.iter().map(|k| (*k).to_owned()).collect();
    let mut failures = Vec::new();
    for k in &parsed {
        // A table the SPEC does not list is fine when the SPEC lists keys
        // inside it (`routing`, `health.quality`).
        let inside = spec.iter().any(|s| s.starts_with(&format!("{k}.")));
        if !spec.contains(k) && !inside {
            failures.push(format!("configuration key {k} is accepted but not in SPEC.md §11.2"));
        }
    }
    for k in spec.difference(&parsed) {
        failures.push(format!("configuration key {k} of SPEC.md §11.2 is not parsed"));
    }
    failures
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use polywan::doc::answer::*;
    use polywan::doc::document::NAMES;
    use polywan::doc::*;
    use polywan::events::{Event, EventBody, EventsPage, StoredEvent};

    use super::*;

    fn validate(schema: &Value, name: &str, instance: &Value) {
        let v = validator(schema, name).unwrap();
        let errors: Vec<String> = v
            .iter_errors(instance)
            .map(|e| format!("{e} at {}", e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{name}: {errors:?}\n{instance}");
    }

    fn doc<T: Document>(d: &T) -> (&'static str, Value) {
        (T::NAME, serde_json::from_slice(&d.to_json()).unwrap())
    }

    /// A document of every type, as the daemon and the command line write
    /// them, validates against its definition (SPEC.md §14.1, §14.4).
    #[test]
    fn every_document_validates_against_the_schema() {
        let schema = polywan::doc::document::schema();
        let event = Event {
            seq: 7,
            instance: "6f1d".into(),
            time: "2026-10-22T10:00:00.000Z".into(),
            body: EventBody::PathStateChanged {
                old: HealthState::Up,
                new: HealthState::Down,
                reason: TransitionReason::ProbeFailed,
                link: Default::default(),
                failure: None,
            },
            object: Object::path("fiber", polywan::model::Family::V4),
            message: Bounded::new("uplink fiber ipv4: up -> down (probe_failed)"),
            code: None,
            related: Vec::new(),
            findings: Vec::new(),
        };
        let finding = CheckFinding::new(
            Channel::Reload,
            Code::ConfigInvalid,
            CheckSeverity::Error,
            Object::daemon(),
            "the configuration was not reloaded",
            "line 3: unknown key",
        )
        .unwrap()
        .at(
            Some("/etc/polywan/config.toml".into()),
            Some(3),
            Some("uplink[].nmae".into()),
        );
        // The default status with the states a daemon writes (the schema's
        // enumerations refuse the defaults' empty words).
        let mut status = polywan::status::Status::default();
        status.groups.availability.state = "not_tested";
        status.kill_switch.state = "off";
        status.offload.state = "inactive";
        status.offload.reason = Some("off");
        status.udp_recovery.state = "inactive";
        status.udp_recovery.reason = Some("off");
        let documents = [
            doc(&polywan::api::StatusReply::new(Arc::new(status))),
            doc(&EventsPage {
                instance: "6f1d".into(),
                reset: false,
                truncated: false,
                latest: 1,
                events: vec![StoredEvent::new(&event)],
            }),
            doc(&event),
            doc(&polywan::doc::event::NotifyTestEvent::new(
                "6f1d",
                "2026-10-22T10:00:00.000Z".into(),
            )),
            doc(&polywan::notifytest::Answer { channels: Vec::new() }),
            doc(&ErrorBody::new(
                ErrorCode::LastCandidate,
                "fiber is the last ipv4 candidate",
            )),
            doc(&DrainAnswer {
                result: WriteResult::Partial,
                uplink: "fiber".into(),
                drained: true,
                generation: None,
                failed_steps: vec![FailedStep {
                    kind: StepKind::Route,
                    operation: "replace route".into(),
                    errno: Some(22),
                }],
                strategies_without_candidates: vec![polywan::doc::answer::StrategyWithoutCandidates {
                    family: polywan::model::Family::V6,
                    strategy: "fiber-first".into(),
                    last_resort: polywan::config::LastResort::Block,
                }],
            }),
            doc(&PortalLoginAnswer {
                result: WriteResult::Applied,
                uplink: "wifi".into(),
                end: "2026-10-22T10:05:00.000Z".into(),
                routed: vec![polywan::model::Family::V4],
                suspended: vec![polywan::doc::answer::PortalSuspended {
                    family: polywan::model::Family::V6,
                    reason: "carrier_lost".into(),
                }],
                direct_traffic_allowed: Some(true),
                generation: Some(12),
                failed_steps: Vec::new(),
            }),
            doc(&PortalLoginEndAnswer {
                result: WriteResult::Applied,
                uplink: "wifi".into(),
                ended: true,
                generation: Some(13),
                failed_steps: Vec::new(),
            }),
            doc(&ForgetAnswer {
                result: ForgetResult::Released,
                kind: polywan::config::BindingKind::Uplink,
                name: "old".into(),
                number: 3,
                reason: None,
                cleared: Some(12),
                sockets_left: None,
            }),
            doc(&ForgetAnswer {
                result: ForgetResult::Released,
                kind: polywan::config::BindingKind::Group,
                name: "launcher:browser".into(),
                number: 2,
                reason: None,
                cleared: None,
                sockets_left: Some(true),
            }),
            doc(&ForgetAnswer {
                result: ForgetResult::Incomplete,
                kind: polywan::config::BindingKind::Uplink,
                name: "old".into(),
                number: 3,
                reason: Some("the label clear is pending".into()),
                cleared: None,
                sockets_left: None,
            }),
            doc(&ResetAnswer {
                dry_run: true,
                counts: polywan::doc::event::ResetCounts {
                    selected: 10_002,
                    excluded: 4,
                    ..Default::default()
                },
                uplinks: vec![UplinkResetAnswer {
                    uplink: "fiber".into(),
                    counts: polywan::doc::event::ResetCounts {
                        selected: 10_002,
                        excluded: 4,
                        ..Default::default()
                    },
                    candidates: Some(vec![UdpFlow {
                        source: "192.168.1.20".parse().unwrap(),
                        source_port: 5060,
                        destination: "2001:db8::1".parse().unwrap(),
                        destination_port: 5060,
                    }]),
                    not_listed: Some(2),
                }],
                stopped: None,
            }),
            doc(&ResetAnswer {
                dry_run: false,
                counts: polywan::doc::event::ResetCounts {
                    selected: 40,
                    deleted: 25,
                    ..Default::default()
                },
                uplinks: vec![UplinkResetAnswer {
                    uplink: "fiber".into(),
                    counts: polywan::doc::event::ResetCounts {
                        selected: 40,
                        deleted: 25,
                        ..Default::default()
                    },
                    candidates: None,
                    not_listed: None,
                }],
                stopped: Some("conntrack: No buffer space available (os error 105)".into()),
            }),
            doc(&LaunchAnswer {
                result: LaunchResult::Unattached,
                reason: Some(UnattachedReason::GroupsUnavailable),
                record_written: None,
            }),
            doc(&CheckAnswer {
                result: CheckResult::Rejected,
                digest: Some("9c56".into()),
                findings: vec![finding.clone()],
            }),
            doc(&ReloadAnswer {
                result: ReloadResult::Rejected,
                digest: None,
                findings: vec![finding],
                generation: None,
            }),
            doc(&FollowNotice {
                notice: NoticeKind::Reset,
                instance: "6f1d".into(),
            }),
            doc(&polywan::interfaces::Listing {
                interfaces: vec![
                    polywan::interfaces::Interface {
                        name: "eth0".into(),
                        index: 2,
                        kind: "ethernet",
                        kernel_kind: None,
                        up: true,
                        address: Some("02:00:00:00:00:01".into()),
                        permanent_address: Some("52:54:00:12:34:56".into()),
                        address_note: Some("locally_administered_differs_from_permanent"),
                        addresses: vec!["192.0.2.10/24".into()],
                        default_routes: vec![polywan::interfaces::DefaultRoute {
                            family: polywan::model::Family::V4,
                            gateway: Some("192.0.2.1".parse().unwrap()),
                            metric: 100,
                        }],
                        role: Some("uplink fiber".into()),
                        line: Some("permanent_mac = \"52:54:00:12:34:56\"".into()),
                        fixed_name: None,
                        same_usb_match: Vec::new(),
                        port_of: None,
                        identify_instead: Vec::new(),
                        port: None,
                    },
                    polywan::interfaces::Interface {
                        name: "eno1".into(),
                        index: 3,
                        kind: "ethernet",
                        kernel_kind: None,
                        up: true,
                        address: Some("52:54:00:12:34:57".into()),
                        permanent_address: Some("52:54:00:12:34:57".into()),
                        address_note: None,
                        addresses: Vec::new(),
                        default_routes: Vec::new(),
                        role: None,
                        line: None,
                        fixed_name: None,
                        same_usb_match: Vec::new(),
                        port_of: Some("bond0".into()),
                        identify_instead: vec!["vmbr0".into(), "vmbr0.100".into()],
                        port: None,
                    },
                    polywan::interfaces::Interface {
                        name: "enx1ecdaf847d3f".into(),
                        index: 4,
                        kind: "ethernet",
                        kernel_kind: None,
                        up: true,
                        address: Some("1e:cd:af:84:7d:3f".into()),
                        permanent_address: Some("1e:cd:af:84:7d:3f".into()),
                        address_note: Some("chosen_by_device"),
                        addresses: Vec::new(),
                        default_routes: Vec::new(),
                        role: None,
                        line: None,
                        fixed_name: Some(polywan::interfaces::FixedName {
                            name: "phone0".into(),
                            file: "/etc/systemd/network/10-phone0.link".into(),
                            contents: "[Match]\nProperty=ID_SERIAL_SHORT=4A161FDAQ000XY\n[Link]\nName=phone0\n".into(),
                        }),
                        same_usb_match: Vec::new(),
                        port_of: None,
                        identify_instead: Vec::new(),
                        port: None,
                    },
                ],
                config: polywan::interfaces::ConfigRead::NotRead("permission denied".into()),
            }),
            doc(&polywan::groups::applications::Listing {
                applications: Vec::new(),
                unparsed: Vec::new(),
                truncated: vec![1000],
                unreadable: Vec::new(),
                groups_known: false,
            }),
        ];
        let covered: BTreeSet<&str> = documents.iter().map(|(n, _)| *n).collect();
        let all: BTreeSet<&str> = NAMES.iter().copied().collect();
        assert_eq!(covered, all, "every document needs an example here");
        for (name, instance) in &documents {
            validate(&schema, name, instance);
        }
        // And a document the schema refuses: a code that is no error code.
        let bad = json!({"error": {"code": "no_such_code", "message": "x"}});
        assert!(!validator(&schema, "ErrorBody").unwrap().is_valid(&bad));
        // Byte bounds: annotated in the schema with the bound the types
        // enforce, and kept by a serialised multibyte text (§14.4).
        use polywan::doc::finding::{DETAIL_BYTES, SUMMARY_BYTES};
        for (def, bound) in [
            ("Bounded256", SUMMARY_BYTES),
            ("Bounded4096", DETAIL_BYTES),
            ("ObjectName", 128),
        ] {
            assert_eq!(schema["$defs"][def]["x-polywan-max-bytes"], bound, "{def}");
        }
        let long = CheckFinding::new(
            Channel::CheckConfig,
            Code::UntrustedPath,
            CheckSeverity::Error,
            Object::new(ObjectKind::Setting, &"€".repeat(100)),
            "𝄞".repeat(100),
            "é",
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&serde_json::to_vec(&long).unwrap()).unwrap();
        assert!(v["summary"].as_str().unwrap().len() <= SUMMARY_BYTES);
        assert!(v["object"]["name"].as_str().unwrap().len() <= 128);
        validate(&schema, "CheckFinding", &v);
    }

    #[test]
    fn enumeration_words_are_read_from_definitions() {
        let def = json!({"oneOf": [{"const": "a"}, {"enum": ["b", "c"]}, {"$ref": "#/$defs/X"}]});
        let mut w = BTreeSet::new();
        words(&def, &mut w);
        assert_eq!(w, BTreeSet::from(["a".into(), "b".into(), "c".into()]));
        let event = json!({"oneOf": [{"properties": {"type": {"const": "x_changed"}}}]});
        let mut t = BTreeSet::new();
        type_words(&event, &mut t);
        assert_eq!(t, BTreeSet::from(["x_changed".into()]));
    }
}
