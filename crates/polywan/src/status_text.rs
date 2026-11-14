//! The human form of `polywan status` (§9, FR-API-6, FR-API-7).

use serde_json::Value;

/// Prints the status document `s` in its human form; `details` adds each
/// finding's detail and the other sections.
pub fn print(s: &Value, details: bool, now: std::time::SystemTime) {
    let _ = details;
    let text = |v: &Value| v.as_str().unwrap_or("").to_owned();
    let d = &s["daemon"];
    let uptime = d["uptime_seconds"].as_u64().unwrap_or(0);
    crate::say!(
        "polywan {}, up {}h {:02}m, generation: desired {}, applied {}",
        text(&d["version"]),
        uptime / 3600,
        uptime % 3600 / 60,
        d["generation"]["desired"],
        d["generation"]["applied"]
    );
    crate::say!("{}", text(&s["status"]["summary"]));
    // FR-API-7: the reduced features right after the summary line.
    for feature in s["features"]["reduced"].as_array().into_iter().flatten() {
        let name = text(feature);
        let f = &s["features"][&name];
        let codes: Vec<String> = f["codes"].as_array().into_iter().flatten().map(text).collect();
        crate::say!(
            "reduced: {} ({}) since {}",
            name.replace('_', " "),
            codes.join(", "),
            text(&f["since"])
        );
    }
    for u in s["uplinks"].as_array().into_iter().flatten() {
        let drained = if u["drained"].as_bool() == Some(true) {
            ", drained"
        } else {
            ""
        };
        crate::say!(
            "uplink {} (id {}, {}){drained}",
            text(&u["name"]),
            u["id"],
            text(&u["interface"])
        );
        for p in s["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["uplink"] == u["name"])
        {
            let family = text(&p["family"]);
            let active = s["active_sets"][&family]
                .as_array()
                .is_some_and(|set| set.iter().any(|n| *n == u["name"]));
            let mut line = format!(
                "  {family}: {} ({}) since {}, {}, {}",
                text(&p["state"]),
                text(&p["reason"]),
                text(&p["since"]),
                if p["ready"].as_bool() == Some(true) {
                    "ready"
                } else {
                    "not ready"
                },
                if active { "active" } else { "not active" }
            );
            if let Some(src) = p["source"].as_str() {
                line += &format!(", source {src}");
            }
            if let Some(gw) = p["gateway"].as_str() {
                line += &format!(" via {gw}");
            }
            let st = &p["statistics"];
            if let Some(rtt) = st["rtt_seconds"].as_f64() {
                line += &format!(", rtt {:.1} ms", rtt * 1000.0);
            }
            if let Some(j) = st["jitter_seconds"].as_f64() {
                line += &format!(", jitter {:.1} ms", j * 1000.0);
            }
            if let Some(l) = st["loss"].as_f64() {
                line += &format!(", loss {:.0}%", l * 100.0);
            }
            // FR-PROBE-4: role, cadence and the age of the last round.
            let probing = &p["probing"];
            if let Some(role) = probing["role"].as_str() {
                line += &format!(", {}", role.replace('_', " "));
            }
            if let Some(cadence) = probing["cadence"].as_str() {
                line += &format!(", {cadence} cadence");
            }
            let age = probing["last_round"]
                .as_str()
                .and_then(crate::events::parse_rfc3339)
                .and_then(|t| now.duration_since(t).ok());
            if let Some(age) = age {
                line += &format!(", last round {} s ago", age.as_secs());
            }
            crate::say!("{line}");
        }
    }
}
