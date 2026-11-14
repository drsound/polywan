//! The published JSON Schema (docs/api/schema.json, FR-API-5), compiled
//! in: the scenarios validate the documents the daemon serves, and every
//! events page the harness reads (AS-92, AS-93).

/// Validates `body` against the definition `name` of the published
/// schema (docs/api/schema.json, FR-API-5), compiled in.
pub fn validate(name: &str, body: &serde_json::Value) -> anyhow::Result<()> {
    static VALIDATORS: std::sync::Mutex<std::collections::BTreeMap<String, std::sync::Arc<jsonschema::Validator>>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let validator = {
        let mut v = VALIDATORS.lock().unwrap_or_else(|e| e.into_inner());
        match v.get(name) {
            Some(x) => std::sync::Arc::clone(x),
            None => {
                let schema: serde_json::Value = serde_json::from_str(include_str!("../../../docs/api/schema.json"))?;
                let wrapper = serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$ref": format!("#/$defs/{name}"),
                    "$defs": schema["$defs"],
                });
                let built = jsonschema::options()
                    .with_draft(jsonschema::Draft::Draft202012)
                    .build(&wrapper)
                    .map_err(|e| anyhow::anyhow!("schema {name}: {e}"))?;
                let built = std::sync::Arc::new(built);
                v.insert(name.to_owned(), std::sync::Arc::clone(&built));
                built
            }
        }
    };
    let errors: Vec<String> = validator
        .iter_errors(body)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    anyhow::ensure!(errors.is_empty(), "{name} does not validate:\n{}", errors.join("\n"));
    Ok(())
}
