//! How a test expects a finding code (impl-2.1 package 1 convention): it
//! names the code as [`Code`] in one of these calls, inside a registered
//! test (`#[test]`, or a scenario listed in `per_family!`), and the
//! coverage check (`cargo spec coverage`) counts it as expected by a test
//! (SPEC.md §14.4). A code written as a string literal is not counted.

use serde_json::Value;

use super::Code;

/// Whether `doc` holds `code`: as a `code`, or in a `codes`, `related` or
/// `reasons` list, at any depth (a status, an answer, an event, a page).
pub fn has_code(doc: &Value, code: Code) -> bool {
    let word = code.as_str();
    match doc {
        Value::Object(m) => m.iter().any(|(k, v)| match (k.as_str(), v) {
            ("code", Value::String(s)) => s == word,
            ("codes" | "related" | "reasons", Value::Array(a)) => {
                a.iter().any(|x| x.as_str() == Some(word)) || has_code(v, code)
            }
            _ => has_code(v, code),
        }),
        Value::Array(a) => a.iter().any(|v| has_code(v, code)),
        _ => false,
    }
}

/// Asserts that `doc` holds `code`.
#[track_caller]
pub fn expect_code(doc: &Value, code: Code) {
    assert!(has_code(doc, code), "expected code {} in {doc}", code.as_str());
}

/// Asserts that the daemon's log names `code`.
#[track_caller]
pub fn expect_code_in_log(log: &str, code: Code) {
    if !log.contains(code.as_str()) {
        let lines: Vec<&str> = log.lines().collect();
        panic!(
            "expected code {} in the log, whose last lines are:\n{}",
            code.as_str(),
            lines[lines.len().saturating_sub(40)..].join("\n")
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn codes_are_found_where_documents_carry_them() {
        let doc = json!({
            "findings": [{"code": "sip_helper", "related": ["foreign_label_writer"]}],
            "status": {"reasons": ["apply_failed"]},
        });
        expect_code(&doc, Code::SipHelper);
        expect_code(&doc, Code::ForeignLabelWriter);
        expect_code(&doc, Code::ApplyFailed);
        assert!(!has_code(&doc, Code::ConfigInvalid));
        // A word elsewhere is not a code.
        assert!(!has_code(&json!({"message": "sip_helper"}), Code::SipHelper));
        expect_code_in_log("WARN sip_helper: ...", Code::SipHelper);
    }
}
