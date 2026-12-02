//! The coverage checks of SPEC.md §14.4: every acceptance scenario carried
//! by an executable test, every code of FR-API-8 expected by one. Both
//! report until package 19 makes them enforcing (impl-2.1 plan,
//! principle 3); `--enforce` fails on anything missing.
//!
//! The scan reads token streams, not syntax trees, so that tests generated
//! by macros count. A test is a function under `#[test]` or
//! `#[tokio::test]`, or a scenario named in `per_family!` (the testbed's
//! registration macro), identified by its file, its module and its name. A
//! scenario is carried by a test whose name starts with `asNN` (a case
//! letter may follow: `as45b_…`); a code is expected by a test whose own
//! body (nested functions left out) names `Code::Name` in a call of
//! `expect_code` or `expect_code_in_log` (crates/polywan/src/doc/
//! testing.rs). Scripts of the `vm` and `sd` levels count when listed in
//! tests/scenarios.manifest, by their lines `# scenario: AS-NN(cases)` and
//! `# expects: code, ...`; a one-time validation's record in tests/records
//! counts for the current feature release when its front matter says
//! `release:` that release, with its `revision:`, `scenarios:` and
//! `cases:`. Also the metrics: a metric name in metrics.rs that §10 does
//! not have fails at once, one not produced yet is reported until package
//! 17 closes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, bail};
use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::registries::{self, Registries};
use crate::spec::Spec;

/// Calls that expect a code.
const EXPECT: &[&str] = &["expect_code", "expect_code_in_log"];

/// The macros that register scenarios as tests.
const REGISTRATIONS: &[&str] = &["per_family"];

/// The scripts of the `vm` and `sd` levels that count.
const MANIFEST: &str = "tests/scenarios.manifest";

/// The records of one-time validations.
const RECORDS: &str = "tests/records";

/// What the scan of the test code found, by function identity
/// (`file::module::name`).
#[derive(Default)]
struct Found {
    /// Registered tests.
    tests: BTreeSet<String>,
    /// Codes (registry words) expected by each function's own body.
    expected: BTreeMap<String, BTreeSet<String>>,
    /// String literals equal to a code, by function: (place, word).
    literals: BTreeMap<String, Vec<(String, String)>>,
}

pub fn run(root: &Path, enforce: bool) -> anyhow::Result<()> {
    let spec = Spec::load(&root.join("SPEC.md"))?;
    let reg = Registries::parse(&spec)?;
    let codes: BTreeMap<String, String> = reg
        .enumerations()
        .remove("Code")
        .unwrap_or_default()
        .into_iter()
        .map(|c| (registries::camel(&c), c))
        .collect();
    let scenarios = scenario_ids(&spec);

    let mut found = Found::default();
    let mut files = Vec::new();
    walk(&root.join("crates"), &mut files, "rs")?;
    files.sort();
    for f in &files {
        let rel = f.strip_prefix(root).unwrap_or(f).display().to_string();
        // The convention's own module and its tests are not coverage.
        if rel.starts_with("crates/polywan/src/doc/") || rel.starts_with("crates/spectool/") {
            continue;
        }
        let text = fs::read_to_string(f)?;
        let Ok(tokens) = TokenStream::from_str(&text) else {
            bail!("{rel}: not Rust tokens");
        };
        scan(&tokens, &rel, &codes, &mut found);
    }

    let mut carried: BTreeSet<String> = found
        .tests
        .iter()
        .filter_map(|id| scenario_of(id.rsplit("::").next().unwrap_or(id)))
        .collect();
    let mut expected: BTreeSet<String> = found
        .expected
        .iter()
        .filter(|(f, _)| found.tests.contains(*f))
        .flat_map(|(_, c)| c.iter().cloned())
        .collect();
    let mut failures = Vec::new();
    scripts(root, &codes, &mut carried, &mut expected, &mut failures)?;
    records(root, &mut carried, &mut failures)?;

    let missing_scenarios: Vec<&String> = scenarios.iter().filter(|s| !carried.contains(*s)).collect();
    let missing_codes: Vec<&String> = codes.values().filter(|c| !expected.contains(*c)).collect();
    println!(
        "scenarios carried by a test: {} of {}; missing: {missing_scenarios:?}",
        scenarios.len() - missing_scenarios.len(),
        scenarios.len()
    );
    println!(
        "codes expected by a test: {} of {}; missing: {missing_codes:?}",
        codes.len() - missing_codes.len(),
        codes.len()
    );
    let literals = found
        .literals
        .iter()
        .filter(|(f, _)| found.tests.contains(*f))
        .flat_map(|(_, l)| l);
    for (place, word) in literals {
        println!(
            "{place}: the code {word} as a string: name it Code::{} in expect_code",
            registries::camel(word)
        );
    }

    failures.extend(metrics(root, &reg)?);
    if enforce {
        failures.extend(missing_scenarios.iter().map(|s| format!("{s}: no test carries it")));
        failures.extend(missing_codes.iter().map(|c| format!("{c}: no test expects it")));
    }
    if failures.is_empty() {
        return Ok(());
    }
    for f in &failures {
        eprintln!("{f}");
    }
    bail!("{} coverage failures", failures.len())
}

/// `asNN…` (or `asNNN…`) names scenario AS-NN.
fn scenario_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("as")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let after = &rest[digits.len()..];
    let ok = (2..=3).contains(&digits.len())
        && (after.starts_with('_') || after.chars().next().is_some_and(|c| c.is_ascii_lowercase()));
    ok.then(|| format!("AS-{digits}"))
}

/// The scenario ids of a list such as `AS-73(a, b), AS-74`.
fn scenario_list(text: &str) -> Vec<String> {
    text.match_indices("AS-")
        .filter_map(|(i, _)| {
            let rest = text.get(i + 3..)?;
            let n = rest.bytes().take_while(u8::is_ascii_digit).count();
            (2..=3).contains(&n).then(|| format!("AS-{}", &rest[..n]))
        })
        .collect()
}

/// The scenarios of §14.3's tables: rows `| AS-NN | ...` (two or three
/// digits), or `| AS-NN(a) | ...` for a scenario in parts (AS-45), whose
/// parts count as the one scenario.
fn scenario_ids(spec: &Spec) -> BTreeSet<String> {
    spec.lines()
        .filter_map(|l| l.strip_prefix("| AS-"))
        .filter_map(scenario_number)
        .map(|d| format!("AS-{d}"))
        .collect()
}

/// The two or three digits that open a scenario row's rest (`100 | …`,
/// or `45(a) | …` for a part).
fn scenario_number(rest: &str) -> Option<&str> {
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    ((2..=3).contains(&n) && (rest[n..].starts_with(' ') || rest[n..].starts_with('('))).then(|| &rest[..n])
}

/// The scripts listed in the manifest: their scenarios and expected codes.
fn scripts(
    root: &Path,
    codes: &BTreeMap<String, String>,
    carried: &mut BTreeSet<String>,
    expected: &mut BTreeSet<String>,
    failures: &mut Vec<String>,
) -> anyhow::Result<()> {
    let Ok(manifest) = fs::read_to_string(root.join(MANIFEST)) else {
        return Ok(());
    };
    for line in manifest
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Ok(text) = fs::read_to_string(root.join(line)) else {
            failures.push(format!("{MANIFEST}: {line} cannot be read"));
            continue;
        };
        for l in text.lines().map(str::trim) {
            if let Some(rest) = l.strip_prefix("# scenario: ") {
                carried.extend(scenario_list(rest));
            } else if let Some(rest) = l.strip_prefix("# expects: ") {
                for w in rest.split(',').map(str::trim).filter(|w| !w.is_empty()) {
                    if codes.values().any(|c| c == w) {
                        expected.insert(w.to_owned());
                    } else {
                        failures.push(format!("{line}: `# expects: {w}` is not a code of FR-API-8"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The records of one-time validations of the current feature release.
fn records(root: &Path, carried: &mut BTreeSet<String>, failures: &mut Vec<String>) -> anyhow::Result<()> {
    let Ok(entries) = fs::read_dir(root.join(RECORDS)) else {
        return Ok(());
    };
    let release = feature_release(root)?;
    for e in entries {
        let path = e?.path();
        if path.extension().is_none_or(|x| x != "md") {
            continue;
        }
        match record(&fs::read_to_string(&path)?, &release) {
            Ok(scenarios) => carried.extend(scenarios),
            Err(e) => failures.push(format!("{}: {e}", path.display())),
        }
    }
    Ok(())
}

/// The scenarios a record credits for `release`: those of its
/// `scenarios:` whose covered cases its `cases:` names (`AS-73(a, b)`);
/// none for another release. Every field must be present and non-empty.
fn record(text: &str, release: &str) -> Result<Vec<String>, String> {
    let front: BTreeMap<&str, &str> = text
        .strip_prefix("---\n")
        .and_then(|t| t.split_once("\n---"))
        .map(|(f, _)| {
            f.lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim(), v.trim()))
                .collect()
        })
        .unwrap_or_default();
    let empty: Vec<&str> = ["release", "revision", "scenarios", "cases"]
        .into_iter()
        .filter(|k| front.get(k).is_none_or(|v| v.is_empty()))
        .collect();
    if !empty.is_empty() {
        return Err(format!("front matter without {empty:?}"));
    }
    if front["release"] != release {
        return Ok(Vec::new());
    }
    let cases = scenario_list(front["cases"]);
    Ok(scenario_list(front["scenarios"])
        .into_iter()
        .filter(|s| cases.contains(s))
        .collect())
}

/// `MAJOR.MINOR` of the workspace's version.
fn feature_release(root: &Path) -> anyhow::Result<String> {
    let manifest = fs::read_to_string(root.join("Cargo.toml"))?;
    let version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \""))
        .and_then(|v| v.split('"').next())
        .context("no workspace version")?;
    let mut parts = version.split('.');
    Ok(format!(
        "{}.{}",
        parts.next().unwrap_or("0"),
        parts.next().unwrap_or("0")
    ))
}

/// Registered tests and their expectations, by identity
/// `file::module::name`.
fn scan(tokens: &TokenStream, scope: &str, codes: &BTreeMap<String, String>, found: &mut Found) {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut test_attr = false;
    let mut i = 0;
    while i < trees.len() {
        match &trees[i] {
            // `#[test]`, `#[tokio::test]`, `#[tokio::test(...)]`.
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(g)) = trees.get(i + 1)
                    && g.delimiter() == Delimiter::Bracket
                {
                    let words: Vec<String> = g.stream().into_iter().map(|t| t.to_string()).collect();
                    if words.first().is_some_and(|w| w == "test")
                        || words.starts_with(&["tokio".into(), ":".into(), ":".into(), "test".into()])
                    {
                        test_attr = true;
                    }
                    i += 2;
                    continue;
                }
            }
            // `per_family!(as12_x, as13_y)`: scenarios of this module.
            TokenTree::Ident(id) if REGISTRATIONS.contains(&id.to_string().as_str()) => {
                if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g))) = (trees.get(i + 1), trees.get(i + 2))
                    && bang.as_char() == '!'
                {
                    for t in g.stream() {
                        if let TokenTree::Ident(name) = t {
                            found.tests.insert(format!("{scope}::{name}"));
                        }
                    }
                    i += 3;
                    continue;
                }
            }
            // `mod name { ... }`: its own scope.
            TokenTree::Ident(id) if id == "mod" => {
                if let (Some(TokenTree::Ident(name)), Some(TokenTree::Group(g))) = (trees.get(i + 1), trees.get(i + 2))
                    && g.delimiter() == Delimiter::Brace
                {
                    scan(&g.stream(), &format!("{scope}::{name}"), codes, found);
                    i += 3;
                    continue;
                }
            }
            TokenTree::Ident(id) if id == "fn" => {
                if let Some(TokenTree::Ident(name)) = trees.get(i + 1) {
                    let id = format!("{scope}::{name}");
                    if std::mem::take(&mut test_attr) {
                        found.tests.insert(id.clone());
                    }
                    // The body: the first brace group after the signature.
                    if let Some(at) = trees[i + 2..]
                        .iter()
                        .position(|t| matches!(t, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace))
                    {
                        let TokenTree::Group(body) = &trees[i + 2 + at] else {
                            unreachable!()
                        };
                        let (mut expected, mut literals) = (BTreeSet::new(), Vec::new());
                        body_codes(&body.stream(), codes, &mut expected, &mut literals, &id);
                        found.literals.entry(id.clone()).or_default().extend(literals);
                        found.expected.entry(id.clone()).or_default().extend(expected);
                        // Nested functions and modules: their own identities.
                        scan(&body.stream(), &id, codes, found);
                        i += 3 + at;
                        continue;
                    }
                }
            }
            TokenTree::Group(g) => scan(&g.stream(), scope, codes, found),
            _ => {}
        }
        i += 1;
    }
}

/// The codes a body expects (`expect_code(..., Code::X)`), and the string
/// literals equal to a code; nested functions are not this body's.
fn body_codes(
    body: &TokenStream,
    codes: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
    literals: &mut Vec<(String, String)>,
    place: &str,
) {
    let trees: Vec<TokenTree> = body.clone().into_iter().collect();
    let mut nested_fn = false;
    for (i, t) in trees.iter().enumerate() {
        match t {
            // A nested function's declaration (`fn name`), not a function
            // pointer's type (`fn()`).
            TokenTree::Ident(id) if id == "fn" && matches!(trees.get(i + 1), Some(TokenTree::Ident(_))) => {
                nested_fn = true
            }
            TokenTree::Group(g) if nested_fn && g.delimiter() == Delimiter::Brace => nested_fn = false,
            _ if nested_fn => {}
            TokenTree::Ident(id) if EXPECT.contains(&id.to_string().as_str()) => {
                if let Some(TokenTree::Group(args)) = trees.get(i + 1) {
                    let a: Vec<TokenTree> = args.stream().into_iter().collect();
                    for w in a.windows(4) {
                        if let [
                            TokenTree::Ident(c),
                            TokenTree::Punct(p1),
                            TokenTree::Punct(p2),
                            TokenTree::Ident(name),
                        ] = w
                            && c == "Code"
                            && p1.as_char() == ':'
                            && p2.as_char() == ':'
                            && let Some(code) = codes.get(&name.to_string())
                        {
                            out.insert(code.clone());
                        }
                    }
                }
            }
            TokenTree::Literal(l) => {
                let s = l.to_string();
                if let Some(w) = s.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                    && codes.values().any(|c| c == w)
                {
                    literals.push((place.to_owned(), w.to_owned()));
                }
            }
            TokenTree::Group(g) => body_codes(&g.stream(), codes, out, literals, place),
            _ => {}
        }
    }
}

/// Metric names in metrics.rs: unknown ones fail; those of §10 not
/// produced yet are reported.
fn metrics(root: &Path, reg: &Registries) -> anyhow::Result<Vec<String>> {
    let path = root.join("crates/polywan/src/metrics.rs");
    let text = fs::read_to_string(&path).with_context(|| format!("{}", path.display()))?;
    let spec: BTreeSet<String> = reg.metric_names().into_iter().collect();
    let mut produced = BTreeSet::new();
    for piece in text.split('"').skip(1).step_by(2) {
        if let Some(name) = piece.strip_prefix("polywan_") {
            let name: String = name
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                .collect();
            produced.insert(format!("polywan_{name}"));
        }
    }
    let unknown: Vec<String> = produced
        .iter()
        .filter(|m| !spec.contains(*m))
        .map(|m| format!("metric {m} is produced but not in SPEC.md §10"))
        .collect();
    let missing: Vec<&String> = spec.difference(&produced).collect();
    println!(
        "metrics (report until package 17 closes): {} of {} produced; missing: {missing:?}",
        spec.len() - missing.len(),
        spec.len()
    );
    Ok(unknown)
}

/// The files with extension `ext` under `dir`, build directories left out.
fn walk(dir: &Path, out: &mut Vec<PathBuf>, ext: &str) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("{}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk(&path, out, ext)?;
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(src: &str) -> Found {
        let codes: BTreeMap<String, String> = [
            ("SipHelper".to_owned(), "sip_helper".to_owned()),
            ("ApplyFailed".to_owned(), "apply_failed".to_owned()),
        ]
        .into();
        let mut f = Found::default();
        scan(&TokenStream::from_str(src).unwrap(), "t.rs", &codes, &mut f);
        f
    }

    #[test]
    fn tests_are_registered_by_attribute_or_scenario_macro() {
        let f = found(
            "per_family!(as12_one, as45b_two);
             per_other!(as13_not_registered);
             fn as12_one(f: Family) {
                 expect_code(&s, Code::SipHelper);
                 fn nested() { expect_code(&s, Code::ApplyFailed); }
             }
             fn helper() { expect_code(&s, Code::ApplyFailed); }
             mod tests { #[test] fn unit() { let x = \"sip_helper\"; } #[tokio::test(flavor = \"current_thread\")] async fn a() {} }
             mod other { fn unit() { expect_code(&s, Code::ApplyFailed); } }
             #[test] fn pointer() { let f: fn() = helper; expect_code(&s, Code::ApplyFailed); }",
        );
        assert!(f.tests.contains("t.rs::as12_one") && f.tests.contains("t.rs::as45b_two"));
        assert!(f.tests.contains("t.rs::tests::unit") && f.tests.contains("t.rs::tests::a"));
        assert!(!f.tests.contains("t.rs::helper") && !f.tests.contains("t.rs::as13_not_registered"));
        // The nested function's expectation is not the scenario's.
        assert_eq!(f.expected["t.rs::as12_one"], BTreeSet::from(["sip_helper".to_owned()]));
        // A homonym in another module is another function.
        assert!(!f.tests.contains("t.rs::other::unit"));
        // A function pointer's type is no nested function.
        assert_eq!(f.expected["t.rs::pointer"], BTreeSet::from(["apply_failed".to_owned()]));
        assert_eq!(
            f.literals["t.rs::tests::unit"],
            [("t.rs::tests::unit".to_owned(), "sip_helper".to_owned())]
        );
    }

    #[test]
    fn records_credit_their_covered_cases_for_the_release() {
        let rec = |front: &str| record(&format!("---\n{front}\n---\nnotes"), "2.1");
        let ok = "release: 2.1\nrevision: abc1234\nscenarios: AS-73, AS-74\ncases: AS-73(a, b)";
        assert_eq!(rec(ok).unwrap(), ["AS-73"]);
        assert!(rec(&ok.replace("2.1\n", "2.0\n")).unwrap().is_empty());
        assert!(rec("release: 2.1\nrevision:\nscenarios: AS-73\ncases: AS-73(a)").is_err());
        assert!(rec("release: 2.1\nrevision: abc\nscenarios: AS-73").is_err());
        assert!(record("no front matter", "2.1").is_err());
    }

    #[test]
    fn scenario_names() {
        assert_eq!(scenario_of("as45b_reload").as_deref(), Some("AS-45"));
        assert_eq!(scenario_of("as05_x").as_deref(), Some("AS-05"));
        assert_eq!(scenario_of("as101_report").as_deref(), Some("AS-101"));
        assert_eq!(scenario_of("as1001_x"), None);
        assert_eq!(scenario_number("100 | Kill"), Some("100"));
        assert_eq!(scenario_number("01 | Two"), Some("01"));
        assert_eq!(scenario_number("1x | no"), None);
        assert_eq!(scenario_number("45(a) | Part"), Some("45"));
        assert_eq!(scenario_of("assert_x"), None);
        assert_eq!(scenario_of("as1_x"), None);
        assert_eq!(scenario_list("AS-73(a, b), AS-74"), ["AS-73", "AS-74"]);
        assert_eq!(scenario_list("AS-106, AS-10(a)"), ["AS-106", "AS-10"]);
        assert!(scenario_list("AS-1, AS-1000").is_empty());
    }
}
