//! The coverage checks of SPEC.md §14.4: every acceptance scenario carried
//! by an executable test, every code of FR-API-8 expected by one. Both
//! report until package 19 makes them enforcing (impl-2.1 plan,
//! principle 3); `--enforce` fails on anything missing.
//!
//! The scan reads token streams, not syntax trees, so that tests generated
//! by macros count: a test is a function under `#[test]` or
//! `#[tokio::test]`, or a scenario named in an invocation of a `per_…!`
//! macro of the testbed. A scenario is carried by a test whose name starts
//! with `asNN` (a case letter may follow: `as45b_…`), or by a script line
//! `# scenario: AS-NN`; a code is expected by a test that names
//! `Code::Name` in a call of `expect_code` or `expect_code_in_log`
//! (crates/polywan/src/doc/testing.rs). Also the metrics: a metric name in
//! metrics.rs that §10 does not have fails at once, one not produced yet is
//! reported until package 17 closes.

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

/// What the scan of the test code found.
#[derive(Default)]
struct Found {
    /// Registered test functions and scenarios, by name.
    tests: BTreeSet<String>,
    /// Codes (as `Code::Name`) expected inside each function's body.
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
    rust_files(&root.join("crates"), &mut files)?;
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

    let mut carried = BTreeSet::new();
    for t in &found.tests {
        if let Some(id) = scenario_of(t) {
            carried.insert(id);
        }
    }
    let mut scripts = Vec::new();
    script_files(&root.join("tests"), &mut scripts)?;
    for s in &scripts {
        for line in fs::read_to_string(s)?.lines() {
            if let Some(rest) = line.trim().strip_prefix("# scenario: ") {
                carried.extend(rest.split([',', ' ']).filter_map(|w| {
                    let id = w.split('(').next()?;
                    (id.starts_with("AS-") && id.len() >= 5).then(|| id[..5].to_owned())
                }));
            }
        }
    }
    let expected: BTreeSet<&String> = found
        .expected
        .iter()
        .filter(|(f, _)| found.tests.contains(*f))
        .flat_map(|(_, c)| c)
        .collect();

    let missing_scenarios: Vec<&String> = scenarios.iter().filter(|s| !carried.contains(*s)).collect();
    let missing_codes: Vec<&String> = codes.values().filter(|c| !expected.contains(c)).collect();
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

    let mut failures = metrics(root, &reg)?;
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

/// `asNN…` names scenario AS-NN.
fn scenario_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("as")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let after = &rest[digits.len()..];
    let ok =
        digits.len() == 2 && (after.starts_with('_') || after.chars().next().is_some_and(|c| c.is_ascii_lowercase()));
    ok.then(|| format!("AS-{digits}"))
}

/// The scenarios of §14.3's tables: rows `| AS-NN | ...`.
fn scenario_ids(spec: &Spec) -> BTreeSet<String> {
    spec.lines()
        .filter_map(|l| l.strip_prefix("| AS-"))
        .filter_map(|r| r.get(..2).filter(|d| d.chars().all(|c| c.is_ascii_digit())))
        .map(|d| format!("AS-{d}"))
        .collect()
}

fn scan(tokens: &TokenStream, file: &str, codes: &BTreeMap<String, String>, found: &mut Found) {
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
            // `per_family!(as12_x, as13_y)`: scenarios registered as tests.
            TokenTree::Ident(id) if id.to_string().starts_with("per_") => {
                if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g))) = (trees.get(i + 1), trees.get(i + 2))
                    && bang.as_char() == '!'
                {
                    for t in g.stream() {
                        if let TokenTree::Ident(name) = t {
                            found.tests.insert(name.to_string());
                        }
                    }
                    i += 3;
                    continue;
                }
            }
            TokenTree::Ident(id) if id == "fn" => {
                if let Some(TokenTree::Ident(name)) = trees.get(i + 1) {
                    let name = name.to_string();
                    if std::mem::take(&mut test_attr) {
                        found.tests.insert(name.clone());
                    }
                    // The body: the first brace group after the signature.
                    if let Some(body) = trees[i + 2..].iter().find_map(|t| match t {
                        TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => Some(g.stream()),
                        _ => None,
                    }) {
                        let (mut expected, mut literals) = (BTreeSet::new(), Vec::new());
                        body_codes(
                            &body,
                            codes,
                            &mut expected,
                            &mut literals,
                            &format!("{file}: fn {name}"),
                        );
                        found.literals.entry(name.clone()).or_default().extend(literals);
                        found.expected.entry(name).or_default().extend(expected);
                        // Nested functions and modules are scanned too.
                        scan(&body, file, codes, found);
                    }
                }
            }
            TokenTree::Group(g) => scan(&g.stream(), file, codes, found),
            _ => {}
        }
        i += 1;
    }
}

/// The codes a body expects (`expect_code(..., Code::X)`), and the string
/// literals equal to a code.
fn body_codes(
    body: &TokenStream,
    codes: &BTreeMap<String, String>,
    out: &mut BTreeSet<String>,
    literals: &mut Vec<(String, String)>,
    place: &str,
) {
    let trees: Vec<TokenTree> = body.clone().into_iter().collect();
    for (i, t) in trees.iter().enumerate() {
        match t {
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

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    walk(dir, out, &|p| p.extension().is_some_and(|e| e == "rs"))
}

fn script_files(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    walk(dir, out, &|p| p.extension().is_some_and(|e| e == "sh"))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, keep: &dyn Fn(&Path) -> bool) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("{}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk(&path, out, keep)?;
        } else if keep(&path) {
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
             fn as12_one(f: Family) { expect_code(&s, Code::SipHelper); }
             fn helper() { expect_code(&s, Code::ApplyFailed); }
             mod tests { #[test] fn unit() { let x = \"sip_helper\"; } #[tokio::test(flavor = \"current_thread\")] async fn a() {} }",
        );
        assert!(f.tests.contains("as12_one") && f.tests.contains("as45b_two"));
        assert!(f.tests.contains("unit") && f.tests.contains("a"));
        assert!(!f.tests.contains("helper"));
        assert_eq!(f.expected["as12_one"], BTreeSet::from(["sip_helper".to_owned()]));
        assert_eq!(
            f.literals["unit"],
            [("t.rs: fn unit".to_owned(), "sip_helper".to_owned())]
        );
    }

    #[test]
    fn scenario_names() {
        assert_eq!(scenario_of("as45b_reload").as_deref(), Some("AS-45"));
        assert_eq!(scenario_of("as05_x").as_deref(), Some("AS-05"));
        assert_eq!(scenario_of("assert_x"), None);
        assert_eq!(scenario_of("as1_x"), None);
    }
}
