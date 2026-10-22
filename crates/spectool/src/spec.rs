//! Reading SPEC.md: requirement blocks, sections, tables and the backticked
//! tokens of their cells. The tables are the source of the registries; any
//! shape this module does not expect is an error, never a guess.

use std::path::Path;

use anyhow::{Context, bail};

pub struct Spec {
    text: String,
}

/// A table with the line that introduces it (the nearest non-blank line
/// above that is not part of a table).
pub struct Table {
    pub caption: String,
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    /// The index of the column named `name`.
    pub fn column(&self, name: &str) -> anyhow::Result<usize> {
        self.header
            .iter()
            .position(|h| h == name)
            .with_context(|| format!("no column {name:?} in table {:?}", self.caption))
    }
}

impl Spec {
    pub fn load(path: &Path) -> anyhow::Result<Spec> {
        let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
        Ok(Spec { text })
    }

    #[cfg(test)]
    pub fn from_text(text: &str) -> Spec {
        Spec { text: text.to_owned() }
    }

    pub fn lines(&self) -> std::str::Lines<'_> {
        self.text.lines()
    }

    /// Requirement `id`: its first line and the lines that continue it
    /// (indented, blank, or table rows), without the list indentation.
    pub fn requirement(&self, id: &str) -> anyhow::Result<String> {
        let head = format!("- **{id}**");
        let mut lines = self.text.lines();
        let first = lines
            .by_ref()
            .find(|l| l.starts_with(&head))
            .with_context(|| format!("requirement {id} not found"))?;
        let mut block = vec![first.to_owned()];
        for l in lines {
            if l.is_empty() || l.starts_with("  ") || l.starts_with('|') {
                block.push(l.strip_prefix("  ").unwrap_or(l).to_owned());
            } else {
                break;
            }
        }
        while block.last().is_some_and(|l| l.is_empty()) {
            block.pop();
        }
        Ok(block.join("\n"))
    }

    /// The section whose heading line starts with `heading` (for example
    /// `"## 10. Metrics"`), up to the next heading of the same or a higher
    /// level.
    pub fn section(&self, heading: &str) -> anyhow::Result<String> {
        let level = heading.chars().take_while(|&c| c == '#').count();
        let mut lines = self.text.lines();
        lines
            .by_ref()
            .find(|l| l.starts_with(heading))
            .with_context(|| format!("section {heading:?} not found"))?;
        let mut block = Vec::new();
        let mut in_code = false;
        for l in lines {
            if l.starts_with("```") {
                in_code = !in_code;
            }
            let hashes = l.chars().take_while(|&c| c == '#').count();
            if !in_code && hashes > 0 && hashes <= level && l[hashes..].starts_with(' ') {
                break;
            }
            block.push(l);
        }
        Ok(block.join("\n"))
    }
}

/// The cells of a table row, trimmed.
fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

fn is_separator(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

/// Every table of `block`, in order.
pub fn tables(block: &str) -> anyhow::Result<Vec<Table>> {
    let lines: Vec<&str> = block.lines().collect();
    let mut out = Vec::new();
    let mut caption = String::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim();
        if l.starts_with('|') && i + 1 < lines.len() && is_separator(lines[i + 1]) {
            let header = cells(l);
            let mut rows = Vec::new();
            i += 2;
            while i < lines.len() && lines[i].trim().starts_with('|') {
                let row = cells(lines[i]);
                if row.len() != header.len() {
                    bail!(
                        "row of {} cells in a table of {} columns: {}",
                        row.len(),
                        header.len(),
                        lines[i]
                    );
                }
                rows.push(row);
                i += 1;
            }
            out.push(Table {
                caption: caption.clone(),
                header,
                rows,
            });
            continue;
        }
        if !l.is_empty() {
            caption = l.to_owned();
        }
        i += 1;
    }
    Ok(out)
}

/// The backticked tokens of `text`, in order.
pub fn ticks(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// `text` without its parenthesised parts (nested ones included).
pub fn without_parentheses(text: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::with_capacity(text.len());
    let mut in_tick = false;
    for c in text.chars() {
        match c {
            '`' => {
                in_tick = !in_tick;
                if depth == 0 {
                    out.push(c);
                }
            }
            '(' if !in_tick => depth += 1,
            ')' if !in_tick && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Whether `token` is a word of an enumeration: lower case, digits and
/// underscores, once surrounding double quotes are removed.
pub fn word(token: &str) -> Option<&str> {
    let t = token.trim_matches('"');
    let mut chars = t.chars();
    let first = chars.next()?;
    (first.is_ascii_lowercase() && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')).then_some(t)
}

/// The requirement identifiers and sections cited by `text`.
pub fn citations(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '§'))
        .map(|t| t.trim_end_matches('.'))
        .filter(|t| {
            ["FR-", "IMPL-", "PLAT-", "DIST-", "INV-"]
                .iter()
                .any(|p| t.starts_with(p) && t.ends_with(|c: char| c.is_ascii_digit()))
                || (t.starts_with('§') && t.len() > 2)
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# Title

## 1. One

- **FR-A-1** First (`x`).

  | Code | Severity |
  |---|---|
  | `a` | error |
| `b` | warning |
- **FR-A-2** Second.

### 1.1 Sub

text

## 2. Two
";

    #[test]
    fn requirement_blocks_include_their_tables() {
        let s = Spec::from_text(TEXT);
        let r = s.requirement("FR-A-1").unwrap();
        let t = tables(&r).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].caption, "- **FR-A-1** First (`x`).");
        assert_eq!(t[0].rows, vec![vec!["`a`", "error"], vec!["`b`", "warning"]]);
        assert!(s.requirement("FR-A-3").is_err());
    }

    #[test]
    fn sections_end_at_their_level() {
        let s = Spec::from_text(TEXT);
        let one = s.section("## 1. One").unwrap();
        assert!(one.contains("### 1.1 Sub") && !one.contains("## 2."));
        assert_eq!(s.section("### 1.1").unwrap().trim(), "text");
    }

    #[test]
    fn tokens_words_and_citations() {
        assert_eq!(ticks("a `b` c `d e`"), ["b", "d e"]);
        assert_eq!(without_parentheses("`a` (x (y) `)`) `b`"), "`a`  `b`");
        assert_eq!(word("\"rejected\""), Some("rejected"));
        assert_eq!(word("attach --pid"), None);
        assert_eq!(
            citations("FR-ROUTE-6, §4.7; IMPL-12."),
            ["FR-ROUTE-6", "§4.7", "IMPL-12"]
        );
    }
}
