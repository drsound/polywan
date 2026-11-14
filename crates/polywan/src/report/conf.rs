//! FR-API-9 (6): the configuration file as the report shows it. Comments
//! are removed by TOML's lexical rules, every string (quoted keys included)
//! is decoded and redacted, a string that changed is written back as a
//! TOML basic string, every argument of a `notify.hook[].command` after the
//! program becomes `<argument removed>`, and the physical lines are kept so
//! that line numbers match the diagnostics. A file that is not UTF-8 text
//! or not valid TOML is omitted (its line count and the error's position).
//!
//! The structure (which values are hook arguments, the configured mail
//! addresses, the overlays' interfaces) comes from `toml`'s syntax tree
//! with spans, independent of semantic validation; the strings and
//! comments from a lexer over the same text, which is valid TOML by then.
//! Each string's decoding is checked against the parser's where the tree
//! has it, and the output's line count against the input's: any
//! disagreement omits the contents rather than risk showing them.

use std::collections::HashMap;
use std::ops::Range;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use super::redact::{ARGUMENT, CREDENTIAL, Redactor, Rules};

/// What the syntax tree gives the redaction context and the collectors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Secrets {
    /// Every hook argument after the program (strings only).
    pub arguments: Vec<String>,
    /// `notify.email.from` and every `notify.email.to`.
    pub emails: Vec<String>,
    /// The overlays' interfaces (their WireGuard files name servers).
    pub overlays: Vec<String>,
}

/// Why the contents are left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Omitted {
    /// Not UTF-8 text: the first invalid byte's position.
    NotText { line: usize, column: usize },
    /// Not valid TOML: the parser's position, when it gives one.
    Syntax { at: Option<(usize, usize)> },
    /// The rewrite could not be checked (a decoding that disagrees with the
    /// parser's, a changed line count): never expected, never shown.
    Unchecked(&'static str),
}

/// The line count of a text: its newlines, plus a last line without one.
pub fn line_count(text: &[u8]) -> usize {
    let n = text.iter().filter(|b| **b == b'\n').count();
    n + usize::from(!text.is_empty() && text.last() != Some(&b'\n'))
}

/// Line and column (1-based, the column in characters) of a byte offset.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(text.len());
    let before = &text[..offset];
    let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// The text of `bytes`, or why it is omitted.
pub fn text(bytes: &[u8]) -> Result<&str, Omitted> {
    std::str::from_utf8(bytes).map_err(|e| {
        let valid = std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default();
        let (line, column) = position(valid, valid.len());
        Omitted::NotText { line, column }
    })
}

/// The syntax tree of `text`, or why it is omitted.
pub fn parse(text: &str) -> Result<Spanned<DeTable<'_>>, Omitted> {
    DeTable::parse(text).map_err(|e| Omitted::Syntax {
        at: e.span().map(|s| position(text, s.start)),
    })
}

/// The value of key `name` in a table.
fn get<'a, 'i>(t: &'a DeTable<'i>, name: &str) -> Option<&'a Spanned<DeValue<'i>>> {
    t.iter().find(|(k, _)| k.get_ref() == name).map(|(_, v)| v)
}

/// The tables of a value that is an array of tables, or a table.
fn tables<'a, 'i>(v: &'a DeValue<'i>) -> Vec<&'a DeTable<'i>> {
    match v {
        DeValue::Table(t) => vec![t],
        DeValue::Array(a) => a
            .iter()
            .filter_map(|e| match e.get_ref() {
                DeValue::Table(t) => Some(t),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

/// The strings of a value that is a string or an array of strings.
fn strings<'a>(v: &'a DeValue<'_>) -> Vec<&'a str> {
    match v {
        DeValue::String(s) => vec![s.as_ref()],
        DeValue::Array(a) => a.iter().filter_map(|e| e.get_ref().as_str()).collect(),
        _ => vec![],
    }
}

/// The hook commands: each command value's arguments, as the spans to
/// replace (every element after the program, whatever its type; a command
/// given as one string, whole) and the arguments' strings.
fn hook_arguments(root: &DeTable<'_>) -> (Vec<Range<usize>>, Vec<String>) {
    let (mut spans, mut args) = (Vec::new(), Vec::new());
    let hooks = get(root, "notify")
        .and_then(|n| match n.get_ref() {
            DeValue::Table(t) => get(t, "hook"),
            _ => None,
        })
        .map(|h| tables(h.get_ref()))
        .unwrap_or_default();
    for h in hooks {
        let Some(command) = get(h, "command") else {
            continue;
        };
        match command.get_ref() {
            DeValue::Array(a) => {
                for e in a.iter().skip(1) {
                    spans.push(e.span());
                    if let Some(s) = e.get_ref().as_str() {
                        args.push(s.to_owned());
                    }
                }
            }
            other => {
                spans.push(command.span());
                if let Some(s) = other.as_str() {
                    args.push(s.to_owned());
                }
            }
        }
    }
    (spans, args)
}

/// The values of the keys that are credentials' labels (`password`,
/// `token`…), whatever their type and depth: rule (a) on the tree, so
/// that an unknown key's value goes too.
fn credential_values(root: &DeTable<'_>, out: &mut Vec<Range<usize>>) {
    // Every value under a labelled key: a table's (its span may be only
    // its header) by its leaves.
    fn leaves(v: &Spanned<DeValue<'_>>, out: &mut Vec<Range<usize>>) {
        match v.get_ref() {
            DeValue::Table(t) => t.iter().for_each(|(_, e)| leaves(e, out)),
            DeValue::Array(a) if a.iter().any(|e| e.get_ref().is_table()) => a.iter().for_each(|e| leaves(e, out)),
            _ => out.push(v.span()),
        }
    }
    // Every table at any depth, arrays of arrays included.
    fn walk(v: &Spanned<DeValue<'_>>, out: &mut Vec<Range<usize>>) {
        match v.get_ref() {
            DeValue::Table(t) => credential_values(t, out),
            DeValue::Array(a) => a.iter().for_each(|e| walk(e, out)),
            _ => {}
        }
    }
    for (k, v) in root.iter() {
        if super::redact::is_label(k.get_ref()) {
            leaves(v, out);
        } else {
            walk(v, out);
        }
    }
}

/// The secrets and names of a parsed configuration.
pub fn secrets(root: &DeTable<'_>) -> Secrets {
    let (_, arguments) = hook_arguments(root);
    let mut emails = Vec::new();
    if let Some(DeValue::Table(n)) = get(root, "notify").map(Spanned::get_ref)
        && let Some(DeValue::Table(e)) = get(n, "email").map(Spanned::get_ref)
    {
        for key in ["from", "to"] {
            if let Some(v) = get(e, key) {
                emails.extend(strings(v.get_ref()).into_iter().map(str::to_owned));
            }
        }
    }
    let overlays = get(root, "overlay")
        .map(|o| tables(o.get_ref()))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| get(t, "interface")?.get_ref().as_str().map(str::to_owned))
        .collect();
    Secrets {
        arguments,
        emails,
        overlays,
    }
}

/// Every decoded string of the tree (values and keys), by its span's start:
/// the parser's decoding, which the lexer's must equal.
fn decoded(root: &DeTable<'_>, out: &mut HashMap<usize, String>) {
    for (k, v) in root.iter() {
        out.insert(k.span().start, k.get_ref().to_string());
        value(v, out);
    }
    fn value(v: &Spanned<DeValue<'_>>, out: &mut HashMap<usize, String>) {
        match v.get_ref() {
            DeValue::String(s) => {
                out.insert(v.span().start, s.to_string());
            }
            DeValue::Array(a) => a.iter().for_each(|e| value(e, out)),
            DeValue::Table(t) => decoded(t, out),
            _ => {}
        }
    }
}

/// A token of the lexer.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Comment(Range<usize>),
    Str(Range<usize>),
}

/// The comments and strings of valid TOML text, in order.
fn lex(text: &str) -> Result<Vec<Token>, &'static str> {
    let b = text.as_bytes();
    let n = b.len();
    let at = |i: usize, s: &[u8]| b.get(i..i + s.len()) == Some(s);
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        match b[i] {
            b'#' => {
                let mut j = text[i..].find('\n').map_or(n, |k| i + k);
                if j > i && b[j - 1] == b'\r' {
                    j -= 1;
                }
                out.push(Token::Comment(i..j));
                i = j;
            }
            q @ (b'"' | b'\'') => {
                let triple = [q, q, q];
                let escapes = q == b'"';
                let start = i;
                let end = if at(i, &triple) {
                    let mut j = i + 3;
                    loop {
                        if j >= n {
                            return Err("an unterminated multiline string");
                        }
                        if escapes && b[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if at(j, &triple) {
                            let mut k = j + 3;
                            while k < n && k < j + 5 && b[k] == q {
                                k += 1;
                            }
                            break k;
                        }
                        j += 1;
                    }
                } else {
                    let mut j = i + 1;
                    loop {
                        if j >= n || b[j] == b'\n' {
                            return Err("an unterminated string");
                        }
                        if escapes && b[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if b[j] == q {
                            break j + 1;
                        }
                        j += 1;
                    }
                };
                out.push(Token::Str(start..end));
                i = end;
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

/// A string token's value (TOML 1.1: basic strings with their escapes,
/// `\e` and `\xHH` included; literal strings as written; a multiline
/// string's first newline trimmed, a line-ending backslash with the
/// whitespace after it).
fn decode(raw: &str) -> Option<String> {
    let (inner, basic, multiline) = if let Some(r) = raw.strip_prefix("\"\"\"") {
        (r.get(..r.len().checked_sub(3)?)?, true, true)
    } else if let Some(r) = raw.strip_prefix("'''") {
        (r.get(..r.len().checked_sub(3)?)?, false, true)
    } else if let Some(r) = raw.strip_prefix('"') {
        (r.strip_suffix('"')?, true, false)
    } else {
        (raw.strip_prefix('\'')?.strip_suffix('\'')?, false, false)
    };
    let inner = if multiline {
        inner
            .strip_prefix("\r\n")
            .or_else(|| inner.strip_prefix('\n'))
            .unwrap_or(inner)
    } else {
        inner
    };
    if !basic {
        return Some(inner.to_owned());
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = chars.next()?;
        let hex = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>, n: usize| -> Option<char> {
            let digits: String = chars.by_ref().take(n).collect();
            if digits.len() != n || !digits.bytes().all(|d| d.is_ascii_hexdigit()) {
                return None;
            }
            char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
        };
        match e {
            'b' => out.push('\u{8}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{1b}'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'x' => out.push(hex(&mut chars, 2)?),
            'u' => out.push(hex(&mut chars, 4)?),
            'U' => out.push(hex(&mut chars, 8)?),
            ' ' | '\t' | '\r' | '\n' if multiline => {
                while chars.peek().is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `s` as a TOML basic string; one that spanned `newlines` lines is written
/// as a multiline basic string ending with a line-ending backslash and as
/// many newlines, which add nothing to the value.
fn basic(s: &str, newlines: usize) -> String {
    let mut out = String::from(if newlines > 0 { "\"\"\"" } else { "\"" });
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    if newlines > 0 {
        out.push('\\');
        out.push_str(&"\n".repeat(newlines));
        out.push_str("\"\"\"");
    } else {
        out.push('"');
    }
    out
}

fn newlines(s: &str) -> usize {
    s.bytes().filter(|b| *b == b'\n').count()
}

/// The configuration's text as the report shows it (see the module).
pub fn redacted(text: &str, root: &DeTable<'_>, r: &mut Redactor) -> Result<String, Omitted> {
    let tokens = lex(text).map_err(Omitted::Unchecked)?;
    let (arguments, _) = hook_arguments(root);
    let mut credentials = Vec::new();
    credential_values(root, &mut credentials);
    // Each span with its placeholder; a span inside another goes with it.
    let mut spans: Vec<(Range<usize>, &str)> = arguments
        .into_iter()
        .map(|s| (s, ARGUMENT))
        .chain(credentials.into_iter().map(|s| (s, CREDENTIAL)))
        .collect();
    spans.sort_by_key(|(s, _)| (s.start, std::cmp::Reverse(s.end)));
    let mut kept: Vec<(Range<usize>, &str)> = Vec::new();
    for (s, p) in spans {
        if kept.last().is_none_or(|(k, _)| s.start >= k.end) {
            kept.push((s, p));
        }
    }
    let replaced: Vec<Range<usize>> = kept.iter().map(|(s, _)| s.clone()).collect();
    let mut parsed = HashMap::new();
    decoded(root, &mut parsed);
    let normal = |s: &str| s.replace("\r\n", "\n");
    // The edits, in order: (range, replacement); a token inside a hook
    // argument's span goes with it.
    let mut edits: Vec<(Range<usize>, String)> = kept
        .iter()
        .map(|(s, placeholder)| {
            let pad = "\n".repeat(newlines(&text[s.clone()]));
            (s.clone(), format!("\"{placeholder}\"{pad}"))
        })
        .collect();
    for t in tokens {
        let range = match &t {
            Token::Comment(r) | Token::Str(r) => r.clone(),
        };
        if replaced.iter().any(|s| s.start <= range.start && range.start < s.end) {
            continue;
        }
        match t {
            Token::Comment(_) => edits.push((range, String::new())),
            Token::Str(_) => {
                let raw = &text[range.clone()];
                let value = decode(raw).ok_or(Omitted::Unchecked("a string the lexer could not decode"))?;
                if parsed.get(&range.start).is_some_and(|p| normal(p) != normal(&value)) {
                    return Err(Omitted::Unchecked("a string decoded differently from the parser"));
                }
                // Shown as written only when neither the value nor the
                // text holds anything to redact: a line-ending backslash can
                // join what the text shows apart.
                let red = r.text(&value);
                if red != value || r.text(raw) != raw {
                    edits.push((range, basic(&red, newlines(raw))));
                }
            }
        }
    }
    edits.sort_by_key(|(range, _)| range.start);
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (range, replacement) in edits {
        if range.start < done {
            return Err(Omitted::Unchecked("overlapping edits"));
        }
        let mut bare = r.redact(&text[done..range.start], Rules::Bare);
        if replacement.is_empty() {
            // A removed comment takes the blanks before it.
            let kept = bare.trim_end_matches([' ', '\t']).len();
            bare.truncate(kept);
        }
        out.push_str(&bare);
        out.push_str(&replacement);
        done = range.end;
    }
    out.push_str(&r.redact(&text[done..], Rules::Bare));
    if newlines(&out) != newlines(text) {
        return Err(Omitted::Unchecked("the line count changed"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
