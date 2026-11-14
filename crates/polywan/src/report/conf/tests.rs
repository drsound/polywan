use super::*;

/// The configuration as the report shows it, with the secrets of its tree
/// in the context first (as the report builds it).
fn show(text: &str) -> Result<String, Omitted> {
    let mut r = Redactor::new(false);
    let root = parse(text)?;
    let s = secrets(root.get_ref());
    for a in &s.arguments {
        r.argument(a);
    }
    for e in &s.emails {
        r.email(e);
    }
    let out = redacted(text, root.get_ref(), &mut r)?;
    assert_eq!(newlines(&out), newlines(text), "lines kept:\n{out}");
    Ok(out)
}

/// The line (1-based) where `needle` starts.
fn line_of(text: &str, needle: &str) -> usize {
    text[..text.find(needle).unwrap_or_else(|| panic!("{needle:?} in {text}"))]
        .matches('\n')
        .count()
        + 1
}

const CONFIG: &str = r#"# PolyWAN on the office router; contact admin@example.org
[[uplink]]
name = "fiber"   # line A, key yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
interface = "eth0"
[uplink.ipv4]
gateway = "8.8.8.1"
targets = ["1.1.1.1", "192.168.1.1"]

[notify.email]
from = "polywan@corp"
to = ["ops@example.org", "Night <night@example.org>"]

[[notify.hook]]
command = ["/usr/local/bin/notify", "--token", "s3cr3t-T0ken", "on"]
events = ["path_state_changed"]
"#;

#[test]
fn comments_go_hook_arguments_and_addresses_are_replaced() {
    let out = show(CONFIG).unwrap();
    for gone in [
        "admin@example.org",
        "yAnz5TF",
        "8.8.8.1",
        "1.1.1.1",
        "polywan@corp",
        "ops@example.org",
        "night@example.org",
        "--token",
        "s3cr3t",
        "\"on\"",
        "line A",
        "#",
    ] {
        assert!(!out.contains(gone), "{gone} in\n{out}");
    }
    for kept in [
        "\"/usr/local/bin/notify\"",
        "\"eth0\"",
        "\"192.168.1.1\"",
        "name = \"fiber\"\n",
        "\"<ipv4-2>\"",
        "\"<email-3>\"",
        "events = [\"path_state_changed\"]",
    ] {
        assert!(out.contains(kept), "{kept} not in\n{out}");
    }
    assert_eq!(out.matches("<argument removed>").count(), 3, "{out}");
    // Still TOML, with the same keys on the same lines.
    let back = parse(&out).unwrap();
    assert!(get(back.get_ref(), "notify").is_some());
    for key in ["interface", "gateway", "[notify.email]", "events"] {
        assert_eq!(line_of(&out, key), line_of(CONFIG, key), "{key}");
    }
    assert_eq!(out.lines().next(), Some(""), "the comment's line stays, empty");
}

#[test]
fn secrets_come_from_the_syntax_tree() {
    let root = parse(CONFIG).unwrap();
    let s = secrets(root.get_ref());
    assert_eq!(s.arguments, ["--token", "s3cr3t-T0ken", "on"]);
    assert_eq!(
        s.emails,
        ["polywan@corp", "ops@example.org", "Night <night@example.org>"]
    );
    let o = parse("[[overlay]]\ninterface = \"wg0\"\n[[overlay]]\ninterface = \"tailscale0\"").unwrap();
    assert_eq!(secrets(o.get_ref()).overlays, ["wg0", "tailscale0"]);
}

#[test]
fn every_toml_form_of_a_hook_is_found() {
    for text in [
        "notify = { hook = [ { command = [\"/x\", \"sekrit\"] } ] }",
        "[notify]\nhook = [{ command = [\"/x\", \"sekrit\"] }]",
        "notify.hook = [{ \"command\" = [\"/x\", 'sekrit'] }]",
        "[[\"notify\".hook]]\ncommand = [\n  \"/x\",   # the program\n  \"\"\"sekrit\"\"\",\n]",
    ] {
        let out = show(text).unwrap();
        assert!(!out.contains("sekrit"), "{text}\n{out}");
        assert!(out.contains("\"/x\""), "{out}");
        assert!(out.contains("<argument removed>"), "{out}");
    }
}

#[test]
fn hook_arguments_of_any_shape_are_removed_keeping_lines() {
    let text = "[[notify.hook]]\ncommand = [\"/x\", 123456, [\"nested\", \"n2\"], \"\"\"two\nlines\"\"\", 'a]b#c']\nnext = 1\n";
    let out = show(text).unwrap();
    for gone in ["123456", "nested", "two", "lines", "a]b#c"] {
        assert!(!out.contains(gone), "{gone} in\n{out}");
    }
    assert_eq!(out.matches("<argument removed>").count(), 4, "{out}");
    assert_eq!(line_of(&out, "next"), 4);
    parse(&out).unwrap();
    // A command given as one string is removed whole.
    let out = show("[[notify.hook]]\ncommand = \"curl -H token\"\n").unwrap();
    assert!(!out.contains("curl"), "{out}");
}

#[test]
fn escaped_and_multiline_strings_are_decoded_and_rewritten() {
    let text = "a = \"\\u0038.8.8.8\"\nb = '1.1.1.1'\nc = \"\"\"first\n8.8.4.4\nthird\"\"\"\nd = '''\nx 9.9.9.9\n'''\ne = \"\\x38.8.8.8\\e\"\nf = \"\"\"q\\\n   2a00::1\"\"\"\nafter = \"10.0.0.1\"\n";
    let out = show(text).unwrap();
    for gone in ["\\u0038", "1.1.1.1", "8.8.4.4", "9.9.9.9", "\\x38", "   2a00::1"] {
        assert!(!out.contains(gone), "{gone} in\n{out}");
    }
    assert_eq!(line_of(&out, "after"), line_of(text, "after"));
    let back = parse(&out).unwrap();
    let v = |k: &str| get(back.get_ref(), k).unwrap().get_ref().as_str().unwrap().to_owned();
    assert_eq!(v("a"), "<ipv4-1>");
    assert_eq!(v("c"), "first\n<ipv4-3>\nthird", "the value has no padding");
    assert_eq!(v("d"), "x <ipv4-4>\n");
    assert_eq!(v("e"), "<ipv4-1>\u{1b}");
    // Joined by the line-ending backslash, `q2a00::1` is no address; the
    // text that showed it apart is rewritten.
    assert_eq!(v("f"), "q2a00::1");
    assert_eq!(v("after"), "10.0.0.1");
}

#[test]
fn quoted_and_bare_keys_are_redacted() {
    let out = show("\"8.8.8.8\" = 1\n9.9.9.9 = 2\ntable_base = 1000\n").unwrap();
    assert!(!out.contains("8.8.8.8") && !out.contains("9.9.9.9"), "{out}");
    assert!(out.contains("table_base = 1000"), "{out}");
}

#[test]
fn strings_with_delimiters_inside_stay_strings() {
    let text = "a = \"x\\\"#y\" # c \"\nb = 'it''s'\nc = \"\"\"a\"\"\"\"\n# \"unterminated\nd = \"]\"\n";
    // `'it''s'` is not TOML: the file is refused.
    assert!(matches!(show(text), Err(Omitted::Syntax { at: Some((2, _)) })));
    let text = "a = \"x\\\"#y\" # c \"\nc = \"\"\"a\"\"\"\"\n# \"unterminated\nd = \"]\"\n";
    let out = show(text).unwrap();
    assert_eq!(out, "a = \"x\\\"#y\"\nc = \"\"\"a\"\"\"\"\n\nd = \"]\"\n");
}

#[test]
fn files_that_are_not_toml_or_text_are_omitted() {
    assert!(matches!(
        show("a = [1, 2\nb = 3\n"),
        Err(Omitted::Syntax { at: Some(_) })
    ));
    assert!(matches!(
        show("[[notify.hook]]\ncommand = [\"/x\", \"s"),
        Err(Omitted::Syntax { .. })
    ));
    assert!(matches!(show("a = \"\"\"never closed\n"), Err(Omitted::Syntax { .. })));
    assert_eq!(
        text(b"a = 1\nb = \"\xff\""),
        Err(Omitted::NotText { line: 2, column: 6 })
    );
    assert_eq!(line_count(b"a\nb"), 2);
    assert_eq!(line_count(b"a\nb\n"), 2);
    assert_eq!(line_count(b""), 0);
}

#[test]
fn crlf_files_keep_their_lines() {
    let text = "# c\r\na = \"8.8.8.8\"\r\nb = \"\"\"x\r\n1.1.1.1\"\"\"\r\nc = 1\r\n";
    let out = show(text).unwrap();
    assert!(!out.contains("8.8.8.8") && !out.contains("1.1.1.1"), "{out}");
    assert_eq!(line_of(&out, "c = 1"), line_of(text, "c = 1"));
}

#[test]
fn the_decoder_agrees_with_the_parser() {
    for raw in [
        r#""plain""#,
        r#""\b\t\n\f\r\"\\\e\x41\u00e9\U0001F600""#,
        r#""""
first line skipped""""#,
        "\"\"\"a\\\n\n   b\\\r\n c\"\"\"",
        r#"'C:\no\escapes'"#,
        "'''\nraw \\n'''",
        r#""""two "" quotes"""""#,
    ] {
        let doc = format!("k = {raw}\n");
        let root = parse(&doc).unwrap_or_else(|e| panic!("{raw}: {e:?}"));
        let want = get(root.get_ref(), "k").unwrap().get_ref().as_str().unwrap().to_owned();
        assert_eq!(decode(raw).as_deref(), Some(want.as_str()), "{raw}");
    }
    assert_eq!(decode(r#""\q""#), None);
}

#[test]
fn credential_keys_lose_their_values() {
    let text = "password = \"s3cr3t one\"\nextra = [[{ passwd = \"deep1\" }], [[{ token = \"deep2\" }]]]\n[x]\ntoken = 4711\napi.Secret = 'abc'\n[secret]\nkey = \"inner\"\n[[y]]\nauthorization = \"\"\"Basic\nZm9v\"\"\"\nnext = 1\n";
    let out = show(text).unwrap();
    for gone in ["s3cr3t", "deep1", "deep2", "4711", "abc", "inner", "Zm9v"] {
        assert!(!out.contains(gone), "{gone} in\n{out}");
    }
    assert_eq!(out.matches("<credential removed>").count(), 7, "{out}");
    assert_eq!(line_of(&out, "next"), line_of(text, "next"));
    parse(&out).unwrap();
}
