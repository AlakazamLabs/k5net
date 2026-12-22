//! The log's audit (`docs/logging.md`): every line the code can write is in the table,
//! with its level and its fields, and nothing else is; and the rotation the package
//! installs keeps 7 days at most, on both platforms, at the paths the daemon writes.
//!
//! The code is read as text: each call of `log::info`, `log::warn` or `log::debug` in
//! `src/`, its event (a string, or the strings of an `if`), and the field names of its
//! slice (each string that opens a `("name", value)` pair).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// A piece of source: a string literal's contents, or the code between them.
enum Piece {
    Str(String),
    Code(String),
}

/// `s` from just after a call's `(` to its `)`, cut into strings and code (strings are
/// skipped when the parentheses are counted).
fn call_args(s: &str) -> Vec<Piece> {
    let b = s.as_bytes();
    let (mut i, mut depth, mut code) = (0, 1usize, String::new());
    let mut out = Vec::new();
    while i < b.len() {
        match b[i] {
            b'"' => {
                out.push(Piece::Code(std::mem::take(&mut code)));
                let mut lit = String::new();
                i += 1;
                while b[i] != b'"' {
                    if b[i] == b'\\' {
                        lit.push(b[i] as char);
                        i += 1;
                    }
                    lit.push(b[i] as char);
                    i += 1;
                }
                out.push(Piece::Str(lit));
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                code.push(b[i] as char);
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    out.push(Piece::Code(code));
                    return out;
                }
                code.push(b[i] as char);
            }
            c => code.push(c as char),
        }
        i += 1;
    }
    panic!("a log call with no end");
}

type Lines = BTreeMap<(String, String), BTreeSet<String>>;

/// A call's events (every string before the first comma outside a string: one, or the
/// two of an `if`) and its fields (each string of lowercase letters, digits and `_`
/// between a `(` that opens no macro's arguments and a `,`: the name of a
/// `("name", value)` pair).
fn parse_call(args: &str) -> (Vec<String>, BTreeSet<String>) {
    let pieces = call_args(args);
    let mut events = Vec::new();
    let mut first_comma = pieces.len();
    for (i, p) in pieces.iter().enumerate() {
        match p {
            Piece::Str(s) => events.push(s.clone()),
            Piece::Code(c) if c.contains(',') => {
                first_comma = i;
                break;
            }
            Piece::Code(_) => {}
        }
    }
    let mut fields = BTreeSet::new();
    for w in pieces[first_comma.min(pieces.len())..].windows(3) {
        if let (Piece::Code(a), Piece::Str(name), Piece::Code(b)) = (&w[0], &w[1], &w[2])
            && a.trim_end().ends_with('(')
            && !a.trim_end().ends_with("!(")
            && b.trim_start().starts_with(',')
            && !name.is_empty()
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            fields.insert(name.clone());
        }
    }
    (events, fields)
}

/// Every (event, level) the code can log, with the union of its fields' names.
fn in_the_code() -> Lines {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut lines = Lines::new();
    let mut calls = 0;
    for f in files {
        if f.ends_with("src/log.rs") {
            continue;
        }
        let text = read(&f);
        for level in ["info", "warn", "debug"] {
            let call = format!("log::{level}(");
            for (at, _) in text.match_indices(&call) {
                let (events, fields) = parse_call(&text[at + call.len()..]);
                assert!(
                    !events.is_empty(),
                    "{}: a {level} line whose event is not a string",
                    f.display()
                );
                calls += 1;
                for e in events {
                    lines
                        .entry((e, level.to_string()))
                        .or_default()
                        .extend(fields.iter().cloned());
                }
            }
        }
    }
    assert!(
        calls > 60,
        "only {calls} log calls found: the reader is wrong"
    );
    lines
}

/// The rows of `docs/logging.md`'s table.
fn in_the_table() -> Lines {
    let doc = read(&root().join("docs/logging.md"));
    let table = doc
        .split("## The table")
        .nth(1)
        .expect("docs/logging.md has its table");
    let mut lines = Lines::new();
    for row in table.lines().filter(|l| l.starts_with("| `")) {
        let cols: Vec<&str> = row.split('|').map(str::trim).collect();
        let event = cols[1].trim_matches('`').to_string();
        let level = cols[2].to_string();
        let fields: BTreeSet<String> = cols[3]
            .split(',')
            .map(|f| f.trim().trim_matches('`').to_string())
            .filter(|f| !f.is_empty())
            .collect();
        assert!(
            ["info", "warn", "debug"].contains(&level.as_str()),
            "{row}: the level"
        );
        assert!(
            lines.insert((event, level), fields).is_none(),
            "{row}: twice"
        );
    }
    lines
}

#[test]
fn every_line_the_code_logs_is_in_the_table_and_no_other() {
    let code = in_the_code();
    let table = in_the_table();
    let mut wrong = Vec::new();
    for (k, f) in &code {
        match table.get(k) {
            None => wrong.push(format!("{} ({}) is logged, not in the table", k.0, k.1)),
            Some(t) if t != f => wrong.push(format!(
                "{} ({}): the code's fields {f:?}, the table's {t:?}",
                k.0, k.1
            )),
            Some(_) => {}
        }
    }
    for k in table.keys().filter(|k| !code.contains_key(*k)) {
        wrong.push(format!("{} ({}) is in the table, never logged", k.0, k.1));
    }
    assert!(wrong.is_empty(), "docs/logging.md:\n{}", wrong.join("\n"));
    eprintln!(
        "log audit: {} lines in the code, the same {} in the table",
        code.len(),
        table.len()
    );
}

/// The reader finds what it should: both events of an `if`, every field, and nothing
/// inside a value's string or a `format!`'s arguments (so the test above cannot pass by
/// reading nothing, or too much).
#[test]
fn the_reader_sees_events_and_fields() {
    let (events, fields) = parse_call(
        r#"
        if existed { "key-loaded" } else { "key-made" },
        &[("peer_id", &x), ("why", &"a (text ) "), ("doing", &format!("not", y))],
    ); rest ("after", 1)"#,
    );
    assert_eq!(events, ["key-loaded", "key-made"]);
    assert_eq!(
        fields.into_iter().collect::<Vec<_>>(),
        ["doing", "peer_id", "why"]
    );
    let (events, fields) = parse_call(r#""stopped", &[]); ("later", 2)"#);
    assert_eq!(events, ["stopped"]);
    assert!(fields.is_empty());
}

fn value_of<'a>(text: &'a str, key: &str) -> &'a str {
    let lines: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix(&format!("{key}=")))
        .collect();
    assert_eq!(lines.len(), 1, "{key}: {lines:?}");
    lines[0].trim()
}

/// The lists of paths k5net-remove (the run sheet's F1 and T8) removes on `os` ("linux"
/// or "macos"): each `NAME="…"` assignment of its layout, as words.
fn remove_lists(os: &str) -> BTreeMap<String, Vec<String>> {
    let script = read(&root().join("crates/k5-net/src/units/k5net-remove"));
    let start = script
        .find("if [ \"$os\" = linux ]; then\n    UNITS=")
        .expect("k5net-remove: the layouts");
    let block = &script[start..];
    let block = &block[..block.find("\nfi\n").expect("the layouts' end")];
    let (linux, macos) = block.split_once("\nelse\n").expect("two layouts");
    let part = if os == "linux" { linux } else { macos };
    part.lines()
        .filter_map(|l| l.trim().split_once("=\""))
        .map(|(k, v)| {
            let v = v.strip_suffix('"').expect("a quoted list");
            (
                k.to_string(),
                v.split_whitespace().map(String::from).collect(),
            )
        })
        .collect()
}

/// What F1 and T8 run now: one command, the package's k5net-remove, shipped, and run by
/// the gate's stand-in-root test (dist/v0.1/test/remove-destdir-test.sh).
fn removed_by_k5net_remove() -> (String, String) {
    let sheet = read(&root().join("dist/v0.1/RUN-SHEET.md"));
    assert_eq!(
        sheet.matches("\nsudo sh k5net-remove --yes\n").count(),
        2,
        "RUN-SHEET.md: F1 and T8 are k5net-remove"
    );
    let pkg = read(&root().join("dist/v0.1/package.sh"));
    assert!(
        pkg.contains("cp \"$units/k5net-remove\" \"$p/\""),
        "k5net-remove shipped"
    );
    let check = read(&root().join("scripts/check.sh"));
    assert!(
        check.contains("bash dist/v0.1/test/remove-destdir-test.sh"),
        "the gate runs k5net-remove's test"
    );
    (
        read(&root().join("crates/k5-net/src/units/k5net-remove")),
        read(&root().join("dist/v0.1/test/remove-destdir-test.sh")),
    )
}

/// Linux: both units log to the `k5net` namespace, whose journald keeps 7 days at most;
/// the package ships the file, the run sheet installs it, and k5net-remove removes it
/// and the namespace's journal files (its stand-in-root test installs both and checks
/// them gone, and that journald's units for the namespace were stopped).
#[test]
fn linux_keeps_the_log_seven_days() {
    let units = root().join("crates/k5-net/src/units");
    for u in ["k5net.service", "k5net-signer.service"] {
        let t = read(&units.join(u));
        let service = t.split("[Service]").nth(1).expect("a [Service] section");
        assert_eq!(value_of(service, "LogNamespace"), "k5net", "{u}");
    }
    let j = read(&units.join("journald@k5net.conf"));
    assert!(j.contains("[Journal]"));
    let keep = value_of(&j, "MaxRetentionSec");
    let days: u32 = keep
        .strip_suffix("day")
        .and_then(|d| d.parse().ok())
        .unwrap_or_else(|| panic!("MaxRetentionSec={keep}: in days"));
    assert!((1..=7).contains(&days), "kept {days} days");
    assert_eq!(value_of(&j, "Storage"), "persistent");
    let pkg = read(&root().join("dist/v0.1/package.sh"));
    assert!(pkg.contains("\"$units/journald@k5net.conf\""), "shipped");
    let sheet = read(&root().join("dist/v0.1/RUN-SHEET.md"));
    assert_eq!(
        sheet
            .matches("install -m 0644 journald@k5net.conf /etc/systemd/journald@k5net.conf")
            .count(),
        2,
        "installed with k5net.service (B1) and k5net-signer.service (T1)"
    );
    let (script, test) = removed_by_k5net_remove();
    let l = remove_lists("linux");
    assert!(
        l["FILES"]
            .iter()
            .any(|f| f == "/etc/systemd/journald@k5net.conf"),
        "k5net-remove: {l:?}"
    );
    assert!(
        l["JOURNALS"].iter().any(|j| j == "/var/log/journal"),
        "{l:?}"
    );
    for u in [
        "systemd-journald@k5net.service",
        "systemd-journald@k5net.socket",
        "systemd-journald-varlink@k5net.socket",
    ] {
        assert!(l["JUNITS"].iter().any(|j| j == u), "{u} stopped: {l:?}");
        assert!(
            test.contains(&format!("\"systemctl stop {u}\"")),
            "the test asks for {u}"
        );
    }
    assert!(
        script.contains("for d in $(journals); do remove_path \"$d\"; done"),
        "k5net-remove removes the journal files"
    );
    for installed in [
        "echo journald >\"$R/etc/systemd/journald@k5net.conf\"",
        "/var/log/journal/0123456789abcdef0123456789abcdef.k5net/system.journal",
    ] {
        assert!(test.contains(installed), "the test installs {installed}");
    }
}

/// macOS: the property list, the configuration's `log-file`, newsyslog's entry and the
/// daemon's pid file name the same paths; newsyslog keeps six older files, rotated each
/// midnight (7 days with today's), and signals the daemon with `SIGHUP`.
#[test]
fn macos_keeps_the_log_seven_days() {
    let units = root().join("crates/k5-net/src/units");
    let entry: Vec<String> = read(&units.join("k5net.newsyslog.conf"))
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    assert_eq!(entry.len(), 1, "one entry: {entry:?}");
    let f: Vec<&str> = entry[0].split_whitespace().collect();
    assert_eq!(f.len(), 9, "{f:?}");
    let (log, owner, mode, count, size, when, flags, pid, sig) =
        (f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8]);
    assert_eq!(log, "/var/log/k5net/k5net.log");
    assert_eq!(owner, "_k5net:_k5net", "the loop's user opens it again");
    assert_eq!(mode, "640");
    let count: u32 = count.parse().unwrap();
    assert!(count <= 6, "{count} older files: more than 7 days");
    assert_eq!(size, "*", "by time only");
    assert_eq!(when, "$D0", "each midnight");
    for f in ['B', 'C', 'J'] {
        assert!(flags.contains(f), "{flags}: no {f}");
    }
    assert_eq!(pid, "/var/run/k5net/k5net.pid");
    assert_eq!(sig, "1", "SIGHUP");
    // The pid file is the daemon's, beside the control socket (`run.rs`).
    assert_eq!(
        Path::new(pid).parent(),
        Path::new("/var/run/k5net/k5net.sock").parent()
    );
    let plist = read(&units.join("dev.k5net.daemon.plist"));
    assert_eq!(
        plist.matches(&format!("<string>{log}</string>")).count(),
        2,
        "StandardOutPath and StandardErrorPath"
    );
    assert!(plist.contains("<string>--user</string>") && plist.contains("<string>_k5net</string>"));
    let pkg = read(&root().join("dist/v0.1/package.sh"));
    assert!(pkg.contains("\"$units/k5net.newsyslog.conf\""), "shipped");
    let sheet = read(&root().join("dist/v0.1/RUN-SHEET.md"));
    for needed in [
        &format!("echo \"log-file {log}\" >> /etc/k5net/k5net.conf") as &str,
        "install -d -m 0755 -o root -g wheel /var/log/k5net",
        "install -m 0644 -o root -g wheel k5net.newsyslog.conf /etc/newsyslog.d/k5net.conf",
    ] {
        assert!(sheet.contains(needed), "RUN-SHEET.md: {needed}");
    }
    // Removed by F1's k5net-remove: the entry, the property list, the log and the pid
    // file's directories; its stand-in-root test installs the entry and the log file,
    // and checks them gone.
    let (_, test) = removed_by_k5net_remove();
    let m = remove_lists("macos");
    for f in [
        "/etc/newsyslog.d/k5net.conf",
        "/Library/LaunchDaemons/dev.k5net.daemon.plist",
    ] {
        assert!(
            m["FILES"].iter().any(|x| x == f),
            "k5net-remove: {f}: {m:?}"
        );
    }
    for d in [
        Path::new(log).parent().unwrap().to_str().unwrap(),
        Path::new(pid).parent().unwrap().to_str().unwrap(),
    ] {
        assert!(m["DIRS"].iter().any(|x| x == d), "k5net-remove: {d}: {m:?}");
    }
    for installed in [
        "echo rotation >\"$R/etc/newsyslog.d/k5net.conf\"",
        "\"$R/var/log/k5net/k5net.log\"",
        "[ -s \"$R/var/log/k5net/k5net.log\" ]",
    ] {
        assert!(test.contains(installed), "the test installs {installed}");
    }
}
