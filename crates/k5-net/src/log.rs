//! The daemon's log: one structured line per event, to standard error, where journald
//! (Linux) collects it, or to the configuration's `log-file` (macOS).
//!
//! ```text
//! ts=1764000000.123 level=info event=tunnel-up interface=k5net0 lanes=1 peers=2
//! ```
//!
//! Each line is `key=value` pairs (logfmt): the time in seconds since the Unix epoch,
//! the level, the event's name, then its fields. A value with a space, a quote, `=` or
//! a control character is quoted, with `"` and `\` escaped and control characters
//! written as `\u{..}`, so one event is always one line.
//!
//! **No secrets.** Nothing that logs is given key material: the key file's contents, the
//! static secret, the ML-KEM seed and session keys are never a field, and the types that
//! hold them print no secret in `Debug`. A test runs the daemon with logging on at
//! `debug`, captures every line, and greps it for each of those it can reach
//! (`tests/daemon.rs`, `two_daemons_through_the_control_socket`).
//!
//! **No inner address and no payload.** Lines hold counts, names, ids and errors. No
//! line has a machine's tunnel address or a byte of what crossed the tunnel, and no line
//! has a remote machine's address. Every line the daemon can write is listed, with each
//! field and what it can hold, in `docs/logging.md`; `tests/log_audit.rs` fails when a
//! line is in the code and not there (or there and not in the code), and the same test
//! in `tests/daemon.rs` runs the pair through traffic both ways and a stranger's refused
//! handshake, and searches the log for the inner addresses, the payloads and the
//! stranger's address.
//!
//! **A file of its own** (`log-file`, macOS): [`to_file`] points standard error at it,
//! so a panic goes there too, and [`reopen`] opens it again after newsyslog rotated it
//! (on `SIGHUP`; `tests/log_rotation.rs`). On Linux the lines go to the journal, in the
//! `k5net` namespace (`LogNamespace=`), which keeps them 7 days.
//!
//! For tests, [`capture`] sends the lines to memory instead, to be [`take`]n.

use std::fmt::{self, Display, Write as _};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Level;

static DEBUG: AtomicBool = AtomicBool::new(false);
/// 0: standard error; 1: memory.
static SINK: AtomicU8 = AtomicU8::new(0);
static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Sets the level: debug lines are written only at `Level::Debug`.
pub fn set_level(l: Level) {
    DEBUG.store(l == Level::Debug, Ordering::Relaxed);
}

/// Sends every line to memory from now on (`true`), or to standard error.
pub fn capture(on: bool) {
    SINK.store(u8::from(on), Ordering::Relaxed);
}

static FILE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Points standard error, and so every line, at the file `path` (made 0640 if missing)
/// from now on, and keeps the path for [`reopen`].
pub fn to_file(path: &std::path::Path) -> std::io::Result<()> {
    k5net_io::process::redirect_stderr(path, 0o640)?;
    *FILE.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.to_path_buf());
    Ok(())
}

/// Opens the log file again, after a rotation moved it away: `Ok(false)` if the lines
/// go to no file of their own.
pub fn reopen() -> std::io::Result<bool> {
    let path = FILE.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match path {
        Some(p) => k5net_io::process::redirect_stderr(&p, 0o640).map(|()| true),
        None => Ok(false),
    }
}

/// The lines captured since the last take.
pub fn take() -> Vec<String> {
    std::mem::take(&mut *CAPTURED.lock().unwrap_or_else(PoisonError::into_inner))
}

/// A value as it goes in a line: bare if it can be, else quoted and escaped.
pub fn value(v: &dyn Display) -> String {
    let s = v.to_string();
    let bare = !s.is_empty()
        && s.chars()
            .all(|c| !c.is_control() && c != ' ' && c != '"' && c != '=' && c != '\\');
    if bare {
        return s;
    }
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(o, "\\u{{{:x}}}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// The line of an event.
pub fn line(level: &str, event: &str, fields: &[(&str, &dyn Display)]) -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut l = format!(
        "ts={}.{:03} level={level} event={}",
        t.as_secs(),
        t.subsec_millis(),
        value(&event)
    );
    for (k, v) in fields {
        let _ = write!(l, " {k}={}", value(*v));
    }
    l
}

fn emit(level: &str, event: &str, fields: &[(&str, &dyn Display)]) {
    let l = line(level, event, fields);
    if SINK.load(Ordering::Relaxed) == 1 {
        CAPTURED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(l);
    } else {
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "{l}");
    }
}

/// An event worth keeping: starts, stops, changes.
pub fn info(event: &str, fields: &[(&str, &dyn Display)]) {
    emit("info", event, fields);
}

/// Something that failed or needs a person.
pub fn warn(event: &str, fields: &[(&str, &dyn Display)]) {
    emit("warn", event, fields);
}

/// A step of set-up, at `Level::Debug` only.
pub fn debug(event: &str, fields: &[(&str, &dyn Display)]) {
    if DEBUG.load(Ordering::Relaxed) {
        emit("debug", event, fields);
    }
}

/// A list of displayable things, comma-separated, as one value.
pub struct List<'a, T: Display>(pub &'a [T]);

impl<T: Display> Display for List<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, x) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_bare_or_quoted_and_one_line() {
        assert_eq!(value(&"k5net0"), "k5net0");
        assert_eq!(value(&"a b"), "\"a b\"");
        assert_eq!(value(&"x=\"y\"\n"), "\"x=\\\"y\\\"\\u{a}\"");
        assert_eq!(value(&""), "\"\"");
        let l = line("info", "up", &[("peers", &2), ("why", &"no route\nhere")]);
        assert!(
            l.contains(" level=info event=up peers=2 why=\"no route\\u{a}here\""),
            "{l}"
        );
        assert!(!l.contains('\n'));
        assert_eq!(List(&[1, 2, 3]).to_string(), "1,2,3");
    }
}
