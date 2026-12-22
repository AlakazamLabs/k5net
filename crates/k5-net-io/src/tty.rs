//! The terminal (Linux and macOS): a line read from a prompt that does not echo it.
//!
//! `k5net join` with no file reads the join line this way: the line is a secret (whoever
//! holds it can join first, control §9.2), so it is never an argument, which the process
//! list shows, and never shown on the screen. [`read_hidden`] opens the
//! controlling terminal (`/dev/tty`), turns its echo off, writes the prompt, reads one
//! line, and puts the terminal's settings back as they were, whatever the read gave. A
//! signal that ends the process while it waits (`^C`'s `SIGINT`, `SIGTERM`, `SIGHUP`,
//! `SIGQUIT`) puts them back first, and the process then ends by that signal as it
//! would have (the handlers are this read's alone: the actions before it are put back
//! after it).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

#[cfg(target_os = "linux")]
use crate::linux::sys;
#[cfg(target_os = "macos")]
use crate::macos::sys;

/// The longest line read, in bytes (a join line is 71 characters, control §9.2).
pub const MAX_LINE: usize = 4096;

/// Puts a terminal's settings back when dropped, then the signals' actions.
struct Restore<'a> {
    tty: &'a File,
    saved: libc::termios,
    armed: Option<sys::HiddenArmed>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = sys::tc_set(self.tty, &self.saved);
        if let Some(armed) = self.armed.take() {
            sys::hidden_disarm(armed);
        }
    }
}

/// Writes `prompt` to the controlling terminal and reads one line from it with its echo
/// off (module documentation). The line comes without its line end. An error if this
/// process has no terminal (give the line in a file instead), if the line is longer than
/// [`MAX_LINE`] bytes, or if it is not UTF-8.
pub fn read_hidden(prompt: &str) -> io::Result<String> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("no terminal to read from (/dev/tty: {e})"),
            )
        })?;
    read_hidden_on(&tty, prompt)
}

/// [`read_hidden`] on a terminal already open, for reading and writing.
pub fn read_hidden_on(tty: &File, prompt: &str) -> io::Result<String> {
    let saved =
        sys::tc_get(tty).map_err(|e| io::Error::new(e.kind(), format!("not a terminal: {e}")))?;
    // The signals put the settings back from before the echo goes off.
    let restore = Restore {
        tty,
        saved,
        armed: Some(sys::hidden_arm(tty, &saved)?),
    };
    let mut quiet = saved;
    quiet.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ECHONL);
    sys::tc_set(tty, &quiet)?;
    let mut w = tty;
    w.write_all(prompt.as_bytes())?;
    w.flush()?;
    let mut line = Vec::with_capacity(128);
    let mut r = tty;
    let mut b = [0u8; 1];
    let read = loop {
        match r.read(&mut b) {
            Ok(0) => break Ok(()),
            Ok(_) if b[0] == b'\n' => break Ok(()),
            Ok(_) if line.len() == MAX_LINE => {
                break Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("a line longer than {MAX_LINE} bytes"),
                ));
            }
            Ok(_) => line.push(b[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    // The line end the person typed was not echoed: the cursor goes to the next line.
    let _ = w.write_all(b"\n");
    drop(restore);
    if let Err(e) = read {
        line.fill(0);
        return Err(e);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.fill(0);
        io::Error::new(io::ErrorKind::InvalidData, "the line is not UTF-8")
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::time::{Duration, Instant};

    use super::*;

    /// On a pseudo-terminal: the echo is off while the line is read, the terminal shows
    /// the prompt and never the line, the line comes back whole, and the settings are as
    /// they were afterwards.
    #[test]
    fn a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored() {
        let (master, path) = sys::open_pty().expect("a pseudo-terminal");
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("its other end");
        let before = sys::tc_get(&slave).expect("its settings");
        assert_ne!(before.c_lflag & libc::ECHO, 0, "a new terminal echoes");
        let theirs = slave.try_clone().unwrap();
        let reader = std::thread::spawn(move || {
            read_hidden_on(&theirs, "paste the join line (it is not shown): ")
        });
        let t0 = Instant::now();
        while sys::tc_get(&slave).unwrap().c_lflag & libc::ECHO != 0 {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "the echo never went off"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut m = File::from(master);
        m.write_all(b"k5n1:not-a-real-line\n").unwrap();
        let line = reader.join().unwrap().expect("the line");
        assert_eq!(line, "k5n1:not-a-real-line");
        let mut shown = Vec::new();
        let mut buf = [0u8; 256];
        while sys::poll_readable(&[m.as_fd()], 300).unwrap() {
            match m.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => shown.extend_from_slice(&buf[..n]),
            }
        }
        let shown = String::from_utf8_lossy(&shown);
        assert!(shown.contains("paste the join line"), "{shown:?}");
        assert!(!shown.contains("k5n1"), "the line was shown: {shown:?}");
        let after = sys::tc_get(&slave).unwrap();
        assert_eq!(after.c_lflag, before.c_lflag, "the settings put back");
    }

    /// The child of the test below: its terminal's path, in this variable.
    const CHILD: &str = "K5NET_IO_TTY_CHILD";

    /// A signal that ends the process while the line is read (`^C`'s `SIGINT`) puts the
    /// terminal's settings back first, and the process still ends by that signal. The
    /// reader is this test binary run again, as a child given the pseudo-terminal's path
    /// (`CHILD`), since the signal ends the process it comes to.
    #[test]
    fn a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process() {
        use std::os::unix::process::ExitStatusExt;
        if let Ok(path) = std::env::var(CHILD) {
            let tty = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .expect("the terminal");
            let got = read_hidden_on(&tty, "line: ");
            // A line, or an error, came instead of the signal: the parent says so.
            eprintln!("the read ended without the signal: {got:?}");
            std::process::exit(3);
        }
        let (master, path) = sys::open_pty().expect("a pseudo-terminal");
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("its other end");
        let before = sys::tc_get(&slave).expect("its settings");
        assert_ne!(before.c_lflag & libc::ECHO, 0, "a new terminal echoes");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "tty::tests::a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process",
                "--exact",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(CHILD, &path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("the child");
        let t0 = Instant::now();
        while sys::tc_get(&slave).unwrap().c_lflag & libc::ECHO != 0 {
            if let Some(st) = child.try_wait().unwrap() {
                panic!("the child ended before its read: {st:?}");
            }
            if t0.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                panic!("the child's echo never went off");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let sent = std::process::Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let status = child.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGINT),
            "the child ended by SIGINT: {status:?}"
        );
        let after = sys::tc_get(&slave).unwrap();
        assert_eq!(after.c_lflag, before.c_lflag, "the settings put back");
        drop(master);
    }

    /// Something that is not a terminal is refused, and nothing is read from it.
    #[test]
    fn a_file_that_is_no_terminal_is_refused() {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let e = read_hidden_on(&f, "line: ").unwrap_err();
        assert!(e.to_string().contains("not a terminal"), "{e}");
    }
}
