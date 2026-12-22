//! The host's IP forwarding switches, read and never set (`spec/k5net-policy-v1.md` §3.3,
//! with the authors' ruling P5).
//!
//! §3.3 asks that nothing arriving on the tunnel interface be forwarded to another
//! interface. Ruling P5 fixes how: no packet-filter change; at `up` the daemon reads the
//! host's forwarding switches, and if one is on it raises an alarm and refuses to route
//! the tunnel unless its configuration allows it. This module is the reading:
//!
//! - **Linux:** `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`, the files
//!   `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding`
//!   ([`read_proc`] over a root the caller names; `linux::ip_forwarding` over
//!   `/proc/sys`). A kernel with no IPv6 at all (no `/proc/sys/net/ipv6`, as with
//!   `ipv6.disable=1`) forwards no IPv6, and that reads as off. Any other file missing or
//!   unreadable, or holding anything but an integer, is an error.
//! - **macOS:** the sysctls `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`, read
//!   by number (`macos::ip_forwarding`), each a native-endian `int` ([`switch_from_int`]).
//!
//! A switch is on when its value is not 0.

use std::io;
use std::path::Path;

/// The host's forwarding switches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Forwarding {
    /// IPv4 forwarding is on.
    pub v4: bool,
    /// IPv6 forwarding is on.
    pub v6: bool,
}

impl Forwarding {
    /// True if either is on.
    pub fn any(&self) -> bool {
        self.v4 || self.v6
    }

    /// The switches that are on, by their names on this platform, for a message.
    pub fn named(&self, linux: bool) -> Vec<&'static str> {
        let (four, six) = if linux {
            ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")
        } else {
            ("net.inet.ip.forwarding", "net.inet6.ip6.forwarding")
        };
        let mut v = Vec::new();
        if self.v4 {
            v.push(four);
        }
        if self.v6 {
            v.push(six);
        }
        v
    }
}

/// A switch's file as procfs gives it: an integer in ASCII, then a newline. On when not
/// 0. Anything else is `InvalidData`.
pub fn parse_switch(text: &[u8]) -> io::Result<bool> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "a forwarding switch that is not an integer",
        )
    };
    let s = std::str::from_utf8(text).map_err(|_| bad())?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    Ok(s.bytes().any(|b| b != b'0'))
}

/// A switch as a sysctl gives it: a native-endian 4-byte `int`. On when not 0. Any other
/// length is `InvalidData`.
pub fn switch_from_int(bytes: &[u8]) -> io::Result<bool> {
    let b: [u8; 4] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a forwarding sysctl of {} bytes, not 4", bytes.len()),
        )
    })?;
    Ok(i32::from_ne_bytes(b) != 0)
}

/// Linux's two switches under `sys` (`/proc/sys` on a real host; a test's directory
/// otherwise): `net/ipv4/ip_forward` and `net/ipv6/conf/all/forwarding`.
pub fn read_proc(sys: &Path) -> io::Result<Forwarding> {
    let read = |rel: &str| {
        let path = sys.join(rel);
        std::fs::read(&path)
            .and_then(|t| parse_switch(&t))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    };
    let v4 = read("net/ipv4/ip_forward")?;
    let v6 = if sys.join("net/ipv6").exists() {
        read("net/ipv6/conf/all/forwarding")?
    } else {
        false
    };
    Ok(Forwarding { v4, v6 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_parse_strictly() {
        assert!(!parse_switch(b"0\n").unwrap());
        assert!(parse_switch(b"1\n").unwrap());
        assert!(parse_switch(b"2").unwrap());
        assert!(!parse_switch(b"00").unwrap());
        for bad in [&b""[..], b"\n", b"on\n", b"-1\n", b"1 \n", b"\xff"] {
            assert_eq!(
                parse_switch(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{bad:?}"
            );
        }
        assert!(!switch_from_int(&0i32.to_ne_bytes()).unwrap());
        assert!(switch_from_int(&1i32.to_ne_bytes()).unwrap());
        assert!(switch_from_int(&[0; 8]).is_err());
        assert!(switch_from_int(&[]).is_err());
    }

    /// A directory laid out as `/proc/sys`, in the process's temporary directory.
    fn fake(name: &str, v4: Option<&str>, v6: Option<Option<&str>>) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("k5net-io-forwarding-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("net/ipv4")).unwrap();
        if let Some(t) = v4 {
            std::fs::write(root.join("net/ipv4/ip_forward"), t).unwrap();
        }
        if let Some(six) = v6 {
            std::fs::create_dir_all(root.join("net/ipv6/conf/all")).unwrap();
            if let Some(t) = six {
                std::fs::write(root.join("net/ipv6/conf/all/forwarding"), t).unwrap();
            }
        }
        root
    }

    /// The files read, each way; IPv6 absent from the kernel reads as off; a missing or
    /// bad file is an error that names it.
    #[test]
    fn procfs_is_read() {
        for (v4, v6) in [
            ("0\n", "0\n"),
            ("1\n", "0\n"),
            ("0\n", "1\n"),
            ("1\n", "1\n"),
        ] {
            let root = fake("each", Some(v4), Some(Some(v6)));
            assert_eq!(
                read_proc(&root).unwrap(),
                Forwarding {
                    v4: v4 == "1\n",
                    v6: v6 == "1\n"
                }
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let root = fake("nov6", Some("1\n"), None);
        assert_eq!(
            read_proc(&root).unwrap(),
            Forwarding {
                v4: true,
                v6: false
            }
        );
        let _ = std::fs::remove_dir_all(&root);
        let root = fake("nov4", None, Some(Some("0\n")));
        let e = read_proc(&root).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains("ip_forward"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
        let root = fake("nov6file", Some("0\n"), Some(None));
        let e = read_proc(&root).unwrap_err();
        assert!(e.to_string().contains("conf/all/forwarding"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
        let root = fake("garbage", Some("yes\n"), Some(Some("0\n")));
        assert_eq!(
            read_proc(&root).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn names_for_messages() {
        let f = Forwarding { v4: true, v6: true };
        assert!(f.any() && !Forwarding::default().any());
        assert_eq!(
            f.named(true),
            ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"]
        );
        assert_eq!(
            Forwarding {
                v4: false,
                v6: true
            }
            .named(false),
            ["net.inet6.ip6.forwarding"]
        );
    }

    /// This host's own switches, read (nothing is set): on Linux the procfs files, which
    /// the same read of `/proc/sys` gives.
    #[cfg(target_os = "linux")]
    #[test]
    fn this_hosts_switches_are_read_on_linux() {
        let f = crate::linux::ip_forwarding().unwrap();
        assert_eq!(f, read_proc(Path::new("/proc/sys")).unwrap());
        let raw = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
        assert_eq!(f.v4, raw.trim() != "0", "{raw:?}");
        eprintln!("FORWARDING this host: {f:?}");
    }

    /// This host's own switches, read by number (nothing is set), are what the `sysctl`
    /// command says by name: the numbers name the right two.
    #[cfg(target_os = "macos")]
    #[test]
    fn this_hosts_switches_are_read_on_macos() {
        let f = crate::macos::ip_forwarding().unwrap();
        let out = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "net.inet.ip.forwarding", "net.inet6.ip6.forwarding"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let named: Vec<bool> = text.lines().map(|l| l.trim() != "0").collect();
        assert_eq!(named, [f.v4, f.v6], "sysctl says {text:?}");
        eprintln!("FORWARDING this host: {f:?}");
    }
}
