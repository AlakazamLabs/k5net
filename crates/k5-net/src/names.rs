//! Names for machines: `<name>.k5net` for each member of the roster, written
//! as a managed block in the system's hosts file, between two marker lines. No resolver
//! is configured and the system's DNS is not touched: every lookup that is not one of
//! these names goes exactly where it went before, and these resolve with every hub down
//! (the lines come from this machine's own saved roster).
//!
//! This module is the pure part, which touches no file:
//! - [`render`]: the block's lines from the members: for each member (this machine, the
//!   signer's machine and suspended members included; removed ones are not members; hubs
//!   have no name), `<v4> <name>.k5net` and `<v6> <name>.k5net`, in the order of the
//!   names;
//! - [`merge`]: the hosts file's text with the block put between the markers (replacing
//!   what was there, or added at the end with its markers), every byte outside the
//!   markers kept as it was; [`remove`]: the same text with the block and its markers
//!   taken out;
//! - [`judge`]: what the writer that runs as root (the macOS root helper; on Linux the
//!   `k5net-hosts` oneshot) checks of a block before it writes anything: each line one
//!   address inside the mesh and one valid `.k5net` name, nothing else. The daemon that
//!   renders the block is not trusted to have rendered it.
//!
//! Every refusal names its reason and its line; nothing is written when one is found.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use k5net_io::route::Prefix;

/// The first marker line of the block.
pub const BEGIN: &str = "# BEGIN k5net (managed by k5net: do not edit between these lines)";
/// The last marker line of the block.
pub const END: &str = "# END k5net";
/// What every name of the block ends with.
pub const SUFFIX: &str = ".k5net";

/// One member's name and its two tunnel addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The roster's name (control §3.3), without the suffix.
    pub name: String,
    /// Its tunnel IPv4 address.
    pub v4: Ipv4Addr,
    /// Its tunnel IPv6 address.
    pub v6: Ipv6Addr,
}

/// Why a block or a hosts file is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A name that control §3.3 does not allow (1 to 32 of `a-z`, `0-9`, `-`).
    Name(String),
    /// Two members of one name.
    SameName(String),
    /// The hosts file has the begin marker more than once (line numbers, from 1).
    TwoBegins(usize, usize),
    /// An end marker with no begin marker before it.
    EndWithoutBegin(usize),
    /// A begin marker with no end marker after it.
    BeginWithoutEnd(usize),
    /// A line of a block that is not `<address> <name>.k5net` (its number, from 1, and
    /// why).
    Line(usize, String),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Name(n) => write!(
                f,
                "`{n}` is not a name a roster holds (1 to 32 of a-z, 0-9 and -)"
            ),
            Refused::SameName(n) => write!(f, "two members are named `{n}`"),
            Refused::TwoBegins(a, b) => write!(
                f,
                "the hosts file has k5net's begin marker twice (lines {a} and {b}): nothing \
                 is written until one is taken out by hand"
            ),
            Refused::EndWithoutBegin(n) => write!(
                f,
                "the hosts file has k5net's end marker at line {n} with no begin marker \
                 before it: nothing is written until it is mended by hand"
            ),
            Refused::BeginWithoutEnd(n) => write!(
                f,
                "the hosts file has k5net's begin marker at line {n} with no end marker \
                 after it: nothing is written until it is mended by hand"
            ),
            Refused::Line(n, why) => write!(f, "the block's line {n}: {why}"),
        }
    }
}

/// Whether `name` is a name control §3.3 allows: 1 to 32 of `a-z`, `0-9` and `-`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The block's lines (without its markers), each ending in a newline: for each member in
/// the order of the names, its IPv4 line, then its IPv6 line. Refused if a name is not
/// valid or two members share one (a roster refuses both, control §3.3: this is the
/// writer's own check).
pub fn render(entries: &[Entry]) -> Result<String, Refused> {
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::new();
    for (i, e) in sorted.iter().enumerate() {
        if !valid_name(&e.name) {
            return Err(Refused::Name(e.name.clone()));
        }
        if i > 0 && sorted[i - 1].name == e.name {
            return Err(Refused::SameName(e.name.clone()));
        }
        out.push_str(&format!("{} {}{SUFFIX}\n", e.v4, e.name));
        out.push_str(&format!("{} {}{SUFFIX}\n", e.v6, e.name));
    }
    Ok(out)
}

/// Where the block is in a hosts file's lines: `Some((begin, end))` (indexes of the two
/// marker lines), `None` if there is none; refused if the markers are not one well-formed
/// pair. A marker is a line that is exactly the marker, but for trailing white space.
fn find(lines: &[&str]) -> Result<Option<(usize, usize)>, Refused> {
    let mut begin: Option<usize> = None;
    let mut found: Option<(usize, usize)> = None;
    for (i, l) in lines.iter().enumerate() {
        let l = l.trim_end();
        if l == BEGIN {
            if let Some(b) = begin.or(found.map(|f| f.0)) {
                return Err(Refused::TwoBegins(b + 1, i + 1));
            }
            begin = Some(i);
        } else if l == END {
            match begin.take() {
                Some(b) => found = Some((b, i)),
                None => return Err(Refused::EndWithoutBegin(i + 1)),
            }
        }
    }
    if let Some(b) = begin {
        return Err(Refused::BeginWithoutEnd(b + 1));
    }
    Ok(found)
}

/// `hosts` (a hosts file's text) with `block` (from [`render`]) between the markers: in
/// place of the block that is there, or added at the end. Every byte outside the markers
/// is kept as it was; the text ends in a newline.
pub fn merge(hosts: &str, block: &str) -> Result<String, Refused> {
    let lines: Vec<&str> = hosts.split_inclusive('\n').collect();
    let mut ours = String::new();
    ours.push_str(BEGIN);
    ours.push('\n');
    ours.push_str(block);
    ours.push_str(END);
    ours.push('\n');
    match find(&lines)? {
        Some((b, e)) => {
            let mut out: String = lines[..b].concat();
            out.push_str(&ours);
            out.push_str(&lines[e + 1..].concat());
            Ok(out)
        }
        None => {
            let mut out = hosts.to_string();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&ours);
            Ok(out)
        }
    }
}

/// `hosts` with the block and its markers taken out (as it is if there is none). Every
/// other byte is kept.
pub fn remove(hosts: &str) -> Result<String, Refused> {
    let lines: Vec<&str> = hosts.split_inclusive('\n').collect();
    match find(&lines)? {
        Some((b, e)) => Ok([lines[..b].concat(), lines[e + 1..].concat()].concat()),
        None => Ok(hosts.to_string()),
    }
}

/// The block's lines read back: each `<address> <name>.k5net`, the address inside one of
/// `mesh`'s prefixes (IPv4 in the IPv4 prefix, IPv6 in the IPv6 one), the name valid;
/// each name at most one IPv4 and one IPv6 line; nothing else (no comment, no blank line,
/// no marker, no second name on a line). What the root writer checks before it writes.
pub fn judge(block: &str, mesh: &[Prefix]) -> Result<Vec<(IpAddr, String)>, Refused> {
    let mut seen: Vec<(IpAddr, String)> = Vec::new();
    if !block.is_empty() && !block.ends_with('\n') {
        return Err(Refused::Line(
            block.lines().count(),
            "the block does not end in a newline".into(),
        ));
    }
    for (i, line) in block.lines().enumerate() {
        let n = i + 1;
        let bad = |why: &str| Refused::Line(n, why.to_string());
        let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
        let [addr, host] = words[..] else {
            return Err(bad("not one address and one name"));
        };
        if line != format!("{addr} {host}") {
            return Err(bad("not written as the renderer writes it"));
        }
        let addr: IpAddr = addr.parse().map_err(|_| bad("not an IP address"))?;
        if !mesh
            .iter()
            .any(|p| p.addr().is_ipv4() == addr.is_ipv4() && p.contains(addr))
        {
            return Err(bad(&format!("{addr} is not inside the mesh")));
        }
        let Some(name) = host.strip_suffix(SUFFIX) else {
            return Err(bad(&format!("`{host}` does not end in {SUFFIX}")));
        };
        if !valid_name(name) {
            return Err(bad(&format!(
                "`{name}` is not a name a roster holds (1 to 32 of a-z, 0-9 and -)"
            )));
        }
        // One name, one member: an address another name holds is refused (the Kessel
        // release review's condition: no line maps a name to another member's address).
        if let Some((_, other)) = seen.iter().find(|(a, nm)| *a == addr && nm != name) {
            return Err(bad(&format!("{addr} is `{other}`'s too")));
        }
        if seen
            .iter()
            .any(|(a, nm)| nm == name && a.is_ipv4() == addr.is_ipv4())
        {
            return Err(bad(&format!(
                "a second {} line for `{name}`",
                if addr.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        seen.push((addr, name.to_string()));
    }
    Ok(seen)
}

// ---------------------------------------------------------------------------------------
// The hosts file itself: what the writer that runs as root does.

/// The longest hosts file, and the longest block, read: a block for the most members a
/// state holds (4,096, two lines each) fits well inside it.
pub const MAX_FILE: u64 = 4 << 20;

/// How many times [`apply`] reads the file again when another tool changed it between
/// its read and its rename, before it gives up and writes nothing.
pub const ATTEMPTS: usize = 3;

/// `hosts` (the system's hosts file) with `block` between the markers, if the block is one
/// [`judge`] takes against `mesh`: written atomically (a new file beside it with the same
/// mode and owner, then a rename), and only if the file is still the one that was read
/// at the rename (else read and merged again, at most [`ATTEMPTS`] times, then refused:
/// never written over a change). `between` runs between the read and the check before
/// the rename (a test's other tool). Whether the file changed (false: it already held
/// this block).
pub fn apply(
    hosts: &std::path::Path,
    block: &str,
    mesh: &[Prefix],
    between: &mut dyn FnMut(),
) -> Result<bool, String> {
    judge(block, mesh).map_err(|r| r.to_string())?;
    rewrite(hosts, &|text| merge(text, block), between)
}

/// `hosts` with the block and its markers taken out (`k5net-remove`), by the same atomic
/// write as [`apply`]. Whether it changed.
pub fn apply_remove(hosts: &std::path::Path, between: &mut dyn FnMut()) -> Result<bool, String> {
    rewrite(hosts, &remove, between)
}

fn rewrite(
    hosts: &std::path::Path,
    change: &dyn Fn(&str) -> Result<String, Refused>,
    between: &mut dyn FnMut(),
) -> Result<bool, String> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let shown = hosts.display();
    let dir = hosts
        .parent()
        .ok_or_else(|| format!("{shown}: no folder"))?;
    let name = hosts
        .file_name()
        .ok_or_else(|| format!("{shown}: no file name"))?
        .to_string_lossy()
        .to_string();
    let read = || -> Result<(String, std::fs::Metadata), String> {
        let f = std::fs::File::open(hosts).map_err(|e| format!("{shown}: {e}"))?;
        let meta = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("{shown}: not a regular file"));
        }
        let mut b = Vec::new();
        f.take(MAX_FILE + 1)
            .read_to_end(&mut b)
            .map_err(|e| format!("{shown}: {e}"))?;
        if b.len() as u64 > MAX_FILE {
            return Err(format!("{shown}: longer than {MAX_FILE} bytes"));
        }
        let text = String::from_utf8(b).map_err(|_| format!("{shown}: not UTF-8 text"))?;
        Ok((text, meta))
    };
    for _ in 0..ATTEMPTS {
        let (text, meta) = read()?;
        let new = change(&text).map_err(|r| format!("{shown}: {r}"))?;
        if new == text {
            return Ok(false);
        }
        let temp = dir.join(format!(".{name}.k5net-{}", std::process::id()));
        let _ = std::fs::remove_file(&temp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(meta.mode() & 0o7777)
            .open(&temp)
            .map_err(|e| format!("{}: {e}", temp.display()))?;
        let written = (|| -> std::io::Result<()> {
            // The owner and mode of the file it replaces (the mode again: the umask cut it).
            std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()))?;
            f.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o7777))?;
            f.write_all(new.as_bytes())?;
            f.sync_all()
        })();
        drop(f);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(format!("{}: {e}", temp.display()));
        }
        between();
        // Another tool's change since the read: read and merge again, never written over.
        let (now, _) = read()?;
        if now != text {
            let _ = std::fs::remove_file(&temp);
            continue;
        }
        std::fs::rename(&temp, hosts).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            format!("{shown}: {e}")
        })?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        return Ok(true);
    }
    Err(format!(
        "{shown} changed under k5net's write {ATTEMPTS} times in a row (another tool is \
         editing it): nothing was written"
    ))
}

// ---------------------------------------------------------------------------------------
// Where the daemon puts a rendered block.

/// Where the daemon gives each block it rendered (the configuration's `names`).
pub trait Sink: Send + Sync {
    /// Puts `block` (from [`render`]) where it goes; why not, if it was not.
    fn put(&self, block: &str) -> Result<(), String>;
}

/// The daemon writes the hosts file itself (a test's own file, or a daemon that runs as
/// root with no split), judged against the mesh as the root writers judge it.
pub struct HostsSink {
    /// The hosts file.
    pub path: std::path::PathBuf,
    /// The mesh's prefixes.
    pub mesh: Vec<Prefix>,
}

impl Sink for HostsSink {
    fn put(&self, block: &str) -> Result<(), String> {
        apply(&self.path, block, &self.mesh, &mut || {}).map(|_| ())
    }
}

/// The daemon writes the block alone to a file of its own (Linux: `/run/k5net/hosts.block`),
/// atomically and 0644, in a folder no other user can write (made 0755 if missing); the
/// root `k5net-hosts` oneshot reads it, judges it as untrusted, and puts it in
/// `/etc/hosts` ([`apply_block_file`]).
pub struct BlockSink {
    /// The block's file.
    pub path: std::path::PathBuf,
}

impl Sink for BlockSink {
    fn put(&self, block: &str) -> Result<(), String> {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let shown = self.path.display();
        let dir = self
            .path
            .parent()
            .ok_or_else(|| format!("{shown}: no folder"))?;
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let temp = dir.join(format!(
            ".{}.new",
            self.path
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&temp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temp)
            .map_err(|e| format!("{}: {e}", temp.display()))?;
        let w = f.write_all(block.as_bytes()).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = w {
            let _ = std::fs::remove_file(&temp);
            return Err(format!("{}: {e}", temp.display()));
        }
        std::fs::rename(&temp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            format!("{shown}: {e}")
        })
    }
}

/// What the root `k5net-hosts` oneshot does (Linux): the daemon's block file read as
/// untrusted (a regular file, not a link, of `owner` and no other user's writing, in a
/// folder of `owner`'s that no other user can write, at most [`MAX_FILE`] bytes), then
/// judged and put in `hosts` by [`apply`]. Whether `hosts` changed.
pub fn apply_block_file(
    block_file: &std::path::Path,
    owner: u32,
    hosts: &std::path::Path,
    mesh: &[Prefix],
) -> Result<bool, String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let shown = block_file.display();
    let dir = block_file
        .parent()
        .ok_or_else(|| format!("{shown}: no folder"))?;
    let dm = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !dm.file_type().is_dir() || dm.uid() != owner || dm.mode() & 0o022 != 0 {
        return Err(format!(
            "{}: not a folder of uid {owner} that no other user can write (owner {}, mode \
             {:o}): the block is not taken",
            dir.display(),
            dm.uid(),
            dm.mode() & 0o7777
        ));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(block_file)
        .map_err(|e| format!("{shown}: {e}"))?;
    let m = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if !m.file_type().is_file() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{shown}: not a regular file of uid {owner} that no other user can write \
             (owner {}, mode {:o}): the block is not taken",
            m.uid(),
            m.mode() & 0o7777
        ));
    }
    let mut b = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut b)
        .map_err(|e| format!("{shown}: {e}"))?;
    if b.len() as u64 > MAX_FILE {
        return Err(format!("{shown}: longer than {MAX_FILE} bytes"));
    }
    let block = String::from_utf8(b).map_err(|_| format!("{shown}: not UTF-8 text"))?;
    apply(hosts, &block, mesh, &mut || {})
}

/// `O_NOFOLLOW`: open refuses a symbolic link in the last part of the path.
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
/// `O_NOFOLLOW`: open refuses a symbolic link in the last part of the path.
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, last: u8) -> Entry {
        Entry {
            name: name.into(),
            v4: Ipv4Addr::new(198, 18, 0, last),
            v6: format!("2001:2:0:{last:x}::1").parse().unwrap(),
        }
    }

    fn mesh() -> Vec<Prefix> {
        vec![
            "198.18.0.0/24".parse().unwrap(),
            "2001:2::/48".parse().unwrap(),
        ]
    }

    const HOSTS: &str = "127.0.0.1\tlocalhost\n::1\tlocalhost\n# a comment the owner wrote\n192.168.1.5 printer.lan\n";

    /// The block: each member's IPv4 then IPv6 line, in the order of the names (the
    /// signer's machine and the machine itself are members like any other).
    #[test]
    fn render_writes_two_lines_a_member_in_the_order_of_the_names() {
        let block = render(&[entry("laptop", 30), entry("admin", 21), entry("sig", 23)]).unwrap();
        assert_eq!(
            block,
            "198.18.0.21 admin.k5net\n2001:2:0:15::1 admin.k5net\n\
             198.18.0.30 laptop.k5net\n2001:2:0:1e::1 laptop.k5net\n\
             198.18.0.23 sig.k5net\n2001:2:0:17::1 sig.k5net\n"
        );
        assert_eq!(render(&[]).unwrap(), "");
        assert_eq!(
            render(&[entry("Admin", 1)]),
            Err(Refused::Name("Admin".into()))
        );
        assert_eq!(render(&[entry("", 1)]), Err(Refused::Name(String::new())));
        assert_eq!(
            render(&[entry(&"a".repeat(33), 1)]),
            Err(Refused::Name("a".repeat(33)))
        );
        assert_eq!(
            render(&[entry("a", 1), entry("a", 2)]),
            Err(Refused::SameName("a".into()))
        );
        // What it renders, the judge takes.
        let block = render(&[entry("admin", 21), entry("sig", 23)]).unwrap();
        assert_eq!(judge(&block, &mesh()).unwrap().len(), 4);
    }

    /// Merged: added at the end the first time, replaced in place after; every byte
    /// outside the markers kept, the owner's own lines after the block too; the same
    /// block twice gives the same text; removed, the file is what it was.
    #[test]
    fn merge_replaces_only_the_block_and_remove_gives_the_file_back() {
        let one = render(&[entry("admin", 21)]).unwrap();
        let two = render(&[entry("admin", 21), entry("guest", 77)]).unwrap();
        let first = merge(HOSTS, &one).unwrap();
        assert!(first.starts_with(HOSTS), "{first}");
        assert_eq!(first, format!("{HOSTS}{BEGIN}\n{one}{END}\n"));
        assert_eq!(
            merge(&first, &one).unwrap(),
            first,
            "the same block: the same text"
        );
        // The owner adds a line after the block; a new block keeps it, in place.
        let owned = format!("{first}10.0.0.9 nas.lan\n");
        let second = merge(&owned, &two).unwrap();
        assert_eq!(
            second,
            format!("{HOSTS}{BEGIN}\n{two}{END}\n10.0.0.9 nas.lan\n")
        );
        assert_eq!(
            remove(&second).unwrap(),
            format!("{HOSTS}10.0.0.9 nas.lan\n")
        );
        assert_eq!(remove(HOSTS).unwrap(), HOSTS, "no block: as it is");
        // A file with no newline at its end, and an empty one.
        assert_eq!(
            merge("127.0.0.1 localhost", &one).unwrap(),
            format!("127.0.0.1 localhost\n{BEGIN}\n{one}{END}\n")
        );
        assert_eq!(merge("", &one).unwrap(), format!("{BEGIN}\n{one}{END}\n"));
        // CRLF lines outside the block are kept byte for byte; a marker with trailing
        // white space (an editor's) is still the marker.
        let crlf = format!("127.0.0.1 localhost\r\n{BEGIN}  \r\nold\r\n{END}\r\n::1 localhost\r\n");
        assert_eq!(
            merge(&crlf, &one).unwrap(),
            format!("127.0.0.1 localhost\r\n{BEGIN}\n{one}{END}\n::1 localhost\r\n")
        );
    }

    /// Markers that are not one well-formed pair: refused, with their lines, by merge and
    /// by remove alike, so nothing is written over a file someone else changed.
    #[test]
    fn markers_that_are_not_one_pair_are_refused_with_their_lines() {
        let one = render(&[entry("admin", 21)]).unwrap();
        let two_begins = format!("{HOSTS}{BEGIN}\n{END}\n{BEGIN}\n{END}\n");
        assert_eq!(merge(&two_begins, &one), Err(Refused::TwoBegins(5, 7)));
        let nested = format!("{BEGIN}\n{BEGIN}\n{END}\n");
        assert_eq!(merge(&nested, &one), Err(Refused::TwoBegins(1, 2)));
        let end_first = format!("{END}\n{HOSTS}");
        assert_eq!(merge(&end_first, &one), Err(Refused::EndWithoutBegin(1)));
        assert_eq!(remove(&end_first), Err(Refused::EndWithoutBegin(1)));
        let open = format!("{HOSTS}{BEGIN}\n198.18.0.21 admin.k5net\n");
        assert_eq!(merge(&open, &one), Err(Refused::BeginWithoutEnd(5)));
        assert_eq!(remove(&open), Err(Refused::BeginWithoutEnd(5)));
        assert!(
            Refused::BeginWithoutEnd(5)
                .to_string()
                .contains("line 5 with no end marker")
        );
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let mut n = [0u8; 4];
        crate::random::os_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("k5names-{name}-{}", crate::hex::encode(&n)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The writer: the block put in atomically, the file's mode kept and every byte
    /// outside the markers too; nothing done when it already holds the block; a block the
    /// judge refuses writes nothing; removed, the file is what it was.
    #[test]
    fn apply_writes_the_block_in_keeping_the_mode_and_every_other_byte() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("apply");
        let hosts = d.join("hosts");
        std::fs::write(&hosts, HOSTS).unwrap();
        std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o644)).unwrap();
        let block = render(&[entry("admin", 21), entry("guest", 77)]).unwrap();
        assert_eq!(apply(&hosts, &block, &mesh(), &mut || {}), Ok(true));
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(text, format!("{HOSTS}{BEGIN}\n{block}{END}\n"));
        assert_eq!(
            std::fs::metadata(&hosts).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            apply(&hosts, &block, &mesh(), &mut || {}),
            Ok(false),
            "held already"
        );
        // A block the judge refuses: refused, the file untouched.
        let why = apply(&hosts, "127.0.0.1 admin.k5net\n", &mesh(), &mut || {}).unwrap_err();
        assert!(why.contains("not inside the mesh"), "{why}");
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), text);
        // Removed: the file as it was; nothing left beside it.
        assert_eq!(apply_remove(&hosts, &mut || {}), Ok(true));
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), HOSTS);
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().collect();
        assert_eq!(left.len(), 1, "no temporary file left");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Another tool edits the file between the writer's read and its rename (the Kessel
    /// release review's condition): the writer reads and merges again, so the other tool's edit
    /// survives with the block; a tool that keeps editing makes the writer give up after
    /// its attempts, writing nothing over it.
    #[test]
    fn an_edit_between_the_read_and_the_rename_survives() {
        let d = scratch("race");
        let hosts = d.join("hosts");
        std::fs::write(&hosts, HOSTS).unwrap();
        let block = render(&[entry("admin", 21)]).unwrap();
        let mut once = true;
        let h = hosts.clone();
        let mut edit = || {
            if std::mem::take(&mut once) {
                let mut t = std::fs::read_to_string(&h).unwrap();
                t.push_str("10.0.0.9 nas.lan\n");
                std::fs::write(&h, t).unwrap();
            }
        };
        assert_eq!(apply(&hosts, &block, &mesh(), &mut edit), Ok(true));
        assert_eq!(
            std::fs::read_to_string(&hosts).unwrap(),
            format!("{HOSTS}10.0.0.9 nas.lan\n{BEGIN}\n{block}{END}\n"),
            "the other tool's line survives, and the block is in"
        );
        // A tool that edits it every time: nothing written over it.
        let h = hosts.clone();
        let mut n = 0;
        let mut always = || {
            n += 1;
            let mut t = std::fs::read_to_string(&h).unwrap();
            t.push_str(&format!("10.0.0.{n} other{n}.lan\n"));
            std::fs::write(&h, t).unwrap();
        };
        let two = render(&[entry("admin", 21), entry("guest", 77)]).unwrap();
        let why = apply(&hosts, &two, &mesh(), &mut always).unwrap_err();
        assert!(why.contains("changed under k5net's write 3 times"), "{why}");
        let text = std::fs::read_to_string(&hosts).unwrap();
        assert!(
            text.contains("other3.lan") && !text.contains("guest.k5net"),
            "{text}"
        );
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().collect();
        assert_eq!(left.len(), 1, "no temporary file left");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The oneshot's reading of the daemon's block file: taken from a file and folder of
    /// the owner's that no other user can write, and refused otherwise (the folder or
    /// the file group- or world-writable, a link, another owner); a block the judge
    /// refuses writes nothing.
    #[test]
    fn the_block_file_is_taken_only_as_its_owner_wrote_it() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let d = scratch("blockfile");
        let run = d.join("run");
        let hosts = d.join("hosts");
        std::fs::write(&hosts, HOSTS).unwrap();
        let sink = BlockSink {
            path: run.join("hosts.block"),
        };
        let block = render(&[entry("admin", 21)]).unwrap();
        sink.put(&block).unwrap();
        let me = std::fs::metadata(&run).unwrap().uid();
        assert_eq!(
            std::fs::metadata(run.join("hosts.block"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            apply_block_file(&run.join("hosts.block"), me, &hosts, &mesh()),
            Ok(true)
        );
        assert!(
            std::fs::read_to_string(&hosts)
                .unwrap()
                .contains("admin.k5net")
        );
        // Another owner: refused.
        let why = apply_block_file(&run.join("hosts.block"), me + 1, &hosts, &mesh()).unwrap_err();
        assert!(why.contains("not a folder of uid"), "{why}");
        // The file writable by others: refused.
        std::fs::set_permissions(
            run.join("hosts.block"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let why = apply_block_file(&run.join("hosts.block"), me, &hosts, &mesh()).unwrap_err();
        assert!(why.contains("not a regular file of uid"), "{why}");
        std::fs::set_permissions(
            run.join("hosts.block"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        // The folder writable by others: refused.
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o777)).unwrap();
        let why = apply_block_file(&run.join("hosts.block"), me, &hosts, &mesh()).unwrap_err();
        assert!(why.contains("not a folder of uid"), "{why}");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A link in its place: refused.
        std::fs::rename(run.join("hosts.block"), run.join("real")).unwrap();
        std::os::unix::fs::symlink(run.join("real"), run.join("hosts.block")).unwrap();
        assert!(apply_block_file(&run.join("hosts.block"), me, &hosts, &mesh()).is_err());
        std::fs::remove_file(run.join("hosts.block")).unwrap();
        // A block the judge refuses: nothing written.
        sink.put("127.0.0.1 admin.k5net\n").unwrap();
        let before = std::fs::read_to_string(&hosts).unwrap();
        let why = apply_block_file(&run.join("hosts.block"), me, &hosts, &mesh()).unwrap_err();
        assert!(why.contains("not inside the mesh"), "{why}");
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The root writer's judge: each refusal, with its line.
    #[test]
    fn the_judge_takes_mesh_addresses_and_valid_names_and_nothing_else() {
        let m = mesh();
        let ok = "198.18.0.21 admin.k5net\n2001:2:0:15::1 admin.k5net\n";
        assert_eq!(
            judge(ok, &m).unwrap(),
            [
                ("198.18.0.21".parse().unwrap(), "admin".to_string()),
                ("2001:2:0:15::1".parse().unwrap(), "admin".to_string())
            ]
        );
        assert_eq!(judge("", &m).unwrap(), []);
        for (block, line, why) in [
            ("127.0.0.1 admin.k5net\n", 1, "not inside the mesh"),
            ("198.18.1.1 admin.k5net\n", 1, "not inside the mesh"),
            ("2001:db8::1 admin.k5net\n", 1, "not inside the mesh"),
            ("198.18.0.21 localhost\n", 1, "does not end in .k5net"),
            (
                "198.18.0.21 bank.example.com\n",
                1,
                "does not end in .k5net",
            ),
            ("198.18.0.21 Admin.k5net\n", 1, "not a name a roster holds"),
            ("198.18.0.21 a.b.k5net\n", 1, "not a name a roster holds"),
            ("198.18.0.21 .k5net\n", 1, "not a name a roster holds"),
            (
                "198.18.0.21 admin.k5net other.k5net\n",
                1,
                "not one address and one name",
            ),
            (
                &format!("{ok}# a comment\n"),
                3,
                "not one address and one name",
            ),
            (&format!("{ok}\n"), 3, "not one address and one name"),
            (&format!("{ok}{END}\n"), 3, "not one address and one name"),
            (
                "198.18.0.21\tadmin.k5net\n",
                1,
                "not written as the renderer writes it",
            ),
            ("admin admin.k5net\n", 1, "not an IP address"),
            (
                &format!("{ok}198.18.0.22 admin.k5net\n"),
                3,
                "a second IPv4 line for `admin`",
            ),
            (
                &format!("{ok}198.18.0.21 guest.k5net\n"),
                3,
                "198.18.0.21 is `admin`'s too",
            ),
            (
                &format!("{ok}2001:2:0:15::1 guest.k5net\n"),
                3,
                "2001:2:0:15::1 is `admin`'s too",
            ),
            ("198.18.0.21 admin.k5net", 1, "does not end in a newline"),
        ] {
            match judge(block, &m) {
                Err(Refused::Line(n, w)) => {
                    assert_eq!(n, line, "{block:?}: {w}");
                    assert!(w.contains(why), "{block:?}: {w}");
                }
                other => panic!("{block:?}: {other:?}"),
            }
        }
    }
}
