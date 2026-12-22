//! The macOS root helper: the one part of the daemon that keeps
//! root, so that the loop can run as a user of its own.
//!
//! **The split.** `k5net run --user <name>` on macOS, started as root with a tunnel:
//! before any thread starts, the daemon makes a Unix stream socket pair and forks
//! ([`crate::privileges`]). The child is the helper: it keeps root, holds one end, and
//! does nothing but answer requests on it. The parent becomes the user (its groups, group
//! and user ids, checked: a `setuid(0)` must fail after) and runs everything else: the
//! sockets, the data loop, the control plane, the control socket.
//!
//! **What the helper does, on request, and nothing else:**
//! - [`Request::Open`]: makes a utun, sets its MTU and this machine's tunnel addresses
//!   (a /32 and a /128), brings it up, and hands its descriptor to the loop
//!   (`SCM_RIGHTS`, `k5net_io::fdpass`), keeping no copy: the utun is gone when the loop
//!   closes it (`down`).
//! - [`Request::AddRoute`] and [`Request::DeleteRoute`]: a route through a utun it
//!   opened.
//! - [`Request::Hosts`]: the machines' names block (`crate::names`), sent as a
//!   file's descriptor, put in `/etc/hosts` between k5net's markers, then the system's
//!   name cache flushed. The block is read as untrusted and judged first
//!   (`names::judge`): each line one address inside the mesh and one valid `.k5net`
//!   name, no address of two names; nothing else in the file is changed.
//!
//! **What it refuses** ([`judge`]), before it does anything, answering why:
//! - any address that is not inside the configured mesh (the IPv4 net and the IPv6
//!   prefix, `Config::mesh`), of its own family;
//! - any default route, and any route that is not inside the mesh (a prefix shorter than
//!   the mesh's, or outside it);
//! - a route through any interface but a utun this helper opened;
//! - an MTU outside 1280 to 65535;
//! - a names block the judge refuses, or longer than `names::MAX_FILE`;
//! - a request that does not decode.
//!
//! So a loop that someone took over can make the helper do no more than the daemon
//! itself would: route the mesh's own addresses through its own utun.
//!
//! **The frames** (each with a 2-byte length before it, on the stream; big-endian):
//! - `Open`: `01`, MTU (4), flags (1: bit 0 an IPv4 address, bit 1 an IPv6 address),
//!   the IPv4 address (4), the IPv6 address (16): 26 bytes.
//! - `AddRoute` `02` and `DeleteRoute` `03`: family (1: 4 or 6), the address (16, an
//!   IPv4 one in the first 4), the prefix length (1), the interface index (4): 23 bytes.
//! - `Hosts` `04`: the block's length (4); the block is the file whose descriptor comes
//!   with the frame: 5 bytes.
//! - The answer: code (1: 0 done, 1 refused, 2 failed), the OS error number (4, 0 if
//!   none), then UTF-8 text; a done `Open` carries the utun's descriptor.
//!
//! The judge and the frames are the same on every platform, and tested there; the real
//! system calls (`Os`) are macOS's.

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use k5net_io::{Prefix, RouteError, fdpass};

/// The smallest and largest MTU the helper sets.
pub const MTU_RANGE: (u32, u32) = (1280, 65535);

/// The longest frame either side sends.
const FRAME_MAX: usize = 512;

/// Writes one frame (its length, then it), with `fd` attached, in one `sendmsg`.
fn write_frame(sock: &UnixStream, body: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    if body.len() > FRAME_MAX {
        return Err(io::Error::other("a frame too long"));
    }
    let mut f = (body.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(body);
    let n = fdpass::send(sock, &f, fd)?;
    if n != f.len() {
        return Err(io::Error::other(format!(
            "{n} of a frame's {} bytes went",
            f.len()
        )));
    }
    Ok(())
}

/// Reads one frame and the descriptor that came with it: `None` once the other end is
/// closed between frames.
fn read_frame(mut sock: &UnixStream) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let mut buf = [0u8; 2 + FRAME_MAX];
    let (mut have, fd) = fdpass::recv(sock, &mut buf)?;
    if have == 0 {
        return Ok(None);
    }
    while have < 2 {
        have += read_some(&mut sock, &mut buf[have..2])?;
    }
    let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if len > FRAME_MAX {
        return Err(io::Error::other(format!("a frame of {len} bytes")));
    }
    if have > 2 + len {
        return Err(io::Error::other("bytes past a frame's end"));
    }
    while have < 2 + len {
        have += read_some(&mut sock, &mut buf[have..2 + len])?;
    }
    Ok(Some((buf[2..2 + len].to_vec(), fd)))
}

fn read_some(sock: &mut &UnixStream, buf: &mut [u8]) -> io::Result<usize> {
    match sock.read(buf)? {
        0 => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the other end closed inside a frame",
        )),
        n => Ok(n),
    }
}

/// How long the loop waits for an answer.
const ANSWER_WITHIN: Duration = Duration::from_secs(10);

/// What the loop asks of the helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// A utun with this MTU and these tunnel addresses, up.
    Open {
        /// Its MTU.
        mtu: u32,
        /// Its IPv4 address (a /32), if any.
        v4: Option<Ipv4Addr>,
        /// Its IPv6 address (a /128), if any.
        v6: Option<Ipv6Addr>,
    },
    /// A route to `prefix` through interface `index`.
    AddRoute {
        /// The route's prefix.
        prefix: Prefix,
        /// The interface.
        index: u32,
    },
    /// The route to `prefix` through interface `index` taken away.
    DeleteRoute {
        /// The route's prefix.
        prefix: Prefix,
        /// The interface.
        index: u32,
    },
    /// The names block, `len` bytes, in the file whose descriptor comes with the frame,
    /// put in `/etc/hosts`.
    Hosts {
        /// The block's length.
        len: u32,
    },
}

/// The helper's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Done.
    Done,
    /// Refused by [`judge`], or not decoded: why.
    Refused(String),
    /// The system call failed: its error number (0 if none) and what it said.
    Failed(i32, String),
}

impl Request {
    /// The request's frame (module documentation).
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Request::Open { mtu, v4, v6 } => {
                let mut f = vec![1];
                f.extend_from_slice(&mtu.to_be_bytes());
                f.push(u8::from(v4.is_some()) | (u8::from(v6.is_some()) << 1));
                f.extend_from_slice(&v4.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
                f.extend_from_slice(&v6.unwrap_or(Ipv6Addr::UNSPECIFIED).octets());
                f
            }
            Request::AddRoute { prefix, index } | Request::DeleteRoute { prefix, index } => {
                let mut f = vec![if matches!(self, Request::AddRoute { .. }) {
                    2
                } else {
                    3
                }];
                let mut a = [0u8; 16];
                match prefix.addr() {
                    IpAddr::V4(v) => {
                        f.push(4);
                        a[..4].copy_from_slice(&v.octets());
                    }
                    IpAddr::V6(v) => {
                        f.push(6);
                        a = v.octets();
                    }
                }
                f.extend_from_slice(&a);
                f.push(prefix.length());
                f.extend_from_slice(&index.to_be_bytes());
                f
            }
            Request::Hosts { len } => {
                let mut f = vec![4];
                f.extend_from_slice(&len.to_be_bytes());
                f
            }
        }
    }

    /// A frame read back: `None` for anything that is not exactly one request.
    pub fn decode(f: &[u8]) -> Option<Request> {
        match (f.first()?, f.len()) {
            (1, 26) => {
                let mtu = u32::from_be_bytes(f[1..5].try_into().ok()?);
                let flags = f[5];
                if flags & !3 != 0 {
                    return None;
                }
                let v4: [u8; 4] = f[6..10].try_into().ok()?;
                let v6: [u8; 16] = f[10..26].try_into().ok()?;
                Some(Request::Open {
                    mtu,
                    v4: (flags & 1 != 0).then(|| Ipv4Addr::from(v4)),
                    v6: (flags & 2 != 0).then(|| Ipv6Addr::from(v6)),
                })
            }
            (2 | 3, 23) => {
                let a: [u8; 16] = f[2..18].try_into().ok()?;
                let addr = match f[1] {
                    4 => {
                        if a[4..].iter().any(|b| *b != 0) {
                            return None;
                        }
                        IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
                    }
                    6 => IpAddr::V6(Ipv6Addr::from(a)),
                    _ => return None,
                };
                let prefix = Prefix::new(addr, f[18])?;
                let index = u32::from_be_bytes(f[19..23].try_into().ok()?);
                Some(if f[0] == 2 {
                    Request::AddRoute { prefix, index }
                } else {
                    Request::DeleteRoute { prefix, index }
                })
            }
            (4, 5) => Some(Request::Hosts {
                len: u32::from_be_bytes(f[1..5].try_into().ok()?),
            }),
            _ => None,
        }
    }
}

impl Answer {
    /// The answer's frame.
    pub fn encode(&self) -> Vec<u8> {
        let (code, errno, text) = match self {
            Answer::Done => (0u8, 0i32, ""),
            Answer::Refused(t) => (1, 0, t.as_str()),
            Answer::Failed(e, t) => (2, *e, t.as_str()),
        };
        let mut f = vec![code];
        f.extend_from_slice(&errno.to_be_bytes());
        let mut end = text.len().min(400);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        f.extend_from_slice(&text.as_bytes()[..end]);
        f
    }

    /// An answer's frame read back.
    pub fn decode(f: &[u8]) -> Option<Answer> {
        if f.len() < 5 {
            return None;
        }
        let errno = i32::from_be_bytes(f[1..5].try_into().ok()?);
        let text = String::from_utf8_lossy(&f[5..]).into_owned();
        match f[0] {
            0 => Some(Answer::Done),
            1 => Some(Answer::Refused(text)),
            2 => Some(Answer::Failed(errno, text)),
            _ => None,
        }
    }
}

/// Whether `inner` lies wholly inside one of `mesh`'s prefixes of its family.
fn inside(mesh: &[Prefix], inner: &Prefix) -> bool {
    mesh.iter().any(|m| {
        m.is_ipv6() == inner.is_ipv6() && inner.length() >= m.length() && m.contains(inner.addr())
    })
}

/// The helper's rules (module documentation): `Ok` if `r` may be done, given the mesh's
/// prefixes and the indexes of the utuns this helper opened.
pub fn judge(mesh: &[Prefix], opened: &[u32], r: &Request) -> Result<(), String> {
    match *r {
        Request::Open { mtu, v4, v6 } => {
            if mtu < MTU_RANGE.0 || mtu > MTU_RANGE.1 {
                return Err(format!(
                    "an MTU of {mtu}: only {} to {}",
                    MTU_RANGE.0, MTU_RANGE.1
                ));
            }
            if v4.is_none() && v6.is_none() {
                return Err("a tunnel with no address".into());
            }
            for a in v4.map(IpAddr::V4).into_iter().chain(v6.map(IpAddr::V6)) {
                if !inside(mesh, &Prefix::host(a)) {
                    return Err(format!("the address {a} is outside the mesh"));
                }
            }
            Ok(())
        }
        Request::AddRoute { prefix, index } | Request::DeleteRoute { prefix, index } => {
            if prefix.is_default() || prefix.length() == 0 {
                return Err(format!("{prefix} is a default route"));
            }
            if !inside(mesh, &prefix) {
                return Err(format!("the route {prefix} is outside the mesh"));
            }
            if !opened.contains(&index) {
                return Err(format!(
                    "interface {index} is not a utun this helper opened"
                ));
            }
            Ok(())
        }
        // The block itself is judged once it is read from its file (`handle`).
        Request::Hosts { len } => {
            if u64::from(len) > crate::names::MAX_FILE {
                return Err(format!("a names block of {len} bytes"));
            }
            Ok(())
        }
    }
}

/// The system calls the helper makes: macOS's (`Os`), or a test's.
pub trait System {
    /// A utun, set up and brought up: its descriptor and interface index.
    fn open(
        &mut self,
        mtu: u32,
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    ) -> io::Result<(OwnedFd, u32)>;
    /// A route to `p` through `index`.
    fn add_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError>;
    /// The route to `p` through `index` taken away.
    fn delete_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError>;
    /// The names block (judged already) put in the hosts file against `mesh`, and the
    /// system's name cache flushed.
    fn hosts(&mut self, block: &str, mesh: &[Prefix]) -> io::Result<()>;
}

/// An error number for a route error, for the answer (`RouteError::from_errno` reads it
/// back).
fn route_errno(e: &RouteError) -> i32 {
    match e {
        RouteError::Exists => 17,
        RouteError::NotFound => 3,
        RouteError::Permission => 1,
        RouteError::NoDevice => 6,
        RouteError::Kernel(n) => *n,
        RouteError::Io(e) => e.raw_os_error().unwrap_or(5),
        RouteError::Invalid(_) | RouteError::Malformed(_) => 22,
        RouteError::NoReply => 60,
    }
}

/// One request's frame answered: judged, then done on `sys`. The answer, and the
/// descriptor to send with it (a done `Open`'s).
pub fn handle(
    mesh: &[Prefix],
    opened: &mut Vec<u32>,
    sys: &mut impl System,
    frame: &[u8],
    with: Option<OwnedFd>,
) -> (Answer, Option<OwnedFd>) {
    let Some(r) = Request::decode(frame) else {
        return (
            Answer::Refused(format!(
                "a frame of {} bytes that is no request",
                frame.len()
            )),
            None,
        );
    };
    if let Err(why) = judge(mesh, opened, &r) {
        return (Answer::Refused(why), None);
    }
    match r {
        Request::Open { mtu, v4, v6 } => match sys.open(mtu, v4, v6) {
            Ok((fd, index)) => {
                if opened.iter().all(|i| *i != index) {
                    opened.push(index);
                }
                (Answer::Done, Some(fd))
            }
            Err(e) => (
                Answer::Failed(e.raw_os_error().unwrap_or(0), e.to_string()),
                None,
            ),
        },
        Request::AddRoute { prefix, index } => match sys.add_route(&prefix, index) {
            Ok(()) => (Answer::Done, None),
            Err(e) => (Answer::Failed(route_errno(&e), e.to_string()), None),
        },
        Request::DeleteRoute { prefix, index } => match sys.delete_route(&prefix, index) {
            Ok(()) => (Answer::Done, None),
            Err(e) => (Answer::Failed(route_errno(&e), e.to_string()), None),
        },
        Request::Hosts { len } => {
            let block = match read_block(with, len) {
                Ok(b) => b,
                Err(why) => return (Answer::Refused(why), None),
            };
            if let Err(r) = crate::names::judge(&block, mesh) {
                return (Answer::Refused(format!("the names block: {r}")), None);
            }
            match sys.hosts(&block, mesh) {
                Ok(()) => (Answer::Done, None),
                Err(e) => (
                    Answer::Failed(e.raw_os_error().unwrap_or(0), e.to_string()),
                    None,
                ),
            }
        }
    }
}

/// A `Hosts` request's block: exactly `len` bytes (at most `names::MAX_FILE`) of UTF-8
/// from the start of the file that came with the frame.
fn read_block(with: Option<OwnedFd>, len: u32) -> Result<String, String> {
    use std::io::{Read as _, Seek as _};
    let fd = with.ok_or("a names block with no file")?;
    if u64::from(len) > crate::names::MAX_FILE {
        return Err(format!("a names block of {len} bytes"));
    }
    let mut f = std::fs::File::from(fd);
    f.rewind()
        .map_err(|e| format!("the names block's file: {e}"))?;
    let mut b = vec![0u8; len as usize];
    f.read_exact(&mut b)
        .map_err(|e| format!("the names block's file: {e}"))?;
    String::from_utf8(b).map_err(|_| "the names block is not UTF-8 text".into())
}

/// The helper's loop: answers each request on `sock` until the loop's end is closed (a
/// read of nothing, or an error) or the process that forked it is gone. Each refusal is
/// logged.
pub fn serve(sock: &UnixStream, mesh: &[Prefix], sys: &mut impl System) -> io::Result<()> {
    let parent = std::os::unix::process::parent_id();
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut opened = Vec::new();
    loop {
        let frame = match read_frame(sock) {
            Ok(None) => return Ok(()),
            Ok(Some((frame, with))) => (frame, with),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if std::os::unix::process::parent_id() != parent {
                    return Ok(());
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let (frame, with) = frame;
        let (answer, fd) = handle(mesh, &mut opened, sys, &frame, with);
        if let Answer::Refused(why) = &answer {
            // The log file may have been rotated since the fork: the loop opened the new
            // one on SIGHUP, the helper opens it here (an error leaves the old one).
            let _ = crate::log::reopen();
            crate::log::warn("helper-refused", &[("why", why)]);
        }
        write_frame(sock, &answer.encode(), fd.as_ref().map(|f| f.as_fd()))?;
        // The helper keeps no copy of a utun it handed over.
        drop(fd);
    }
}

/// The loop's end of the helper: one request at a time.
pub struct Helper {
    sock: UnixStream,
}

impl Helper {
    /// The loop's end of the socket pair.
    pub fn new(sock: UnixStream) -> io::Result<Helper> {
        sock.set_read_timeout(Some(ANSWER_WITHIN))?;
        Ok(Helper { sock })
    }

    /// Sends `r` and waits for its answer.
    pub fn call(&self, r: &Request) -> io::Result<(Answer, Option<OwnedFd>)> {
        self.call_with(r, None)
    }

    /// Sends `r` with `fd` attached and waits for its answer.
    fn call_with(
        &self,
        r: &Request,
        fd: Option<BorrowedFd<'_>>,
    ) -> io::Result<(Answer, Option<OwnedFd>)> {
        write_frame(&self.sock, &r.encode(), fd)?;
        let (frame, fd) =
            read_frame(&self.sock)?.ok_or_else(|| io::Error::other("the root helper is gone"))?;
        let answer = Answer::decode(&frame)
            .ok_or_else(|| io::Error::other("the helper's answer did not decode"))?;
        Ok((answer, fd))
    }

    /// The names block put in `/etc/hosts` by the helper: written to a file of the loop's
    /// own (made and unlinked at once, so no path names it), whose descriptor goes with
    /// the frame.
    pub fn hosts(&self, block: &str) -> Result<(), String> {
        use std::io::{Seek as _, Write as _};
        let mut n = [0u8; 8];
        crate::random::os_random(&mut n).map_err(|e| format!("the generator: {e}"))?;
        let path = std::env::temp_dir().join(format!("k5net-names-{}", crate::hex::encode(&n)));
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let _ = std::fs::remove_file(&path);
        f.write_all(block.as_bytes())
            .and_then(|()| f.rewind())
            .map_err(|e| format!("the names block's file: {e}"))?;
        let len = u32::try_from(block.len()).map_err(|_| "a names block too long".to_string())?;
        match self
            .call_with(&Request::Hosts { len }, Some(f.as_fd()))
            .map_err(|e| format!("the root helper: {e}"))?
        {
            (Answer::Done, _) => Ok(()),
            (Answer::Refused(why), _) => Err(format!("the root helper refused: {why}")),
            (Answer::Failed(_, why), _) => Err(format!("the root helper: {why}")),
        }
    }

    /// A utun from the helper: its descriptor.
    pub fn open(
        &self,
        mtu: u32,
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    ) -> io::Result<OwnedFd> {
        match self.call(&Request::Open { mtu, v4, v6 })? {
            (Answer::Done, Some(fd)) => Ok(fd),
            (Answer::Done, None) => Err(io::Error::other("the helper sent no utun")),
            (Answer::Refused(why), _) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("the root helper refused: {why}"),
            )),
            (Answer::Failed(n, why), _) => Err(if n > 0 {
                io::Error::from_raw_os_error(n)
            } else {
                io::Error::other(format!("the root helper: {why}"))
            }),
        }
    }

    /// A route added or taken away through the helper.
    pub fn route(&self, add: bool, prefix: &Prefix, index: u32) -> Result<(), RouteError> {
        let r = if add {
            Request::AddRoute {
                prefix: *prefix,
                index,
            }
        } else {
            Request::DeleteRoute {
                prefix: *prefix,
                index,
            }
        };
        match self.call(&r).map_err(RouteError::Io)? {
            (Answer::Done, _) => Ok(()),
            (Answer::Refused(_), _) => Err(RouteError::Invalid(
                "refused by the root helper: a route outside the mesh, a default route, or \
                 another interface",
            )),
            (Answer::Failed(n, _), _) => Err(RouteError::from_errno(n)),
        }
    }
}

static HELPER: OnceLock<Mutex<Helper>> = OnceLock::new();

/// Makes `h` the process's helper: from now on the utun and the routes go through it.
pub fn install(h: Helper) -> Result<(), &'static str> {
    HELPER
        .set(Mutex::new(h))
        .map_err(|_| "a helper is already installed")
}

/// The process's helper, if the daemon split.
pub fn installed() -> Option<&'static Mutex<Helper>> {
    HELPER.get()
}

/// macOS's system calls, as root.
#[cfg(target_os = "macos")]
pub struct Os;

#[cfg(target_os = "macos")]
impl System for Os {
    fn open(
        &mut self,
        mtu: u32,
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    ) -> io::Result<(OwnedFd, u32)> {
        let u = k5net_io::macos::Utun::open()?;
        u.set_mtu(mtu)?;
        if let Some(a) = v4 {
            u.set_ipv4(a, 32)?;
        }
        if let Some(a) = v6 {
            u.set_ipv6(a, 128)?;
        }
        u.set_up()?;
        let index = u.index()?;
        Ok((u.into_fd(), index))
    }

    fn add_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError> {
        k5net_io::macos::route::add_route(p, index, k5net_io::macos::route::RouteForm::Link)
    }

    fn delete_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError> {
        k5net_io::macos::route::delete_route(p, index, k5net_io::macos::route::RouteForm::Link)
    }

    fn hosts(&mut self, block: &str, mesh: &[Prefix]) -> io::Result<()> {
        crate::names::apply(
            std::path::Path::new(crate::config::SYSTEM_HOSTS),
            block,
            mesh,
            &mut || {},
        )
        .map_err(io::Error::other)?;
        flush_name_cache();
        Ok(())
    }
}

/// macOS's name cache flushed, so that a changed hosts file is read at the next lookup:
/// `dscacheutil -flushcache`, then mDNSResponder told to reload (`killall -HUP`). A
/// failure of either is logged and changes nothing else (the file is written).
#[cfg(target_os = "macos")]
pub fn flush_name_cache() {
    for (prog, args) in [
        ("/usr/bin/dscacheutil", &["-flushcache"][..]),
        ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
    ] {
        match std::process::Command::new(prog).args(args).status() {
            Ok(s) if s.success() => {}
            Ok(s) => crate::log::warn(
                "names-cache-flush",
                &[("program", &prog), ("why", &format!("it ended {s}"))],
            ),
            Err(e) => crate::log::warn(
                "names-cache-flush",
                &[("program", &prog), ("why", &e.to_string())],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn mesh() -> Vec<Prefix> {
        vec![p("10.99.0.0/16"), p("fd12:3456:789a::/48")]
    }

    fn route(s: &str, index: u32) -> Request {
        Request::AddRoute {
            prefix: p(s),
            index,
        }
    }

    #[test]
    fn the_mesh_routes_through_its_own_utun_are_allowed() {
        let m = mesh();
        for r in [
            route("10.99.0.0/16", 7),
            route("10.99.3.0/24", 7),
            route("10.99.0.4/32", 7),
            route("fd12:3456:789a::/48", 7),
            route("fd12:3456:789a:4::/64", 7),
            Request::DeleteRoute {
                prefix: p("10.99.0.0/16"),
                index: 7,
            },
            Request::Open {
                mtu: 1400,
                v4: Some("10.99.0.3".parse().unwrap()),
                v6: Some("fd12:3456:789a:3::1".parse().unwrap()),
            },
        ] {
            assert_eq!(judge(&m, &[7], &r), Ok(()), "{r:?}");
        }
    }

    #[test]
    fn a_default_route_or_one_outside_the_mesh_is_refused() {
        let m = mesh();
        for (r, want) in [
            (route("0.0.0.0/0", 7), "default route"),
            (route("::/0", 7), "default route"),
            (route("0.0.0.0/1", 7), "outside the mesh"),
            (route("128.0.0.0/1", 7), "outside the mesh"),
            (route("10.0.0.0/8", 7), "outside the mesh"),
            (route("10.98.0.0/16", 7), "outside the mesh"),
            (route("192.168.1.0/24", 7), "outside the mesh"),
            (route("fd12:3456::/32", 7), "outside the mesh"),
            (route("2000::/3", 7), "outside the mesh"),
            (route("fd12:3456:789b::/48", 7), "outside the mesh"),
            // Wider than the mesh, though it starts inside it.
            (route("fd12:3456:789a::/47", 7), "outside the mesh"),
            (route("10.99.1.0/24", 8), "not a utun this helper opened"),
            (
                Request::DeleteRoute {
                    prefix: p("0.0.0.0/0"),
                    index: 7,
                },
                "default route",
            ),
        ] {
            let e = judge(&m, &[7], &r).unwrap_err();
            assert!(e.contains(want), "{r:?}: {e}");
        }
    }

    #[test]
    fn an_address_outside_the_mesh_or_a_bad_mtu_is_refused() {
        let m = mesh();
        let v4 = |s: &str| Some(s.parse::<Ipv4Addr>().unwrap());
        let v6 = |s: &str| Some(s.parse::<Ipv6Addr>().unwrap());
        for (r, want) in [
            (
                Request::Open {
                    mtu: 1400,
                    v4: v4("192.168.1.5"),
                    v6: None,
                },
                "outside the mesh",
            ),
            (
                Request::Open {
                    mtu: 1400,
                    v4: v4("10.99.0.3"),
                    v6: v6("2001:db8::1"),
                },
                "outside the mesh",
            ),
            (
                Request::Open {
                    mtu: 1400,
                    v4: None,
                    v6: None,
                },
                "no address",
            ),
            (
                Request::Open {
                    mtu: 576,
                    v4: v4("10.99.0.3"),
                    v6: None,
                },
                "MTU",
            ),
        ] {
            let e = judge(&m, &[], &r).unwrap_err();
            assert!(e.contains(want), "{r:?}: {e}");
        }
        // With no mesh at all, nothing is allowed.
        assert!(judge(&[], &[7], &route("10.99.0.0/16", 7)).is_err());
    }

    #[test]
    fn frames_go_and_come_back_and_others_do_not_decode() {
        for r in [
            route("10.99.0.0/16", 7),
            Request::DeleteRoute {
                prefix: p("fd12:3456:789a::/48"),
                index: 9,
            },
            Request::Open {
                mtu: 1400,
                v4: Some("10.99.0.3".parse().unwrap()),
                v6: None,
            },
            Request::Open {
                mtu: 9000,
                v4: None,
                v6: Some("fd12:3456:789a:3::1".parse().unwrap()),
            },
        ] {
            let f = r.encode();
            assert_eq!(Request::decode(&f), Some(r), "{f:02x?}");
            // One byte more or less is no request.
            assert_eq!(Request::decode(&f[..f.len() - 1]), None);
            let mut longer = f.clone();
            longer.push(0);
            assert_eq!(Request::decode(&longer), None);
        }
        assert_eq!(Request::decode(&[]), None);
        assert_eq!(Request::decode(&[9; 23]), None);
        // An IPv4 route with bytes past the address, an unknown family, open flags.
        let mut f = route("10.99.0.0/16", 7).encode();
        f[10] = 1;
        assert_eq!(Request::decode(&f), None);
        let mut f = route("10.99.0.0/16", 7).encode();
        f[1] = 5;
        assert_eq!(Request::decode(&f), None);
        let mut f = Request::Open {
            mtu: 1400,
            v4: None,
            v6: None,
        }
        .encode();
        f[5] = 4;
        assert_eq!(Request::decode(&f), None);
        for a in [
            Answer::Done,
            Answer::Refused("why".into()),
            Answer::Failed(17, "exists".into()),
        ] {
            assert_eq!(Answer::decode(&a.encode()), Some(a));
        }
        assert_eq!(Answer::decode(&[0, 0, 0]), None);
        assert_eq!(Answer::decode(&[3, 0, 0, 0, 0]), None);
    }

    /// A stand-in system: a pipe for the utun, and the calls it was asked to make.
    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        pipes: Vec<std::io::PipeReader>,
    }

    impl System for Fake {
        fn open(
            &mut self,
            mtu: u32,
            _v4: Option<Ipv4Addr>,
            _v6: Option<Ipv6Addr>,
        ) -> io::Result<(OwnedFd, u32)> {
            self.calls.push(format!("open {mtu}"));
            let (r, w) = std::io::pipe()?;
            // Each utun its own interface index: 7, then 8 (a reopen's).
            let index = 7 + self.pipes.len() as u32;
            self.pipes.push(r);
            Ok((w.into(), index))
        }

        fn add_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError> {
            self.calls.push(format!("add {p} {index}"));
            if p.length() == 24 {
                return Err(RouteError::Exists);
            }
            Ok(())
        }

        fn delete_route(&mut self, p: &Prefix, index: u32) -> Result<(), RouteError> {
            self.calls.push(format!("delete {p} {index}"));
            Ok(())
        }

        fn hosts(&mut self, block: &str, _mesh: &[Prefix]) -> io::Result<()> {
            self.calls.push(format!("hosts {}", block.lines().count()));
            Ok(())
        }
    }

    /// The helper on a thread with a stand-in system, the loop's end through the same
    /// socket pair and frames as the split: the utun's descriptor crosses, the routes are
    /// judged, and a refused request makes no call at all.
    /// The names block through the pair: its file's descriptor crosses with the
    /// frame; a block the judge takes is handed to the system, once; one with an address
    /// outside the mesh, a name that is not a roster's, or one address for two names is
    /// refused, and the system is asked nothing; a `Hosts` frame with no file is refused.
    #[test]
    fn the_names_block_crosses_the_pair_and_is_judged_before_anything_is_written() {
        let (loop_end, helper_end) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            let mut sys = Fake::default();
            serve(&helper_end, &mesh(), &mut sys).unwrap();
            sys
        });
        let h = Helper::new(loop_end).unwrap();
        h.hosts("10.99.0.21 admin.k5net\nfd12:3456:789a:15::1 admin.k5net\n")
            .unwrap();
        for (block, why) in [
            ("127.0.0.1 admin.k5net\n", "not inside the mesh"),
            ("10.99.0.21 bank.example.com\n", "does not end in .k5net"),
            (
                "10.99.0.21 admin.k5net\n10.99.0.21 guest.k5net\n",
                "`admin`'s too",
            ),
        ] {
            let e = h.hosts(block).unwrap_err();
            assert!(e.contains("refused") && e.contains(why), "{block:?}: {e}");
        }
        let (a, _) = h.call(&Request::Hosts { len: 10 }).unwrap();
        assert!(
            matches!(&a, Answer::Refused(w) if w.contains("no file")),
            "{a:?}"
        );
        drop(h);
        let sys = served.join().unwrap();
        assert_eq!(sys.calls, ["hosts 2"], "the refused ones asked nothing");
    }

    #[test]
    fn the_loop_gets_its_utun_and_routes_and_refusals_through_the_pair() {
        let (loop_end, helper_end) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            let mut sys = Fake::default();
            serve(&helper_end, &mesh(), &mut sys).unwrap();
            sys
        });
        let h = Helper::new(loop_end).unwrap();
        // A route before any utun is open: refused, not made.
        assert!(matches!(
            h.route(true, &p("10.99.0.0/16"), 7),
            Err(RouteError::Invalid(_))
        ));
        let fd = h
            .open(1400, Some("10.99.0.3".parse().unwrap()), None)
            .unwrap();
        let mut w = std::fs::File::from(fd);
        w.write_all(b"packet").unwrap();
        drop(w);
        h.route(true, &p("10.99.0.0/16"), 7).unwrap();
        assert!(matches!(
            h.route(true, &p("10.99.3.0/24"), 7),
            Err(RouteError::Exists)
        ));
        for (prefix, index) in [("0.0.0.0/0", 7), ("192.168.0.0/16", 7), ("10.99.0.0/16", 3)] {
            assert!(
                matches!(
                    h.route(true, &p(prefix), index),
                    Err(RouteError::Invalid(_))
                ),
                "{prefix} via {index}"
            );
        }
        let refused = h.open(1400, Some("192.168.1.5".parse().unwrap()), None);
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        h.route(false, &p("10.99.0.0/16"), 7).unwrap();
        // A frame that is no request is refused, answered all the same.
        write_frame(&h.sock, &[2, 4], None).unwrap();
        let (frame, _) = read_frame(&h.sock).unwrap().unwrap();
        assert!(matches!(Answer::decode(&frame), Some(Answer::Refused(_))));
        drop(h);
        let sys = served.join().unwrap();
        assert_eq!(
            sys.calls,
            [
                "open 1400",
                "add 10.99.0.0/16 7",
                "add 10.99.3.0/24 7",
                "delete 10.99.0.0/16 7"
            ]
        );
        // The utun's descriptor crossed: what the loop wrote reached the helper's side.
        let mut got = String::new();
        let mut r = sys.pipes.into_iter().next().unwrap();
        r.read_to_string(&mut got).unwrap();
        assert_eq!(got, "packet");
    }

    /// A reopen (the data loop's `tun-reopened`) through the pair is the helper's
    /// existing `Open` and `AddRoute`, nothing more: a second utun is made and handed
    /// over, the mesh's routes go through its new index, and everything the helper
    /// refused before it still refuses (a default route, a route outside the mesh, an
    /// index it never opened, an address outside the mesh).
    #[test]
    fn a_reopen_is_a_second_open_and_its_routes_and_nothing_else() {
        let (loop_end, helper_end) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            let mut sys = Fake::default();
            serve(&helper_end, &mesh(), &mut sys).unwrap();
            sys
        });
        let h = Helper::new(loop_end).unwrap();
        let addr = Some("10.99.0.3".parse().unwrap());
        drop(h.open(1400, addr, None).unwrap());
        h.route(true, &p("10.99.0.0/16"), 7).unwrap();
        // The reopen.
        drop(h.open(1400, addr, None).unwrap());
        h.route(true, &p("10.99.0.0/16"), 8).unwrap();
        for (prefix, index) in [("0.0.0.0/0", 8), ("192.168.0.0/16", 8), ("10.99.0.0/16", 9)] {
            assert!(
                matches!(
                    h.route(true, &p(prefix), index),
                    Err(RouteError::Invalid(_))
                ),
                "{prefix} via {index}"
            );
        }
        let refused = h.open(1400, Some("192.168.1.5".parse().unwrap()), None);
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        drop(h);
        let sys = served.join().unwrap();
        assert_eq!(
            sys.calls,
            [
                "open 1400",
                "add 10.99.0.0/16 7",
                "open 1400",
                "add 10.99.0.0/16 8"
            ]
        );
    }
}
