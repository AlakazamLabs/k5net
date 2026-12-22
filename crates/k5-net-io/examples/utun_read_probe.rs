//! A probe of how a utun hands a queued packet over, for a macOS machine whose data loop
//! read 0 bytes from its utun again and again (macOS 26) while another (macOS 27) read
//! packets. Run as root; it changes nothing that outlives it.
//!
//! It does what the daemon split in two does (`k5-net`'s `privileges` and `helper`): a
//! forked child keeps root, opens a utun, gives it `10.0.0.1/32`, brings it up, adds a
//! route to `10.0.0.2/32` through it, and hands the descriptor over a socket pair
//! (`SCM_RIGHTS`, `k5net_io::fdpass`). The parent then, for each way of reading (`readv`
//! of a 4-byte prefix and the packet, as the daemon reads; `read` into one buffer;
//! `recv`; `recvmsg` with `msg_flags`; and `readv` and `read` with larger buffers, up to
//! the daemon's own: a 65535-byte body after the prefix), sends one UDP datagram to `10.0.0.2:9`
//! (the kernel routes it into the utun), waits 300 ms, prints what poll(2) and
//! `FIONREAD` say, reads once, and prints the return value, `errno`, `msg_flags` and
//! the first bytes. It does this first as root, then (with `--user NAME`) after taking
//! that user's ids for good, as the daemon runs (`_k5net`). It also prints the
//! descriptor's flags and receive buffer as the parent has them. At the end it closes
//! the descriptor and the child removes the route.
//!
//!     sudo ./utun_read_probe --user _k5net
//!
//! Build on the Mac: `cargo build --release --locked -p k5-net-io --example utun_read_probe`.

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(probe::main());
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("utun_read_probe: macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
mod probe {
    use std::io;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use k5net_io::fdpass;
    use k5net_io::macos::Utun;
    use k5net_io::macos::route::{RouteForm, add_route, delete_route};
    use k5net_io::route::Prefix;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const ROUTE: &str = "10.0.0.2/32";
    const TARGET: &str = "10.0.0.2:9";

    fn errno() -> String {
        let e = io::Error::last_os_error();
        format!("errno {} ({e})", e.raw_os_error().unwrap_or(0))
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The probe; its exit status.
    pub fn main() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let user = match args.as_slice() {
            [] => None,
            [flag, name] if flag == "--user" => Some(name.clone()),
            _ => {
                eprintln!("usage: utun_read_probe [--user NAME]");
                return 2;
            }
        };
        let os = std::process::Command::new("/usr/bin/sw_vers")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).replace('\n', " "))
            .unwrap_or_default();
        println!("os: {os}");
        println!("euid {}", k5net_io::process::euid());
        if k5net_io::process::euid() != 0 {
            eprintln!("utun_read_probe: run it as root");
            return 2;
        }
        let ids = match user.as_deref().map(k5net_io::process::user_ids) {
            None => None,
            Some(Ok(ids)) => Some(ids),
            Some(Err(e)) => {
                eprintln!("utun_read_probe: the user: {e}");
                return 2;
            }
        };
        let (parent, child) = match UnixStream::pair() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("utun_read_probe: socketpair: {e}");
                return 1;
            }
        };
        match k5net_io::process::fork() {
            Err(e) => {
                eprintln!("utun_read_probe: fork: {e}");
                1
            }
            Ok(k5net_io::process::Forked::Child) => {
                drop(parent);
                helper(&child)
            }
            Ok(k5net_io::process::Forked::Parent(pid)) => {
                drop(child);
                let st = reader(&parent, ids);
                drop(parent);
                let mut status = 0;
                // SAFETY: waits for our own child; `status` lives across the call.
                unsafe { libc::waitpid(pid, &mut status, 0) };
                println!("helper ended, status {status}");
                st
            }
        }
    }

    /// The child: root, as the daemon's helper. Opens and sets up the utun, adds the
    /// route, hands the descriptor over, waits for the parent to close its end, removes
    /// the route.
    fn helper(sock: &UnixStream) -> i32 {
        let set_up = || -> io::Result<(OwnedFd, u32)> {
            let u = Utun::open()?;
            u.set_mtu(1400)?;
            u.set_ipv4(LOCAL, 32)?;
            u.set_up()?;
            let index = u.index()?;
            println!("helper: {} index {index}", u.name());
            Ok((u.into_fd(), index))
        };
        let (fd, index) = match set_up() {
            Ok(x) => x,
            Err(e) => {
                println!("helper: opening the utun: {e}");
                let _ = fdpass::send(sock, b"no", None);
                return 1;
            }
        };
        let prefix: Prefix = ROUTE.parse().expect("a prefix");
        match add_route(&prefix, index, RouteForm::Link) {
            Ok(()) => println!("helper: route {ROUTE} added"),
            Err(e) => println!("helper: route {ROUTE}: {e}"),
        }
        if let Err(e) = fdpass::send(sock, b"ok", Some(fd.as_fd())) {
            println!("helper: sending the descriptor: {e}");
        }
        // The helper keeps no copy of the utun it handed over, as the daemon's.
        drop(fd);
        let mut b = [0u8; 16];
        let _ = fdpass::recv(sock, &mut b);
        match delete_route(&prefix, index, RouteForm::Link) {
            Ok(()) => println!("helper: route {ROUTE} removed"),
            Err(e) => println!("helper: removing route {ROUTE}: {e}"),
        }
        0
    }

    /// The parent: takes the descriptor, reads four ways as root, then (with a user) four
    /// ways as that user.
    fn reader(sock: &UnixStream, ids: Option<(u32, u32)>) -> i32 {
        let mut b = [0u8; 16];
        let fd = match fdpass::recv(sock, &mut b) {
            Ok((_, Some(fd))) => fd,
            Ok((n, None)) => {
                println!("reader: no descriptor ({:?})", &b[..n]);
                return 1;
            }
            Err(e) => {
                println!("reader: receiving the descriptor: {e}");
                return 1;
            }
        };
        // As the daemon's `Utun::from_fd`: non-blocking.
        // SAFETY: F_GETFL and F_SETFL on a descriptor we own; no memory is passed.
        unsafe {
            let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            println!("reader: F_GETFL before {fl:#x}");
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
            println!(
                "reader: F_GETFL after {:#x}",
                libc::fcntl(fd.as_raw_fd(), libc::F_GETFL)
            );
        }
        for (name, opt) in [
            ("SO_RCVBUF", libc::SO_RCVBUF),
            ("SO_RCVLOWAT", libc::SO_RCVLOWAT),
            ("SO_TYPE", libc::SO_TYPE),
        ] {
            let mut v: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `v` and `len` live across the call, `len` is `v`'s size.
            let r = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&raw mut v).cast(),
                    &mut len,
                )
            };
            println!("reader: {name} = {v} (return {r})");
        }
        let udp = match UdpSocket::bind("0.0.0.0:0") {
            Ok(u) => u,
            Err(e) => {
                println!("reader: a UDP socket: {e}");
                return 1;
            }
        };
        rounds(&fd, &udp, "root");
        if let Some((uid, gid)) = ids {
            match k5net_io::process::become_user(uid, gid) {
                Ok(()) => {
                    println!("reader: now uid {uid} gid {gid}");
                    rounds(&fd, &udp, "user");
                }
                Err(e) => println!("reader: becoming uid {uid}: {e}"),
            }
        }
        // Whatever is still queued, drained the daemon's way, to see it go.
        for i in 0..4 {
            let r = way(&fd, Way::Readv(65_535));
            println!("drain {i}: {r}");
        }
        0
    }

    #[derive(Clone, Copy, Debug)]
    enum Way {
        /// `readv` of the prefix and a body buffer of this many bytes (the daemon's:
        /// 65535, `SUPER_LEN` less the virtio header).
        Readv(usize),
        /// `read` into one buffer of this many bytes.
        Read(usize),
        Recv,
        Recvmsg,
    }

    fn rounds(fd: &OwnedFd, udp: &UdpSocket, who: &str) {
        for w in [
            Way::Readv(2048),
            Way::Read(2048),
            Way::Recv,
            Way::Recvmsg,
            Way::Readv(16_384),
            Way::Readv(65_531),
            Way::Readv(65_532),
            Way::Readv(65_535),
            Way::Readv(65_536),
            Way::Read(65_535),
            Way::Read(65_539),
        ] {
            let sent = udp.send_to(b"k5net utun probe", TARGET);
            std::thread::sleep(Duration::from_millis(300));
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd that lives across the call.
            let pr = unsafe { libc::poll(&mut p, 1, 0) };
            let mut avail: libc::c_int = 0;
            // SAFETY: FIONREAD writes one int into `avail`, which lives across the call.
            let fr = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &raw mut avail) };
            println!(
                "{who} {w:?}: sent {sent:?}; poll {pr} revents {:#x}; FIONREAD {avail} (return {fr})",
                p.revents
            );
            println!("{who} {w:?}: {}", way(fd, w));
        }
    }

    /// One read the way `w`: its return value, errno, flags and first bytes.
    fn way(fd: &OwnedFd, w: Way) -> String {
        let raw = fd.as_raw_fd();
        let mut prefix = [0u8; 4];
        let mut big = vec![0u8; 65_540];
        let size = match w {
            Way::Readv(n) | Way::Read(n) => n,
            Way::Recv | Way::Recvmsg => 2048,
        };
        let buf = &mut big[..size];
        let mut flags = 0;
        let n: isize = match w {
            Way::Readv(_) => {
                let iov = [
                    libc::iovec {
                        iov_base: prefix.as_mut_ptr().cast(),
                        iov_len: prefix.len(),
                    },
                    libc::iovec {
                        iov_base: buf.as_mut_ptr().cast(),
                        iov_len: buf.len(),
                    },
                ];
                // SAFETY: two iovecs over `prefix` and `buf`, both borrowed for the call.
                unsafe { libc::readv(raw, iov.as_ptr(), 2) }
            }
            Way::Read(_) => {
                // SAFETY: `buf` is borrowed for the call and is `buf.len()` long.
                unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) }
            }
            Way::Recv => {
                // SAFETY: `buf` is borrowed for the call and is `buf.len()` long.
                unsafe { libc::recv(raw, buf.as_mut_ptr().cast(), buf.len(), 0) }
            }
            Way::Recvmsg => {
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };
                // SAFETY: a zeroed msghdr is a valid "no name, no control" header.
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                // SAFETY: `msg` points at one iovec over `buf`, all live across the call.
                let n = unsafe { libc::recvmsg(raw, &mut msg, 0) };
                flags = msg.msg_flags;
                n
            }
        };
        if n < 0 {
            return format!("return {n}, {}", errno());
        }
        let n = n as usize;
        let shown = match w {
            Way::Readv(_) => {
                let body = n.saturating_sub(4).min(24);
                format!("prefix {} body {}", hex(&prefix), hex(&buf[..body]))
            }
            _ => hex(&buf[..n.min(28)]),
        };
        format!("return {n}, msg_flags {flags:#x}, bytes {shown}")
    }
}
