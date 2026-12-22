//! A descriptor carried with bytes over a Unix socket (`SCM_RIGHTS`), Linux and macOS:
//! how the macOS root helper hands the loop the utun it opened (`k5-net`'s `helper`,
//! ).
//!
//! [`send`] sends bytes (one `sendmsg`) with at most one descriptor. [`recv`] takes bytes
//! (one `recvmsg`) and the descriptor that came with them, if any. More than one at once
//! is refused (every one closed), and so is control data that was cut short
//! (`MSG_CTRUNC`): a descriptor may have been lost on the way. Each descriptor received
//! is close-on-exec. The socket may be a datagram or a stream socket.

use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Room for the control message of one descriptor, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct Space([u8; 64]);

fn int_len() -> u32 {
    size_of::<RawFd>() as u32
}

/// Sends `data` on `sock` in one `sendmsg`, with `fd` attached if one is given: how many
/// bytes went.
pub fn send(sock: &impl AsRawFd, data: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut space = Space([0; 64]);
    // SAFETY: a zeroed msghdr is a valid "no name, no control" header.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    if let Some(fd) = fd {
        // SAFETY: CMSG_SPACE only computes a length.
        let len = unsafe { libc::CMSG_SPACE(int_len()) } as usize;
        if len > size_of_val(&space.0) {
            return Err(io::Error::other("no room for the control message"));
        }
        msg.msg_control = space.0.as_mut_ptr().cast();
        msg.msg_controllen = len as _;
        // SAFETY: msg_control points at `len` zeroed, aligned bytes, enough for one
        // header (checked above), so the first header is in bounds and its data has room
        // for one descriptor.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null() {
                return Err(io::Error::other("no room for the control message"));
            }
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(int_len()) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd.as_raw_fd());
        }
    }
    // SAFETY: msg and everything it points at live across the call.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Takes bytes from `sock` into `buf` in one `recvmsg`: how many, and the descriptor
/// that came with them if any (module documentation for what is refused).
pub fn recv(sock: &impl AsRawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut space = Space([0; 64]);
    // SAFETY: as in `send`.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = space.0.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&space.0) as _;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: msg and the buffers it points at live across the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut got: Vec<OwnedFd> = Vec::new();
    // SAFETY: the kernel filled msg_controllen bytes of `space`; the CMSG macros walk
    // only within them, and each descriptor read is one the kernel gave this process.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let bytes = ((*c).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                for i in 0..bytes / size_of::<RawFd>() {
                    let fd = std::ptr::read_unaligned(data.add(i));
                    got.push(OwnedFd::from_raw_fd(fd));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other(
            "the control data was cut short: a descriptor may have been lost",
        ));
    }
    if got.len() > 1 {
        return Err(io::Error::other(format!(
            "{} descriptors with one datagram: at most one is taken",
            got.len()
        )));
    }
    let fd = got.pop();
    if let Some(f) = &fd {
        set_cloexec(f)?;
    }
    Ok((n as usize, fd))
}

fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor this process owns.
    let r = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[test]
    fn a_pipe_end_crosses_and_still_works() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let (mut r, w) = std::io::pipe().unwrap();
        assert_eq!(send(&a, b"open", Some(w.as_fd())).unwrap(), 4);
        drop(w);
        let mut buf = [0u8; 16];
        let (n, fd) = recv(&b, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"open");
        let mut w2 = std::fs::File::from(fd.expect("a descriptor"));
        w2.write_all(b"through").unwrap();
        drop(w2);
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        assert_eq!(s, "through");
    }

    #[test]
    fn a_datagram_without_one_gives_none() {
        let (a, b) = UnixDatagram::pair().unwrap();
        send(&a, b"route", None).unwrap();
        let mut buf = [0u8; 16];
        let (n, fd) = recv(&b, &mut buf).unwrap();
        assert_eq!((&buf[..n], fd.is_none()), (&b"route"[..], true));
    }

    #[test]
    fn a_received_descriptor_is_close_on_exec() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let (_r, w) = std::io::pipe().unwrap();
        send(&a, b"x", Some(w.as_fd())).unwrap();
        let (_, fd) = recv(&b, &mut [0u8; 4]).unwrap();
        let fd = fd.unwrap();
        // SAFETY: reading the flags of a descriptor this test owns.
        let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(fl & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    }
}
