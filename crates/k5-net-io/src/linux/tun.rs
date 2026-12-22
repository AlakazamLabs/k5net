//! The Linux TUN device: `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`, optionally with
//! `IFF_MULTI_QUEUE` and one queue per lane thread, with the offloads negotiated once.

use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

use libc::{c_int, c_uint};

use super::sys::{self, IfReq, IfReqOp, In6IfReq};
use crate::batch::{PacketSink, PacketSource, WriteReport, write_packets};
use crate::gro::{Coalescer, GroConfig, Packets};
use crate::vnet::VNET_HDR_LEN;

// linux/if_tun.h: TUNSETIFF flags and TUN_F_* offloads.
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const IFF_VNET_HDR: u16 = 0x4000;
const IFF_MULTI_QUEUE: u16 = 0x0100;
const TUN_F_CSUM: c_uint = 0x01;
const TUN_F_TSO4: c_uint = 0x02;
const TUN_F_TSO6: c_uint = 0x04;
const TUN_F_USO4: c_uint = 0x20;
const TUN_F_USO6: c_uint = 0x40;

/// The offloads a TUN device accepted (`TUNSETOFFLOAD`). Everything the crate does
/// with the device follows this record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offloads {
    /// `TUN_F_CSUM`: packets may come with a partial checksum (`NEEDS_CSUM`).
    pub csum: bool,
    /// `TUN_F_TSO4`: TCP over IPv4 may come as super-packets.
    pub tso4: bool,
    /// `TUN_F_TSO6`: TCP over IPv6 may come as super-packets.
    pub tso6: bool,
    /// `TUN_F_USO4 | TUN_F_USO6` (the kernel accepts them only together): UDP may come as
    /// super-packets.
    pub uso: bool,
}

impl Offloads {
    /// None.
    pub const NONE: Offloads = Offloads {
        csum: false,
        tso4: false,
        tso6: false,
        uso: false,
    };
    /// Every one k5net uses: CSUM, TSO4, TSO6, USO4 and USO6.
    pub const FULL: Offloads = Offloads {
        csum: true,
        tso4: true,
        tso6: true,
        uso: true,
    };
    /// The sets tried, in order, until one is accepted: all of them, then without USO
    /// (kernels before 6.2), then the checksum only, then none.
    pub const LADDER: [Offloads; 4] = [
        Offloads::FULL,
        Offloads {
            uso: false,
            ..Offloads::FULL
        },
        Offloads {
            csum: true,
            ..Offloads::NONE
        },
        Offloads::NONE,
    ];

    /// The `TUN_F_*` bits.
    pub fn bits(self) -> c_uint {
        let mut f = 0;
        if self.csum {
            f |= TUN_F_CSUM;
        }
        if self.tso4 {
            f |= TUN_F_TSO4;
        }
        if self.tso6 {
            f |= TUN_F_TSO6;
        }
        if self.uso {
            f |= TUN_F_USO4 | TUN_F_USO6;
        }
        f
    }

    /// Only the offloads in both.
    pub fn and(self, o: Offloads) -> Offloads {
        Offloads {
            csum: self.csum && o.csum,
            tso4: self.tso4 && o.tso4,
            tso6: self.tso6 && o.tso6,
            uso: self.uso && o.uso,
        }
    }

    /// What may be coalesced on writes to a device with these offloads: a kind of
    /// super-packet is written only if the device would send that kind itself.
    pub fn gro(self) -> GroConfig {
        GroConfig {
            tcp4: self.csum && self.tso4,
            tcp6: self.csum && self.tso6,
            udp: self.csum && self.uso,
        }
    }
}

/// Tries the sets of [`Offloads::LADDER`] cut down to `wanted`, in order, and returns
/// the first that `set` accepts. A refusal with `EINVAL` moves to the next set; any other
/// error, or a refusal of every set, is returned.
pub(crate) fn negotiate(
    wanted: Offloads,
    mut set: impl FnMut(Offloads) -> io::Result<()>,
) -> io::Result<Offloads> {
    let mut tried = [Offloads::NONE; 4];
    let mut n = 0;
    let mut last = None;
    for step in Offloads::LADDER {
        let o = step.and(wanted);
        // A set without CSUM can't carry TSO or USO; the ladder never builds one, and the
        // cut to `wanted` must not either.
        let o = if o.csum { o } else { Offloads::NONE };
        if tried[..n].contains(&o) {
            continue;
        }
        tried[n] = o;
        n += 1;
        match set(o) {
            Ok(()) => return Ok(o),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::from_raw_os_error(libc::EINVAL)))
}

/// Counters of a TUN queue, since it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TunStats {
    /// Packets read.
    pub reads: u64,
    /// Reads that found nothing (`EAGAIN`).
    pub empty_reads: u64,
    /// Writes made.
    pub writes: u64,
    /// Writes that failed.
    pub write_errors: u64,
}

/// One queue of a TUN device: a non-blocking file descriptor, for one lane thread's poll
/// loop. The device goes away when its last queue is closed.
pub struct TunQueue {
    file: File,
    stats: TunStats,
}

impl TunQueue {
    /// Reads one packet, virtio header first. `WouldBlock` when there is none.
    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.file.read(buf) {
            Ok(n) => {
                self.stats.reads += 1;
                Ok(n)
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock {
                    self.stats.empty_reads += 1;
                }
                Err(e)
            }
        }
    }

    /// Writes one packet, virtio header first, given in parts (one `writev`).
    pub fn write_parts(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        match self.file.write_vectored(parts) {
            Ok(n) => {
                self.stats.writes += 1;
                Ok(n)
            }
            Err(e) => {
                self.stats.write_errors += 1;
                Err(e)
            }
        }
    }

    /// Coalesces `pkts` with `gro` and writes them (see [`write_packets`]).
    pub fn write_batch<P: Packets + ?Sized>(
        &mut self,
        pkts: &P,
        gro: &mut Coalescer,
    ) -> WriteReport {
        write_packets(pkts, gro, self)
    }

    /// The counters.
    pub fn stats(&self) -> TunStats {
        self.stats
    }
}

impl PacketSource for TunQueue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        TunQueue::read_packet(self, buf)
    }

    fn calls(&self) -> Option<crate::DeviceCalls> {
        Some(crate::DeviceCalls {
            read_calls: self.stats.reads + self.stats.empty_reads,
            empty_reads: self.stats.empty_reads,
            write_calls: self.stats.writes + self.stats.write_errors,
        })
    }
}

impl PacketSink for TunQueue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        self.write_parts(parts)
    }
}

impl AsFd for TunQueue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl AsRawFd for TunQueue {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

/// The transmit queue length of link `name` (`SIOCGIFTXQLEN`).
pub fn link_tx_queue_len(name: &str) -> io::Result<u32> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mut r = IfReq::new(name);
    sys::ioctl_ifreq(&s, IfReqOp::GetTxQueueLen, &mut r)?;
    let len = c_int::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
    u32::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// A queueing discipline the kernel offers for a device's root ([`Tun::set_qdisc`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qdisc {
    /// `fq_codel`: flow queueing with CoDel.
    FqCodel,
    /// `cake`.
    Cake,
    /// `pfifo_fast`: one first-in, first-out queue per priority band.
    PfifoFast,
}

impl Qdisc {
    /// Its name, as `tc` and the kernel's `TCA_KIND` spell it.
    pub fn name(self) -> &'static str {
        match self {
            Qdisc::FqCodel => "fq_codel",
            Qdisc::Cake => "cake",
            Qdisc::PfifoFast => "pfifo_fast",
        }
    }
}
/// A TUN device and its queues.
pub struct Tun {
    name: String,
    offloads: Offloads,
    queues: Vec<TunQueue>,
}

fn open_queue(name: &str, flags: u16) -> io::Result<(TunQueue, String)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    let mut r = IfReq::new(name);
    r.data[..2].copy_from_slice(&flags.to_ne_bytes());
    sys::ioctl_ifreq(&file, IfReqOp::TunSetIff, &mut r)?;
    let got = sys::tun_vnet_hdr_size(&file, VNET_HDR_LEN as c_int)?;
    if got != VNET_HDR_LEN as c_int {
        return Err(io::Error::other(
            "TUNGETVNETHDRSZ is not 10 after TUNSETVNETHDRSZ 10",
        ));
    }
    Ok((
        TunQueue {
            file,
            stats: TunStats::default(),
        },
        r.name(),
    ))
}

fn check_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 15 || name.bytes().any(|b| b == 0 || b == b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an interface name is 1 to 15 bytes, with no NUL and no '/'",
        ));
    }
    Ok(())
}

impl Tun {
    /// Opens TUN device `name` (a `%d` in it is filled in by the kernel) with `queues`
    /// queues (at least one; more than one uses `IFF_MULTI_QUEUE`), the 10-byte virtio
    /// header, and the best offloads of [`Offloads::LADDER`] within `wanted` that the
    /// kernel accepts.
    ///
    /// Fails, and says why, if `/dev/net/tun` is missing, if the kernel's TUN lacks the
    /// virtio header (or multiple queues, when asked for), or if no set of offloads is
    /// accepted.
    pub fn open(name: &str, queues: usize, wanted: Offloads) -> io::Result<Tun> {
        check_name(name)?;
        let queues = queues.max(1);
        let mut flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
        if queues > 1 {
            flags |= IFF_MULTI_QUEUE;
        }
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let features = sys::tun_features(&probe)?;
        if features & c_uint::from(flags) != c_uint::from(flags) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this kernel's TUN lacks IFF_VNET_HDR or IFF_MULTI_QUEUE",
            ));
        }
        drop(probe);
        let (first, actual) = open_queue(name, flags)?;
        let offloads = negotiate(wanted, |o| sys::tun_set_offload(&first.file, o.bits()))?;
        let mut all = Vec::with_capacity(queues);
        all.push(first);
        for _ in 1..queues {
            all.push(open_queue(&actual, flags)?.0);
        }
        Ok(Tun {
            name: actual,
            offloads,
            queues: all,
        })
    }

    /// The device's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The offloads it accepted.
    pub fn offloads(&self) -> Offloads {
        self.offloads
    }

    /// What may be coalesced on writes to it: what its offloads allow
    /// ([`Offloads::gro`]).
    pub fn gro(&self) -> GroConfig {
        self.offloads.gro()
    }

    /// The device's interface index in this network namespace (`SIOCGIFINDEX`), which
    /// routes through it name (`route::add_route`).
    pub fn index(&self) -> io::Result<u32> {
        link_index(&self.name)
    }

    /// Its queues.
    pub fn queues(&mut self) -> &mut [TunQueue] {
        &mut self.queues
    }

    /// Its queues, to hand one to each lane thread.
    pub fn into_queues(self) -> Vec<TunQueue> {
        self.queues
    }

    /// Sets the MTU.
    pub fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
        let mut r = IfReq::new(&self.name);
        let mtu = c_int::try_from(mtu).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        r.data[..4].copy_from_slice(&mtu.to_ne_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetMtu, &mut r)
    }

    /// Sets the device's transmit queue length (`SIOCSIFTXQLEN`): for a TUN, how many
    /// packets the kernel holds for our reads (each may be a 64 KB super-packet) before
    /// it drops what comes next. 500 when made.
    pub fn set_tx_queue_len(&self, len: u32) -> io::Result<()> {
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
        let mut r = IfReq::new(&self.name);
        let len = c_int::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        r.data[..4].copy_from_slice(&len.to_ne_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetTxQueueLen, &mut r)
    }

    /// The device's transmit queue length, read back by `SIOCGIFTXQLEN`.
    pub fn tx_queue_len(&self) -> io::Result<u32> {
        link_tx_queue_len(&self.name)
    }

    /// Puts queueing discipline `kind` at the device's root (`RTM_NEWQDISC`, create or
    /// replace, as `tc qdisc replace dev <tun> root <kind>` does), with the kernel's
    /// defaults for it.
    pub fn set_qdisc(&self, kind: Qdisc) -> Result<(), crate::RouteError> {
        super::route::set_root_qdisc(self.index().map_err(crate::RouteError::Io)?, kind)
    }

    /// The link's MTU, read back by `SIOCGIFMTU` in this network namespace.
    pub fn mtu(&self) -> io::Result<u32> {
        link_mtu(&self.name)
    }

    /// True if the link is up (`IFF_UP`, read back by `SIOCGIFFLAGS`).
    pub fn is_up(&self) -> io::Result<bool> {
        Ok(link_flags(&self.name)? & libc::IFF_UP != 0)
    }

    /// Brings the link up.
    pub fn set_up(&self) -> io::Result<()> {
        self.set_link(true)
    }

    /// Takes the link down.
    pub fn set_down(&self) -> io::Result<()> {
        self.set_link(false)
    }

    fn set_link(&self, up: bool) -> io::Result<()> {
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
        let mut r = IfReq::new(&self.name);
        sys::ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r)?;
        let bits = (libc::IFF_UP | libc::IFF_RUNNING) as i16;
        let old = i16::from_ne_bytes([r.data[0], r.data[1]]);
        let flags = if up { old | bits } else { old & !bits };
        r.data[..2].copy_from_slice(&flags.to_ne_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetFlags, &mut r)
    }

    /// Sets the IPv4 address and its prefix length (replacing the one it had).
    pub fn set_ipv4(&self, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        if prefix > 32 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
        let sin = |r: &mut IfReq, ip: [u8; 4]| {
            r.data[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            r.data[4..8].copy_from_slice(&ip);
        };
        let mut r = IfReq::new(&self.name);
        sin(&mut r, addr.octets());
        sys::ioctl_ifreq(&s, IfReqOp::SetAddr, &mut r)?;
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        let mut r = IfReq::new(&self.name);
        sin(&mut r, mask.to_be_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetNetmask, &mut r)
    }

    /// Adds an IPv6 address and its prefix length.
    pub fn set_ipv6(&self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        if prefix > 128 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let index = c_int::try_from(self.index()?)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let s6 = sys::socket(libc::AF_INET6, libc::SOCK_DGRAM)?;
        let mut r6 = In6IfReq {
            addr: addr.octets(),
            prefixlen: u32::from(prefix),
            ifindex: index,
        };
        sys::ioctl_set_addr6(&s6, &mut r6)
    }
}

/// The MTU of link `name` in this network namespace, by `SIOCGIFMTU`. Read by ioctl, not
/// from `/sys/class/net`, which shows the namespace sysfs was mounted in.
pub fn link_mtu(name: &str) -> io::Result<u32> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mut r = if_req(name)?;
    sys::ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r)?;
    let mtu = c_int::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
    u32::try_from(mtu).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// The index of link `name` in this network namespace, by `SIOCGIFINDEX`.
pub fn link_index(name: &str) -> io::Result<u32> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mut r = if_req(name)?;
    sys::ioctl_ifreq(&s, IfReqOp::GetIndex, &mut r)?;
    let i = c_int::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
    u32::try_from(i).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// The flags (`IFF_*`) of link `name` in this network namespace, by `SIOCGIFFLAGS`.
pub fn link_flags(name: &str) -> io::Result<c_int> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mut r = if_req(name)?;
    sys::ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r)?;
    // The flags are a short; the high bits (IFF_LOWER_UP and on) are not in it.
    Ok(c_int::from(u16::from_ne_bytes([r.data[0], r.data[1]])))
}

fn if_req(name: &str) -> io::Result<IfReq> {
    if name.is_empty() || name.len() > 15 || name.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(IfReq::new(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse_unless(ok: &[Offloads]) -> impl FnMut(Offloads) -> io::Result<()> + '_ {
        move |o| {
            if ok.contains(&o) {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            }
        }
    }

    #[test]
    fn the_best_accepted_set_is_recorded() {
        // A kernel from 6.2 on takes everything.
        assert_eq!(
            negotiate(Offloads::FULL, refuse_unless(&Offloads::LADDER)).unwrap(),
            Offloads::FULL
        );
        // Before 6.2: no USO.
        let no_uso = Offloads::LADDER[1];
        assert_eq!(
            negotiate(Offloads::FULL, refuse_unless(&Offloads::LADDER[1..])).unwrap(),
            no_uso
        );
        assert_eq!(no_uso.bits(), TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
        // Checksum only, then nothing.
        assert_eq!(
            negotiate(Offloads::FULL, refuse_unless(&Offloads::LADDER[2..])).unwrap(),
            Offloads::LADDER[2]
        );
        assert_eq!(
            negotiate(Offloads::FULL, refuse_unless(&[Offloads::NONE])).unwrap(),
            Offloads::NONE
        );
        // Nothing accepted: the last EINVAL comes back.
        let e = negotiate(Offloads::FULL, refuse_unless(&[])).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn each_set_is_tried_once_in_order_and_wanted_is_a_ceiling() {
        let mut seen = Vec::new();
        let _ = negotiate(Offloads::FULL, |o| {
            seen.push(o);
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        });
        assert_eq!(seen, Offloads::LADDER.to_vec());
        assert_eq!(seen[0].bits(), 0x67);
        // USO not wanted: the full set is never tried.
        let mut seen = Vec::new();
        let wanted = Offloads {
            uso: false,
            ..Offloads::FULL
        };
        let got = negotiate(wanted, |o| {
            seen.push(o);
            Ok(())
        })
        .unwrap();
        assert_eq!(got, wanted);
        assert_eq!(seen, vec![wanted]);
        // TSO without CSUM is never asked for, even if wanted says so.
        let mut seen = Vec::new();
        let _ = negotiate(
            Offloads {
                csum: false,
                ..Offloads::FULL
            },
            |o| {
                seen.push(o);
                Ok(())
            },
        );
        assert_eq!(seen, vec![Offloads::NONE]);
    }

    #[test]
    fn another_error_stops_the_ladder() {
        let mut calls = 0;
        let e = negotiate(Offloads::FULL, |_| {
            calls += 1;
            Err(io::Error::from_raw_os_error(libc::EBADF))
        })
        .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EBADF));
        assert_eq!(calls, 1);
    }

    #[test]
    fn coalescing_follows_the_record() {
        assert_eq!(Offloads::FULL.gro(), GroConfig::ALL);
        assert_eq!(Offloads::NONE.gro(), GroConfig::OFF);
        assert_eq!(
            Offloads::LADDER[1].gro(),
            GroConfig {
                tcp4: true,
                tcp6: true,
                udp: false
            }
        );
        assert_eq!(Offloads::LADDER[2].gro(), GroConfig::OFF);
    }

    #[test]
    fn bad_names_are_refused_before_any_system_call() {
        for n in ["", "sixteen-bytes-xx", "a/b", "a\0b"] {
            assert_eq!(
                check_name(n).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{n:?}"
            );
        }
        assert!(check_name("k5net%d").is_ok());
    }

    #[test]
    fn the_loopback_link_has_an_index_and_its_name_comes_back() {
        let i = link_index("lo").unwrap();
        assert!(i > 0);
        assert_eq!(super::super::route::if_name(i).unwrap(), "lo");
        assert!(link_index("k5-no-such").is_err());
    }
}
