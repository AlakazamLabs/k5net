//! `k5net trace`: a live view of packets, from their clear headers only.
//!
//! The data loop records one [`Record`] for each datagram it sends or receives while a
//! trace is on: the first byte (the K5P packet type), and for a transport packet its
//! class, probe flag, lane and key phase (bytes 1 to 3 of the clear header, K5P §6), the
//! datagram's length, the address it went to or came from, the peer when the loop knows
//! it there, and for data the sender's queue (latency or bulk). **Never content:** no
//! byte past the fourth is read, and no counter, index or ciphertext is kept.
//!
//! The records go into a fixed ring, made when the first trace starts. With no trace
//! on, recording costs the data loop one relaxed atomic load per batch or datagram, and
//! nothing is allocated either way.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// The records the ring holds; a reader that falls further behind loses the oldest.
pub const RING: usize = 4096;

/// The sender's queue a data packet came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Queue {
    /// The latency queue.
    Latency,
    /// The bulk queue.
    Bulk,
}

/// One datagram, from its clear header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// Its number: one more than the record before.
    pub seq: u64,
    /// The loop's clock when it was recorded.
    pub at_ms: u64,
    /// Sent (true) or received.
    pub out: bool,
    /// The lane that recorded it.
    pub lane: u8,
    /// Bytes 0 to 3 of the datagram (fewer if it was shorter; the rest 0).
    pub head: [u8; 4],
    /// Its length.
    pub len: u32,
    /// Where it went, or where it came from.
    pub remote: SocketAddr,
    /// The peer, when the loop knew it as it recorded (data it sealed).
    pub peer: Option<[u8; 16]>,
    /// The sender's queue, for data it sealed.
    pub queue: Option<Queue>,
}

impl Record {
    /// The packet's type, by its first byte (K5P §4).
    pub fn kind(&self) -> &'static str {
        match self.head[0] {
            0x01 => "init",
            0x02 => "resp",
            0x03 => "cookie-reply",
            0x04 => "conf",
            0x05 => "fragment",
            0x06 if self.head[1] & 0b100 != 0 => "probe",
            0x06 => "transport",
            0x07 => "cookie-request",
            _ => "other",
        }
    }

    /// For a transport packet: its class (K5P §6: ip, stream, latency, reserved).
    pub fn class(&self) -> Option<&'static str> {
        (self.head[0] == 0x06).then(|| match self.head[1] & 0b11 {
            0 => "ip",
            1 => "stream",
            2 => "latency",
            _ => "reserved",
        })
    }

    /// For a transport packet: its K5P lane byte.
    pub fn k5p_lane(&self) -> Option<u8> {
        (self.head[0] == 0x06).then_some(self.head[2])
    }

    /// For a transport packet: its key phase.
    pub fn phase(&self) -> Option<u8> {
        (self.head[0] == 0x06).then_some(self.head[3])
    }
}

struct Ring {
    recs: Vec<Record>,
    next: u64,
}

/// The ring, shared by a data loop's lanes and the readers.
pub struct TraceRing {
    on: AtomicBool,
    readers: AtomicUsize,
    ring: Mutex<Ring>,
}

impl Default for TraceRing {
    fn default() -> Self {
        TraceRing::new()
    }
}

const NOWHERE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

impl TraceRing {
    /// An empty ring, off, holding no storage yet.
    pub fn new() -> TraceRing {
        TraceRing {
            on: AtomicBool::new(false),
            readers: AtomicUsize::new(0),
            ring: Mutex::new(Ring {
                recs: Vec::new(),
                next: 1,
            }),
        }
    }

    /// True while some reader is tracing.
    #[inline]
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// A reader starts: the ring is made (once) and recording turns on. Returns the
    /// sequence number the reader starts after.
    pub fn start(&self) -> u64 {
        let mut r = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        if r.recs.capacity() < RING {
            r.recs = Vec::with_capacity(RING);
        }
        self.readers.fetch_add(1, Ordering::AcqRel);
        self.on.store(true, Ordering::Relaxed);
        r.next - 1
    }

    /// A reader stops; with none left, recording turns off.
    pub fn stop(&self) {
        let _r = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        if self.readers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.on.store(false, Ordering::Relaxed);
        }
    }

    /// Records a datagram, if a trace is on. Never allocates: the ring was made by
    /// [`start`](Self::start).
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        at_ms: u64,
        out: bool,
        lane: u8,
        datagram: &[u8],
        remote: SocketAddr,
        peer: Option<[u8; 16]>,
        queue: Option<Queue>,
    ) {
        if !self.is_on() {
            return;
        }
        let mut head = [0u8; 4];
        let n = datagram.len().min(4);
        head[..n].copy_from_slice(&datagram[..n]);
        let mut r = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        if r.recs.capacity() == 0 {
            return;
        }
        let rec = Record {
            seq: r.next,
            at_ms,
            out,
            lane,
            head,
            len: u32::try_from(datagram.len()).unwrap_or(u32::MAX),
            remote,
            peer,
            queue,
        };
        r.next += 1;
        // Record `seq` lives at `(seq - 1) % RING`.
        if r.recs.len() < RING {
            r.recs.push(rec);
        } else {
            let at = ((rec.seq - 1) % RING as u64) as usize;
            r.recs[at] = rec;
        }
    }

    /// The records after `after`, oldest first, into `out` (at most [`RING`]); returns the
    /// last sequence number read and how many were lost because the reader fell behind.
    pub fn read(&self, after: u64, out: &mut Vec<Record>) -> (u64, u64) {
        let r = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let last = r.next - 1;
        if last <= after {
            return (after, 0);
        }
        let first_kept = last.saturating_sub(r.recs.len() as u64) + 1;
        let from = (after + 1).max(first_kept);
        let lost = from - (after + 1);
        for seq in from..=last {
            let rec = r.recs[((seq - 1) % RING as u64) as usize];
            debug_assert_eq!(rec.seq, seq);
            out.push(rec);
        }
        (last, lost)
    }
}

/// A placeholder address, for a record whose address is unknown.
pub fn nowhere() -> SocketAddr {
    NOWHERE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "198.18.0.2:51820".parse().unwrap()
    }

    #[test]
    fn nothing_is_kept_while_off_and_only_the_header_when_on() {
        let t = TraceRing::new();
        t.record(1, true, 0, &[6, 2, 0, 3, 99, 99], addr(), None, None);
        let mut v = Vec::new();
        assert_eq!(t.read(0, &mut v), (0, 0));
        assert!(v.is_empty());
        let from = t.start();
        assert_eq!(from, 0);
        // A transport packet: class latency, lane 1, phase 3; content 0xaa never kept.
        t.record(
            5,
            true,
            0,
            &[6, 2, 1, 3, 0xaa, 0xaa, 0xaa],
            addr(),
            Some([1; 16]),
            Some(Queue::Latency),
        );
        t.record(6, false, 0, &[6, 4, 0, 0], addr(), None, None);
        t.record(7, false, 0, &[1], addr(), None, None);
        let (last, lost) = t.read(from, &mut v);
        assert_eq!((last, lost), (3, 0));
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].head, [6, 2, 1, 3]);
        assert_eq!(
            (v[0].kind(), v[0].class(), v[0].k5p_lane(), v[0].phase()),
            ("transport", Some("latency"), Some(1), Some(3))
        );
        assert_eq!(v[0].len, 7);
        assert_eq!(v[1].kind(), "probe");
        assert_eq!(
            (v[2].kind(), v[2].class(), v[2].head),
            ("init", None, [1, 0, 0, 0])
        );
        t.stop();
        assert!(!t.is_on());
    }

    #[test]
    fn a_reader_that_falls_behind_is_told_what_it_lost() {
        let t = TraceRing::new();
        let from = t.start();
        for n in 0..(RING as u64 + 10) {
            t.record(n, true, 0, &[6, 0, 0, 0], addr(), None, None);
        }
        let mut v = Vec::new();
        let (last, lost) = t.read(from, &mut v);
        assert_eq!(last, RING as u64 + 10);
        assert_eq!(lost, 10);
        assert_eq!(v.len(), RING);
        assert_eq!(v[0].seq, 11);
        assert!(v.windows(2).all(|w| w[1].seq == w[0].seq + 1));
        v.clear();
        t.record(0, true, 0, &[6, 0, 0, 0], addr(), None, None);
        assert_eq!(t.read(last, &mut v), (last + 1, 0));
        assert_eq!(v.len(), 1);
        // Two readers: off only when both stop.
        let _ = t.start();
        t.stop();
        assert!(t.is_on());
        t.stop();
        assert!(!t.is_on());
    }
}
