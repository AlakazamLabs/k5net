//! Batches: fixed buffers that one lane's data loop reads into, works on in place, and
//! sends or writes from. Every buffer is allocated when the batch is made; reading,
//! splitting, sending, receiving, coalescing and writing allocate nothing.
//!
//! # The two directions
//!
//! **Out (TUN to the wire).** [`TxBatch::fill`] reads packets from the TUN, splits each
//! one ([`Split`]) and writes every resulting inner packet into its own slot, at
//! `headroom` bytes from the slot's start, zero-padded to a multiple of `align`, with
//! `tailroom` bytes after it. The caller then seals each packet in place (header in the
//! headroom, tag in the tailroom), sets where it goes, and hands the batch to a socket's
//! `send`, which sends runs of equal-sized packets to one address with one UDP GSO call.
//! A layout may keep `front` bytes at the start of each slot ([`Layout::with_front`]), so
//! that a header can go in front of a sealed packet, written in place
//! ([`TxBatch::set_prefix`]): a relay envelope. The packet is then sent with it.
//!
//! **In (the wire to the TUN).** A socket's `recv` fills an [`RxBatch`] with datagrams.
//! The caller opens each in place and marks where its inner packet is
//! ([`RxBatch::set_inner`]). [`write_packets`] then coalesces the inner packets and
//! writes them to the TUN.
//!
//! # Ownership and lifetimes
//!
//! - A batch owns all of its buffers for its whole life. Nothing it hands out outlives a
//!   borrow of the batch: a slice from [`TxBatch::inner`] or [`RxBatch::datagram_mut`]
//!   ends when the batch is next borrowed mutably.
//! - **[`TxBatch::fill`] discards what the batch held,** sent or not. A caller that got a
//!   would-block from `send` waits until the socket is writable and sends again before
//!   it fills again (or accepts the loss).
//! - **A socket's `recv` discards what the [`RxBatch`] held,** so its inner packets must
//!   be written before the next receive.
//! - A super-packet that didn't fit in the slots left stays in the batch (it was already
//!   read from the TUN) and is split first at the next [`TxBatch::fill`].
//! - The batches are `Send`: a lane thread owns its batches, its TUN queue and its
//!   sockets, and no buffer is shared between lanes.

use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::gro::{Coalescer, MAX_PARTS, MAX_SEGMENTS, Packets};
use crate::split::{Split, SplitError};
use crate::vnet::{VNET_HDR_LEN, VnetHdr};

/// The buffer one TUN read goes into: the virtio header and the longest IP packet.
pub const SUPER_LEN: usize = VNET_HDR_LEN + 65535;
/// The buffer one GRO receive goes into: the longest UDP payload, rounded up.
pub const GRO_LEN: usize = 65536;

/// Where an inner packet goes in its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    front: usize,
    headroom: usize,
    tailroom: usize,
    align: usize,
    slot: usize,
}

impl Layout {
    /// `headroom` bytes before the inner packet, which is padded with zeros to a multiple
    /// of `align`, then `tailroom` bytes, in slots of `slot` bytes. `None` if `align` is
    /// zero or if a slot can't hold one aligned block between the two rooms.
    pub fn new(headroom: usize, tailroom: usize, align: usize, slot: usize) -> Option<Layout> {
        let l = Layout {
            front: 0,
            headroom,
            tailroom,
            align,
            slot,
        };
        (align > 0 && headroom.checked_add(tailroom)?.checked_add(align)? <= slot).then_some(l)
    }

    /// The same layout with `front` bytes (at most 255) kept at the start of each slot,
    /// before the headroom, for a header put in front of a sealed packet
    /// ([`TxBatch::set_prefix`]). They come out of the slot: [`max_inner`](Self::max_inner)
    /// is that much less. `None` if `front` is over 255 or the slot can't hold it, the two
    /// rooms and one aligned block.
    pub fn with_front(self, front: usize) -> Option<Layout> {
        let need = front
            .checked_add(self.headroom)?
            .checked_add(self.tailroom)?
            .checked_add(self.align)?;
        (front <= usize::from(u8::MAX) && need <= self.slot).then_some(Layout { front, ..self })
    }

    /// The bytes kept at the start of each slot for a prefix ([`with_front`](Self::with_front)).
    pub fn front(&self) -> usize {
        self.front
    }

    /// The bytes before the inner packet.
    pub fn headroom(&self) -> usize {
        self.headroom
    }

    /// The bytes after the padded inner packet.
    pub fn tailroom(&self) -> usize {
        self.tailroom
    }

    /// The inner packet is padded to a multiple of this.
    pub fn align(&self) -> usize {
        self.align
    }

    /// The size of a slot.
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// The longest inner packet a slot holds (a multiple of `align`).
    pub fn max_inner(&self) -> usize {
        let room = self.slot - self.front - self.headroom - self.tailroom;
        room - room % self.align
    }

    /// An inner packet of `inner` bytes, padded.
    pub fn padded(&self, inner: usize) -> usize {
        inner.div_ceil(self.align) * self.align
    }

    /// The packet that goes on the wire for an inner packet of `inner` bytes (a prefix,
    /// [`TxBatch::set_prefix`], not counted).
    pub fn wire_len(&self, inner: usize) -> usize {
        self.headroom + self.padded(inner) + self.tailroom
    }
}

/// Whether a packet may be fragmented on its way (`spec/k5p-paths-v1.md` §8).
///
/// Every packet is sent with "don't fragment" unless the caller says otherwise. The one
/// exception the paths spec makes is the floor: on a path whose confirmed size is below
/// 1312 bytes, transport packets up to 1312 bytes are sent anyway and left to be
/// fragmented. A socket's sends follow the need of each packet; see `linux::Udp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Df {
    /// "Don't fragment": the packet arrives whole or not at all, and an ICMP message
    /// about size from the outer network changes nothing. The default.
    #[default]
    Set,
    /// May be fragmented: on IPv4 "don't fragment" is clear; on IPv6 the packet is
    /// fragmented at the source, to 1280 bytes.
    Clear,
}

/// The system calls a device made, for the cost a packet (status and metrics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceCalls {
    /// Read calls, the ones that found nothing included.
    pub read_calls: u64,
    /// Of those, the ones that found nothing.
    pub empty_reads: u64,
    /// Write calls.
    pub write_calls: u64,
}

/// Where packets are read from: a TUN queue, or a test's stand-in.
pub trait PacketSource {
    /// Reads one packet, virtio header first, into `buf`. A read with nothing waiting
    /// returns an error of kind `WouldBlock`.
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// The system calls the device has made so far, if it counts them (a real TUN or
    /// utun does; a test's stand-in need not).
    fn calls(&self) -> Option<DeviceCalls> {
        None
    }

    /// Replaces the device with a fresh one of the same kind and settings, if this source
    /// can (a utun given a reopener, `macos::Utun::set_reopener`): the old one's name and
    /// the new one's. `Ok(None)`: it can't (the default).
    fn reopen(&mut self) -> io::Result<Option<(String, String)>> {
        Ok(None)
    }
}

/// Where packets are written: a TUN queue, or a test's stand-in.
pub trait PacketSink {
    /// Writes one packet, virtio header first, given in parts. A sink that batches its
    /// writes may only queue it, until [`flush`](Self::flush).
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize>;

    /// Writes whatever the sink has queued; returns how many queued packets were lost.
    /// [`write_packets`] calls it at its end. Nothing to do for a sink that writes each
    /// packet at once (the default).
    fn flush(&mut self) -> usize {
        0
    }
}

/// Counters of a [`TxBatch`], since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxStats {
    /// Packets read from the source.
    pub reads: u64,
    /// Inner packets put in slots.
    pub packets: u64,
    /// Reads dropped because the virtio header or the packet was malformed.
    pub malformed: u64,
    /// Reads dropped because a packet was too big for a slot and couldn't be cut.
    pub too_big: u64,
    /// Reads of 0 bytes: the source's read side had ended, an error to the caller.
    pub closed_reads: u64,
    /// Fills that ended because every slot was taken, with the source perhaps holding
    /// more: a backlog in front of the reader (a TUN's queue) at that fill.
    pub full: u64,
    /// Fills made.
    pub fills: u64,
    /// Nanoseconds spent in the source's reads, with timing on
    /// ([`TxBatch::set_timing`]; 0 otherwise).
    pub read_ns: u64,
    /// Nanoseconds spent parsing and splitting what was read into the slots, with timing
    /// on.
    pub split_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxState {
    Unset,
    /// Waiting in the caller's queue ([`TxBatch::hold`]): kept by [`TxBatch::retain`].
    Held,
    To(SocketAddr),
    /// Nowhere to go, or a send that failed: not on the wire.
    Done,
    /// The socket took it.
    Sent,
}

#[derive(Clone, Copy, Debug)]
struct TxMeta {
    inner: usize,
    state: TxState,
    df: Df,
    tos: u8,
    via: u8,
    /// The prefix's length: the bytes in front of the packet that go with it.
    pre: u8,
}

/// One lane's outgoing batch. See the module documentation.
pub struct TxBatch {
    layout: Layout,
    slab: Box<[u8]>,
    meta: Box<[TxMeta]>,
    n: usize,
    /// The order a socket's `send` walks the slots in ([`TxBatch::set_order`]): the
    /// first `ordered` entries; slot order when `ordered` is 0.
    order: Box<[u32]>,
    ordered: usize,
    /// [`TxBatch::retain`]'s map: each slot's index after it, or `u32::MAX` if freed.
    moved: Box<[u32]>,
    /// [`TxBatch::set_order`]'s duplicate check: the mark of the call that last saw each
    /// slot.
    seen: Box<[u32]>,
    mark: u32,
    sup: Box<[u8]>,
    sup_len: usize,
    pending: Option<(Split, usize)>,
    timing: bool,
    stats: TxStats,
}

impl TxBatch {
    /// A batch of `slots` slots (at least one) laid out as `layout`, and one buffer for a
    /// TUN read.
    pub fn new(layout: Layout, slots: usize) -> TxBatch {
        let slots = slots.max(1);
        TxBatch {
            layout,
            slab: vec![0u8; slots * layout.slot + layout.front].into_boxed_slice(),
            meta: vec![
                TxMeta {
                    inner: 0,
                    state: TxState::Unset,
                    df: Df::Set,
                    tos: 0,
                    via: 0,
                    pre: 0,
                };
                slots
            ]
            .into_boxed_slice(),
            n: 0,
            order: vec![0u32; slots].into_boxed_slice(),
            ordered: 0,
            moved: vec![u32::MAX; slots].into_boxed_slice(),
            seen: vec![0u32; slots].into_boxed_slice(),
            mark: 0,
            sup: vec![0u8; SUPER_LEN].into_boxed_slice(),
            sup_len: 0,
            pending: None,
            timing: false,
            stats: TxStats::default(),
        }
    }

    /// Times the reads and the splitting of each [`fill`](Self::fill) into the counters
    /// (`TxStats::read_ns`, `split_ns`): two clock reads per read from the source, for
    /// measuring. Off when made.
    pub fn set_timing(&mut self, on: bool) {
        self.timing = on;
    }

    /// The layout.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// How many slots it has.
    pub fn capacity(&self) -> usize {
        self.meta.len()
    }

    /// The counters.
    pub fn stats(&self) -> TxStats {
        self.stats
    }

    /// Empties the batch, then reads from `src` and splits what it reads into the slots
    /// until the source has nothing more or the slots are full. Returns how many inner
    /// packets the batch now holds. A read that would block ends the fill; another read
    /// error ends it too and is returned if the batch is still empty. A malformed or
    /// oversized read is dropped and counted.
    pub fn fill<S: PacketSource + ?Sized>(&mut self, src: &mut S) -> io::Result<usize> {
        self.n = 0;
        self.ordered = 0;
        self.fill_more(src)?;
        Ok(self.n)
    }

    /// Reads from `src` into the free slots after the ones it holds (after
    /// [`retain`](Self::retain)), until the source has nothing more or the slots are
    /// full; the new packets are slots `len()` before the call to `len()` after it.
    /// Returns how many it added. Errors as [`fill`](Self::fill). The send order is
    /// cleared.
    pub fn fill_more<S: PacketSource + ?Sized>(&mut self, src: &mut S) -> io::Result<usize> {
        let start = self.n;
        self.ordered = 0;
        self.stats.fills += 1;
        loop {
            if self.pending.is_none() {
                if self.n == self.meta.len() {
                    self.stats.full += 1;
                    break;
                }
                let t0 = self.timing.then(std::time::Instant::now);
                let read = src.read_packet(&mut self.sup);
                let t1 = t0.map(|t| (t, std::time::Instant::now()));
                if let Some((t0, t1)) = t1 {
                    self.stats.read_ns += (t1 - t0).as_nanos() as u64;
                }
                match read {
                    // A read of nothing: the device's read side has ended (a TUN or a
                    // utun never hands over an empty packet, and reading again finds
                    // the same). An error, as any other: never a would-block, which
                    // the loop would wait out on a descriptor that stays readable.
                    Ok(0) => {
                        self.stats.closed_reads += 1;
                        let e = io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "the device read 0 bytes: its read side has ended",
                        );
                        if self.n == start {
                            return Err(e);
                        }
                        break;
                    }
                    Ok(len) => {
                        self.stats.reads += 1;
                        self.sup_len = len.min(self.sup.len());
                        self.plan();
                        if let Some((_, t1)) = t1 {
                            self.stats.split_ns += t1.elapsed().as_nanos() as u64;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        if self.n == start {
                            return Err(e);
                        }
                        break;
                    }
                }
            }
            let t = self.timing.then(std::time::Instant::now);
            let done = self.emit();
            if let Some(t) = t {
                self.stats.split_ns += t.elapsed().as_nanos() as u64;
            }
            if !done {
                self.stats.full += 1;
                break;
            }
        }
        Ok(self.n - start)
    }

    /// True if the last fill stopped because every slot was taken (the source may hold
    /// more), counted in `TxStats::full`.
    pub fn is_full(&self) -> bool {
        self.n == self.meta.len()
    }

    /// Marks packet `i` as waiting in the caller's queue: [`retain`](Self::retain) keeps
    /// it until it is given an address or dropped ([`set_dest`](Self::set_dest)).
    pub fn hold(&mut self, i: usize) {
        self.meta[..self.n][i].state = TxState::Held;
    }

    /// Keeps the packets still held ([`hold`](Self::hold)) or still to send (an address,
    /// not sent yet), moved to the front slots in their slot order, and frees every other
    /// slot, so that [`fill_more`](Self::fill_more) can read behind them. Returns how many
    /// it kept; [`moved`](Self::moved) gives each old slot's new index. The send order is
    /// cleared. Copies only the kept packets, and allocates nothing.
    pub fn retain(&mut self) -> usize {
        let slot = self.layout.slot;
        let mut k = 0;
        for i in 0..self.n {
            let keep = matches!(self.meta[i].state, TxState::Held | TxState::To(_));
            if !keep {
                self.moved[i] = u32::MAX;
                continue;
            }
            if k != i {
                self.slab.copy_within(i * slot..(i + 1) * slot, k * slot);
                self.meta[k] = self.meta[i];
            }
            self.moved[i] = k as u32;
            k += 1;
        }
        for m in &mut self.moved[self.n..] {
            *m = u32::MAX;
        }
        self.n = k;
        self.ordered = 0;
        k
    }

    /// How many packets [`retain`](Self::retain) would keep now: held, or with an
    /// address and not sent yet. While it is [`capacity`](Self::capacity), a read has no
    /// slot to read into.
    pub fn kept(&self) -> usize {
        self.meta[..self.n]
            .iter()
            .filter(|m| matches!(m.state, TxState::Held | TxState::To(_)))
            .count()
    }

    /// Where slot `old` went at the last [`retain`](Self::retain): its new index, or
    /// `None` if it was freed.
    pub fn moved(&self, old: usize) -> Option<usize> {
        self.moved
            .get(old)
            .and_then(|m| (*m != u32::MAX).then_some(*m as usize))
    }

    /// True if packet `i` has an address and is not sent yet.
    pub fn is_unsent(&self, i: usize) -> bool {
        matches!(self.meta[..self.n][i].state, TxState::To(_))
    }

    /// True if a socket took packet `i` (a send that failed, or no address, is not).
    /// What a sender counts as put on the wire.
    pub fn is_sent(&self, i: usize) -> bool {
        matches!(self.meta[..self.n][i].state, TxState::Sent)
    }

    fn plan(&mut self) {
        let buf = &self.sup[..self.sup_len];
        let Ok(hdr) = VnetHdr::parse(buf) else {
            self.stats.malformed += 1;
            return;
        };
        match Split::new(&hdr, &buf[VNET_HDR_LEN..], self.layout.max_inner()) {
            Ok(s) => self.pending = Some((s, 0)),
            Err(SplitError::TooBig) => self.stats.too_big += 1,
            Err(_) => self.stats.malformed += 1,
        }
    }

    /// Puts segments of the pending split into free slots; true if it is finished.
    fn emit(&mut self) -> bool {
        let Some((s, mut i)) = self.pending else {
            return true;
        };
        let l = self.layout;
        let pkt = &self.sup[VNET_HDR_LEN..self.sup_len];
        while i < s.count() && self.n < self.meta.len() {
            let slot = &mut self.slab[self.n * l.slot + l.front..(self.n + 1) * l.slot];
            let inner = s.write(pkt, i, &mut slot[l.headroom..]);
            slot[l.headroom + inner..l.headroom + l.padded(inner)].fill(0);
            self.meta[self.n] = TxMeta {
                inner,
                state: TxState::Unset,
                df: Df::Set,
                tos: 0,
                via: 0,
                pre: 0,
            };
            self.n += 1;
            self.stats.packets += 1;
            i += 1;
        }
        if i == s.count() {
            self.pending = None;
            true
        } else {
            self.pending = Some((s, i));
            false
        }
    }

    /// How many inner packets it holds.
    pub fn len(&self) -> usize {
        self.n
    }

    /// True if it holds none.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The length of inner packet `i`.
    pub fn inner_len(&self, i: usize) -> usize {
        self.meta[..self.n][i].inner
    }

    /// Inner packet `i`.
    pub fn inner(&self, i: usize) -> &[u8] {
        let at = i * self.layout.slot + self.layout.front + self.layout.headroom;
        &self.slab[at..at + self.inner_len(i)]
    }

    /// The whole wire packet `i`, for sealing in place: the headroom, the inner packet
    /// and its zero padding, then the tailroom (a prefix not included).
    pub fn packet_mut(&mut self, i: usize) -> &mut [u8] {
        let at = i * self.layout.slot + self.layout.front;
        let len = self.layout.wire_len(self.inner_len(i));
        &mut self.slab[at..at + len]
    }

    /// The slots of the packets it holds, one after another: slot `i` is bytes
    /// `i * layout().slot() .. (i + 1) * layout().slot()`, and its wire packet (what
    /// [`packet_mut`](Self::packet_mut) gives) the first
    /// `layout().wire_len(inner_len(i))` of them. For sealing several packets at once, on
    /// several threads, each given a disjoint part (`split_at_mut`). With a front
    /// ([`Layout::with_front`]) the slots are counted from the first wire packet: what is
    /// given starts `front` bytes into the first slot, so slot `i` here holds its own wire
    /// packet, its spare bytes, and the front of slot `i + 1`, where nothing is sealed.
    pub fn slots_mut(&mut self) -> &mut [u8] {
        let front = self.layout.front;
        let end = self.n * self.layout.slot + front;
        &mut self.slab[front..end]
    }

    /// Puts `prefix` in front of packet `i`, in its slot's front: the packet is sent with
    /// it, `prefix` first. A later call replaces it; an empty one takes it off. False, and
    /// nothing changed, if it is longer than the layout's front. Taken off at the next
    /// [`fill`](Self::fill) into that slot; [`retain`](Self::retain) keeps it with the
    /// packet. The bytes are the caller's (a relay envelope's header); nothing else
    /// changes: [`packet_mut`](Self::packet_mut) and [`inner`](Self::inner) are as before.
    pub fn set_prefix(&mut self, i: usize, prefix: &[u8]) -> bool {
        let front = self.layout.front;
        if prefix.len() > front {
            return false;
        }
        let m = &mut self.meta[..self.n][i];
        m.pre = prefix.len() as u8;
        let end = i * self.layout.slot + front;
        self.slab[end - prefix.len()..end].copy_from_slice(prefix);
        true
    }

    /// The length of packet `i`'s prefix ([`set_prefix`](Self::set_prefix)); 0 if none.
    pub fn prefix_len(&self, i: usize) -> usize {
        usize::from(self.meta[..self.n][i].pre)
    }

    /// Sends packet `i` to `to` at the next `send`, or drops it (`None`).
    pub fn set_dest(&mut self, i: usize, to: Option<SocketAddr>) {
        self.meta[..self.n][i].state = to.map_or(TxState::Done, TxState::To);
    }

    /// Whether packet `i` may be fragmented. Every packet starts with [`Df::Set`]; a
    /// socket's `send` switches the socket only when the need changes between packets.
    pub fn set_df(&mut self, i: usize, df: Df) {
        self.meta[..self.n][i].df = df;
    }

    /// Whether packet `i` may be fragmented.
    pub fn df(&self, i: usize) -> Df {
        self.meta[..self.n][i].df
    }

    /// The outer TOS (IPv4) or traffic class (IPv6) to send packet `i` with: its ECN
    /// field (RFC 6040) and DSCP. Every packet starts with 0, which sends no control
    /// message; a socket's `send` sends any other value with the packet.
    pub fn set_tos(&mut self, i: usize, tos: u8) {
        self.meta[..self.n][i].tos = tos;
    }

    /// The outer TOS or traffic class packet `i` is sent with.
    pub fn tos(&self, i: usize) -> u8 {
        self.meta[..self.n][i].tos
    }

    /// Which of the caller's sockets packet `i` goes out of: a socket's `send_via` with
    /// this number sends it, and others pass it by (`send` sends it whatever its number).
    /// Every packet starts with 0. A lane thread sends its own packets from its own
    /// socket, and a packet whose path is another lane's from that lane's socket
    /// (`spec/k5p-paths-v1.md` §5).
    pub fn set_via(&mut self, i: usize, via: u8) {
        self.meta[..self.n][i].via = via;
    }

    /// Which socket packet `i` goes out of.
    pub fn via(&self, i: usize) -> u8 {
        self.meta[..self.n][i].via
    }

    /// The socket number of the packet at position `p` of the send order.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn via_at(&self, p: usize) -> u8 {
        self.via(self.slot_at(p))
    }

    /// The bytes of buffer it holds now.
    pub fn bytes(&self) -> usize {
        self.slab.len() + self.sup.len()
    }

    /// Gives back all but one slot's buffer (a lane gone quiet). It holds one
    /// slot until [`grow`](Self::grow); what the slots held is discarded, and nothing is
    /// sent from them after. The TUN read buffer is kept, with a super-packet not yet
    /// wholly split.
    pub fn shrink(&mut self) {
        self.resize(1);
    }

    /// Takes back `slots` slots after a [`shrink`](Self::shrink) (allocates). **What the
    /// batch holds is kept, in the same slots** (its packets, their state and the send
    /// order), as is a super-packet not yet wholly split: a lane that takes its buffers
    /// back at the end of the pass that read its first packet may still hold it, waiting
    /// in a queue under its slot's number (job 34: before, the slots were discarded and the
    /// next look at that number was out of range). Never fewer slots than it holds.
    pub fn grow(&mut self, slots: usize) {
        let slots = slots.max(1).max(self.n);
        if slots == self.meta.len() {
            return;
        }
        let (n, ordered) = (self.n, self.ordered);
        let used = n * self.layout.slot + self.layout.front;
        let slab = std::mem::take(&mut self.slab);
        let meta = std::mem::take(&mut self.meta);
        let order = std::mem::take(&mut self.order);
        self.resize(slots);
        self.slab[..used].copy_from_slice(&slab[..used]);
        self.meta[..n].copy_from_slice(&meta[..n]);
        self.order[..ordered].copy_from_slice(&order[..ordered]);
        self.n = n;
        self.ordered = ordered;
    }

    fn resize(&mut self, slots: usize) {
        if slots == self.meta.len() {
            return;
        }
        let empty = TxMeta {
            inner: 0,
            state: TxState::Unset,
            df: Df::Set,
            tos: 0,
            via: 0,
            pre: 0,
        };
        self.slab = vec![0u8; slots * self.layout.slot + self.layout.front].into_boxed_slice();
        self.meta = vec![empty; slots].into_boxed_slice();
        self.order = vec![0u32; slots].into_boxed_slice();
        self.moved = vec![u32::MAX; slots].into_boxed_slice();
        self.seen = vec![0u32; slots].into_boxed_slice();
        self.mark = 0;
        // A super-packet partly split stays pending: it is in the read buffer, which is
        // kept.
        self.n = 0;
        self.ordered = 0;
    }

    /// The order the next `send` walks the slots in: `slots` (each below
    /// [`len`](Self::len), each at most once), and no other slot; an empty `slots` is slot
    /// order again. Runs of equal-sized packets to one address are still sent with one
    /// GSO call, now runs in this order. So the caller can send a batch in another order
    /// than it was read (the latency queue ahead of bulk) without moving a byte. Returns
    /// false, and changes nothing, if a slot is out of range or named twice. Kept until
    /// the next [`fill`](Self::fill) or `set_order`.
    pub fn set_order(&mut self, slots: &[u32]) -> bool {
        let n = self.n;
        if slots.len() > n || slots.iter().any(|s| *s as usize >= n) {
            return false;
        }
        // Each at most once: each slot is stamped with this call's mark as it is seen
        // (one pass; the pairwise check it replaced cost a quarter of a batch's
        // comparisons a packet).
        self.mark = self.mark.wrapping_add(1);
        if self.mark == 0 {
            self.seen.fill(0);
            self.mark = 1;
        }
        for s in slots {
            let seen = &mut self.seen[*s as usize];
            if *seen == self.mark {
                return false;
            }
            *seen = self.mark;
        }
        self.order[..slots.len()].copy_from_slice(slots);
        self.ordered = slots.len();
        true
    }

    /// How many positions the next `send` walks.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn send_len(&self) -> usize {
        if self.ordered == 0 {
            self.n
        } else {
            self.ordered
        }
    }

    /// The slot at position `p` of the send order.
    fn slot_at(&self, p: usize) -> usize {
        if self.ordered == 0 {
            p
        } else {
            self.order[..self.ordered][p] as usize
        }
    }

    /// Whether the packet at position `p` of the send order may be fragmented.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn df_at(&self, p: usize) -> Df {
        self.df(self.slot_at(p))
    }

    /// The outer TOS of the packet at position `p` of the send order.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn tos_at(&self, p: usize) -> u8 {
        self.tos(self.slot_at(p))
    }

    /// How many packets have an address and are not sent yet.
    pub fn unsent(&self) -> usize {
        self.meta[..self.n]
            .iter()
            .filter(|m| matches!(m.state, TxState::To(_)))
            .count()
    }

    /// Where the packet at position `p` of the send order is still to go, if anywhere.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn pending_dest(&self, p: usize) -> Option<SocketAddr> {
        match self.meta[..self.n][self.slot_at(p)].state {
            TxState::To(a) => Some(a),
            TxState::Unset | TxState::Held | TxState::Done | TxState::Sent => None,
        }
    }

    /// The datagram at position `p` of the send order: the wire packet, its prefix first
    /// if it has one.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn wire(&self, p: usize) -> &[u8] {
        let i = self.slot_at(p);
        let pre = self.prefix_len(i);
        let at = i * self.layout.slot + self.layout.front - pre;
        &self.slab[at..at + pre + self.layout.wire_len(self.inner_len(i))]
    }

    /// The length of the datagram at position `p` of the send order (its prefix counted).
    #[cfg(target_os = "linux")]
    pub(crate) fn wire_len(&self, p: usize) -> usize {
        let i = self.slot_at(p);
        self.prefix_len(i) + self.layout.wire_len(self.inner_len(i))
    }

    /// The packet at position `p` of the send order is dropped: its send failed.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn mark_done(&mut self, p: usize) {
        let i = self.slot_at(p);
        self.meta[..self.n][i].state = TxState::Done;
    }

    /// The packet at position `p` of the send order is sent: the socket took it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn mark_sent(&mut self, p: usize) {
        let i = self.slot_at(p);
        self.meta[..self.n][i].state = TxState::Sent;
    }
}

/// Counters of an [`RxBatch`], since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxStats {
    /// Datagrams dropped because the batch had no room left to describe them.
    pub no_room: u64,
}

#[derive(Clone, Copy, Debug)]
struct RxMeta {
    off: usize,
    len: usize,
    from: SocketAddr,
    tos: u8,
    local: Option<IpAddr>,
    inner_off: usize,
    inner_len: usize,
}

const NOWHERE: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// One lane's incoming batch. See the module documentation.
pub struct RxBatch {
    slab: Box<[u8]>,
    plain: usize,
    meta: Box<[RxMeta]>,
    n: usize,
    /// Where the next [`RxBatch::push_copy`] puts its bytes.
    copied: usize,
    stats: RxStats,
}

impl RxBatch {
    /// A batch over `bytes` bytes of buffer (at least one [`GRO_LEN`]). Without GRO it
    /// receives into messages of `plain` bytes (at least 1); with GRO, into messages of
    /// [`GRO_LEN`], each of which may hold up to 64 datagrams.
    pub fn new(bytes: usize, plain: usize) -> RxBatch {
        let bytes = bytes.max(GRO_LEN);
        let plain = plain.max(1);
        let slots = (bytes / plain).max(bytes / GRO_LEN * MAX_SEGMENTS);
        RxBatch {
            slab: vec![0u8; bytes].into_boxed_slice(),
            plain,
            meta: vec![
                RxMeta {
                    off: 0,
                    len: 0,
                    from: NOWHERE,
                    tos: 0,
                    local: None,
                    inner_off: 0,
                    inner_len: 0,
                };
                slots
            ]
            .into_boxed_slice(),
            n: 0,
            copied: 0,
            stats: RxStats::default(),
        }
    }

    /// Empties the batch.
    pub fn reset(&mut self) {
        self.n = 0;
        self.copied = 0;
    }

    /// Copies one datagram into the batch after those it holds, as if a socket had
    /// received it from `from`: for tests and fuzzing, where there is no socket. False
    /// (and counted) if the batch has no room for it. Don't mix with a socket's `recv`,
    /// which empties the batch first.
    pub fn push_copy(&mut self, bytes: &[u8], from: SocketAddr) -> bool {
        self.push_copy_tos(bytes, from, 0)
    }

    /// [`RxBatch::push_copy`], for a datagram that arrived with TOS or traffic class
    /// `tos`.
    pub fn push_copy_tos(&mut self, bytes: &[u8], from: SocketAddr, tos: u8) -> bool {
        self.push_copy_at(bytes, from, tos, None)
    }

    /// [`RxBatch::push_copy_tos`], for a datagram that arrived at local address `local`
    /// (as a socket bound to the unspecified address reports it, `RxBatch::local`).
    pub fn push_copy_at(
        &mut self,
        bytes: &[u8],
        from: SocketAddr,
        tos: u8,
        local: Option<IpAddr>,
    ) -> bool {
        let at = self.copied;
        if self.n == self.meta.len() || bytes.len() > self.slab.len() - at {
            self.stats.no_room += 1;
            return false;
        }
        self.slab[at..at + bytes.len()].copy_from_slice(bytes);
        self.meta[self.n] = RxMeta {
            off: at,
            len: bytes.len(),
            from,
            tos,
            local,
            inner_off: 0,
            inner_len: 0,
        };
        self.n += 1;
        self.copied = at + bytes.len();
        true
    }

    /// The most datagrams it describes at once.
    pub fn capacity(&self) -> usize {
        self.meta.len()
    }

    /// The counters.
    pub fn stats(&self) -> RxStats {
        self.stats
    }

    /// How many datagrams it holds.
    pub fn len(&self) -> usize {
        self.n
    }

    /// True if it holds none.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Datagram `i`.
    pub fn datagram(&self, i: usize) -> &[u8] {
        let m = self.meta[..self.n][i];
        &self.slab[m.off..m.off + m.len]
    }

    /// Datagram `i`, to open in place.
    pub fn datagram_mut(&mut self, i: usize) -> &mut [u8] {
        let m = self.meta[..self.n][i];
        &mut self.slab[m.off..m.off + m.len]
    }

    /// Where datagram `i` came from.
    pub fn from(&self, i: usize) -> SocketAddr {
        self.meta[..self.n][i].from
    }

    /// The local address datagram `i` arrived at, as the kernel said with it
    /// (`IP_PKTINFO` and `IPV6_PKTINFO` on Linux, `IP_RECVDSTADDR` and `IPV6_PKTINFO` on
    /// macOS): what a socket bound to the unspecified address doesn't otherwise know.
    /// `None` if the kernel didn't say.
    pub fn local(&self, i: usize) -> Option<IpAddr> {
        self.meta[..self.n][i].local
    }

    /// The TOS (IPv4) or traffic class (IPv6) datagram `i` arrived with: the outer ECN
    /// field to decapsulate with (RFC 6040). 0 if the socket didn't say.
    pub fn tos(&self, i: usize) -> u8 {
        self.meta[..self.n][i].tos
    }

    /// Datagram `i`'s inner packet is its bytes `off..off + len` (after opening it in
    /// place). Until this is called, a datagram has no inner packet and is not written.
    ///
    /// # Panics
    ///
    /// If the range is not inside the datagram.
    pub fn set_inner(&mut self, i: usize, off: usize, len: usize) {
        let m = &mut self.meta[..self.n][i];
        assert!(
            off.checked_add(len).is_some_and(|e| e <= m.len),
            "{off}+{len} is not inside a datagram of {}",
            m.len
        );
        m.inner_off = off;
        m.inner_len = len;
    }

    /// Datagram `i` has no inner packet to write.
    pub fn clear_inner(&mut self, i: usize) {
        self.meta[..self.n][i].inner_len = 0;
    }

    /// Datagram `i`'s inner packet, empty if it has none.
    pub fn inner(&self, i: usize) -> &[u8] {
        let m = self.meta[..self.n][i];
        let at = m.off + m.inner_off;
        &self.slab[at..at + m.inner_len]
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn clear(&mut self) {
        self.reset();
    }

    /// The size of one receive message without GRO.
    pub fn plain_len(&self) -> usize {
        self.plain
    }

    /// The bytes of buffer it holds now.
    pub fn bytes(&self) -> usize {
        self.slab.len()
    }

    /// Gives back all but one GRO message's buffer (a lane gone quiet); what it
    /// held is discarded.
    pub fn shrink(&mut self) {
        self.resize(GRO_LEN);
    }

    /// Takes back `bytes` bytes of buffer after a [`shrink`](Self::shrink) (allocates);
    /// what it held is discarded.
    pub fn grow(&mut self, bytes: usize) {
        self.resize(bytes.max(GRO_LEN));
    }

    fn resize(&mut self, bytes: usize) {
        if bytes == self.slab.len() {
            return;
        }
        let slots = (bytes / self.plain).max(bytes / GRO_LEN * MAX_SEGMENTS);
        self.slab = vec![0u8; bytes].into_boxed_slice();
        self.meta = vec![
            RxMeta {
                off: 0,
                len: 0,
                from: NOWHERE,
                tos: 0,
                local: None,
                inner_off: 0,
                inner_len: 0,
            };
            slots
        ]
        .into_boxed_slice();
        self.reset();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn slab_mut(&mut self) -> &mut [u8] {
        &mut self.slab
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn has_room(&self) -> bool {
        self.n < self.meta.len()
    }

    /// How many more datagrams it has room to describe.
    #[cfg(target_os = "macos")]
    pub(crate) fn room(&self) -> usize {
        self.meta.len() - self.n
    }

    /// Describes one more datagram; false (and counted) if there is no room.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn push(
        &mut self,
        off: usize,
        len: usize,
        from: SocketAddr,
        tos: u8,
        local: Option<IpAddr>,
    ) -> bool {
        if self.n == self.meta.len() {
            self.stats.no_room += 1;
            return false;
        }
        self.meta[self.n] = RxMeta {
            off,
            len,
            from,
            tos,
            local,
            inner_off: 0,
            inner_len: 0,
        };
        self.n += 1;
        true
    }
}

impl Packets for RxBatch {
    fn count(&self) -> usize {
        self.n
    }
    fn packet(&self, i: usize) -> &[u8] {
        self.inner(i)
    }
}

/// What [`write_packets`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteReport {
    /// Inner packets written.
    pub packets: usize,
    /// Writes that succeeded.
    pub writes: usize,
    /// Inner packets whose write failed.
    pub failed: usize,
    /// Coalesced writes the sink refused. Each one's packets were then written one by
    /// one, and coalescing of its kind was turned off in the [`Coalescer`].
    pub refused_groups: usize,
    /// The errno of the last failed write.
    pub last_errno: Option<i32>,
}

/// Coalesces `pkts` with `gro` and writes them to `sink`, in order. A failed write is
/// counted and the next one is tried; nothing is retried.
pub fn write_packets<P, S>(pkts: &P, gro: &mut Coalescer, sink: &mut S) -> WriteReport
where
    P: Packets + ?Sized,
    S: PacketSink + ?Sized,
{
    let mut rep = WriteReport::default();
    let mut start = 0;
    while start < pkts.count() {
        let taken = gro.plan(pkts, start);
        for k in 0..gro.outputs() {
            let members = gro.output_packets(k);
            let mut parts = [IoSlice::new(&[]); MAX_PARTS];
            let n = gro.parts(k, pkts, &mut parts);
            let err = match sink.write_packet(&parts[..n]) {
                Ok(_) => {
                    rep.writes += 1;
                    rep.packets += members;
                    continue;
                }
                Err(e) => e,
            };
            rep.last_errno = err.raw_os_error();
            if members == 1 {
                rep.failed += 1;
                continue;
            }
            rep.refused_groups += 1;
            gro.disable_kind_of(k);
            for i in gro.members(k) {
                let one = [
                    IoSlice::new(Coalescer::plain_vnet()),
                    IoSlice::new(pkts.packet(i)),
                ];
                match sink.write_packet(&one) {
                    Ok(_) => {
                        rep.writes += 1;
                        rep.packets += 1;
                    }
                    Err(e) => {
                        rep.last_errno = e.raw_os_error();
                        rep.failed += 1;
                    }
                }
            }
        }
        start += taken.max(1);
    }
    let lost = sink.flush();
    rep.failed += lost;
    rep.packets = rep.packets.saturating_sub(lost);
    rep
}
