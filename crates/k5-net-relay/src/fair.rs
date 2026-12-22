//! The hub's fair share under pressure (`spec/k5p-relay-v1.md` §6): when its send queue
//! toward its link is not empty, it serves sending peers in turn (deficit round-robin by
//! bytes), and drops from the peer with the most queued. The queue holds at most 1 ms of
//! the link's rate (`link-rate`, 1 Gbit/s unless set: 125,000 bytes), and never less than
//! one datagram of the largest size the hub forwards (draft 23, [`Link::fit`]).

use std::collections::{HashMap, VecDeque};

use crate::frames::PeerId;

/// The default link rate, in bits a second.
pub const DEFAULT_LINK_RATE: u64 = 1_000_000_000;
/// Bytes a peer's turn adds to its deficit.
pub const QUANTUM: u64 = 1_500;

/// The queue's bound for a link of `bits_per_second`: 1 ms of it, in bytes.
pub fn cap_for(bits_per_second: u64) -> u64 {
    bits_per_second / 8 / 1_000
}

struct Lane<T> {
    items: VecDeque<(T, u64)>,
    bytes: u64,
    deficit: u64,
}

/// A queue of items of some bytes each, by sending peer.
pub struct Fair<T> {
    cap: u64,
    bytes: u64,
    lanes: HashMap<PeerId, Lane<T>>,
    /// The peers with something queued, in turn.
    order: VecDeque<PeerId>,
}

impl<T> Fair<T> {
    /// An empty queue of at most `cap` bytes.
    pub fn new(cap: u64) -> Fair<T> {
        Fair {
            cap,
            bytes: 0,
            lanes: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Bytes queued.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// A new bound. What is queued stays; past the bound, the next push drops as
    /// [`push`](Self::push) says.
    pub fn set_cap(&mut self, cap: u64) {
        self.cap = cap;
    }

    /// Bytes queued from `peer`.
    pub fn bytes_of(&self, peer: &PeerId) -> u64 {
        self.lanes.get(peer).map_or(0, |l| l.bytes)
    }

    /// Queues `item` of `len` bytes from `from`. While that would pass the bound, the newest
    /// item of the peer with the most queued (`from` counted with this item) is dropped;
    /// what was dropped is returned (this item among them if it is `from` that has most).
    pub fn push(&mut self, from: PeerId, item: T, len: u64) -> Vec<T> {
        let mut dropped = Vec::new();
        if len > self.cap {
            dropped.push(item);
            return dropped;
        }
        let mut item = Some(item);
        while self.bytes + len > self.cap {
            let mine = self.bytes_of(&from) + len;
            let (top, top_bytes) = self
                .lanes
                .iter()
                .map(|(p, l)| (*p, l.bytes))
                .max_by_key(|(_, b)| *b)
                .unwrap_or((from, 0));
            if mine >= top_bytes {
                if let Some(i) = item.take() {
                    dropped.push(i);
                }
                return dropped;
            }
            let l = self.lanes.get_mut(&top).expect("the peer with the most");
            let (x, n) = l.items.pop_back().expect("a peer with bytes has items");
            l.bytes -= n;
            self.bytes -= n;
            dropped.push(x);
            if l.items.is_empty() {
                self.lanes.remove(&top);
                self.order.retain(|p| *p != top);
            }
        }
        let l = self.lanes.entry(from).or_insert_with(|| Lane {
            items: VecDeque::new(),
            bytes: 0,
            deficit: 0,
        });
        if l.items.is_empty() {
            self.order.push_back(from);
        }
        l.items.push_back((item.take().expect("kept"), len));
        l.bytes += len;
        self.bytes += len;
        dropped
    }

    /// Puts back an item [`Fair::pop`] gave that could not be sent yet: at the head of
    /// its peer's queue, that peer first in turn, its deficit given back.
    pub fn push_front(&mut self, from: PeerId, item: T, len: u64) {
        let l = self.lanes.entry(from).or_insert_with(|| Lane {
            items: VecDeque::new(),
            bytes: 0,
            deficit: 0,
        });
        self.order.retain(|p| *p != from);
        self.order.push_front(from);
        l.items.push_front((item, len));
        l.bytes += len;
        l.deficit += len;
        self.bytes += len;
    }

    /// The next item to send, by deficit round-robin over the sending peers.
    pub fn pop(&mut self) -> Option<(PeerId, T)> {
        loop {
            let p = *self.order.front()?;
            let l = self.lanes.get_mut(&p).expect("a peer in turn has a lane");
            let head = l.items.front().expect("a peer in turn has items").1;
            if l.deficit >= head {
                l.deficit -= head;
                let (x, n) = l.items.pop_front().expect("head");
                l.bytes -= n;
                self.bytes -= n;
                if l.items.is_empty() {
                    self.lanes.remove(&p);
                    self.order.pop_front();
                }
                return Some((p, x));
            }
            l.deficit += QUANTUM;
            self.order.rotate_left(1);
        }
    }
}

/// The smallest queue a link is given whatever its rate and its sets: one datagram of
/// step 5's floor, 1,322 bytes (§6, draft 26: the floor is `max(figure + 10, 1322)`). A
/// hub whose sets carry more raises it with [`Link::fit`].
pub const MIN_QUEUE: u64 = crate::size::FORWARD_FLOOR as u64;

/// A hub's link (§6): a bucket at the link's rate holding at most the queue's bound, and
/// the [`Fair`] queue in front of it. A datagram goes at once while nothing is queued and
/// the link has room; otherwise it is queued, and the queue is served in turn as the link
/// has room again.
///
/// The bound is 1 ms of the link, and never less than one datagram of the largest size
/// the hub forwards (§6, draft 23): under about 12 Mbit/s 1 ms is less than one
/// 1,500-byte datagram, and under about 32 Mbit/s less than one on a set of jumbo legs
/// (the hub's figure for two legs of 8,944 is 4,000, §5, and the envelope adds 10). A
/// queue, or a bucket, smaller than a datagram could never take it.
///
/// **The bucket is one tick deeper than the queue's bound** (§6, draft 26): it refills on
/// whole milliseconds, and a bucket no deeper than the bound would lose what a tick
/// brings past it; below about 12 Mbit/s that held a link of 1,400-byte datagrams to one
/// every 2 ms. One millisecond of the rate more keeps the link at its rate while
/// datagrams wait (at least nine tenths of it over any second), and over any interval it
/// sends at most the rate, plus one queue's bound, plus 1 ms of the rate.
pub struct Link<T> {
    bits_per_second: u64,
    cap: u64,
    bucket: crate::bucket::Bucket,
    queue: Fair<T>,
}

impl<T> Link<T> {
    /// The link of `bits_per_second`, its queue `max(1 ms of it, MIN_QUEUE)` bytes and
    /// its bucket 1 ms of it deeper.
    pub fn new(bits_per_second: u64, now_ms: u64) -> Link<T> {
        let cap = cap_for(bits_per_second).max(MIN_QUEUE);
        Link {
            bits_per_second,
            cap,
            bucket: crate::bucket::Bucket::new(
                bits_per_second / 8,
                cap + cap_for(bits_per_second),
                now_ms,
            ),
            queue: Fair::new(cap),
        }
    }

    /// The largest datagram the hub now forwards is `largest` bytes (its largest set's
    /// size and the envelope): the queue and the bucket become `max(1 ms of the link,
    /// MIN_QUEUE, largest)`. They grow at once; they shrink only while nothing is queued,
    /// so a datagram queued under the larger bound is not left at the head of the queue
    /// longer than the bucket can ever hold.
    pub fn fit(&mut self, largest: u64) {
        let cap = cap_for(self.bits_per_second).max(MIN_QUEUE).max(largest);
        if cap > self.cap || (cap < self.cap && self.queue.bytes() == 0) {
            self.cap = cap;
            self.bucket.set_depth(cap + cap_for(self.bits_per_second));
            self.queue.set_cap(cap);
        }
    }

    /// Whether a datagram of `len` bytes may go now: nothing is queued and the link has
    /// room for it (taken if so).
    pub fn now(&mut self, len: u64, now_ms: u64) -> bool {
        self.queue.bytes() == 0 && self.bucket.take(len, now_ms)
    }

    /// Queues a datagram from `from` that may not go now; what the queue's bound drops is
    /// returned ([`Fair::push`]: from the peer with the most queued).
    pub fn queue(&mut self, from: PeerId, item: T, len: u64) -> Vec<T> {
        self.queue.push(from, item, len)
    }

    /// Bytes queued.
    pub fn queued(&self) -> u64 {
        self.queue.bytes()
    }

    /// What may go now, in turn, while the link has room for each.
    pub fn ready(&mut self, now_ms: u64, len_of: impl Fn(&T) -> u64) -> Vec<T> {
        let mut out = Vec::new();
        while let Some((from, item)) = self.queue.pop() {
            let len = len_of(&item);
            if !self.bucket.take(len, now_ms) {
                self.queue.push_front(from, item, len);
                break;
            }
            out.push(item);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_is_one_millisecond_of_the_link() {
        assert_eq!(cap_for(DEFAULT_LINK_RATE), 125_000);
    }

    /// EB3 in miniature: a peer with twice the others' load gets no more than its turn.
    #[test]
    fn peers_are_served_in_turn_and_the_biggest_is_dropped_from() {
        let mut q = Fair::new(15_000);
        let (a, b) = ([1u8; 16], [2u8; 16]);
        for i in 0..10u32 {
            assert!(q.push(a, i, 1_000).is_empty());
        }
        for i in 0..5u32 {
            assert!(q.push(b, 100 + i, 1_000).is_empty());
        }
        assert_eq!(q.bytes(), 15_000);
        // Full: B's next packet pushes out A's newest, A's next is itself dropped.
        assert_eq!(q.push(b, 105, 1_000), vec![9]);
        assert_eq!(q.push(a, 10, 1_000), vec![10]);
        let mut served = (0u32, 0u32);
        for _ in 0..10 {
            let (p, _) = q.pop().unwrap();
            if p == a { served.0 += 1 } else { served.1 += 1 }
        }
        assert!(served.0.abs_diff(served.1) <= 2, "{served:?}");
        while q.pop().is_some() {}
        assert_eq!(q.bytes(), 0);
        assert_eq!(q.push(a, 1, 20_000), vec![1], "longer than the queue");
    }

    /// §6, draft 23: the queue, and the link's bucket, are never smaller than the largest
    /// datagram the hub forwards. At 8 Mbit/s 1 ms of the link is 1,000 bytes. A datagram
    /// on a set of jumbo legs (the figure 4,000 and the envelope's 10) fits neither the
    /// floor's queue nor its bucket; once the hub forwards that size one goes, and one more waits its
    /// turn. When the hub's largest size falls, the bound follows only once nothing longer
    /// is queued.
    #[test]
    fn a_links_bound_is_never_less_than_the_largest_datagram_it_forwards() {
        let a = [0xA1u8; 16];
        // Draft 26: with sets of the floor's figure only (1232: 1,242-byte datagrams), the
        // queue holds one datagram of step 5's floor, 1,322 bytes, and no more.
        let mut f: Link<u32> = Link::new(8_000_000, 0);
        f.fit(1_242);
        assert_eq!(f.queue(a, 0, 1_323), vec![0], "over 1,322: dropped");
        assert!(f.queue(a, 1, 1_322).is_empty(), "1,322 fits");
        let mut l: Link<u32> = Link::new(8_000_000, 0);
        assert!(!l.now(4_010, 0), "a bucket of MIN_QUEUE never holds it");
        assert_eq!(
            l.queue(a, 0, 4_010),
            vec![0],
            "nor does a queue of MIN_QUEUE"
        );
        l.fit(4_010);
        assert!(
            l.now(4_010, 10),
            "the bucket holds one once it has refilled"
        );
        assert!(!l.now(4_010, 10));
        assert!(l.queue(a, 1, 4_010).is_empty(), "and the queue one");
        assert_eq!(
            l.queue(a, 2, 4_010),
            vec![2],
            "a second would pass the bound"
        );
        // The largest size falls back to the floor's while one is queued: it is served.
        l.fit(1_482);
        assert!(
            l.ready(13, |_| 4_010).is_empty(),
            "4,000 bytes of room: not yet"
        );
        assert_eq!(l.ready(14, |_| 4_010), vec![1]);
        l.fit(1_482);
        assert_eq!(
            l.queue(a, 3, 4_010),
            vec![3],
            "the bound is MIN_QUEUE again"
        );
        assert!(l.queue(a, 4, 1_482).is_empty());
    }

    /// §6, draft 26, and EN42's link: 8 Mbit/s, a set's figure 1440 (so the queue's bound
    /// is 1,450 and the bucket 2,450 deep), 1,400-byte datagrams with one always waiting.
    /// The bucket holds 2,450, 2,050, 1,650, 1,250, 2,250, 1,850, 1,450, 1,050 and 2,050 at
    /// ticks 0 to 8, so it sends at ticks 0, 1, 2, 4, 5, 6 and 8, and from tick 1 five in
    /// every seven: the whole rate. Over every second it sends at least nine tenths of the
    /// rate and at most the rate, plus one queue's bound, plus 1 ms of the rate.
    #[test]
    fn a_link_keeps_its_rate_while_datagrams_wait() {
        let a = [0xA1u8; 16];
        let mut l: Link<u32> = Link::new(8_000_000, 0);
        l.fit(1_450);
        // Let it fill: tick 0 is at 10 ms.
        let mut sent_at = Vec::new();
        for t in 10..10_010u64 {
            if l.queued() == 0 {
                assert!(l.queue(a, t as u32, 1_400).is_empty());
            }
            for _ in l.ready(t, |_| 1_400) {
                sent_at.push(t - 10);
            }
        }
        assert_eq!(
            &sent_at[..7],
            &[0, 1, 2, 4, 5, 6, 8],
            "{:?}",
            &sent_at[..12]
        );
        for w in 0..9u64 {
            let n = sent_at
                .iter()
                .filter(|&&t| t >= w * 1_000 && t < (w + 1) * 1_000)
                .count() as u64;
            let bytes = n * 1_400;
            assert!(
                (900_000..=1_002_450).contains(&bytes),
                "second {w}: {bytes} bytes"
            );
        }
    }

    /// §6 with a link: a datagram goes at once while the link has room and nothing is
    /// queued; past that it is queued, and as the link has room again the queue is served
    /// by sending peer in turn, so a peer sending a little is not held behind one sending
    /// much; over the queue's bound the peer with the most queued loses its newest.
    #[test]
    fn a_link_sends_while_it_has_room_then_serves_its_queue_in_turn() {
        let (a, b) = ([0xA1u8; 16], [0xB2u8; 16]);
        // 80 Mbit/s: 10,000 bytes a millisecond, and a queue of that.
        let mut l: Link<(PeerId, u32)> = Link::new(80_000_000, 0);
        assert!(l.now(10_000, 0), "the link has room");
        assert!(
            l.now(10_000, 0),
            "a tick more than the bound (§6, draft 26)"
        );
        assert!(!l.now(1_500, 0), "and then none");
        for i in 0..4 {
            assert!(l.queue(a, (a, i), 1_500).is_empty());
        }
        assert!(l.queue(b, (b, 0), 1_500).is_empty());
        assert!(!l.now(10, 0), "something is queued: nothing jumps it");
        // 1 ms later the link has room for all five: B's goes second, not after A's four.
        let out = l.ready(1, |_| 1_500);
        assert_eq!(out, vec![(a, 0), (b, 0), (a, 1), (a, 2), (a, 3)]);
        assert_eq!(l.queued(), 0);
        // Full again: A queues six; B's one would pass the bound, and A's newest goes.
        assert!(l.now(10_000, 2));
        assert!(l.now(2_500, 2), "what the last tick left");
        for i in 0..6 {
            assert!(l.queue(a, (a, 10 + i), 1_500).is_empty());
        }
        assert_eq!(l.queue(b, (b, 1), 1_500), vec![(a, 15)]);
        // The link's room comes with the clock.
        assert!(l.ready(2, |_| 1_500).is_empty(), "no room yet");
        let next = l.ready(3, |_| 1_500);
        assert_eq!(next.first(), Some(&(a, 10)));
        assert!(next.contains(&(b, 1)), "{next:?}");
    }
}
