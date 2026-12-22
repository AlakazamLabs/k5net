//! Fetching large entries (§8.1, "Large entries"): the bookkeeping, with no bytes in
//! it.
//!
//! An entry of more than 196,608 bytes is announced (`ENTRY_BIG`) and fetched in parts
//! of 32,768 bytes, one ask outstanding at a time. [`Fetches`] says whom to ask for
//! which offset and what to do with each part that arrives; the caller sends the
//! frames, writes the parts to disk, and reads the joined bytes back. **Nothing large
//! is ever taken unasked.**

use crate::log::EntryId;

/// The longest entry that is fetched (§8.1).
pub const MAX_LENGTH: u32 = 16_777_216;
/// A part's length; the last may be shorter.
pub const PART: u32 = 32_768;
/// A part must arrive within this many seconds of its ask.
pub const PART_SECONDS: u64 = 5;
/// A peer that misses this many asks is not asked for anything large for a while.
pub const MISSES: u8 = 3;
/// For how long, in seconds; the same after bytes that end in a hash mismatch.
pub const BAN_SECONDS: u64 = 600;
/// The most large entries fetched at once.
pub const MAX_FETCHES: usize = 4;
/// How many entries whose bytes came from several peers and did not hash to the id are
/// remembered, to be fetched from one peer at a time.
pub const MAX_SINGLE: usize = 64;
/// How many announcements wait for a place; past it a new one is dropped (it is
/// announced again at the next `HEAD` exchange).
pub const MAX_WAITING: usize = 16;

/// A peer: its `peer_id`, however many sessions it has.
pub type Peer = [u8; 16];

/// What the caller does next. Several come in one answer, in order; **a later `Ask` for
/// an entry replaces an earlier one in the same answer** (a peer can be asked and then
/// barred within one event).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Do {
    /// Send `GET_PART` for this entry at this offset to this peer.
    Ask(Peer, EntryId, u32),
    /// The part just given is the one asked for: write it to disk at this offset.
    Write(EntryId, u32),
    /// Every part is on disk: read the joined bytes, check that they hash to the
    /// `entry_id` (`k5control::entry::SignedEntry::hashes_to`), and call
    /// [`Fetches::joined`] with the answer.
    Check(EntryId),
    /// Treat the joined bytes as an `ENTRY` (give them to the machine).
    Entry(EntryId),
    /// Delete what is on disk for this entry: the fetch is given up or its bytes do not
    /// hash to the id.
    Delete(EntryId),
    /// The part is not taken, and nothing is written.
    Dropped,
    /// The part is not taken, and it is a miss against its sender.
    Miss(Peer),
    /// This peer is not asked for anything large for 600 seconds.
    Barred(Peer),
}

struct Fetch {
    id: EntryId,
    length: u32,
    /// A re-root above the machine's head: fetched before anything else.
    first: bool,
    /// Every peer that announced this id with this length.
    announcers: Vec<Peer>,
    /// The offset wanted next.
    offset: u32,
    /// Who was asked for it, and how many seconds ago.
    asked: Option<(Peer, u64)>,
    /// The announcers that have missed this offset.
    tried: Vec<Peer>,
    /// Every peer a part was taken from.
    suppliers: Vec<Peer>,
    /// Running (one of the four), or waiting for a place.
    running: bool,
    /// Every part is on disk and the caller is checking the hash.
    checking: bool,
    /// Its bytes once came from several peers and did not hash to the id: every part
    /// is now taken from ONE peer, so a mismatch names who sent it.
    single: bool,
}

/// The large entries one machine is fetching.
#[derive(Default)]
pub struct Fetches {
    fetches: Vec<Fetch>,
    /// Misses counted against each peer.
    misses: Vec<(Peer, u8)>,
    /// Peers not asked for anything large, and for how many more seconds.
    barred: Vec<(Peer, u64)>,
    /// Entries to fetch from one peer at a time (see [`MAX_SINGLE`]).
    single: Vec<EntryId>,
}

impl Fetches {
    /// Whether `peer` is asked for nothing large now.
    pub fn is_barred(&self, peer: &Peer) -> bool {
        self.barred.iter().any(|(p, _)| p == peer)
    }

    /// How many fetches are running, and how many wait for a place.
    pub fn counts(&self) -> (usize, usize) {
        let running = self.fetches.iter().filter(|f| f.running).count();
        (running, self.fetches.len() - running)
    }

    /// The offset a fetch wants next, if that entry is being fetched.
    pub fn wants(&self, id: &EntryId) -> Option<u32> {
        self.fetches.iter().find(|f| &f.id == id).map(|f| f.offset)
    }

    fn miss(&mut self, peer: Peer, out: &mut Vec<Do>) {
        out.push(Do::Miss(peer));
        let at = match self.misses.iter().position(|(p, _)| *p == peer) {
            Some(at) => at,
            None => {
                self.misses.push((peer, 0));
                self.misses.len() - 1
            }
        };
        self.misses[at].1 += 1;
        if self.misses[at].1 >= MISSES {
            self.misses.remove(at);
            self.bar(peer, out);
        }
    }

    fn bar(&mut self, peer: Peer, out: &mut Vec<Do>) {
        match self.barred.iter_mut().find(|(p, _)| *p == peer) {
            Some(barred) => barred.1 = BAN_SECONDS,
            None => self.barred.push((peer, BAN_SECONDS)),
        }
        out.push(Do::Barred(peer));
    }

    /// Asks the next announcer that may be asked for the offset a fetch wants; with
    /// none left the fetch is given up.
    fn ask(&mut self, at: usize, out: &mut Vec<Do>) {
        let barred: Vec<Peer> = self.barred.iter().map(|(p, _)| *p).collect();
        let fetch = &mut self.fetches[at];
        let next = fetch
            .announcers
            .iter()
            .find(|p| !fetch.tried.contains(p) && !barred.contains(p))
            .copied();
        match next {
            Some(peer) => {
                // One source only: with another peer the fetch begins again.
                if fetch.single && fetch.suppliers.first().is_some_and(|first| first != &peer) {
                    out.push(Do::Delete(fetch.id));
                    fetch.offset = 0;
                    fetch.suppliers.clear();
                }
                fetch.asked = Some((peer, 0));
                out.push(Do::Ask(peer, fetch.id, fetch.offset));
            }
            None => {
                out.push(Do::Delete(fetch.id));
                self.fetches.remove(at);
                self.fill(out);
            }
        }
    }

    /// A peer that is barred is asked for nothing: every fetch that waits for a part
    /// from one asks its next announcer for the same offset. (A bar earned in one fetch
    /// holds in every other.)
    fn rehome(&mut self, out: &mut Vec<Do>) {
        loop {
            let barred: Vec<Peer> = self.barred.iter().map(|(p, _)| *p).collect();
            let Some(at) = self
                .fetches
                .iter()
                .position(|f| f.asked.is_some_and(|(p, _)| barred.contains(&p)))
            else {
                return;
            };
            let fetch = &mut self.fetches[at];
            if let Some((peer, _)) = fetch.asked.take() {
                fetch.tried.push(peer);
            }
            self.ask(at, out);
        }
    }

    /// Starts waiting fetches while there is a place: a re-root above the head first;
    /// and at most one running fetch that only one peer announced, for each peer.
    fn fill(&mut self, out: &mut Vec<Do>) {
        loop {
            let running = self.fetches.iter().filter(|f| f.running).count();
            if running >= MAX_FETCHES {
                return;
            }
            let alone: Vec<Peer> = self
                .fetches
                .iter()
                .filter(|f| f.running && f.announcers.len() == 1)
                .map(|f| f.announcers[0])
                .collect();
            let may = |f: &Fetch| {
                !f.running && !(f.announcers.len() == 1 && alone.contains(&f.announcers[0]))
            };
            let next = self
                .fetches
                .iter()
                .position(|f| may(f) && f.first)
                .or_else(|| self.fetches.iter().position(may));
            let Some(at) = next else {
                return;
            };
            self.fetches[at].running = true;
            self.ask(at, out);
        }
    }

    /// A peer announces an entry with `ENTRY_BIG`. `held`: the machine holds that
    /// `entry_id` already. `first`: it is a re-root with an epoch above the machine's
    /// head, as far as the caller knows.
    pub fn announced(
        &mut self,
        peer: Peer,
        id: EntryId,
        length: u32,
        held: bool,
        first: bool,
    ) -> Vec<Do> {
        let mut out = Vec::new();
        // Not wanted: held already, or over the limit. No `GET_PART` is sent.
        if held || length == 0 || length > MAX_LENGTH {
            return out;
        }
        if let Some(fetch) = self.fetches.iter_mut().find(|f| f.id == id) {
            // An announcer of that id WITH THAT LENGTH; another length is not followed.
            if fetch.length == length && !fetch.announcers.contains(&peer) {
                fetch.announcers.push(peer);
                fetch.first |= first;
            }
            self.fill(&mut out);
            return out;
        }
        let waiting = self.fetches.iter().filter(|f| !f.running).count();
        if waiting >= MAX_WAITING {
            return out;
        }
        self.fetches.push(Fetch {
            id,
            length,
            first,
            announcers: vec![peer],
            offset: 0,
            asked: None,
            tried: Vec::new(),
            suppliers: Vec::new(),
            running: false,
            checking: false,
            single: self.single.contains(&id),
        });
        self.fill(&mut out);
        out
    }

    /// An `ENTRY_PART` arrives from `peer`: `data` bytes at `offset` of entry `id`.
    pub fn part(&mut self, peer: Peer, id: EntryId, offset: u32, data: u32) -> Vec<Do> {
        let mut out = Vec::new();
        // Nothing large is ever taken unasked: no fetch of that id, or this peer was
        // not the one asked.
        let Some(at) = self
            .fetches
            .iter()
            .position(|f| f.id == id && f.asked.is_some_and(|(p, _)| p == peer))
        else {
            return vec![Do::Dropped];
        };
        let fetch = &mut self.fetches[at];
        let want = PART.min(fetch.length - fetch.offset);
        if offset != fetch.offset || data != want {
            // Not the part asked for: not taken, a miss against its sender; the machine
            // still wants the offset it asked for, from that peer, until its 5 seconds
            // are up.
            self.miss(peer, &mut out);
            self.rehome(&mut out);
            return out;
        }
        out.push(Do::Write(id, offset));
        if !fetch.suppliers.contains(&peer) {
            fetch.suppliers.push(peer);
        }
        fetch.offset += data;
        // In a single-sourced fetch a peer that failed is not gone back to.
        if !fetch.single {
            fetch.tried.clear();
        }
        // A correct part clears its sender's misses.
        self.misses.retain(|(p, _)| p != &peer);
        let fetch = &mut self.fetches[at];
        if fetch.offset == fetch.length {
            fetch.asked = None;
            fetch.checking = true;
            out.push(Do::Check(id));
        } else {
            // On from the same peer.
            fetch.asked = Some((peer, 0));
            out.push(Do::Ask(peer, id, fetch.offset));
        }
        out
    }

    /// The caller has read the joined bytes of `id`: whether they hash to it.
    ///
    /// They do: the whole is an `ENTRY`. They do not: it is deleted; if every part came
    /// from one peer, that peer is not asked for anything large for 600 seconds; if
    /// they came from several, nobody is barred and the next fetch of that id takes
    /// every part from one peer.
    pub fn joined(&mut self, id: EntryId, hashes: bool) -> Vec<Do> {
        let mut out = Vec::new();
        let Some(at) = self.fetches.iter().position(|f| f.id == id && f.checking) else {
            return out;
        };
        let fetch = self.fetches.remove(at);
        if hashes {
            self.single.retain(|known| known != &id);
            out.push(Do::Entry(id));
        } else {
            out.push(Do::Delete(id));
            match fetch.suppliers[..] {
                // One source: it sent the bad bytes.
                [peer] => self.bar(peer, &mut out),
                // Several: the machine cannot tell whose part was bad, so nobody is
                // barred (one bad announcer must not get honest ones barred), and the
                // next fetch of this id takes every part from one peer.
                _ => {
                    if !self.single.contains(&id) {
                        if self.single.len() >= MAX_SINGLE {
                            self.single.remove(0);
                        }
                        self.single.push(id);
                    }
                }
            }
        }
        self.rehome(&mut out);
        self.fill(&mut out);
        out
    }

    /// `seconds` of the machine's clock have run: an ask with no part in 5 seconds is a
    /// miss, and the next announcer is asked for the same offset; bars run down.
    pub fn tick(&mut self, seconds: u64) -> Vec<Do> {
        let mut out = Vec::new();
        for barred in &mut self.barred {
            barred.1 = barred.1.saturating_sub(seconds);
        }
        self.barred.retain(|(_, left)| *left > 0);
        let mut late = Vec::new();
        for fetch in &mut self.fetches {
            if let Some((peer, waited)) = &mut fetch.asked {
                *waited = waited.saturating_add(seconds);
                if *waited >= PART_SECONDS {
                    late.push((fetch.id, *peer));
                }
            }
        }
        for (id, peer) in late {
            self.miss(peer, &mut out);
            if let Some(at) = self.fetches.iter().position(|f| f.id == id) {
                self.fetches[at].tried.push(peer);
                self.ask(at, &mut out);
            }
        }
        self.rehome(&mut out);
        // A bar that ended may let a waiting fetch start.
        self.fill(&mut out);
        out
    }

    /// The caller cannot go on with this fetch for a reason of its own (a part could
    /// not be written, or the joined bytes could not be read back): it is given up and
    /// nobody is blamed. The entry is fetched again when it is next announced.
    pub fn give_up(&mut self, id: &EntryId) -> Vec<Do> {
        let mut out = Vec::new();
        let Some(at) = self.fetches.iter().position(|f| &f.id == id) else {
            return out;
        };
        self.fetches.remove(at);
        out.push(Do::Delete(*id));
        self.fill(&mut out);
        out
    }

    /// How many seconds until [`Fetches::tick`] has something to do: an ask's 5 seconds
    /// run out, or, while a fetch waits for a place, a bar ends (`None`: nothing).
    pub fn due_in(&self) -> Option<u64> {
        let asks = self
            .fetches
            .iter()
            .filter_map(|f| f.asked)
            .map(|(_, waited)| PART_SECONDS.saturating_sub(waited));
        let waits = self.fetches.iter().any(|f| !f.running);
        let bars = self.barred.iter().filter(|_| waits).map(|(_, left)| *left);
        asks.chain(bars).min()
    }

    /// A peer has gone (its last session ended): it is no announcer any more, and a
    /// part asked of it is asked of the next.
    pub fn peer_gone(&mut self, peer: &Peer) -> Vec<Do> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < self.fetches.len() {
            let before = self.fetches.len();
            let fetch = &mut self.fetches[at];
            fetch.announcers.retain(|p| p != peer);
            let asked_it = fetch.asked.is_some_and(|(p, _)| &p == peer);
            let nobody = fetch.announcers.is_empty();
            let (running, checking) = (fetch.running, fetch.checking);
            if running && !checking && (asked_it || nobody) {
                self.ask(at, &mut out);
            } else if !running && nobody {
                self.fetches.remove(at);
            }
            if self.fetches.len() == before {
                at += 1;
            }
        }
        self.fill(&mut out);
        out
    }
}
