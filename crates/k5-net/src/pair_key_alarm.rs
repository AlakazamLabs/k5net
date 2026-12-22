//! The alarm of a wrong pair-key tag in a machine's status (`spec/k5p-v1.md` §8.6, "What
//! the alarm shows, and for how long", draft 104; vector N102).
//!
//! k5-p hands over one `Event::Alarm` for each `tag_O` or `tag_R` that did not verify, with
//! the address it was counted against and the end of that address's mute, if this wrong
//! tag muted it. The status shows **one alarm for each peer, however many wrong tags**: a
//! later wrong tag with the same peer moves the count, the time and the address of the one
//! that stands. It names the peer, how many wrong tags were counted since it was raised,
//! when the last one was, the address the last one was counted against (an IPv4 address
//! as itself, else the /64, a relayed name as its pair: never a hub's address, k5-p gives
//! the relay's name), and whether pair-key frames from that address are being ignored
//! when status is read.
//!
//! It is shown until [`SHOWN_FOR_MS`] (24 hours) have passed since its last wrong tag, on
//! the daemon's continuous clock, and no longer. Nothing of it is saved: a new data loop
//! (a restart) starts with none. An exchange that commits does not take it down: nothing
//! here hears of one.
//!
//! **Bounded, and in no other alarm's place.** These are kept apart from the control
//! plane's alarms (`node::run::MAX_ALARMS`), so wrong tags never push out a fork or a
//! re-root alarm. At most one is kept for each peer, and at most [`MAX_PAIR_KEY_ALARMS`]
//! in all: past that, the one whose last wrong tag is oldest goes first. What is no
//! longer shown is still in the counter (`NodeCounts::pair_key_alarms`).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::hex;

/// How long an alarm is shown after its last wrong tag: 24 hours (§8.6, draft 104). The
/// window is half-open: at exactly 24 hours it is gone (N102 (c)).
pub const SHOWN_FOR_MS: u64 = 86_400_000;

/// The most alarms kept: one for each peer, and no more than this in all.
pub const MAX_PAIR_KEY_ALARMS: usize = 64;

/// One peer's alarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairKeyAlarm {
    /// The peer the wrong tags came in sessions with.
    pub peer: [u8; 16],
    /// Wrong tags counted with that peer since this alarm was raised.
    pub count: u64,
    /// When the last one was (the daemon's continuous clock, ms).
    pub last_ms: u64,
    /// The address the last one was counted against, as k5-p counts it: IPv4-mapped for
    /// an IPv4 address, else the /64 with the rest zero.
    pub address: [u8; 16],
    /// Until when pair-key frames from that address are ignored, as the last wrong tag
    /// from it said (none: not muted).
    pub muted_until_ms: Option<u64>,
}

impl PairKeyAlarm {
    /// Still shown at `now_ms`: less than 24 hours since the last wrong tag.
    pub fn shown_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_ms) < SHOWN_FOR_MS
    }

    /// Pair-key frames from its address are being ignored at `now_ms`.
    pub fn muted_at(&self, now_ms: u64) -> bool {
        self.muted_until_ms.is_some_and(|until| now_ms < until)
    }

    /// The address in words: an IPv4 address as itself, anything else as its /64.
    pub fn address_words(&self) -> String {
        address_words(&self.address)
    }

    /// The alarm in words, for status and doctor (one line).
    pub fn words(&self, now_ms: u64) -> String {
        format!(
            "{WORDS_START} {}: {} since this alarm was raised, the last {:.1} s ago, counted \
             against {}{} (K5P §8.6). Someone completed a handshake as that peer and could \
             not finish the pair-key exchange: a holder of its X25519 key without its KEM \
             key, or a fault",
            hex::encode(&self.peer),
            self.count,
            now_ms.saturating_sub(self.last_ms) as f64 / 1000.0,
            self.address_words(),
            if self.muted_at(now_ms) {
                ", whose pair-key frames are being ignored"
            } else {
                ", not being ignored"
            }
        )
    }
}

/// How every pair-key alarm's words begin.
pub const WORDS_START: &str = "a wrong pair-key tag with peer";

/// An address as k5-p counts it (§8.6), in words: IPv4-mapped as the IPv4 address, else
/// the /64.
pub fn address_words(a: &[u8; 16]) -> String {
    if a[..10] == [0; 10] && a[10..12] == [0xff, 0xff] {
        Ipv4Addr::new(a[12], a[13], a[14], a[15]).to_string()
    } else {
        let mut net = [0u8; 16];
        net[..8].copy_from_slice(&a[..8]);
        format!("{}/64", Ipv6Addr::from(net))
    }
}

/// The alarms of a data loop: at most one for each peer.
#[derive(Clone, Debug, Default)]
pub struct PairKeyAlarms {
    alarms: Vec<PairKeyAlarm>,
}

impl PairKeyAlarms {
    /// One wrong tag with `peer`, counted against `address` (k5-p's `Event::Alarm`), at
    /// `now_ms`. Raises the peer's alarm, or moves the one that stands. True if it raised
    /// one.
    pub fn record(
        &mut self,
        peer: [u8; 16],
        address: [u8; 16],
        muted_until_ms: Option<u64>,
        now_ms: u64,
    ) -> bool {
        self.alarms.retain(|a| a.shown_at(now_ms));
        // The address's mute as this wrong tag says it, for every alarm that names that
        // address: k5-p drops a muted address's frames before any rule, so a wrong tag
        // from it is one it is not ignoring now unless this one muted it.
        for a in &mut self.alarms {
            if a.address == address {
                a.muted_until_ms = muted_until_ms;
            }
        }
        if let Some(a) = self.alarms.iter_mut().find(|a| a.peer == peer) {
            a.count += 1;
            a.last_ms = now_ms;
            a.address = address;
            a.muted_until_ms = muted_until_ms;
            return false;
        }
        if self.alarms.len() >= MAX_PAIR_KEY_ALARMS
            && let Some(oldest) = self
                .alarms
                .iter()
                .enumerate()
                .min_by_key(|(_, a)| a.last_ms)
                .map(|(k, _)| k)
        {
            self.alarms.remove(oldest);
        }
        self.alarms.push(PairKeyAlarm {
            peer,
            count: 1,
            last_ms: now_ms,
            address,
            muted_until_ms,
        });
        true
    }

    /// The alarms shown at `now_ms`, the oldest last wrong tag first.
    pub fn shown(&self, now_ms: u64) -> Vec<PairKeyAlarm> {
        let mut v: Vec<PairKeyAlarm> = self
            .alarms
            .iter()
            .filter(|a| a.shown_at(now_ms))
            .copied()
            .collect();
        v.sort_by_key(|a| (a.last_ms, a.peer));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: [u8; 16] = [0x21; 16];
    const Q: [u8; 16] = [0x22; 16];

    fn v4(a: [u8; 4]) -> [u8; 16] {
        let mut x = [0u8; 16];
        x[10] = 0xff;
        x[11] = 0xff;
        x[12..].copy_from_slice(&a);
        x
    }

    /// N102 (a), (b) and (c): one alarm for the peer however many wrong tags, naming the
    /// count, the last time and the last address, not muted by one wrong tag from each of
    /// two addresses; shown at 86,409 s and gone at 86,410 s, 24 hours after the last.
    #[test]
    fn n102_one_alarm_for_the_peer_shown_for_24_hours_after_the_last_wrong_tag() {
        let (first, second) = (v4([198, 51, 100, 7]), v4([203, 0, 113, 9]));
        let mut s = PairKeyAlarms::default();
        assert!(s.record(P, first, None, 0), "the first raises the alarm");
        assert!(!s.record(P, second, None, 10_000), "the second raises none");
        // (a) at 11 s.
        let shown = s.shown(11_000);
        assert_eq!(
            shown,
            vec![PairKeyAlarm {
                peer: P,
                count: 2,
                last_ms: 10_000,
                address: second,
                muted_until_ms: None,
            }],
            "(a)"
        );
        assert!(!shown[0].muted_at(11_000));
        assert_eq!(shown[0].address_words(), "203.0.113.9");
        // (b): nothing here hears of a commit; at 21 s it stands as in (a).
        assert_eq!(s.shown(21_000), shown, "(b)");
        // (c)
        assert_eq!(s.shown(86_409_000), shown, "(c) shown at 86,409 s");
        assert_eq!(s.shown(86_410_000), Vec::new(), "(c) gone at 86,410 s");
        // (d): a restart is a new data loop, which starts with none.
        assert_eq!(PairKeyAlarms::default().shown(31_000), Vec::new(), "(d)");
    }

    /// A wrong tag after the alarm went raises a new one, counted from 1.
    #[test]
    fn a_wrong_tag_after_the_24_hours_raises_a_new_alarm() {
        let a = v4([198, 51, 100, 7]);
        let mut s = PairKeyAlarms::default();
        s.record(P, a, None, 0);
        s.record(P, a, None, 1_000);
        assert!(s.record(P, a, None, 1_000 + SHOWN_FOR_MS));
        assert_eq!(s.shown(1_000 + SHOWN_FOR_MS)[0].count, 1);
    }

    /// The mute: the fourth within a minute says until when; shown while it runs, and
    /// for every alarm that names that address.
    #[test]
    fn the_mute_is_shown_while_it_runs() {
        let a = v4([198, 51, 100, 7]);
        let mut s = PairKeyAlarms::default();
        s.record(Q, a, None, 500);
        for t in [1_000, 2_000, 3_000] {
            s.record(P, a, None, t);
        }
        s.record(P, a, Some(64_000), 4_000);
        let shown = s.shown(5_000);
        assert_eq!(shown.len(), 2);
        assert!(shown.iter().all(|x| x.muted_at(5_000)), "{shown:?}");
        assert!(shown[1].words(5_000).contains("being ignored"));
        assert!(!s.shown(64_000)[1].muted_at(64_000), "the mute's end");
        assert!(
            s.shown(64_000)[1]
                .words(64_000)
                .contains("not being ignored")
        );
    }

    /// At most one for each peer and [`MAX_PAIR_KEY_ALARMS`] in all; past that the one
    /// whose last wrong tag is oldest goes first.
    #[test]
    fn bounded_the_oldest_last_wrong_tag_goes_first() {
        let a = v4([198, 51, 100, 7]);
        let mut s = PairKeyAlarms::default();
        for k in 0..MAX_PAIR_KEY_ALARMS as u8 {
            s.record([k; 16], a, None, 1_000 + u64::from(k));
        }
        // Peer 0 is seen again, so peer 1's is now the oldest.
        s.record([0; 16], a, None, 5_000);
        s.record([0xEE; 16], a, None, 6_000);
        let shown = s.shown(7_000);
        assert_eq!(shown.len(), MAX_PAIR_KEY_ALARMS);
        assert!(!shown.iter().any(|x| x.peer == [1; 16]), "peer 1's went");
        assert!(shown.iter().any(|x| x.peer == [0; 16]));
        assert_eq!(shown.last().map(|x| x.peer), Some([0xEE; 16]));
        assert_eq!(shown.first().map(|x| x.peer), Some([2; 16]));
    }

    /// An IPv6 address or a relayed name is shown as its /64.
    #[test]
    fn an_ipv6_address_is_its_64() {
        let mut a = [0u8; 16];
        a[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]);
        assert_eq!(address_words(&a), "2001:db8:1:2::/64");
        assert_eq!(address_words(&v4([192, 0, 2, 1])), "192.0.2.1");
    }
}
