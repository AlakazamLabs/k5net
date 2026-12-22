//! The budget per destination IP, for the whole machine (§3): at most 64 probe requests in
//! any 60 seconds to one IP on paths that are not validated, shared out by peer.
//!
//! **Shared out by peer.** Requests waiting for one IP are served in turn: the peer that
//! has sent the fewest to that IP in the window goes first. And the last
//! [`RESERVE`] requests of a window are kept for newcomers: peers that have sent fewer
//! than [`NEWCOMER_REQUESTS`] to that IP in it (paths d7 §3). So a peer that starts
//! waiting while others have spent the window still gets the first three requests of its
//! schedule out at once (PN8: "the fourth peer's first three requests go at once, from the
//! 8 kept for newcomers"). The 64 are never exceeded.

use std::collections::{BTreeMap, VecDeque};

use crate::PeerId;
use crate::timing::{BUDGET_REQUESTS, BUDGET_WINDOW_MS};

/// Requests of a window kept for newcomers (§3).
pub const RESERVE: usize = 8;
/// A newcomer to an IP has sent fewer than this many requests there in the window (§3).
pub const NEWCOMER_REQUESTS: usize = 3;

/// The budget's state: the requests sent to each IP in the last 60 seconds.
#[derive(Clone, Debug, Default)]
pub struct Budget {
    ips: BTreeMap<[u8; 16], VecDeque<(u64, PeerId)>>,
}

impl Budget {
    fn live(q: &VecDeque<(u64, PeerId)>, now: u64) -> impl Iterator<Item = &(u64, PeerId)> {
        q.iter()
            .filter(move |(t, _)| now.saturating_sub(*t) < BUDGET_WINDOW_MS)
    }

    /// How many IP addresses have requests remembered, and how many requests in all
    /// (some may have left the window and wait for the next [`prune`](Self::prune)).
    pub fn sizes(&self) -> (usize, usize) {
        (self.ips.len(), self.ips.values().map(VecDeque::len).sum())
    }

    /// Forgets what has left the window.
    pub fn prune(&mut self, now: u64) {
        self.ips.retain(|_, q| {
            while q
                .front()
                .is_some_and(|(t, _)| now.saturating_sub(*t) >= BUDGET_WINDOW_MS)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    /// Requests sent to `ip` in the window ending now.
    pub fn sent(&self, ip: &[u8; 16], now: u64) -> usize {
        self.ips.get(ip).map_or(0, |q| Self::live(q, now).count())
    }

    /// Requests `peer`'s paths sent to `ip` in the window ending now.
    pub fn sent_by(&self, ip: &[u8; 16], peer: &PeerId, now: u64) -> usize {
        self.ips
            .get(ip)
            .map_or(0, |q| Self::live(q, now).filter(|(_, p)| p == peer).count())
    }

    /// Whether a request for `peer` may go to `ip` now.
    pub fn may_send(&self, ip: &[u8; 16], peer: &PeerId, now: u64) -> bool {
        let total = self.sent(ip, now);
        if self.sent_by(ip, peer, now) < NEWCOMER_REQUESTS {
            total < BUDGET_REQUESTS
        } else {
            total < BUDGET_REQUESTS - RESERVE
        }
    }

    /// Records a request sent.
    pub fn record(&mut self, ip: [u8; 16], peer: PeerId, now: u64) {
        let q = self.ips.entry(ip).or_default();
        q.push_back((now, peer));
        // Never more than the window can hold; older ones have left it.
        while q.len() > BUDGET_REQUESTS {
            q.pop_front();
        }
    }

    /// The next instant at which the window for `ip` changes (its oldest request leaves
    /// it), if anything is in it. A blocked request is looked at again then.
    pub fn changes_at(&self, ip: &[u8; 16], now: u64) -> Option<u64> {
        self.ips
            .get(ip)
            .and_then(|q| Self::live(q, now).next().map(|(t, _)| t + BUDGET_WINDOW_MS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sixty_four_a_minute_with_a_reserve_for_newcomers() {
        let mut b = Budget::default();
        let ip = [7u8; 16];
        let (p, q) = ([1u8; 16], [2u8; 16]);
        let mut n = 0;
        while b.may_send(&ip, &p, 0) {
            // A budget that never refuses must FAIL here, not keep this loop going.
            assert!(
                n < BUDGET_REQUESTS,
                "the budget let more than {BUDGET_REQUESTS} requests go to one IP address in one window"
            );
            b.record(ip, p, 0);
            n += 1;
        }
        assert_eq!(n, BUDGET_REQUESTS - RESERVE);
        // A newcomer's first three requests come from the reserve, and no more.
        for _ in 0..NEWCOMER_REQUESTS {
            assert!(b.may_send(&ip, &q, 0), "a newcomer has the reserve");
            b.record(ip, q, 10);
        }
        assert!(
            !b.may_send(&ip, &q, 10),
            "the reserve is for a newcomer's first three requests only"
        );
        for k in NEWCOMER_REQUESTS..RESERVE {
            let r = [10 + k as u8; 16];
            assert!(b.may_send(&ip, &r, 10));
            b.record(ip, r, 10);
        }
        assert_eq!(b.sent(&ip, 10), BUDGET_REQUESTS);
        assert!(!b.may_send(&ip, &q, 10), "never above 64");
        assert_eq!(b.changes_at(&ip, 10), Some(BUDGET_WINDOW_MS));
        assert!(b.may_send(&ip, &p, BUDGET_WINDOW_MS + 10));
        b.prune(BUDGET_WINDOW_MS + 10);
        assert_eq!(b.sent(&ip, BUDGET_WINDOW_MS + 10), 0);
    }
}
