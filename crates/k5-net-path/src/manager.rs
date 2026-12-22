//! The path manager: one per machine, for all its peers. See the crate documentation for
//! the event alphabet; each rule below names the section it comes from.

use std::collections::{BTreeMap, VecDeque};

use crate::addr::{Addr, Prefix};
use crate::budget::Budget;
use crate::timing::*;
use crate::types::*;
use crate::wire::{
    self, CTYPE_CAND, CTYPE_CAND_ACK, CTYPE_REPORT, CTYPES, CandKind, Probe, Record, Report,
    ReportRecord,
};

/// Random bytes, supplied by the caller: tokens (§2) and tags (§7.2).
pub trait Random {
    /// Fills `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
}

/// How the machine is set up.
#[derive(Clone, Debug)]
pub struct Config {
    /// This machine is a hub (§1): it answers probes, takes lists and validates, and sends
    /// no list and no report.
    pub hub: bool,
    /// The largest path size the lane's buffers hold: path MTU probing stops below it.
    pub max_size: usize,
    /// The tunnel's own ranges (§7.1): never listed, and a record inside them is skipped.
    pub tunnel: Vec<Prefix>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            hub: false,
            max_size: 1472,
            tunnel: Vec::new(),
        }
    }
}

/// The most direct paths per peer in the pair table (§1).
pub const PAIR_DIRECT_MAX: usize = 32;
/// The most direct paths in a limited table (§1); a granted relayed path is not counted
/// (d11).
pub const LIMITED_MAX: usize = 4;
/// The most outstanding requests kept per table; the oldest goes first.
const REQS_MAX: usize = 256;
/// The most tags remembered per peer (§7.2); the least recently named goes first.
const TAGS_MAX: usize = 64;
/// Report samples kept per path for the loss rules (§5, §7.3).
const LOSS_SAMPLES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    /// The probing schedule of a path in Probing (§3).
    Schedule,
    /// Liveness: measurement, keepalive, Suspect, the path in use, a silent path (§4, §6).
    Live,
    /// The 5-second measurement of the path in use at its current size (§8).
    Watch,
    /// The smallest request sent when a [`Purpose::Watch`] went unanswered (§8).
    WatchCheck,
    /// Raising the size (§8).
    Raise(usize),
}

#[derive(Clone, Copy, Debug)]
struct Req {
    token: [u8; 8],
    path: PathId,
    session: u32,
    sent: u64,
    purpose: Purpose,
    /// The `rto` deadline has been looked at.
    judged: bool,
    /// Sent to a hub because another hub's report changed (§7.1, paths draft 30): the
    /// list is rebuilt only once it has a response, accepted or not, or its 3 seconds
    /// are over.
    holds: bool,
}

#[derive(Clone, Debug)]
struct Mtu {
    trying: Option<usize>,
    tries: u8,
    next_at: u64,
    blocked_until: [u64; LADDER.len()],
    misses: u8,
    watch_pending: bool,
    watch_next: Option<u64>,
    small_set: bool,
}

impl Mtu {
    fn new() -> Mtu {
        Mtu {
            trying: None,
            tries: 0,
            next_at: 0,
            blocked_until: [0; LADDER.len()],
            misses: 0,
            watch_pending: false,
            watch_next: None,
            small_set: false,
        }
    }

    fn blocked(&self, size: usize, now: u64) -> bool {
        LADDER
            .iter()
            .position(|s| *s == size)
            .is_some_and(|i| self.blocked_until[i] > now)
    }

    fn block(&mut self, size: usize, now: u64) {
        if let Some(i) = LADDER.iter().position(|s| *s == size) {
            self.blocked_until[i] = now + MTU_BLOCK_MS;
        }
    }
}

#[derive(Clone, Debug)]
struct Path {
    id: PathId,
    lane: u8,
    via: Via,
    cause: Cause,
    rank: u8,
    state: State,
    sched_n: u32,
    next_req: u64,
    suspect_since: u64,
    suspect_next: u64,
    orphan: bool,
    validated_at: u64,
    /// It has been Validated since it was made (Relay §3's third case: a relayed path
    /// that worked and has stopped). A relayed path is made for each grant, so a new
    /// grant's path starts without it.
    worked: bool,
    last_auth: Option<u64>,
    last_sent: Option<u64>,
    /// When the last probe request went on it: on a path to a hub, what the keepalive's
    /// 25 seconds count from (§6, paths draft 29).
    last_req: Option<u64>,
    last_measure: Option<u64>,
    last_inuse: Option<u64>,
    probe_now: bool,
    /// One request of the smallest size is owed at once, Validated or Suspect: with the
    /// first INIT of a handshake with a hub (§6), or on a relayed path through a hub that
    /// has just probed after a new list (§9), paths draft 29.
    ask_now: bool,
    /// The request `ask_now` owes is one that holds the list (§7.1, paths draft 30):
    /// another hub's report changed.
    ask_hub: bool,
    rtt: Rtt,
    observed: Option<Addr>,
    tag: [u8; 4],
    tag_known_at: Option<u64>,
    /// Moved into the pair table from a promoted session's limited table (§1, paths draft
    /// 19), and not answered since: its next accepted response writes the hint (§9).
    moved_in: bool,
    size: usize,
    /// The largest size this path may have: on a relayed path the hub's figure (Relay §5:
    /// a peer uses the smaller of it and what its own probes confirm); unbounded on a
    /// direct path.
    cap: usize,
    mtu: Mtu,
    demoted_until: u64,
    slow: bool,
    sent_data: u64,
    /// The highest `rx_packets` the peer reported for this path's tag, and the `seq` of
    /// the normal session it was reported on (§7.3).
    rx_reported: u64,
    rx_session: Option<u64>,
    samples: VecDeque<(u64, u64, u64)>,
}

impl Path {
    #[allow(clippy::too_many_arguments)]
    fn new(id: PathId, lane: u8, via: Via, cause: Cause, rank: u8, size: usize, at: u64) -> Path {
        Path {
            id,
            lane,
            via,
            cause,
            rank,
            state: State::Probing,
            sched_n: 0,
            next_req: at,
            suspect_since: 0,
            suspect_next: 0,
            orphan: false,
            validated_at: 0,
            worked: false,
            last_auth: None,
            last_sent: None,
            last_req: None,
            last_measure: None,
            last_inuse: None,
            probe_now: false,
            ask_now: false,
            ask_hub: false,
            rtt: Rtt::default(),
            observed: None,
            tag: [0; 4],
            tag_known_at: None,
            moved_in: false,
            size,
            cap: usize::MAX,
            mtu: Mtu::new(),
            demoted_until: 0,
            slow: false,
            sent_data: 0,
            rx_reported: 0,
            rx_session: None,
            samples: VecDeque::new(),
        }
    }

    fn usable(&self) -> bool {
        matches!(self.state, State::Validated | State::Suspect)
    }

    /// When something last authenticated on this path (a Validated path has had at least
    /// its validating response).
    fn heard_at(&self) -> u64 {
        self.last_auth.unwrap_or(self.validated_at)
    }

    /// A kept path (its record has left the list, §7.1) on which nothing has authenticated
    /// for 30 seconds: it is erased, and nothing more is sent on it, not even a probe
    /// (§4). Until the next tick erases it, it is treated as gone.
    fn kept_and_silent(&self, now: u64) -> bool {
        self.orphan && now.saturating_sub(self.heard_at()) >= SILENT_MS
    }

    fn direct(&self) -> bool {
        matches!(self.via, Via::Direct { .. })
    }

    fn remote(&self) -> Option<Addr> {
        match self.via {
            Via::Direct { remote, .. } => Some(remote),
            Via::Relayed(_) => None,
        }
    }

    fn local(&self) -> Option<LocalId> {
        match self.via {
            Via::Direct { local, .. } => Some(local),
            Via::Relayed(_) => None,
        }
    }

    fn eff_rank(&self, now: u64) -> u8 {
        if self.demoted_until > now {
            4
        } else {
            self.rank
        }
    }

    fn eff_srtt_us(&self) -> u64 {
        let base = self.rtt.srtt_us().unwrap_or(self.rtt.rto_ms() * 1_000);
        base + if self.slow {
            LOSS_SLOW_PENALTY_MS * 1_000
        } else {
            0
        }
    }

    /// Back to Probing at the schedule's 1-second gap (§4).
    fn restart(&mut self, now: u64) {
        self.state = State::Probing;
        self.sched_n = SCHEDULE_RESTART;
        self.next_req = now + schedule_gap(SCHEDULE_RESTART);
    }

    fn view(&self, table: Table, now: u64) -> PathView {
        PathView {
            id: self.id,
            table,
            lane: self.lane,
            via: self.via,
            state: self.state,
            cause: self.cause,
            rank: self.rank,
            size: self.size,
            tag: (self.tag != [0; 4]).then_some(self.tag),
            srtt_ms: self.rtt.srtt_ms(),
            rto_ms: self.rtt.rto_ms(),
            demoted: self.demoted_until > now,
            alive_at: self.last_auth,
        }
    }
}

#[derive(Clone, Debug)]
struct ListIn {
    session: u32,
    generation: u32,
    records: Vec<Record>,
    applied_at: u64,
    pending: Option<(u32, Vec<Record>)>,
}

#[derive(Clone, Debug)]
struct Advert {
    session: u32,
    generation: u32,
    sent: Option<Vec<Record>>,
    sent_at: u64,
    acked: bool,
    resends: usize,
    next_resend: u64,
}

#[derive(Clone, Debug)]
struct Tbl {
    table: Table,
    paths: Vec<Path>,
    reqs: Vec<Req>,
    list: Option<ListIn>,
    advert: Option<Advert>,
    control_waiting: bool,
    /// What the peer reported in `observed` on the latest response on each direct path
    /// of this table, if that response was accepted, with the path's local address: a
    /// reflexive candidate for that peer only (§7.1). A response that fails the address
    /// check ends its path's (paths draft 30).
    observed_by_peer: BTreeMap<PathId, (LocalId, Addr)>,
    /// The copy's path of each Suspect path that duplicates (§5, d14), chosen once when
    /// its suspicion started: one for each such path, not for each lane, so IP packets
    /// and control frames with different paths in use each keep their own (d15). Kept
    /// after the path leaves Suspect (the next suspicion chooses again; §5's commit reads
    /// the last one) until the path is erased.
    copies: Vec<CopyPath>,
}

/// The copy's path for one suspicion (§5, d14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CopyPath {
    /// The Suspect path in use.
    of: PathId,
    /// When it became Suspect: a later suspicion of the same path chooses again.
    since: u64,
    /// The copy's path.
    on: PathId,
}

impl Tbl {
    fn new(table: Table) -> Tbl {
        Tbl {
            table,
            paths: Vec::new(),
            reqs: Vec::new(),
            list: None,
            advert: None,
            control_waiting: false,
            observed_by_peer: BTreeMap::new(),
            copies: Vec::new(),
        }
    }

    /// The copy's path of path `ci` (Suspect and duplicating), §5 (d14, d15): the one
    /// chosen when this suspicion started, while it is Validated or Suspect and `may`
    /// carry the copy; else the next-best Validated path that `may`, by `key`, chosen now
    /// and kept as `ci`'s (`None`, and nothing kept, if there is none). A kept copy's path
    /// that this caller may not use (IP packets and control frames on one Suspect path
    /// under a lease that allows the copy's path for one of them only) is left kept, and
    /// this caller's own choice is not: neither replaces the other.
    fn copy_of<K: Ord>(
        &mut self,
        ci: usize,
        may: impl Fn(&Path) -> bool,
        key: impl Fn(&Path) -> K,
    ) -> Option<usize> {
        let (of, since) = (self.paths[ci].id, self.paths[ci].suspect_since);
        // The copies of erased paths go.
        let paths = &self.paths;
        self.copies.retain(|c| paths.iter().any(|p| p.id == c.of));
        let entry = self.copies.iter().position(|c| c.of == of);
        let kept = entry
            .map(|e| self.copies[e])
            .filter(|c| c.since == since)
            .and_then(|c| self.paths.iter().position(|p| p.id == c.on))
            .filter(|&i| i != ci && self.paths[i].usable());
        if let Some(i) = kept
            && may(&self.paths[i])
        {
            return Some(i);
        }
        let d = self
            .paths
            .iter()
            .enumerate()
            .filter(|(i, p)| *i != ci && may(p) && p.state == State::Validated)
            .min_by_key(|(_, p)| key(p))
            .map(|(i, _)| i);
        if kept.is_some() {
            return d;
        }
        let new = d.map(|i| CopyPath {
            of,
            since,
            on: self.paths[i].id,
        });
        match (entry, new) {
            (Some(e), Some(c)) => self.copies[e] = c,
            (Some(e), None) => {
                self.copies.swap_remove(e);
            }
            (None, Some(c)) => self.copies.push(c),
            (None, None) => {}
        }
        d
    }

    /// The copy's path chosen for the last suspicion of path `of`, if `of` left that
    /// suspicion for Probing (§5's commit, d15).
    fn last_copy(&self, of: PathId) -> Option<usize> {
        let c = self.copies.iter().find(|c| c.of == of)?;
        let p = self.paths.iter().find(|p| p.id == of)?;
        if p.suspect_since != c.since || p.state != State::Probing {
            return None;
        }
        self.paths.iter().position(|p| p.id == c.on)
    }

    fn find_via(&self, lane: u8, via: &Via) -> Option<usize> {
        self.paths
            .iter()
            .position(|p| p.via == *via && (p.lane == lane || !p.direct()))
    }

    fn any_usable(&self) -> bool {
        self.paths.iter().any(Path::usable)
    }

    fn direct_count(&self) -> usize {
        self.paths.iter().filter(|p| p.direct()).count()
    }
}

/// A request the budget holds back (§3).
#[derive(Clone, Copy, Debug)]
struct Wait {
    ip: [u8; 16],
    since: u64,
    peer: PeerId,
    table: Table,
    path: PathId,
}

#[derive(Clone, Copy, Debug)]
struct Sess {
    id: u32,
    kind: SessionKind,
    lanes: u8,
    seq: u64,
}

#[derive(Clone, Copy, Debug)]
struct RelayInfo {
    id: RelayId,
    hub: PeerId,
    lane: u8,
    size: usize,
}

#[derive(Clone, Debug)]
struct TagSeen {
    tag: [u8; 4],
    via: Via,
    last_named: u64,
    rx_packets: u64,
    rx_bytes: u64,
    /// Bytes per 250 ms epoch: the current one and the four whole ones before it.
    buckets: [(u64, u64); 5],
}

impl TagSeen {
    /// `n` packets of `bytes` in all, at `now`.
    fn add(&mut self, n: u64, bytes: u64, now: u64) {
        self.rx_packets += n;
        self.rx_bytes += bytes;
        let epoch = now / 250;
        let b = &mut self.buckets[(epoch % 5) as usize];
        if b.0 != epoch {
            *b = (epoch, 0);
        }
        b.1 += bytes;
    }

    /// Bytes a second over the last second (§7.3): the four whole 250 ms epochs before
    /// the current one, never the current one, which has only begun.
    fn rate(&self, now: u64) -> u64 {
        let epoch = now / 250;
        self.buckets
            .iter()
            .filter(|(e, _)| *e < epoch && epoch - *e <= 4)
            .map(|(_, b)| *b)
            .sum()
    }
}

#[derive(Clone, Copy, Debug)]
struct HintState {
    hint: Hint,
    /// Its age at `base`.
    age: u64,
    base: u64,
}

impl HintState {
    fn age(&self, now: u64) -> u64 {
        self.age.saturating_add(now.saturating_sub(self.base))
    }
}

/// A running handshake's relayed paths (§9, draft 26).
#[derive(Clone, Debug)]
struct InitPlan {
    index: u32,
    rank: Vec<RelayId>,
    turn: usize,
}

#[derive(Clone, Debug)]
struct Peer {
    id: PeerId,
    hub: bool,
    roster: Vec<Addr>,
    admitted: bool,
    lease_direct: bool,
    lease_relayed: bool,
    sessions: Vec<Sess>,
    pair: Tbl,
    limited: Vec<Tbl>,
    relays: Vec<RelayInfo>,
    last_ip: Option<u64>,
    current: Vec<Option<PathId>>,
    /// The direct path the pair's control frames last went on while the direct lease
    /// was out and IP packets went on a relayed path (`send_control`).
    ctl_current: Option<PathId>,
    better: Vec<Option<(PathId, u64)>>,
    tags: Vec<TagSeen>,
    next_report: u64,
    hint: Option<HintState>,
    init_sent: Vec<(LocalId, Addr)>,
    /// The handshake running with the peer (§9, draft 26): its K5P index, the ranking of
    /// its relayed paths made when it started, and which of them its next transmission
    /// goes on (one more at each [`Manager::next_init_turn`], before each of K5P's
    /// resends, wrapping round).
    init: Option<InitPlan>,
    /// This machine has sent this hub a new list (a `CAND` with a new `gen`) and no probe
    /// request from the hub has authenticated since: the first that does re-probes the
    /// relayed paths through the hub (§9, "The machine's address changes outside it",
    /// paths draft 29).
    list_unasked: bool,
}

impl Peer {
    fn new(id: PeerId) -> Peer {
        Peer {
            id,
            hub: false,
            roster: Vec::new(),
            admitted: true,
            lease_direct: true,
            lease_relayed: true,
            sessions: Vec::new(),
            pair: Tbl::new(Table::Pair),
            limited: Vec::new(),
            relays: Vec::new(),
            last_ip: None,
            current: Vec::new(),
            ctl_current: None,
            better: Vec::new(),
            tags: Vec::new(),
            next_report: 0,
            hint: None,
            init_sent: Vec::new(),
            init: None,
            list_unasked: false,
        }
    }

    /// Of the sessions with a hub, the one a control frame goes on (K5P §5): whichever of
    /// the normal and the control-only ones became Established last.
    fn carries_control(&self) -> Option<Sess> {
        self.sessions
            .iter()
            .filter(|s| matches!(s.kind, SessionKind::Normal | SessionKind::ControlOnly))
            .max_by_key(|s| s.seq)
            .copied()
    }

    /// The current normal session: the one that most recently became Established.
    fn normal(&self) -> Option<Sess> {
        self.sessions
            .iter()
            .filter(|s| s.kind.is_normal())
            .max_by_key(|s| s.seq)
            .copied()
    }

    fn session(&self, id: u32) -> Option<Sess> {
        self.sessions.iter().find(|s| s.id == id).copied()
    }

    fn table_of(&self, session: u32) -> Option<Table> {
        let s = self.session(session)?;
        Some(if s.kind.is_normal() {
            Table::Pair
        } else {
            Table::Limited(session)
        })
    }

    fn tbl(&self, t: Table) -> Option<&Tbl> {
        match t {
            Table::Pair => Some(&self.pair),
            Table::Limited(_) => self.limited.iter().find(|x| x.table == t),
        }
    }

    fn tbl_mut(&mut self, t: Table) -> Option<&mut Tbl> {
        match t {
            Table::Pair => Some(&mut self.pair),
            Table::Limited(_) => self.limited.iter_mut().find(|x| x.table == t),
        }
    }

    /// The session a table's requests are sealed under (§2).
    fn seal_session(&self, t: Table) -> Option<u32> {
        match t {
            Table::Pair => self.normal().map(|s| s.id),
            Table::Limited(s) => self.session(s).map(|x| x.id),
        }
    }

    /// The lanes a table's paths may use (§5): the newest session's `lanes_agreed`.
    fn lanes(&self, t: Table) -> u8 {
        match t {
            Table::Pair => self.normal().map_or(0, |s| s.lanes),
            Table::Limited(_) => 1,
        }
    }

    /// An IP packet crossed a normal session within 60 seconds (§6).
    fn ip_traffic(&self, now: u64) -> bool {
        self.last_ip
            .is_some_and(|t| now.saturating_sub(t) < TRAFFIC_MS)
    }

    fn hub_lanes(&self) -> u8 {
        self.sessions
            .iter()
            .max_by_key(|s| s.seq)
            .map_or(0, |s| s.lanes)
    }
}

/// The machine's view of its own addresses, what hubs reported, and its settings.
/// A placeholder record, for the fixed arrays of [`PathManager::list_into`].
const NO_RECORD: Record = Record {
    kind: 0,
    lane: 0,
    addr: Addr::ZERO,
};

/// What a hub's end of the door uses of a suspended member's list (§7.1): the records of
/// lane 0, the reflexive ones first and then the host ones, each kind in the list's
/// order, each address once, at most [`wire::CAND_MAX_LIMITED`]. The rest is nothing to
/// it. Every other rule for a list then reads what is left.
fn trimmed(records: &[Record]) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::with_capacity(wire::CAND_MAX_LIMITED);
    for kind in [CandKind::Reflexive, CandKind::Host] {
        for r in records {
            if r.kind == kind.byte()
                && r.lane == 0
                && out.len() < wire::CAND_MAX_LIMITED
                && !out.iter().any(|x| x.addr == r.addr)
            {
                out.push(*r);
            }
        }
    }
    out
}

struct Env<'a> {
    cfg: &'a Config,
    locals: &'a [Local],
    hub_reports: &'a BTreeMap<LocalId, BTreeMap<PeerId, Addr>>,
}

impl Env<'_> {
    fn local(&self, id: LocalId) -> Option<&Local> {
        self.locals.iter().find(|l| l.id == id)
    }

    fn in_tunnel(&self, ip: &[u8; 16]) -> bool {
        self.cfg.tunnel.iter().any(|p| p.contains(ip))
    }

    /// The hub-reported address of a local address (§2, §7.1), if there is one.
    fn hub_report(&self, local: LocalId) -> Option<Addr> {
        hub_report_of(self.hub_reports.get(&local)?)
    }
}

/// §7.1 (d13): two or more hubs answered and one IP is reported by more of them than any
/// other, by at least two; or exactly one hub answered.
pub(crate) fn hub_report_of(m: &BTreeMap<PeerId, Addr>) -> Option<Addr> {
    if m.len() == 1 {
        return m.values().next().copied();
    }
    // The IP reported by more hubs than any other, by at least two; a tie for the most
    // gives none (§7.1, d13): 3 against 2 the three, 2 against 2 none, 1 against 1 none.
    let count = |ip: &[u8; 16]| m.values().filter(|b| b.ip == *ip).count();
    let most = m.values().map(|a| count(&a.ip)).max()?;
    let mut tops = m.values().filter(|a| count(&a.ip) == most).map(|a| a.ip);
    let ip = tops.next()?;
    if most < 2 || tops.any(|x| x != ip) {
        return None;
    }
    // If the ports agree too, that is the address. If they differ, the NAT gives a port
    // per destination: the address of the agreeing hub with the smallest peer_id (the
    // map is ordered by it), right only in its IP. Either way, the first. (Nothing here
    // allocates: `next_deadline` calls it at every wait of the data loop.)
    m.values().find(|a| a.ip == ip).copied()
}

/// The path manager of one machine. See the crate documentation.
#[derive(Clone, Debug)]
pub struct PathManager {
    cfg: Config,
    locals: Vec<Local>,
    peers: BTreeMap<PeerId, Peer>,
    budget: Budget,
    hub_reports: BTreeMap<LocalId, BTreeMap<PeerId, Addr>>,
    /// Hubs whose report changed, with the local address it is for, since the last tick:
    /// the tick asks every other hub (§7.1, paths draft 30). Empty between calls.
    report_changes: Vec<(PeerId, LocalId)>,
    next_id: u32,
    seq: u64,
    /// A suspension against this machine is in force here ([`Input::Suspended`]): its end
    /// of every session with a hub is under the door's limits (K5P §2).
    suspended: bool,
    counters: Counters,
    /// What `tick` works in, kept between calls so that a tick with nothing due
    /// allocates nothing (the data loop ticks at every pass).
    scratch: Scratch,
}

/// [`PathManager::tick`]'s working lists, empty between calls.
#[derive(Clone, Debug, Default)]
struct Scratch {
    ids: Vec<PeerId>,
    waiting: Vec<Wait>,
    tables: Vec<Table>,
    probing: Vec<bool>,
}

struct Out<'a> {
    actions: &'a mut Vec<Action>,
    rng: &'a mut dyn Random,
    counters: &'a mut Counters,
}

impl Out<'_> {
    fn token(&mut self) -> [u8; 8] {
        let mut t = [0u8; 8];
        self.rng.fill(&mut t);
        t
    }
}

/// §4's 30-second row: a Validated direct path, not kept, on which nothing has
/// authenticated for 30 seconds, is not trusted alone. A kept path never takes this row:
/// it is erased instead (§7.1, d9).
fn silent_row(p: &Path, now: u64) -> bool {
    p.state == State::Validated
        && p.direct()
        && !p.orphan
        && p.last_auth
            .is_none_or(|t| now.saturating_sub(t) >= SILENT_MS)
}

/// Takes §4's 30-second row on path `pi` of `tbl`: a smallest request, and Suspect.
fn take_silent_row(
    peer: PeerId,
    session: u32,
    tbl: &mut Tbl,
    pi: usize,
    now: u64,
    o: &mut Out<'_>,
) {
    let p = &mut tbl.paths[pi];
    p.state = State::Suspect;
    p.suspect_since = now;
    p.suspect_next = now + (p.rtt.rto_ms() / 2).max(SUSPECT_GAP_MIN_MS);
    send_req(
        peer,
        session,
        tbl,
        pi,
        Purpose::Live,
        wire::PROBE_WIRE_MIN,
        now,
        o,
    );
}

/// The request just sent on path `pi` of `tbl` (the last in its list) is one the list
/// waits for, if the path owed one because another hub's report changed (§7.1, paths
/// draft 30).
fn mark_holds(tbl: &mut Tbl, pi: usize) {
    if tbl.paths[pi].ask_hub
        && let Some(r) = tbl.reqs.last_mut()
    {
        r.holds = true;
    }
}

/// Sends one request on path `pi` of `tbl`.
#[allow(clippy::too_many_arguments)]
fn send_req(
    peer: PeerId,
    session: u32,
    tbl: &mut Tbl,
    pi: usize,
    purpose: Purpose,
    size: usize,
    now: u64,
    o: &mut Out<'_>,
) {
    let token = o.token();
    let p = &mut tbl.paths[pi];
    let len = size
        .saturating_sub(wire::SEAL_OVERHEAD)
        .max(wire::PROBE_MIN);
    let probe = Probe::Request {
        token,
        tag: p.tag,
        len,
    };
    p.last_sent = Some(now);
    p.last_req = Some(now);
    o.actions.push(Action::SendProbe {
        peer,
        session,
        lane: p.lane,
        via: p.via,
        socket_lane: p.lane,
        df: Df::Set,
        probe,
    });
    if tbl.reqs.len() >= REQS_MAX {
        tbl.reqs.remove(0);
    }
    tbl.reqs.push(Req {
        token,
        path: p.id,
        session,
        sent: now,
        purpose,
        judged: false,
        holds: false,
    });
}

/// A tag (§7.2): random, never zero, unique among this machine's paths to the peer.
fn fresh_tag(peer: &Peer, rng: &mut dyn Random) -> [u8; 4] {
    let used = |t: [u8; 4]| t == [0; 4] || peer.pair.paths.iter().any(|p| p.tag == t);
    for _ in 0..64 {
        let mut t = [0u8; 4];
        rng.fill(&mut t);
        if !used(t) {
            return t;
        }
    }
    // A source that keeps giving used values: the first free number. (At most 32 direct
    // paths and the relayed ones are in use, so this ends at once.)
    (1u32..)
        .map(u32::to_le_bytes)
        .find(|t| !used(*t))
        .unwrap_or([1, 0, 0, 0])
}

impl PathManager {
    /// A path manager with no addresses and no peers.
    pub fn new(cfg: Config) -> PathManager {
        PathManager {
            cfg,
            locals: Vec::new(),
            peers: BTreeMap::new(),
            budget: Budget::default(),
            hub_reports: BTreeMap::new(),
            report_changes: Vec::new(),
            next_id: 1,
            seq: 0,
            suspended: false,
            counters: Counters::default(),
            scratch: Scratch::default(),
        }
    }

    /// The settings.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The counters.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The length of each of its tables now ([`Sizes`]).
    pub fn sizes(&self) -> Sizes {
        let mut z = Sizes {
            peers: self.peers.len(),
            locals: self.locals.len(),
            hub_reports: self.hub_reports.values().map(BTreeMap::len).sum(),
            ..Sizes::default()
        };
        (z.budget_ips, z.budget_requests) = self.budget.sizes();
        for q in self.peers.values() {
            z.sessions += q.sessions.len();
            z.limited_tables += q.limited.len();
            z.relays += q.relays.len();
            z.tags += q.tags.len();
            z.init_sent += q.init_sent.len();
            for t in std::iter::once(&q.pair).chain(q.limited.iter()) {
                z.paths += t.paths.len();
                z.requests += t.reqs.len();
                z.samples += t.paths.iter().map(|p| p.samples.len()).sum::<usize>();
            }
        }
        z
    }

    /// The local addresses.
    pub fn locals(&self) -> &[Local] {
        &self.locals
    }

    /// Every path of a peer, pair table first.
    pub fn paths(&self, peer: &PeerId, now: u64) -> Vec<PathView> {
        let Some(q) = self.peers.get(peer) else {
            return Vec::new();
        };
        std::iter::once(&q.pair)
            .chain(q.limited.iter())
            .flat_map(|t| t.paths.iter().map(move |p| p.view(t.table, now)))
            .collect()
    }

    /// Whether one of a peer's relayed paths that `of` picks is in Probing, as
    /// [`paths`](Self::paths) gives their states, and if so whether one of those in
    /// Probing has been Validated since it was made (`Some(true)`: Relay §3's third case,
    /// a path that worked and has stopped) or none has (`Some(false)`: a new grant's path
    /// still being validated); `None` if none is in Probing. Allocates nothing: the data
    /// loop asks it for each pair at each tick of the relay.
    pub fn relayed_probing_worked(
        &self,
        peer: &PeerId,
        of: impl Fn(RelayId) -> bool,
    ) -> Option<bool> {
        let q = self.peers.get(peer)?;
        let mut found = None;
        for p in std::iter::once(&q.pair)
            .chain(q.limited.iter())
            .flat_map(|t| t.paths.iter())
        {
            if matches!(p.via, Via::Relayed(r) if of(r)) && p.state == State::Probing {
                if p.worked {
                    return Some(true);
                }
                found = Some(false);
            }
        }
        found
    }

    /// A grant came again with the same `set_no` (relay §3, draft 27; EN19): each of the
    /// peer's relayed paths that `of` names and that is in Probing, in any of its tables,
    /// starts its probing schedule again from its first request (§3), due now. A path
    /// that is Validated or Suspect is not touched. Returns how many were restarted; the
    /// next [`tick`](Self::tick) sends their requests.
    pub fn restart_relayed(
        &mut self,
        peer: &PeerId,
        of: impl Fn(RelayId) -> bool,
        now: u64,
    ) -> usize {
        let Some(q) = self.peers.get_mut(peer) else {
            return 0;
        };
        let mut n = 0;
        for tb in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
            for p in tb.paths.iter_mut() {
                if matches!(p.via, Via::Relayed(r) if of(r)) && p.state == State::Probing {
                    p.sched_n = 0;
                    p.next_req = now;
                    n += 1;
                }
            }
        }
        n
    }

    /// True if a relayed path that `of` names is in Probing, in any of the peer's tables.
    /// Allocates nothing.
    pub fn relayed_probing(&self, peer: &PeerId, of: impl Fn(RelayId) -> bool) -> bool {
        self.peers.get(peer).is_some_and(|q| {
            std::iter::once(&q.pair)
                .chain(q.limited.iter())
                .flat_map(|t| t.paths.iter())
                .any(|p| matches!(p.via, Via::Relayed(r) if of(r)) && p.state == State::Probing)
        })
    }

    /// The rank (§7.1) of one of a peer's paths, as [`paths`](Self::paths) gives it,
    /// without allocating: what the data loop asks each pass of the path data goes on.
    pub fn rank(&self, peer: &PeerId, id: PathId) -> Option<u8> {
        let q = self.peers.get(peer)?;
        std::iter::once(&q.pair)
            .chain(q.limited.iter())
            .flat_map(|t| t.paths.iter())
            .find(|p| p.id == id)
            .map(|p| p.rank)
    }

    /// A hub's source check (Relay §4 step 3): `remote` is the remote address of a direct
    /// path in `peer`'s pair table that is Validated or Suspect, on any lane. The pair table
    /// carries over the peer's handshakes, so a rekey changes nothing here. Allocates
    /// nothing.
    pub fn validated_source(&self, peer: &PeerId, remote: Addr) -> bool {
        self.peers.get(peer).is_some_and(|q| {
            q.pair
                .paths
                .iter()
                .any(|p| p.usable() && p.remote() == Some(remote))
        })
    }

    /// Whether `remote` is the remote address of a direct path in `peer`'s pair table that
    /// is Validated (not Suspect: a Suspect path may be one the peer has left, as after a
    /// move to another network). Allocates nothing.
    pub fn validated_direct(&self, peer: &PeerId, remote: Addr) -> bool {
        self.peers.get(peer).is_some_and(|q| {
            q.pair
                .paths
                .iter()
                .any(|p| p.state == State::Validated && p.remote() == Some(remote))
        })
    }

    /// The size a hub has confirmed on its path toward `peer` (Relay §4 step 5, §5): that
    /// of lane 0's path in use in the pair table, else of its largest Validated or Suspect
    /// lane-0 path. `None` if it has none. Allocates nothing.
    pub fn confirmed_size(&self, peer: &PeerId) -> Option<usize> {
        let q = self.peers.get(peer)?;
        let cur = q.current.first().copied().flatten();
        q.pair
            .paths
            .iter()
            .filter(|p| p.lane == 0 && p.usable())
            .max_by_key(|p| (Some(p.id) == cur, p.size))
            .map(|p| p.size)
    }

    /// The remote address of the direct path this machine uses toward `peer` (a hub, for
    /// a member's envelopes of `lane`, Relay §1): of that lane's Validated or Suspect direct
    /// paths in the pair table, on a lane above 0 first one to an address the hub's own
    /// requests on that lane came from (§1 cause 4: the hub's socket of that lane; the
    /// roster address is its lane 0's), then the path in use, then the best rank (a
    /// roster address before another of the hub's), the largest among those; lane 0's
    /// the same way if the lane has none (as [`forward_route`] chooses the hub's side).
    /// So a lane's envelopes reach the hub's socket of that lane, and the hub
    /// forwards them from the socket they came in on without a copy (before, every lane's
    /// went to the hub's lane 0, and those the hub sent on lane 1 were copied into that
    /// lane's queue, one allocation a datagram). Allocates nothing.
    ///
    /// [`forward_route`]: Self::forward_route
    pub fn remote_toward(&self, peer: &PeerId, lane: u8) -> Option<Addr> {
        let q = self.peers.get(peer)?;
        let best = |l: u8| {
            let cur = q.current.get(usize::from(l)).copied().flatten();
            q.pair
                .paths
                .iter()
                .filter(|p| p.lane == l && p.usable() && p.remote().is_some())
                .max_by_key(|p| {
                    (
                        l > 0 && matches!(p.cause, Cause::HubAddress),
                        Some(p.id) == cur,
                        std::cmp::Reverse(p.rank),
                        p.size,
                    )
                })
                .and_then(Path::remote)
        };
        best(lane).or_else(|| if lane == 0 { None } else { best(0) })
    }

    /// Where a hub sends a datagram it forwards to `peer` on `lane` (Relay §4 step 6): its
    /// own path choice for that lane in the pair table (§5), lane 0's if it has none for
    /// that lane, and while that path is Suspect the next-best Validated one as the copy.
    /// Each goes from the socket of its own path's lane. Records the send. `None` if the
    /// hub has no Validated or Suspect path to `peer`. No size is checked: Relay §4 step 5
    /// is the caller's, and a datagram longer than the path's size goes with "don't
    /// fragment" clear.
    pub fn forward_route(&mut self, peer: &PeerId, lane: u8, now: u64) -> Option<Route> {
        let q = self.peers.get_mut(peer)?;
        let (mut c, mut d) = Self::choose(q, lane, now);
        if c.is_none() && lane != 0 {
            (c, d) = Self::choose(q, 0, now);
        }
        let ci = c?;
        let of = |p: &Path| Self::send_of(p, p.lane);
        let primary = of(&q.pair.paths[ci]);
        let duplicate = d.map(|i| of(&q.pair.paths[i]));
        for i in std::iter::once(ci).chain(d) {
            q.pair.paths[i].last_sent = Some(now);
        }
        Some(Route { primary, duplicate })
    }

    /// The peers known, in `peer_id` order.
    pub fn peer_ids(&self) -> Vec<PeerId> {
        self.peers.keys().copied().collect()
    }

    /// The records of the peer's list in force for a table, if one has been received.
    pub fn list_in_force(&self, peer: &PeerId, table: Table) -> Option<Vec<Record>> {
        let t = self.peers.get(peer)?.tbl(table)?;
        t.list.as_ref().map(|l| l.records.clone())
    }

    /// The list this machine last sent the peer for a table, if any.
    pub fn advertised(&self, peer: &PeerId, table: Table) -> Option<Vec<Record>> {
        let t = self.peers.get(peer)?.tbl(table)?;
        t.advert.as_ref().and_then(|a| a.sent.clone())
    }

    /// The list this machine would send the peer for a table now (§7.1).
    pub fn wanted_list(&self, peer: &PeerId, table: Table) -> Option<Vec<Record>> {
        let q = self.peers.get(peer)?;
        Some(self.build_list(q, table))
    }

    /// The peer's hint, and its age now.
    pub fn hint(&self, peer: &PeerId, now: u64) -> Option<(Hint, u64)> {
        let h = self.peers.get(peer)?.hint?;
        Some((h.hint, h.age(now)))
    }

    /// The hub-reported address of a local address (§2, §7.1).
    pub fn hub_reported(&self, local: LocalId) -> Option<Addr> {
        hub_report_of(self.hub_reports.get(&local)?)
    }

    fn hub_ips(&self) -> Vec<[u8; 16]> {
        self.peers
            .values()
            .filter(|q| q.hub)
            .flat_map(|q| q.roster.iter().map(|a| a.ip))
            .collect()
    }

    fn new_id(&mut self) -> PathId {
        let id = PathId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    // -------------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------------

    /// [`Input::Packet`] alone, for the data loop's steady state: it records the packet
    /// (§4 "mark alive", §6 traffic, §7.3 counts) and runs nothing that is due, so it
    /// allocates nothing. Returns true if it may have moved a deadline earlier (a path
    /// left Suspect, or the session's traffic began): the caller then asks
    /// [`next_deadline`](Self::next_deadline) again. A caller that uses it calls
    /// [`tick`](Self::tick) at that deadline as with [`handle`](Self::handle).
    #[allow(clippy::too_many_arguments)]
    pub fn packet(
        &mut self,
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        len: usize,
        what: Carried,
        now: u64,
    ) -> bool {
        self.on_packet(peer, session, lane, via, 1, len as u64, what, now)
    }

    /// `n` packets that authenticated at one instant on one path, `bytes` in all, as `n`
    /// calls of [`packet`](Self::packet) with their lengths would record them (the same
    /// path alive, the same traffic, the same counts for the reports): the data loop
    /// records a batch's packets of one path at once. Nothing for `n` = 0.
    #[allow(clippy::too_many_arguments)]
    pub fn packets(
        &mut self,
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        n: u64,
        bytes: u64,
        what: Carried,
        now: u64,
    ) -> bool {
        if n == 0 {
            return false;
        }
        self.on_packet(peer, session, lane, via, n, bytes, what, now)
    }

    /// Whether data (an IP packet) that arrived from `peer` on `via` may be delivered:
    /// the lease of that kind of path holds (control §6.3 rule 5: no data moves on a kind
    /// of path whose lease is out, in either direction; §5, PN55). A packet
    /// that may not is dropped by the caller after it authenticated, and counted: it was
    /// recorded on its path like any other (alive, and in the reports); control frames
    /// and probes on the same path are delivered whatever the lease. An unknown peer:
    /// false.
    pub fn data_in(&self, peer: &PeerId, via: &Via) -> bool {
        self.peers.get(peer).is_some_and(|q| match via {
            Via::Direct { .. } => q.lease_direct,
            Via::Relayed(_) => q.lease_relayed,
        })
    }

    /// The leases of `peer`: data on direct paths, on relayed paths (both false for a
    /// peer it doesn't know).
    pub fn leases(&self, peer: &PeerId) -> (bool, bool) {
        self.peers
            .get(peer)
            .map_or((false, false), |q| (q.lease_direct, q.lease_relayed))
    }

    /// What this machine's next `REPORT` to `peer` gives for the peer's `tag` (§7.3):
    /// `rx_packets` and `rx_bytes`, the non-probe packets that authenticated on the
    /// receive direction the tag names since it was first named. `None` for a tag the
    /// peer has not named (§7.2). For tests and status.
    pub fn tag_counts(&self, peer: &PeerId, tag: [u8; 4]) -> Option<(u64, u64)> {
        self.peers
            .get(peer)?
            .tags
            .iter()
            .find(|x| x.tag == tag)
            .map(|x| (x.rx_packets, x.rx_bytes))
    }

    /// Whether the pair of `peer` has traffic now (§6): an IP packet crossed a normal
    /// session in the last 60 seconds.
    pub fn traffic(&self, peer: &PeerId, now: u64) -> bool {
        self.peers.get(peer).is_some_and(|q| q.ip_traffic(now))
    }

    /// Takes one event at `now`, then runs whatever is due ([`tick`](Self::tick)).
    pub fn handle(
        &mut self,
        input: Input<'_>,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
    ) {
        match input {
            Input::Locals(set) => self.on_locals(set, now),
            Input::PeerUp {
                peer,
                hub,
                roster,
                hint,
            } => self.on_peer_up(peer, hub, roster, hint, now),
            Input::PeerGone { peer } => {
                if self.peers.remove(&peer).is_some() {
                    actions.push(Action::EraseHint { peer });
                }
                for m in self.hub_reports.values_mut() {
                    m.remove(&peer);
                }
            }
            Input::Admit { peer, yes } => self.on_admit(peer, yes, now),
            Input::Suspended(on) => self.suspended = on,
            Input::Lease {
                peer,
                direct,
                relayed,
            } => {
                if let Some(q) = self.peers.get_mut(&peer) {
                    q.lease_direct = direct;
                    q.lease_relayed = relayed;
                }
            }
            Input::SessionUp {
                peer,
                session,
                kind,
                lanes,
            } => self.on_session_up(peer, session, kind, lanes, now),
            Input::SessionPromoted {
                peer,
                session,
                lanes,
            } => self.on_session_promoted(peer, session, lanes, now),
            Input::SessionDown { peer, session } => {
                self.on_session_down(peer, session, now, actions)
            }
            Input::RelayUp {
                peer,
                relay,
                hub,
                lane,
                size,
            } => self.on_relay_up(peer, relay, hub, lane, size, now),
            Input::RelaySize { peer, relay, size } => {
                if let Some(q) = self.peers.get_mut(&peer) {
                    for r in q.relays.iter_mut().filter(|r| r.id == relay) {
                        r.size = size;
                    }
                    let via = Via::Relayed(relay);
                    for t in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
                        for p in t.paths.iter_mut().filter(|p| p.via == via) {
                            // Relay §5: never more than the hub's figure. A larger figure
                            // raises nothing by itself: the path's own probes go up to it.
                            p.cap = size;
                            p.size = p.size.min(size);
                            if p.mtu.trying.is_some_and(|s| s > size) {
                                p.mtu.trying = None;
                                p.mtu.tries = 0;
                            }
                        }
                    }
                }
            }
            Input::RelayDown { peer, relay } => {
                if let Some(q) = self.peers.get_mut(&peer) {
                    q.relays.retain(|r| r.id != relay);
                    let via = Via::Relayed(relay);
                    for t in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
                        t.paths.retain(|p| p.via != via);
                    }
                }
            }
            Input::RespFrom {
                peer,
                session,
                local,
                from,
            } => self.on_resp_from(peer, session, local, from, now),
            Input::Probe {
                peer,
                session,
                lane,
                via,
                len,
                plaintext,
            } => {
                let mut o = Out {
                    actions,
                    rng,
                    counters: &mut self.counters,
                };
                Self::on_probe(
                    &self.cfg,
                    &self.locals,
                    &mut self.peers,
                    &mut self.hub_reports,
                    &mut self.report_changes,
                    peer,
                    session,
                    lane,
                    via,
                    len,
                    plaintext,
                    now,
                    &mut o,
                );
                self.hub_address_heard(peer, session, lane, via, plaintext, now);
            }
            Input::Packet {
                peer,
                session,
                lane,
                via,
                len,
                what,
            } => {
                self.on_packet(peer, session, lane, via, 1, len as u64, what, now);
            }
            Input::Control {
                peer,
                session,
                ctype,
                body,
            } => self.on_control(peer, session, ctype, body, now, actions),
            Input::ControlWaiting { peer, session } => {
                if let Some(q) = self.peers.get_mut(&peer)
                    && let Some(t) = q.table_of(session)
                    && let Some(tb) = q.tbl_mut(t)
                    && !tb.any_usable()
                {
                    tb.control_waiting = true;
                }
            }
            Input::OuterIcmp { .. } => self.counters.icmp_ignored += 1,
        }
        self.tick(now, rng, actions);
    }

    fn on_locals(&mut self, set: &[Local], now: u64) {
        let old = std::mem::replace(&mut self.locals, set.to_vec());
        let gone: Vec<LocalId> = old
            .iter()
            .filter(|l| !set.contains(l))
            .map(|l| l.id)
            .collect();
        let new: Vec<Local> = set
            .iter()
            .filter(|l| !old.contains(l) && l.sends())
            .copied()
            .collect();
        if gone.is_empty() && new.is_empty() {
            return;
        }
        // "Since its addresses last changed" (§2): the hubs' reports start again.
        self.hub_reports.clear();
        let ids: Vec<PeerId> = self.peers.keys().copied().collect();
        for id in ids {
            let mut q = self.peers.remove(&id).expect("the peer");
            for t in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
                t.paths
                    .retain(|p| !p.local().is_some_and(|l| gone.contains(&l)));
                t.observed_by_peer.retain(|_, (l, _)| !gone.contains(l));
            }
            if q.admitted {
                // To every record of the list in force, and to each hub's roster address.
                let tables: Vec<Table> = std::iter::once(Table::Pair)
                    .chain(q.limited.iter().map(|t| t.table))
                    .collect();
                for t in tables {
                    let records = q
                        .tbl(t)
                        .and_then(|x| x.list.as_ref())
                        .map(|l| l.records.clone())
                        .unwrap_or_default();
                    for r in records {
                        for l in &new {
                            self.add_candidate_path(&mut q, t, &r, l, now);
                        }
                    }
                    self.add_roster_paths(&mut q, t, now);
                }
                // The path in use is probed at once (§9: it may have moved).
                for p in q.pair.paths.iter_mut() {
                    p.probe_now = true;
                }
            }
            self.peers.insert(id, q);
        }
    }

    fn on_peer_up(
        &mut self,
        peer: PeerId,
        hub: bool,
        roster: &[Addr],
        hint: Option<(Hint, u64)>,
        now: u64,
    ) {
        let mut q = self.peers.remove(&peer).unwrap_or_else(|| Peer::new(peer));
        q.hub = hub;
        q.roster = if hub { roster.to_vec() } else { Vec::new() };
        if let Some((h, age)) = hint
            && q.hint.is_none()
        {
            q.hint = Some(HintState {
                hint: h,
                age,
                base: now,
            });
        }
        let roster = q.roster.clone();
        for t in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
            t.paths.retain(|p| {
                !matches!(p.cause, Cause::Roster) || p.remote().is_some_and(|a| roster.contains(&a))
            });
        }
        if q.admitted {
            let tables: Vec<Table> = std::iter::once(Table::Pair)
                .chain(q.limited.iter().map(|t| t.table))
                .collect();
            for t in tables {
                self.add_roster_paths(&mut q, t, now);
            }
        }
        self.peers.insert(peer, q);
    }

    fn on_admit(&mut self, peer: PeerId, yes: bool, now: u64) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        if !yes {
            q.admitted = false;
            for t in std::iter::once(&mut q.pair).chain(q.limited.iter_mut()) {
                t.paths.clear();
                t.reqs.clear();
                t.list = None;
            }
            q.current.clear();
        } else if !q.admitted {
            q.admitted = true;
            let tables: Vec<Table> = std::iter::once(Table::Pair)
                .chain(q.limited.iter().map(|t| t.table))
                .collect();
            for t in tables {
                self.add_roster_paths(&mut q, t, now);
                self.add_relay_paths(&mut q, t, now);
            }
        }
        self.peers.insert(peer, q);
    }

    fn on_session_up(
        &mut self,
        peer: PeerId,
        session: u32,
        kind: SessionKind,
        lanes: u8,
        now: u64,
    ) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        if q.session(session).is_none() {
            self.seq += 1;
            q.sessions.push(Sess {
                id: session,
                kind,
                lanes: lanes.max(1),
                seq: self.seq,
            });
            if kind.is_normal() {
                // A new advert on the new current session: its generation starts at 1 (§7.1).
                q.pair.advert = None;
                // The handshake is done: the next one starts at the best relayed path.
                q.init = None;
                let n = usize::from(lanes.max(1));
                q.current.resize(n, None);
                q.better.resize(n, None);
                if q.admitted {
                    self.add_roster_paths(&mut q, Table::Pair, now);
                    self.add_relay_paths(&mut q, Table::Pair, now);
                }
                // A new normal session with a hub (a member's, of which the member is
                // always the initiator, or another hub's, CN187; the hub's RESP comes from
                // the roster address the INIT went to): a roster path still in Probing sends a request at once, the
                // first one §3 has go with CONF, and then follows the schedule from its
                // 1-second gap. Otherwise a path whose schedule had reached its 60-second
                // gap while the old session was dead (a hub that restarted) waited up to
                // a minute, and what the new session sealed meanwhile waited with it.
                if q.hub {
                    for p in q.pair.paths.iter_mut() {
                        if p.state == State::Probing && matches!(p.cause, Cause::Roster) {
                            p.sched_n = SCHEDULE_RESTART - 1;
                            p.next_req = now;
                        }
                    }
                }
            } else {
                let t = Table::Limited(session);
                q.limited.push(Tbl::new(t));
                if q.admitted {
                    self.add_roster_paths(&mut q, t, now);
                    self.add_relay_paths(&mut q, t, now);
                }
            }
        }
        self.peers.insert(peer, q);
    }

    /// A control-only session is normal now (K5P draft 69). What a normal session's
    /// becoming Established does (a new list, §7.1; its lanes; the roster's and the
    /// relayed paths in the pair table), and its limited table is taken into the pair
    /// table (§1, paths drafts 19 and 21): a path the pair table lacks (same lane and
    /// address) becomes one of its paths as it is, with its state and round-trip time but
    /// no tag; a pair path that is not Validated takes a Validated copy's state and
    /// round-trip time, keeping its own tag; any other copy is dropped. A path that is
    /// Validated with no tag gets one at its next accepted response, and a path moved in
    /// writes the hint then (§9). Nothing is probed because of it. A session of another
    /// kind, or one this table does not hold, changes nothing.
    fn on_session_promoted(&mut self, peer: PeerId, session: u32, lanes: u8, now: u64) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        let Some(si) = q
            .sessions
            .iter()
            .position(|x| x.id == session && x.kind == SessionKind::ControlOnly)
        else {
            self.peers.insert(peer, q);
            return;
        };
        q.sessions[si].kind = SessionKind::Normal;
        q.sessions[si].lanes = lanes.max(1);
        // As a normal session becoming Established: a new advert (§7.1), its lanes.
        q.pair.advert = None;
        let n = usize::from(lanes.max(1));
        q.current.resize(n, None);
        q.better.resize(n, None);
        let limited = q
            .limited
            .iter()
            .position(|t| t.table == Table::Limited(session))
            .map(|i| q.limited.remove(i));
        if let Some(tb) = limited {
            self.counters.tables_promoted += 1;
            for mut p in tb.paths {
                match q
                    .pair
                    .paths
                    .iter_mut()
                    .find(|x| x.lane == p.lane && x.via == p.via)
                {
                    None => {
                        let directs = q.pair.paths.iter().filter(|x| x.direct()).count();
                        if p.direct() && directs >= PAIR_DIRECT_MAX {
                            continue;
                        }
                        p.tag = [0; 4];
                        p.tag_known_at = None;
                        p.rx_reported = 0;
                        p.rx_session = None;
                        p.moved_in = p.state == State::Validated;
                        q.pair.paths.push(p);
                        self.counters.paths_promoted += 1;
                    }
                    Some(x) if x.state != State::Validated && p.state == State::Validated => {
                        x.state = State::Validated;
                        x.validated_at = p.validated_at;
                        // Taking the state takes the liveness that makes it so (§1 L45):
                        // else a request the pair path sent before, unanswered, makes
                        // it Suspect again at the next instant.
                        x.last_auth = x.last_auth.max(p.last_auth);
                        x.worked = true;
                        x.rtt = p.rtt;
                        x.next_req = x.next_req.max(p.next_req);
                        x.sched_n = p.sched_n;
                        self.counters.paths_promoted += 1;
                    }
                    Some(_) => {}
                }
            }
        }
        if q.admitted {
            self.add_roster_paths(&mut q, Table::Pair, now);
            self.add_relay_paths(&mut q, Table::Pair, now);
        }
        self.peers.insert(peer, q);
    }

    fn on_session_down(&mut self, peer: PeerId, session: u32, now: u64, out: &mut Vec<Action>) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        let Some(s) = q.session(session) else {
            self.peers.insert(peer, q);
            return;
        };
        q.sessions.retain(|x| x.id != session);
        if s.kind.is_normal() {
            if q.normal().is_none() {
                // The last normal session: the pair table's state is erased, except the
                // hint (§1). Its final moment as Validated is kept in the hint.
                Self::refresh_hint(&mut q, None, now, out);
                q.pair = Tbl::new(Table::Pair);
                q.tags.clear();
                q.current.clear();
                q.better.clear();
                q.last_ip = None;
                if q.admitted {
                    self.add_roster_paths(&mut q, Table::Pair, now);
                    self.add_relay_paths(&mut q, Table::Pair, now);
                }
            } else if q.pair.advert.as_ref().is_some_and(|a| a.session == session) {
                q.pair.advert = None;
            }
        } else {
            q.limited.retain(|t| t.table != Table::Limited(session));
        }
        self.peers.insert(peer, q);
    }

    fn on_relay_up(
        &mut self,
        peer: PeerId,
        relay: RelayId,
        hub: PeerId,
        lane: u8,
        size: usize,
        now: u64,
    ) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        if !q.relays.iter().any(|r| r.id == relay) {
            q.relays.push(RelayInfo {
                id: relay,
                hub,
                lane,
                size,
            });
        }
        if q.admitted {
            let tables: Vec<Table> = std::iter::once(Table::Pair)
                .chain(q.limited.iter().map(|t| t.table))
                .collect();
            for t in tables {
                self.add_relay_paths(&mut q, t, now);
            }
        }
        self.peers.insert(peer, q);
    }

    fn on_resp_from(&mut self, peer: PeerId, session: u32, local: LocalId, from: Addr, now: u64) {
        let Some(mut q) = self.peers.remove(&peer) else {
            return;
        };
        let sent_there = q.init_sent.iter().any(|(l, a)| *l == local && *a == from);
        let lane0 = self
            .locals
            .iter()
            .any(|l| l.id == local && l.lane == 0 && l.sends());
        if sent_there
            && lane0
            && q.admitted
            && let Some(t) = q.table_of(session)
        {
            let via = Via::Direct {
                local,
                remote: from,
            };
            let room = match t {
                Table::Pair => q.pair.direct_count() < PAIR_DIRECT_MAX,
                Table::Limited(_) => q.tbl(t).is_some_and(|x| x.direct_count() < LIMITED_MAX),
            };
            let id = self.new_id();
            if let Some(tb) = q.tbl_mut(t)
                && tb.find_via(0, &via).is_none()
                && room
            {
                // Created in Probing; its first request goes now, with CONF (§3).
                tb.paths
                    .push(Path::new(id, 0, via, Cause::Resp, 2, SIZE_INITIAL, now));
            }
        }
        self.peers.insert(peer, q);
    }

    fn add_roster_paths(&mut self, q: &mut Peer, t: Table, now: u64) {
        // Every machine has a path to each hub's roster address, another hub too (paths
        // §1 cause 4; draft 28, CN187).
        if !q.hub {
            return;
        }
        let mut made = Vec::new();
        for a in &q.roster {
            for l in self
                .locals
                .iter()
                .filter(|l| l.sends() && l.addr.same_family(a))
            {
                if matches!(t, Table::Limited(_)) && l.lane != 0 {
                    continue;
                }
                made.push((
                    l.lane,
                    Via::Direct {
                        local: l.id,
                        remote: *a,
                    },
                ));
            }
        }
        for (lane, via) in made {
            let full = match t {
                Table::Pair => false,
                Table::Limited(_) => q.tbl(t).is_none_or(|x| x.direct_count() >= LIMITED_MAX),
            };
            let exists = q.tbl(t).is_none_or(|x| x.find_via(lane, &via).is_some());
            if full || exists {
                continue;
            }
            let id = self.new_id();
            if let Some(tb) = q.tbl_mut(t) {
                tb.paths.push(Path::new(
                    id,
                    lane,
                    via,
                    Cause::Roster,
                    1,
                    SIZE_INITIAL,
                    now,
                ));
            }
        }
    }

    /// A hub's request that authenticated on a normal session with it, from an address
    /// no path of the pair table has on that lane (§1 cause 4): a path to that address,
    /// from the socket it came in on, in Probing, validated only by its own token round
    /// trip, rank 2 (the roster's address stays first), under §3's budget like any
    /// listed address, and giving no hub's report (§7.1). A hub that listens on an address its roster record does not name
    /// (IPv6, its record IPv4 only) may validate a member's path from there and forward
    /// its envelopes from there; the member takes an envelope only from an address on a
    /// Validated or Suspect path of its session with that hub (Relay §4, a peer's step
    /// 1), so without this path it dropped every one.
    fn hub_address_heard(
        &mut self,
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        plaintext: &[u8],
        now: u64,
    ) {
        let Via::Direct { local, remote } = via else {
            return;
        };
        if !matches!(Probe::parse(plaintext), Ok(Probe::Request { .. })) {
            return;
        }
        // Never one of this machine's own addresses (§2: such a request is refused).
        if self.locals.iter().any(|l| l.addr.ip == remote.ip) {
            return;
        }
        if !self
            .locals
            .iter()
            .any(|l| l.id == local && l.lane == lane && l.sends())
        {
            return;
        }
        let Some(q) = self.peers.get(&peer) else {
            return;
        };
        if !q.hub
            || !q.admitted
            || q.table_of(session) != Some(Table::Pair)
            || q.pair.direct_count() >= PAIR_DIRECT_MAX
            || q.pair
                .paths
                .iter()
                .any(|p| p.lane == lane && p.remote() == Some(remote))
        {
            return;
        }
        let id = self.new_id();
        let q = self.peers.get_mut(&peer).expect("the peer, above");
        q.pair.paths.push(Path::new(
            id,
            lane,
            via,
            Cause::HubAddress,
            2,
            SIZE_INITIAL,
            now,
        ));
    }

    fn add_relay_paths(&mut self, q: &mut Peer, t: Table, now: u64) {
        // A control-only session's table holds no relayed path (§1, paths draft 23): its
        // relayed copy would be validated under a session that carries no IP packet, and
        // a promotion moves nothing relayed.
        if let Table::Limited(s) = t
            && q.session(s)
                .is_some_and(|x| x.kind == SessionKind::ControlOnly)
        {
            return;
        }
        let relays = q.relays.clone();
        for r in relays {
            if matches!(t, Table::Limited(_)) && r.lane != 0 {
                continue;
            }
            let via = Via::Relayed(r.id);
            // A grant always fits, in a limited table as in the pair table (§1, d11).
            let exists = q.tbl(t).is_none_or(|x| x.find_via(r.lane, &via).is_some());
            if exists {
                continue;
            }
            let id = self.new_id();
            // It starts at the hub's figure, and never above this machine's own ceiling:
            // a peer uses the smaller of the figures it knows (Relay §5).
            let size = r.size.min(self.cfg.max_size);
            if let Some(tb) = q.tbl_mut(t) {
                let mut p = Path::new(id, r.lane, via, Cause::Relay, 3, size, now);
                p.cap = r.size;
                tb.paths.push(p);
            }
        }
    }

    /// A path for record `r` from local `l`, if it fits (§7.1).
    fn add_candidate_path(
        &mut self,
        q: &mut Peer,
        t: Table,
        r: &Record,
        l: &Local,
        at: u64,
    ) -> bool {
        if l.lane != r.lane || !l.sends() || !l.addr.same_family(&r.addr) {
            return false;
        }
        let via = Via::Direct {
            local: l.id,
            remote: r.addr,
        };
        let Some(tb) = q.tbl(t) else {
            return false;
        };
        if tb.find_via(r.lane, &via).is_some() {
            return false;
        }
        let room = match t {
            Table::Pair => tb.direct_count() < PAIR_DIRECT_MAX,
            Table::Limited(_) => tb.direct_count() < LIMITED_MAX,
        };
        if !room {
            return false;
        }
        let rank = if r.kind == CandKind::Host.byte() {
            1
        } else {
            2
        };
        let id = self.new_id();
        let tb = q.tbl_mut(t).expect("the table");
        tb.paths.push(Path::new(
            id,
            r.lane,
            via,
            Cause::Candidate(*r),
            rank,
            SIZE_INITIAL,
            at,
        ));
        true
    }

    /// Every relayed path through `hub`, of every peer and table (§9, paths draft 29): one
    /// in Probing starts its probing schedule again from its first request; one that is
    /// Validated or Suspect sends a request at once. What sends them is the tick, which
    /// [`handle`](Self::handle) runs next.
    fn reprobe_relayed_through(peers: &mut BTreeMap<PeerId, Peer>, hub: &PeerId, now: u64) {
        for q in peers.values_mut() {
            let Peer {
                relays,
                pair,
                limited,
                ..
            } = q;
            for r in relays.iter().filter(|r| r.hub == *hub) {
                let via = Via::Relayed(r.id);
                for tb in std::iter::once(&mut *pair).chain(limited.iter_mut()) {
                    for p in tb.paths.iter_mut().filter(|p| p.via == via) {
                        match p.state {
                            State::Probing => {
                                p.sched_n = 0;
                                p.next_req = now;
                            }
                            State::Validated | State::Suspect => p.ask_now = true,
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_probe(
        cfg: &Config,
        locals: &[Local],
        peers: &mut BTreeMap<PeerId, Peer>,
        hub_reports: &mut BTreeMap<LocalId, BTreeMap<PeerId, Addr>>,
        report_changes: &mut Vec<(PeerId, LocalId)>,
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        len: usize,
        plaintext: &[u8],
        now: u64,
        o: &mut Out<'_>,
    ) {
        let probe = match Probe::parse(plaintext) {
            Ok(p) => p,
            Err(_) => {
                o.counters.probe_malformed += 1;
                return;
            }
        };
        // A request whose source IP is one of this machine's own interface addresses is
        // not answered, and is counted (§2): nobody sends from there, and the answer would
        // go to this machine itself. A request from any other address is answered, a
        // hub's included: a member behind the same NAT as a hub sends from the hub's IP
        // address (§2, d7).
        if let (Probe::Request { .. }, Via::Direct { remote, .. }) = (&probe, via)
            && locals.iter().any(|l| l.addr.ip == remote.ip)
        {
            o.counters.request_refused += 1;
            return;
        }
        let Some(q) = peers.get_mut(&peer) else {
            // Answer it all the same: a request that authenticates is answered (§2).
            if let Probe::Request { token, tag, .. } = probe {
                Self::answer(peer, session, lane, via, len, token, tag, o);
            }
            return;
        };
        // Any authenticated packet marks its path alive (§4).
        let table = q.table_of(session);
        if let Some(t) = table
            && let Some(tb) = q.tbl_mut(t)
            && let Some(i) = tb.find_via(lane, &via)
        {
            let p = &mut tb.paths[i];
            p.last_auth = Some(now);
            if p.state == State::Suspect {
                p.state = State::Validated;
            }
        }
        // The first request from a hub after this machine sent it a new list (§9, paths
        // draft 29): the hub is acting on the list, and has validated, or is about to,
        // the address it now sends to. Once for each new list.
        let hub_asked = matches!(probe, Probe::Request { .. })
            && q.hub
            && table.is_some()
            && std::mem::take(&mut q.list_unasked);
        if hub_asked {
            Self::reprobe_relayed_through(peers, &peer, now);
        }
        let q = peers.get_mut(&peer).expect("the peer, above");
        match probe {
            Probe::Request { token, tag, .. } => {
                Self::answer(peer, session, lane, via, len, token, tag, o);
                // Remember which receive direction the sender's tag names (§7.2).
                if tag != [0; 4] && table == Some(Table::Pair) {
                    match q.tags.iter_mut().find(|x| x.tag == tag) {
                        Some(x) => {
                            x.via = via;
                            x.last_named = now;
                        }
                        None => {
                            if q.tags.len() >= TAGS_MAX
                                && let Some(k) = q
                                    .tags
                                    .iter()
                                    .enumerate()
                                    .min_by_key(|(_, x)| x.last_named)
                                    .map(|(k, _)| k)
                            {
                                q.tags.remove(k);
                            }
                            q.tags.push(TagSeen {
                                tag,
                                via,
                                last_named: now,
                                rx_packets: 0,
                                rx_bytes: 0,
                                buckets: [(0, 0); 5],
                            });
                        }
                    }
                }
            }
            Probe::Response {
                token,
                tag,
                observed,
                req_len,
            } => {
                let Some(t) = table else {
                    o.counters.response_unmatched += 1;
                    return;
                };
                let is_hub = q.hub;
                let normal_hub_session =
                    is_hub && q.session(session).is_some_and(|s| s.kind.is_normal());
                let Some(tb) = q.tbl_mut(t) else {
                    o.counters.response_unmatched += 1;
                    return;
                };
                let Some(ri) = tb.reqs.iter().position(|r| {
                    r.token == token
                        && r.session == session
                        && now.saturating_sub(r.sent) < OUTSTANDING_MS
                }) else {
                    o.counters.response_unmatched += 1;
                    return;
                };
                let req = tb.reqs[ri];
                let Some(pi) = tb.paths.iter().position(|p| p.id == req.path) else {
                    tb.reqs.remove(ri);
                    o.counters.response_unmatched += 1;
                    return;
                };
                // A hub's report is its roster address's (§7.1): a path to another address
                // of the hub's (§1 cause 4) may see this machine elsewhere from the same
                // socket, and two reports from one hub would take turns.
                let hub_report =
                    normal_hub_session && !matches!(tb.paths[pi].cause, Cause::HubAddress);
                // The address check (§2), on a direct path only.
                if let Some(local) = tb.paths[pi].local() {
                    let reported = hub_reports.get(&local).and_then(hub_report_of);
                    let interface = locals.iter().any(|l| l.addr.ip == observed.ip);
                    let ok = interface
                        || match reported {
                            Some(r) => r.ip == observed.ip,
                            None => is_hub,
                        };
                    if !ok {
                        o.counters.response_address += 1;
                        // The peer no longer sees this machine where it did: no candidate
                        // for it alone from this path until one is accepted (§7.1, paths
                        // draft 30). The request stays outstanding (§2), but it has had
                        // its response for the list's wait.
                        let id = tb.paths[pi].id;
                        tb.observed_by_peer.remove(&id);
                        tb.reqs[ri].holds = false;
                        if hub_report {
                            // What the hub says now: a second hub saying the same moves
                            // the hub-reported address.
                            let was = hub_reports.entry(local).or_default().insert(peer, observed);
                            if was.is_some_and(|w| w != observed) {
                                report_changes.push((peer, local));
                            }
                        }
                        return;
                    }
                }
                tb.reqs.remove(ri);
                o.counters.response_accepted += 1;
                let tag_mine = tag != [0; 4] && tag == tb.paths[pi].tag;
                let p = &mut tb.paths[pi];
                p.rtt.sample(now.saturating_sub(req.sent));
                // For a kept path only a packet from its own remote address counts: a
                // response that came from elsewhere says the peer is alive, not that the
                // withdrawn address still is (§7.1, d12).
                if !p.orphan || p.via == via {
                    p.last_auth = Some(now);
                }
                if tag_mine && p.tag_known_at.is_none() {
                    p.tag_known_at = Some(now);
                }
                if p.direct() && observed != Addr::ZERO {
                    p.observed = Some(observed);
                } else if !p.direct() {
                    p.observed = Some(Addr::ZERO);
                }
                let was = p.state;
                match was {
                    State::Probing => {
                        p.state = State::Validated;
                        p.validated_at = now;
                        p.worked = true;
                        p.mtu = Mtu::new();
                        p.mtu.small_set = false;
                    }
                    State::Suspect => p.state = State::Validated,
                    State::Validated => {}
                }
                match req.purpose {
                    Purpose::Raise(s) if usize::from(req_len) == s => {
                        p.size = p.size.max(s).min(p.cap);
                        p.mtu.trying = None;
                        p.mtu.tries = 0;
                        if s == SMALL_PATH_SIZE && p.mtu.small_set {
                            p.mtu.small_set = false;
                            if let Some(addr) = p.remote() {
                                o.actions.push(Action::SmallPath {
                                    peer,
                                    addr,
                                    small: false,
                                });
                            }
                        }
                    }
                    Purpose::Watch => {
                        p.mtu.misses = 0;
                        p.mtu.watch_pending = false;
                    }
                    Purpose::WatchCheck if p.mtu.watch_pending => {
                        p.mtu.watch_pending = false;
                        p.mtu.misses += 1;
                        if p.mtu.misses >= MTU_TRIES {
                            p.size = ladder_below(p.size);
                            p.mtu.misses = 0;
                            p.mtu.watch_next = Some(now);
                        } else {
                            p.mtu.watch_next = Some(now + MTU_RETRY_MS);
                        }
                    }
                    _ => {}
                }
                let became_valid = was == State::Probing;
                let moved_in = std::mem::take(&mut p.moved_in);
                let local = p.local();
                let direct = p.direct();
                let lane0 = p.lane == 0;
                if let Some(l) = local
                    && observed != Addr::ZERO
                {
                    let id = tb.paths[pi].id;
                    tb.observed_by_peer.insert(id, (l, observed));
                }
                if tb.control_waiting {
                    tb.control_waiting = false;
                }
                // Reflexive candidates from hubs: only on an Established normal session
                // with that hub (§7.1).
                if hub_report
                    && let Some(l) = local
                    && direct
                {
                    let was = hub_reports.entry(l).or_default().insert(peer, observed);
                    // A change, not a first report: the other hubs are asked (§7.1,
                    // paths draft 30).
                    if was.is_some_and(|w| w != observed) {
                        report_changes.push((peer, l));
                    }
                }
                // A pair path with no tag gets one at its first accepted response: at its
                // validation, or after a promotion moved it in Validated without one
                // (§1, paths draft 21).
                if t == Table::Pair && !cfg.hub && tb.paths[pi].tag == [0; 4] {
                    let tag = fresh_tag(q, o.rng);
                    let tb = &mut q.pair;
                    tb.paths[pi].tag = tag;
                    // So the peer learns the tag at once (§7.2).
                    tb.paths[pi].probe_now = true;
                }
                if (became_valid || moved_in) && t == Table::Pair && !cfg.hub {
                    // The hint: lane 0, direct, a token round trip on a normal session,
                    // for each peer, a hub as much as a member (§9).
                    if direct && lane0 {
                        let p = &q.pair.paths[pi];
                        if let (Some(addr), Some(_)) = (p.remote(), p.local()) {
                            let kind = match p.cause {
                                Cause::Candidate(r) if r.kind == CandKind::Host.byte() => {
                                    CandKind::Host
                                }
                                _ => CandKind::Reflexive,
                            };
                            let hint = Hint { addr, kind };
                            q.hint = Some(HintState {
                                hint,
                                age: 0,
                                base: now,
                            });
                            o.actions.push(Action::WriteHint { peer, hint });
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn answer(
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        len: usize,
        token: [u8; 8],
        tag: [u8; 4],
        o: &mut Out<'_>,
    ) {
        let observed = match via {
            Via::Direct { remote, .. } => remote,
            Via::Relayed(_) => Addr::ZERO,
        };
        o.counters.requests_answered += 1;
        o.actions.push(Action::SendProbe {
            peer,
            session,
            lane,
            via,
            socket_lane: lane,
            df: Df::Set,
            probe: Probe::Response {
                token,
                tag,
                observed,
                req_len: u16::try_from(len).unwrap_or(u16::MAX),
            },
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_packet(
        &mut self,
        peer: PeerId,
        session: u32,
        lane: u8,
        via: Via,
        n: u64,
        bytes: u64,
        what: Carried,
        now: u64,
    ) -> bool {
        let Some(q) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(t) = q.table_of(session) else {
            return false;
        };
        let mut moved = false;
        if let Some(tb) = q.tbl_mut(t)
            && let Some(i) = tb.find_via(lane, &via)
        {
            let p = &mut tb.paths[i];
            p.last_auth = Some(now);
            if p.state == State::Suspect {
                p.state = State::Validated;
                moved = true;
            }
        }
        if t == Table::Pair {
            if what == Carried::Ip {
                moved |= !q.ip_traffic(now);
                q.last_ip = Some(now);
            }
            for x in q.tags.iter_mut().filter(|x| x.via == via) {
                x.add(n, bytes, now);
            }
        }
        moved
    }

    fn on_control(
        &mut self,
        peer: PeerId,
        session: u32,
        ctype: u8,
        body: &[u8],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        match ctype {
            CTYPE_CAND => self.on_cand(peer, session, body, now, out),
            CTYPE_CAND_ACK => {
                let Ok(generation) = wire::parse_cand_ack(body) else {
                    self.counters.cand_refused += 1;
                    return;
                };
                if let Some(q) = self.peers.get_mut(&peer)
                    && let Some(t) = q.table_of(session)
                    && let Some(tb) = q.tbl_mut(t)
                    && let Some(a) = tb.advert.as_mut()
                    && a.session == session
                    && a.generation == generation
                {
                    a.acked = true;
                }
            }
            CTYPE_REPORT => self.on_report(peer, session, body, now, out),
            c if CTYPES.contains(&c) => self.counters.ctype_unknown += 1,
            _ => {}
        }
    }

    fn on_cand(
        &mut self,
        peer: PeerId,
        session: u32,
        body: &[u8],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let hub_ips = self.hub_ips();
        let Some(mut q) = self.peers.remove(&peer) else {
            self.counters.cand_dropped += 1;
            return;
        };
        self.on_cand_inner(&mut q, session, body, now, out, &hub_ips);
        self.peers.insert(peer, q);
    }

    fn on_cand_inner(
        &mut self,
        q: &mut Peer,
        session: u32,
        body: &[u8],
        now: u64,
        out: &mut Vec<Action>,
        hub_ips: &[[u8; 16]],
    ) {
        let Some(s) = q.session(session) else {
            self.counters.cand_dropped += 1;
            return;
        };
        // A hub sends no list; on a limited session a list goes only to a hub (§7.1).
        if q.hub || (!s.kind.is_normal() && !self.cfg.hub) || !q.admitted {
            self.counters.cand_dropped += 1;
            return;
        }
        let t = if s.kind.is_normal() {
            Table::Pair
        } else {
            Table::Limited(session)
        };
        let cand = match wire::Cand::parse(body) {
            Ok(c) => c,
            Err(_) => {
                self.counters.cand_refused += 1;
                return;
            }
        };
        // A control-only session at a hub is its end of the door (K5P §2): a hub's
        // sessions are under no lease (Control §6.3 rule 6). The suspended member may not
        // know of it, and its own end may be a normal session's: its list is trimmed,
        // where every other limited session's is dropped whole (§7.1).
        let door = s.kind == SessionKind::ControlOnly;
        if matches!(t, Table::Limited(_))
            && !door
            && (cand.records.len() > wire::CAND_MAX_LIMITED
                || cand.records.iter().any(|r| r.lane != 0))
        {
            self.counters.cand_refused += 1;
            return;
        }
        let cand = if door {
            wire::Cand {
                generation: cand.generation,
                records: trimmed(&cand.records),
            }
        } else {
            cand
        };
        out.push(Action::SendControl {
            peer: q.id,
            session,
            ctype: CTYPE_CAND_ACK,
            body: wire::cand_ack(cand.generation).to_vec(),
        });
        // Which list is in force (§7.1).
        let newest = match t {
            Table::Pair => q.normal().map(|x| x.id) == Some(session),
            Table::Limited(_) => true,
        };
        let Some(tb) = q.tbl(t) else {
            self.counters.cand_dropped += 1;
            return;
        };
        let same = tb.list.as_ref().filter(|l| l.session == session);
        if !newest || same.is_some_and(|l| cand.generation <= l.generation) {
            self.counters.cand_stale += 1;
            return;
        }
        if let Some(l) = same
            && now < l.applied_at + CAND_EVERY_MS
        {
            // Acted on at most once every 5 seconds: the latest waits.
            let tb = q.tbl_mut(t).expect("the table");
            let l = tb.list.as_mut().expect("the list");
            if l.pending.as_ref().is_none_or(|(g, _)| cand.generation > *g) {
                l.pending = Some((cand.generation, cand.records));
            }
            return;
        }
        self.apply_list(q, t, session, cand.generation, &cand.records, now, hub_ips);
    }

    /// Whether `a` (address and port) is one this machine lists as a candidate of its own
    /// to anyone (§7.1, d7): its hub-reported address, or an address a peer observed for
    /// it in the pair table (`q` is the peer being worked on, out of the map). A path
    /// there leads back to this machine. Limited tables are left out, so that no event on
    /// a limited session decides what the pair table takes (PA4).
    fn lists_as_own(&self, q: &Peer, a: &Addr) -> bool {
        self.hub_reports
            .values()
            .filter_map(hub_report_of)
            .any(|own| own == *a)
            || self
                .peers
                .values()
                .chain(std::iter::once(q))
                .any(|x| x.pair.observed_by_peer.values().any(|(_, o)| o == a))
    }

    /// Whether record `r` from peer `q` is skipped (§7.1).
    fn skip(&self, q: &Peer, t: Table, r: &Record, list: &[Record], hub_ips: &[[u8; 16]]) -> bool {
        let a = &r.addr;
        let lanes = match t {
            Table::Pair => q.lanes(t),
            Table::Limited(_) => 1,
        };
        if CandKind::from_byte(r.kind).is_none()
            || r.lane >= lanes
            || a.port == 0
            || a.is_unspecified()
            || a.is_multicast()
            || a.is_loopback()
            || a.is_link_local()
            || a.is_v4_reserved()
            || self.cfg.tunnel.iter().any(|p| p.contains(&a.ip))
            || self.locals.iter().any(|l| l.addr.ip == a.ip)
            || self.lists_as_own(q, a)
            || hub_ips.contains(&a.ip)
        {
            return true;
        }
        if a.is_private() {
            let on_link = self.locals.iter().any(|l| l.prefix().contains(&a.ip));
            let mine: Vec<[u8; 16]> = self
                .hub_reports
                .values()
                .filter_map(hub_report_of)
                .map(|x| x.ip)
                .collect();
            let behind_one_nat = list
                .iter()
                .any(|x| x.kind == CandKind::Reflexive.byte() && mine.contains(&x.addr.ip));
            return !(on_link || behind_one_nat);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_list(
        &mut self,
        q: &mut Peer,
        t: Table,
        session: u32,
        generation: u32,
        raw: &[Record],
        now: u64,
        hub_ips: &[[u8; 16]],
    ) {
        let mut kept = Vec::new();
        for r in raw {
            if self.skip(q, t, r, raw, hub_ips) {
                self.counters.records_skipped += 1;
            } else if !kept.contains(r) {
                kept.push(*r);
            }
        }
        let changed = q
            .tbl(t)
            .and_then(|x| x.list.as_ref())
            .is_none_or(|l| l.records != kept);
        let tb = q.tbl_mut(t).expect("the table");
        tb.list = Some(ListIn {
            session,
            generation,
            records: kept.clone(),
            applied_at: now,
            pending: None,
        });
        // Replacing a list keeps what is the same (§7.1).
        tb.paths.retain_mut(|p| match p.cause {
            Cause::Candidate(_) => {
                let r = p.remote().expect("a direct path");
                match kept.iter().find(|x| x.lane == p.lane && x.addr == r) {
                    Some(x) => {
                        p.cause = Cause::Candidate(*x);
                        p.orphan = false;
                        true
                    }
                    None if p.state == State::Probing => false,
                    None => {
                        // Kept while something authenticates on it: the tick erases it
                        // 30 seconds after the last (§7.1, d9).
                        p.orphan = true;
                        true
                    }
                }
            }
            // The RESP-address path has no record of its own (§1 cause 3, d7): rank 2
            // until a list names its address on its lane, then as that record says (and
            // it is that candidate's path from then on). Once a list has arrived without
            // it, it is a candidate that's gone: erased if Probing, kept until it fails.
            Cause::Resp => {
                let r = p.remote().expect("a direct path");
                match kept.iter().find(|x| x.lane == p.lane && x.addr == r) {
                    Some(x) => {
                        p.cause = Cause::Candidate(*x);
                        p.rank = if x.kind == CandKind::Host.byte() {
                            1
                        } else {
                            2
                        };
                        p.orphan = false;
                        true
                    }
                    None if p.state == State::Probing => false,
                    None => {
                        // Kept while something authenticates on it: the tick erases it
                        // 30 seconds after the last (§7.1, d9).
                        p.orphan = true;
                        true
                    }
                }
            }
            _ => true,
        });
        // Host candidates first, 20 ms apart, until the table is full; at a hub's end of
        // the door in the trimmed list's own order, the reflexive ones first (§7.1).
        let door = matches!(t, Table::Limited(_))
            && q.session(session)
                .is_some_and(|s| s.kind == SessionKind::ControlOnly);
        let mut order: Vec<Record> = kept
            .iter()
            .filter(|r| r.kind == CandKind::Host.byte())
            .copied()
            .collect();
        order.extend(kept.iter().filter(|r| r.kind != CandKind::Host.byte()));
        if door {
            order.clone_from(&kept);
        }
        let locals: Vec<Local> = self.locals.clone();
        let mut k = 0u64;
        for r in &order {
            for l in &locals {
                if self.add_candidate_path(q, t, r, l, now + k * CAND_STAGGER_MS) {
                    k += 1;
                }
            }
        }
        if changed {
            // The peer may have moved: the path in use is probed at once (§6).
            let current = q.current.clone();
            if let Some(tb) = q.tbl_mut(t) {
                for p in tb.paths.iter_mut() {
                    if t != Table::Pair || current.contains(&Some(p.id)) {
                        p.probe_now = true;
                    }
                }
            }
        }
    }

    fn on_report(
        &mut self,
        peer: PeerId,
        session: u32,
        body: &[u8],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let Some(q) = self.peers.get_mut(&peer) else {
            return;
        };
        if q.table_of(session) != Some(Table::Pair) {
            // A REPORT on a limited session is dropped (§7.3).
            self.counters.report_refused += 1;
            return;
        }
        let Ok(rep) = Report::parse(body) else {
            self.counters.report_refused += 1;
            return;
        };
        // The normal session the report came on, by when it became Established.
        let seq = q.session(session).map_or(0, |s| s.seq);
        for r in &rep.records {
            match q.pair.paths.iter_mut().find(|p| p.tag == r.tag) {
                Some(p) => {
                    // `rx_packets` counts since the tag was first seen, so for one tag it
                    // never goes down while the peer's process lives. The highest is kept
                    // with the normal session it was seen on (§7.3, d9): a lower count on
                    // that session, or anything on an older one, is an older report that
                    // arrived late, and is stale for the loss rules and for pacing alike;
                    // a lower count on a newer session means the peer began counting
                    // again (it restarted), and the highest starts over from it, with
                    // nothing before compared with anything after.
                    let older = p.rx_session.is_some_and(|h| seq < h);
                    let newer = p.rx_session.is_some_and(|h| seq > h);
                    if older || (!newer && r.rx_packets < p.rx_reported) {
                        self.counters.report_stale += 1;
                        continue;
                    }
                    if newer && r.rx_packets < p.rx_reported {
                        self.counters.report_restarts += 1;
                        p.samples.clear();
                    }
                    p.rx_reported = r.rx_packets;
                    p.rx_session = Some(seq);
                    // What the far side counted on this path, for the sender's pacing
                    // (§7.3: "for sender-side pacing and repair"), once it knows the tag.
                    if p.usable() && p.tag_known_at.is_some() {
                        out.push(Action::Delivery {
                            peer,
                            path: p.id,
                            rx_packets: r.rx_packets,
                            rx_rate: r.rx_rate,
                            srtt_us: p.rtt.srtt_us(),
                        });
                    }
                }
                None => self.counters.report_unknown_tag += 1,
            }
        }
        // The lane records (§7.3, draft 10), for the sender's pacing by counter: each of
        // a lane the session has, after the tag records (whose `rx_rate` they go with).
        // Judging them against what was put on the wire is the data loop's.
        let lanes = q.session(session).map_or(0, |s| s.lanes);
        for l in &rep.lanes {
            if l.lane >= lanes {
                self.counters.report_lane_unknown += 1;
                continue;
            }
            out.push(Action::LaneRecord {
                peer,
                session,
                lane: l.lane,
                settled: l.settled,
                count: l.count,
            });
        }
        // The loss rules (§5, §7.3): over the last 3 seconds, and over 5.
        for p in q.pair.paths.iter_mut().filter(|p| p.usable()) {
            let Some(known) = p.tag_known_at else {
                continue;
            };
            p.samples.push_back((now, p.sent_data, p.rx_reported));
            while p.samples.len() > LOSS_SAMPLES {
                p.samples.pop_front();
            }
            let at_least = |w: u64| {
                p.samples
                    .iter()
                    .rev()
                    .find(|(t, _, _)| *t + w <= now && *t >= known)
                    .copied()
            };
            if let Some((_, s0, r0)) = at_least(LOSS_WINDOW_MS) {
                let sent = p.sent_data - s0;
                let rx = p.rx_reported.saturating_sub(r0);
                if sent >= LOSS_MIN_SENT && rx * 2 < sent {
                    p.demoted_until = now + LOSS_DEMOTE_MS;
                }
            }
            if let Some((_, s0, r0)) = at_least(LOSS_SLOW_WINDOW_MS) {
                let sent = p.sent_data - s0;
                let rx = p.rx_reported.saturating_sub(r0);
                p.slow = sent >= LOSS_MIN_SENT && sent.saturating_sub(rx) * 50 > sent;
            }
        }
    }

    /// Writes the hint again as of now, if its address is still (or, `was`, was until
    /// now) Validated on lane 0 of the pair table.
    fn refresh_hint(q: &mut Peer, was: Option<Addr>, now: u64, out: &mut Vec<Action>) {
        let Some(h) = q.hint else {
            return;
        };
        let still = was == Some(h.hint.addr)
            || q.pair
                .paths
                .iter()
                .any(|p| p.lane == 0 && p.usable() && p.remote() == Some(h.hint.addr));
        if still {
            q.hint = Some(HintState {
                hint: h.hint,
                age: 0,
                base: now,
            });
            out.push(Action::WriteHint {
                peer: q.id,
                hint: h.hint,
            });
        }
    }

    // -------------------------------------------------------------------------------
    // Where things go
    // -------------------------------------------------------------------------------

    /// Where an INIT to `peer` would go now, as [`init_targets`](Self::init_targets) says,
    /// without recording it and without allocating: its first direct address, else its
    /// relayed path. For a caller that watches the target change (K5P §4.6 keeps a cookie
    /// and the `small_path` mark "for a responder address").
    pub fn init_target_now(&self, peer: &PeerId, now: u64) -> (Option<Addr>, Option<RelayId>) {
        let Some(q) = self.peers.get(peer) else {
            return (None, None);
        };
        // A hub starts no handshake with a member; with another hub either may (paths
        // draft 28 §6, §7.1, §9; control §8 L560, CN187): to its roster address.
        if !q.admitted || (self.cfg.hub && !q.hub) {
            return (None, None);
        }
        let lane0 = |a: &Addr| {
            self.locals
                .iter()
                .any(|l| l.lane == 0 && l.sends() && l.addr.same_family(a))
        };
        if q.hub {
            return (q.roster.iter().find(|a| lane0(a)).copied(), None);
        }
        let relayed = self.init_relay(q);
        let direct = q.hint.as_ref().and_then(|h| {
            let age = h.age(now);
            (age < HINT_KEEP_MS
                && (age < HINT_FRESH_MS || relayed.is_none())
                && lane0(&h.hint.addr))
            .then_some(h.hint.addr)
        });
        (direct, relayed)
    }

    /// Where an INIT to `peer` goes (§9), and records it, so that a RESP from one of these
    /// addresses makes a path (§1, cause 3). Empty: no handshake can be attempted (PN16).
    pub fn init_targets(&mut self, peer: &PeerId, now: u64) -> InitTargets {
        let lane0: Vec<Local> = self
            .locals
            .iter()
            .filter(|l| l.lane == 0 && l.sends())
            .copied()
            .collect();
        let relayed = self.peers.get(peer).and_then(|q| self.init_relay(q));
        let Some(q) = self.peers.get_mut(peer) else {
            return InitTargets::default();
        };
        // A hub starts no handshake with a member; with another hub either may (paths
        // draft 28; CN187).
        if !q.admitted || (self.cfg.hub && !q.hub) {
            return InitTargets::default();
        }
        let mut t = InitTargets::default();
        if q.hub {
            for a in &q.roster {
                if let Some(l) = lane0.iter().find(|l| l.addr.same_family(a)) {
                    t.direct.push((l.id, *a));
                }
            }
        } else {
            t.relayed = relayed;
            if let Some(h) = q.hint {
                let age = h.age(now);
                if age < HINT_KEEP_MS
                    && (age < HINT_FRESH_MS || t.relayed.is_none())
                    && let Some(l) = lane0.iter().find(|l| l.addr.same_family(&h.hint.addr))
                {
                    t.direct.push((l.id, h.hint.addr));
                }
            }
        }
        q.init_sent = t.direct.clone();
        t
    }

    /// The relayed path a handshake transmission with `q` goes on (paths §9 says only
    /// "sends its INIT on a relayed path"; this is the rule chosen here): of the peer's lane-0
    /// relayed paths, and then the grants with no path yet, the `turn`-th, wrapping round,
    /// in this order: Validated or Suspect first; then a path through a hub this machine
    /// holds a normal session with; then any other; each group in the table's order. So a
    /// handshake starts on a path that works, and each resend moves to the next, so that a
    /// hub that has died cannot take every attempt while the order still trusts it.
    /// Allocates nothing.
    fn ranked_relay(&self, q: &Peer, turn: usize) -> Option<RelayId> {
        let candidates = || {
            q.pair
                .paths
                .iter()
                .filter(|p| p.lane == 0)
                .filter_map(|p| match p.via {
                    Via::Relayed(r) => Some((r, p.usable())),
                    Via::Direct { .. } => None,
                })
                .chain(
                    q.relays
                        .iter()
                        .filter(|r| r.lane == 0)
                        .filter(|r| !q.pair.paths.iter().any(|p| p.via == Via::Relayed(r.id)))
                        .map(|r| (r.id, false)),
                )
        };
        let hub_live = |r: RelayId| {
            q.relays
                .iter()
                .find(|x| x.id == r)
                .and_then(|x| self.peers.get(&x.hub))
                .is_some_and(|h| h.normal().is_some())
        };
        let group = |r: RelayId, usable: bool| -> u8 {
            if usable {
                0
            } else if hub_live(r) {
                1
            } else {
                2
            }
        };
        let n = candidates().count();
        if n == 0 {
            return None;
        }
        let mut k = turn % n;
        for g in 0..3 {
            for (r, usable) in candidates() {
                if group(r, usable) == g {
                    if k == 0 {
                        return Some(r);
                    }
                    k -= 1;
                }
            }
        }
        None
    }

    /// The relayed path a handshake transmission to `q` goes on now: the running
    /// handshake's ranking at its turn, while that path is still held; else the first of
    /// the ranking made now.
    fn init_relay(&self, q: &Peer) -> Option<RelayId> {
        if let Some(plan) = &q.init
            && !plan.rank.is_empty()
        {
            let r = plan.rank[plan.turn % plan.rank.len()];
            let held = q.pair.paths.iter().any(|p| p.via == Via::Relayed(r))
                || q.relays.iter().any(|x| x.id == r);
            if held {
                return Some(r);
            }
        }
        self.ranked_relay(q, 0)
    }

    /// K5P started the handshake `index` with `peer` (its first transmission went): its
    /// relayed paths are ranked now, and the ranking is kept for its resends. The same
    /// index again changes nothing. **With a hub this machine holds a session with,** a
    /// request of the smallest size is owed at once on each Validated or Suspect path to
    /// it, in each table that has a session (§6, paths draft 29): its response is the
    /// one way the machine learns that its NAT has given it another address. A resend
    /// (the same index) owes none.
    pub fn handshake_started(&mut self, peer: &PeerId, index: u32) {
        let Some(q) = self.peers.get(peer) else {
            return;
        };
        if q.init.as_ref().is_some_and(|p| p.index == index) {
            return;
        }
        let mut rank = Vec::new();
        while let Some(r) = self.ranked_relay(q, rank.len()) {
            if rank.contains(&r) {
                break;
            }
            rank.push(r);
        }
        let q = self.peers.get_mut(peer).expect("got above");
        q.init = Some(InitPlan {
            index,
            rank,
            turn: 0,
        });
        if q.hub {
            let tables: Vec<Table> = std::iter::once(Table::Pair)
                .chain(q.limited.iter().map(|t| t.table))
                .collect();
            for t in tables {
                if q.seal_session(t).is_none() {
                    continue;
                }
                let tb = q.tbl_mut(t).expect("the table");
                for p in tb.paths.iter_mut() {
                    if matches!(p.state, State::Validated | State::Suspect) {
                        p.ask_now = true;
                    }
                }
            }
        }
    }

    /// The handshake with `peer` moves to the next relayed path of its ranking, for K5P's
    /// next transmission (a resend).
    pub fn next_init_turn(&mut self, peer: &PeerId) {
        if let Some(p) = self.peers.get_mut(peer).and_then(|q| q.init.as_mut()) {
            p.turn = p.turn.wrapping_add(1);
        }
    }

    /// The handshake with `peer` was given up: the next one ranks anew.
    pub fn end_init(&mut self, peer: &PeerId) {
        if let Some(q) = self.peers.get_mut(peer) {
            q.init = None;
        }
    }

    fn send_of(p: &Path, socket_lane: u8) -> Send {
        Send {
            path: p.id,
            via: p.via,
            socket_lane,
            size: p.size,
        }
    }

    /// The best data path of a lane among those that may carry data (§5), with hysteresis,
    /// and the next-best Validated one.
    fn choose(q: &mut Peer, lane: u8, now: u64) -> (Option<usize>, Option<usize>) {
        let allowed = |p: &Path| {
            p.lane == lane
                && p.usable()
                && !p.kept_and_silent(now)
                && if p.direct() {
                    q.lease_direct
                } else {
                    q.lease_relayed
                }
        };
        let key = |p: &Path| (p.eff_rank(now), p.eff_srtt_us(), p.id);
        let paths = &q.pair.paths;
        let best = paths
            .iter()
            .enumerate()
            .filter(|(_, p)| allowed(p) && p.state == State::Validated)
            .min_by_key(|(_, p)| key(p))
            .map(|(i, _)| i);
        let li = usize::from(lane);
        let cur = q
            .current
            .get(li)
            .copied()
            .flatten()
            .and_then(|id| paths.iter().position(|p| p.id == id && allowed(p)));
        let chosen = match (cur, best) {
            (Some(c), Some(b)) if c != b && paths[c].state == State::Validated => {
                let (pc, pb) = (&paths[c], &paths[b]);
                if pb.eff_rank(now) < pc.eff_rank(now) {
                    // A better rank, once it has been Validated for 1 second.
                    if now.saturating_sub(pb.validated_at) >= BETTER_RANK_FOR_MS
                        || pc.demoted_until > now
                    {
                        Some(b)
                    } else {
                        Some(c)
                    }
                } else if pb.eff_rank(now) == pc.eff_rank(now) {
                    let (sc, sb) = (pc.eff_srtt_us(), pb.eff_srtt_us());
                    let lower = sb * 5 <= sc * 4 && sc.saturating_sub(sb) >= 2_000;
                    let since = q.better.get(li).copied().flatten();
                    match (lower, since) {
                        (true, Some((id, t))) if id == pb.id => {
                            if now.saturating_sub(t) >= SAME_RANK_FOR_MS {
                                Some(b)
                            } else {
                                Some(c)
                            }
                        }
                        (true, _) => {
                            if let Some(x) = q.better.get_mut(li) {
                                *x = Some((pb.id, now));
                            }
                            Some(c)
                        }
                        (false, _) => {
                            if let Some(x) = q.better.get_mut(li) {
                                *x = None;
                            }
                            Some(c)
                        }
                    }
                } else {
                    Some(c)
                }
            }
            (Some(c), _) => Some(c),
            // The path in use left Suspect for Probing and no path is Validated: if its
            // copy's path is Suspect, sending goes on there alone, until it is Validated
            // or goes to Probing (§5's commit, d15). It has carried every packet as the
            // copy, and is Suspect only because its own request is not answered yet.
            (None, None) => q
                .current
                .get(li)
                .copied()
                .flatten()
                .and_then(|was| q.pair.last_copy(was))
                .filter(|&i| {
                    let p = &q.pair.paths[i];
                    p.state == State::Suspect && allowed(p)
                }),
            (None, b) => b,
        };
        let paths = &q.pair.paths;
        if let Some(c) = chosen {
            if q.current.len() <= li {
                q.current.resize(li + 1, None);
            }
            if q.current[li] != Some(paths[c].id) {
                q.current[li] = Some(paths[c].id);
                if let Some(x) = q.better.get_mut(li) {
                    *x = None;
                }
            }
        }
        // While the path in use is Suspect, the copy's path: chosen once, when suspicion
        // started, and kept while it is Validated or Suspect (§5, d14). A path made
        // Suspect only as the copy's path is not in use, so it starts no copy of its own.
        let (lease_direct, lease_relayed) = (q.lease_direct, q.lease_relayed);
        let may = |p: &Path| {
            p.lane == lane
                && !p.kept_and_silent(now)
                && if p.direct() {
                    lease_direct
                } else {
                    lease_relayed
                }
        };
        let dup = match chosen {
            Some(c) if q.pair.paths[c].state == State::Suspect => q.pair.copy_of(c, may, key),
            _ => None,
        };
        (chosen, dup)
    }

    /// Where an IP packet of `len` bytes (the K5P packet) on `lane` goes now (§5), and
    /// records that it was sent. A direct path silent for 30 seconds goes Suspect at once
    /// and is duplicated (§4, §6). `Err` when nothing may carry it: no Validated path,
    /// the lease, or the lane.
    pub fn send_data(
        &mut self,
        peer: &PeerId,
        lane: u8,
        len: usize,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
    ) -> Result<Route, Refused> {
        // The peer is borrowed in place (this runs once a packet): the one thing another
        // peer is needed for, a relaying hub's lane count, is looked up after.
        let Some(q) = self.peers.get_mut(peer) else {
            return Err(Refused::Unknown);
        };
        let mut hub_of = None;
        let r = Self::send_data_inner(
            q,
            &mut self.counters,
            &mut hub_of,
            lane,
            len,
            now,
            rng,
            actions,
        );
        let r = match (r, hub_of) {
            // §5 on a relay: a lane above the hub's sends from lane 0's socket.
            (Ok(mut route), Some(h)) => {
                // (As before, a peer is never its own hub's lane count.)
                let hub_lanes = if h == *peer {
                    0
                } else {
                    self.peers.get(&h).map_or(0, Peer::hub_lanes)
                };
                if lane >= hub_lanes {
                    route.primary.socket_lane = 0;
                    if let Some(d) = route.duplicate.as_mut() {
                        d.socket_lane = 0;
                    }
                }
                Ok(route)
            }
            (r, _) => r,
        };
        if r.is_err() {
            self.counters.send_refused += 1;
        }
        r
    }

    /// [`send_data`](Self::send_data) on peer `q`. A lane with no path of its own that
    /// falls back to lane 0's relayed path keeps its own socket lane here and names the
    /// hub in `hub_of`; the caller makes it lane 0's if the hub has fewer lanes.
    #[allow(clippy::too_many_arguments)]
    fn send_data_inner(
        q: &mut Peer,
        counters: &mut Counters,
        hub_of: &mut Option<PeerId>,
        lane: u8,
        len: usize,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
    ) -> Result<Route, Refused> {
        if !q.admitted {
            return Err(Refused::NoLease);
        }
        let Some(normal) = q.normal() else {
            return Err(Refused::Unknown);
        };
        if lane >= normal.lanes {
            return Err(Refused::Lane);
        }
        q.last_ip = Some(now);
        let (mut c, mut d) = Self::choose(q, lane, now);
        let mut socket_lane = lane;
        if c.is_none() && lane != 0 {
            // A lane with no Validated path of its own sends on lane 0's choice (§5).
            (c, d) = Self::choose(q, 0, now);
            if let Some(i) = c {
                let p = &q.pair.paths[i];
                socket_lane = match p.via {
                    Via::Direct { .. } => 0,
                    Via::Relayed(r) => match q.relays.iter().find(|x| x.id == r) {
                        Some(x) => {
                            *hub_of = Some(x.hub);
                            lane
                        }
                        None => 0,
                    },
                };
            }
        }
        let Some(ci) = c else {
            return Err(Refused::NotValidated);
        };
        // A direct path silent for 30 seconds is not trusted alone (§4).
        let mut o = Out {
            actions,
            rng,
            counters,
        };
        if silent_row(&q.pair.paths[ci], now) {
            take_silent_row(q.id, normal.id, &mut q.pair, ci, now, &mut o);
            let lane_of = q.pair.paths[ci].lane;
            d = Self::choose(q, lane_of, now).1;
        }
        // The copy's path takes the same row: a request goes with the copy, and the copy
        // goes on no third path (§5, d11).
        if let Some(di) = d
            && silent_row(&q.pair.paths[di], now)
        {
            take_silent_row(q.id, normal.id, &mut q.pair, di, now, &mut o);
        }
        let p = &q.pair.paths[ci];
        if len > p.size.max(FLOOR) {
            return Err(Refused::TooBig);
        }
        let primary = Self::send_of(p, socket_lane);
        let duplicate = d.map(|i| Self::send_of(&q.pair.paths[i], socket_lane));
        for i in std::iter::once(ci).chain(d) {
            let p = &mut q.pair.paths[i];
            p.last_sent = Some(now);
            p.sent_data += 1;
        }
        Ok(Route { primary, duplicate })
    }

    /// The sender's own check (§4, PN13): may `what` go on path `path` now? Records it if
    /// so. Every send the caller makes on a path it was given goes through here or through
    /// [`send_data`](Self::send_data) / [`send_control`](Self::send_control).
    pub fn send_on(
        &mut self,
        peer: &PeerId,
        path: PathId,
        what: Sending,
        now: u64,
    ) -> Result<Send, Refused> {
        let r = self.send_on_inner(peer, path, what, now);
        if r.is_err() {
            self.counters.send_refused += 1;
        }
        r
    }

    fn send_on_inner(
        &mut self,
        peer: &PeerId,
        path: PathId,
        what: Sending,
        now: u64,
    ) -> Result<Send, Refused> {
        let q = self.peers.get_mut(peer).ok_or(Refused::Unknown)?;
        let (lease_d, lease_r, admitted) = (q.lease_direct, q.lease_relayed, q.admitted);
        let tb = std::iter::once(&mut q.pair)
            .chain(q.limited.iter_mut())
            .find(|t| t.paths.iter().any(|p| p.id == path))
            .ok_or(Refused::Unknown)?;
        let is_pair = tb.table == Table::Pair;
        let p = tb
            .paths
            .iter_mut()
            .find(|p| p.id == path)
            .ok_or(Refused::Unknown)?;
        if !admitted {
            return Err(Refused::NoLease);
        }
        if !p.usable() || p.kept_and_silent(now) {
            return Err(Refused::NotValidated);
        }
        if let Sending::Ip(len) = what {
            if !is_pair {
                return Err(Refused::NoLease);
            }
            let lease = if p.direct() { lease_d } else { lease_r };
            if !lease {
                return Err(Refused::NoLease);
            }
            if len > p.size.max(FLOOR) {
                return Err(Refused::TooBig);
            }
            p.sent_data += 1;
            q.last_ip = Some(now);
        }
        p.last_sent = Some(now);
        Ok(Send {
            path: p.id,
            via: p.via,
            socket_lane: p.lane,
            size: p.size,
        })
    }

    /// Where a control frame (or an empty packet) of `session` goes now: a Validated or
    /// Suspect path of that session's table, lane 0, best first; no lease needed (§5).
    /// Records it. A direct path silent for 30 seconds goes Suspect at once, with a
    /// request, and the frame is duplicated on the next-best Validated path, as for data
    /// (§4, §6, d9); while the path chosen is Suspect the same goes. `Err` if none: the
    /// caller says so with [`Input::ControlWaiting`].
    pub fn send_control(
        &mut self,
        peer: &PeerId,
        session: u32,
        what: Sending,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
    ) -> Result<Route, Refused> {
        // A control frame and an empty packet are routed alike (an IP packet goes through
        // `send_data`).
        let _ = what;
        let r = self.send_control_inner(peer, session, now, rng, actions);
        if r.is_err() {
            self.counters.send_refused += 1;
        }
        r
    }

    fn send_control_inner(
        &mut self,
        peer: &PeerId,
        session: u32,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
    ) -> Result<Route, Refused> {
        let q = self.peers.get_mut(peer).ok_or(Refused::Unknown)?;
        let t = q.table_of(session).ok_or(Refused::Unknown)?;
        if !q.admitted {
            return Err(Refused::NoLease);
        }
        let seal = q.seal_session(t);
        // A control frame goes on the path in use for IP packets (lane 0's) while it is
        // usable. But a direct path whose lease is out still carries control frames
        // (§5): while IP packets are on a relayed path for that reason, control frames
        // keep a direct path in use of their own, so the two have different paths in use
        // and each its own copy's path (§5, d15).
        let ip_cur = q.current.first().copied().flatten();
        let own = t == Table::Pair
            && !q.lease_direct
            && ip_cur.is_some_and(|id| q.pair.paths.iter().any(|p| p.id == id && !p.direct()));
        if !own {
            q.ctl_current = None;
        }
        let cur = if own { q.ctl_current } else { ip_cur };
        let tb = q.tbl_mut(t).ok_or(Refused::Unknown)?;
        let may = |p: &Path| p.usable() && p.lane == 0 && !p.kept_and_silent(now);
        let key = |p: &Path| {
            (
                t != Table::Pair || Some(p.id) != cur,
                p.state != State::Validated,
                p.eff_rank(now),
                p.eff_srtt_us(),
                p.id,
            )
        };
        let ci = tb
            .paths
            .iter()
            .enumerate()
            .filter(|(_, p)| may(p))
            .min_by_key(|(_, p)| key(p))
            .map(|(i, _)| i)
            .ok_or(Refused::NotValidated)?;
        // A direct path silent for 30 seconds is not trusted alone (§4, §6), for a
        // control frame as for data.
        let mut o = Out {
            actions,
            rng,
            counters: &mut self.counters,
        };
        if let Some(seal) = seal
            && silent_row(&tb.paths[ci], now)
        {
            take_silent_row(*peer, seal, tb, ci, now, &mut o);
        }
        // While the path chosen is Suspect, the frame also goes on the copy's path, byte
        // for byte the same: chosen once, when suspicion started, and kept while it is
        // Validated or Suspect (§5, d14).
        let di = if tb.paths[ci].state == State::Suspect {
            tb.copy_of(ci, may, key)
        } else {
            None
        };
        // The copy's path takes the same row; the copy goes on no third path (§5, d11).
        if let Some(di) = di
            && let Some(seal) = seal
            && silent_row(&tb.paths[di], now)
        {
            take_silent_row(*peer, seal, tb, di, now, &mut o);
        }
        for i in std::iter::once(ci).chain(di) {
            tb.paths[i].last_sent = Some(now);
        }
        let send = |p: &Path| Send {
            path: p.id,
            via: p.via,
            socket_lane: p.lane,
            size: p.size,
        };
        let route = Route {
            primary: send(&tb.paths[ci]),
            duplicate: di.map(|i| send(&tb.paths[i])),
        };
        if own {
            q.ctl_current = Some(route.primary.path);
        }
        Ok(route)
    }

    /// The largest inner packet the path in use on `lane` carries (§8), if there is one.
    pub fn inner_max(&self, peer: &PeerId, lane: u8) -> Option<usize> {
        let q = self.peers.get(peer)?;
        let id = q
            .current
            .get(usize::from(lane))
            .copied()
            .flatten()
            .or_else(|| q.current.first().copied().flatten())?;
        let p = q.pair.paths.iter().find(|p| p.id == id)?;
        Some(inner_max(p.size))
    }

    // -------------------------------------------------------------------------------
    // Building lists
    // -------------------------------------------------------------------------------

    fn build_list(&self, q: &Peer, t: Table) -> Vec<Record> {
        let mut out = [NO_RECORD; wire::CAND_MAX];
        let n = self.list_into(q, t, &mut out);
        out[..n].to_vec()
    }

    /// Whether this machine's end of its sessions with `q` is under the door's limits
    /// (K5P §2): a suspension against it is in force here, and `q` is a hub.
    fn behind(&self, q: &Peer) -> bool {
        self.suspended && q.hub
    }

    /// Whether a list for `q` is due on table `t` at all: one on each session, but behind
    /// the door only on the one K5P §5 has carry a control frame.
    fn lists_on(&self, q: &Peer, t: Table) -> bool {
        !self.behind(q) || q.carries_control().and_then(|s| q.table_of(s.id)) == Some(t)
    }

    /// Whether `wanted` is the list `sent`. Behind the door the order is another (a
    /// limited session's), and the same records in it are no new list.
    fn is_sent(&self, q: &Peer, sent: Option<&[Record]>, wanted: &[Record]) -> bool {
        sent.is_some_and(|sent| {
            sent == wanted
                || (self.behind(q)
                    && sent.len() == wanted.len()
                    && wanted.iter().all(|r| sent.contains(r)))
        })
    }

    /// The list of [`build_list`](Self::build_list) written into `out`, with nothing
    /// allocated (`next_deadline` compares it with the list sent, at every call):
    /// returns its length.
    fn list_into(&self, q: &Peer, t: Table, out: &mut [Record; wire::CAND_MAX]) -> usize {
        let env = Env {
            cfg: &self.cfg,
            locals: &self.locals,
            hub_reports: &self.hub_reports,
        };
        let lanes = q.lanes(t);
        // Behind the door (K5P §2) this machine's list for a hub is a limited session's,
        // whatever its end of the session was made as (§7.1).
        let limited = matches!(t, Table::Limited(_)) || self.behind(q);
        let lane_ok = |lane: u8| if limited { lane == 0 } else { lane < lanes };
        let max = if limited {
            wire::CAND_MAX_LIMITED
        } else {
            wire::CAND_MAX
        };
        let mut n = 0;
        // Each record once (its lane and address), in order, up to the table's most.
        let mut push = |r: Record| {
            if n < max
                && !out[..n]
                    .iter()
                    .any(|x| x.lane == r.lane && x.addr == r.addr)
            {
                out[n] = r;
                n += 1;
            }
        };
        let host = |push: &mut dyn FnMut(Record)| {
            for l in self.locals.iter().filter(|l| {
                l.kind == IfaceKind::Normal
                    && lane_ok(l.lane)
                    && !l.addr.is_loopback()
                    && !l.addr.is_link_local()
                    && !l.addr.is_unspecified()
                    && !env.in_tunnel(&l.addr.ip)
            }) {
                push(Record {
                    kind: CandKind::Host.byte(),
                    lane: l.lane,
                    addr: l.addr,
                });
            }
        };
        let hubs = |push: &mut dyn FnMut(Record)| {
            for l in self.locals.iter().filter(|l| l.sends() && lane_ok(l.lane)) {
                if let Some(a) = env.hub_report(l.id) {
                    push(Record {
                        kind: CandKind::Reflexive.byte(),
                        lane: l.lane,
                        addr: a,
                    });
                }
            }
        };
        let own = |push: &mut dyn FnMut(Record)| {
            let Some(tb) = q.tbl(t) else { return };
            for (path, (l, a)) in &tb.observed_by_peer {
                // For each direct path the table still holds (§7.1).
                if !tb.paths.iter().any(|p| p.id == *path) {
                    continue;
                }
                if let Some(l) = env.local(*l).filter(|l| lane_ok(l.lane)) {
                    push(Record {
                        kind: CandKind::Reflexive.byte(),
                        lane: l.lane,
                        addr: *a,
                    });
                }
            }
        };
        if limited {
            own(&mut push);
            hubs(&mut push);
            host(&mut push);
        } else {
            host(&mut push);
            hubs(&mut push);
            own(&mut push);
        }
        n
    }

    // -------------------------------------------------------------------------------
    // Timers
    // -------------------------------------------------------------------------------

    /// Whether a table's paths in Probing are probed now (§3, §6).
    fn probing_on(&self, q: &Peer, tb: &Tbl, now: u64) -> bool {
        let keep_open = q.hub || self.cfg.hub;
        let traffic = match tb.table {
            Table::Pair => q.ip_traffic(now),
            Table::Limited(_) => false,
        };
        traffic || keep_open || (tb.control_waiting && !tb.any_usable())
    }

    /// Runs everything due at `now`.
    pub fn tick(&mut self, now: u64, rng: &mut dyn Random, actions: &mut Vec<Action>) {
        self.budget.prune(now);
        self.ask_other_hubs();
        // The working lists are kept between ticks (`Scratch`): a tick with nothing due
        // allocates nothing.
        let mut sc = std::mem::take(&mut self.scratch);
        sc.ids.clear();
        sc.ids.extend(self.peers.keys().copied());
        sc.waiting.clear();
        for id in &sc.ids {
            let mut q = self.peers.remove(id).expect("the peer");
            sc.tables.clear();
            sc.tables.push(Table::Pair);
            sc.tables.extend(q.limited.iter().map(|t| t.table));
            // A list that waited its 5 seconds (§7.1).
            for t in &sc.tables {
                let due = q.tbl(*t).and_then(|tb| tb.list.as_ref()).and_then(|l| {
                    l.pending
                        .as_ref()
                        .filter(|_| now >= l.applied_at + CAND_EVERY_MS)
                        .map(|(g, r)| (l.session, *g, r.clone()))
                });
                if let Some((s, g, r)) = due {
                    let hub_ips = self.hub_ips();
                    self.apply_list(&mut q, *t, s, g, &r, now, &hub_ips);
                }
            }
            sc.probing.clear();
            for t in &sc.tables {
                sc.probing
                    .push(q.tbl(*t).is_some_and(|tb| self.probing_on(&q, tb, now)));
                self.tick_table(&mut q, *t, now, rng, actions, &mut sc.waiting);
            }
            self.tick_advert(&mut q, now, actions);
            // A list that found no path to go on (§3: a frame waits) starts the probing
            // of its table now, not at the next tick: a table whose probing the adverts
            // turned on runs once more (the liveness finding of the paths monitor).
            for (t, before) in sc.tables.iter().zip(&sc.probing) {
                let after = q.tbl(*t).is_some_and(|tb| self.probing_on(&q, tb, now));
                if after && !before {
                    self.tick_table(&mut q, *t, now, rng, actions, &mut sc.waiting);
                }
            }
            self.tick_report(&mut q, now, actions);
            self.peers.insert(*id, q);
        }
        let mut waiting = std::mem::take(&mut sc.waiting);
        self.scratch = sc;
        // Requests under the budget, served in turn by peer (§3): per IP, the peer that
        // has sent the fewest there goes first, then the one waiting longest.
        waiting.sort_by_key(|w| w.ip);
        let mut i = 0;
        while i < waiting.len() {
            let ip = waiting[i].ip;
            let mut j = i;
            while j < waiting.len() && waiting[j].ip == ip {
                j += 1;
            }
            let mut group: Vec<Wait> = waiting[i..j].to_vec();
            i = j;
            while !group.is_empty() {
                let k = (0..group.len())
                    .min_by_key(|&k| {
                        let w = &group[k];
                        (
                            self.budget.sent_by(&ip, &w.peer, now),
                            w.since,
                            w.peer,
                            w.path,
                        )
                    })
                    .expect("a waiting request");
                let w = group.remove(k);
                if !self.budget.may_send(&ip, &w.peer, now) {
                    // The one with the best claim can't go, so none can.
                    self.counters.budget_waits += 1 + group.len() as u64;
                    break;
                }
                let Some(mut q) = self.peers.remove(&w.peer) else {
                    continue;
                };
                let session = q.seal_session(w.table);
                if let (Some(session), Some(tb)) = (session, q.tbl_mut(w.table))
                    && let Some(pi) = tb.paths.iter().position(|p| p.id == w.path)
                {
                    let mut o = Out {
                        actions,
                        rng,
                        counters: &mut self.counters,
                    };
                    send_req(
                        w.peer,
                        session,
                        tb,
                        pi,
                        Purpose::Schedule,
                        wire::PROBE_WIRE_MIN,
                        now,
                        &mut o,
                    );
                    let p = &mut tb.paths[pi];
                    p.sched_n += 1;
                    p.next_req = now + schedule_gap(p.sched_n);
                    self.budget.record(ip, w.peer, now);
                }
                self.peers.insert(w.peer, q);
            }
        }
        waiting.clear();
        self.scratch.waiting = waiting;
    }

    /// A hub's report changed (§7.1, paths draft 30): a request of the smallest size is
    /// owed at once on the Validated or Suspect path from that local address to every
    /// other hub, and the list waits for their responses ([`list_held`](Self::list_held)).
    /// With one hub nobody is asked, and the list follows at once.
    fn ask_other_hubs(&mut self) {
        for k in 0..self.report_changes.len() {
            let (hub, local) = self.report_changes[k];
            for q in self.peers.values_mut().filter(|q| q.hub && q.id != hub) {
                if q.seal_session(Table::Pair).is_none() {
                    continue;
                }
                for p in q.pair.paths.iter_mut().filter(|p| p.local() == Some(local)) {
                    if matches!(p.state, State::Validated | State::Suspect) {
                        p.ask_now = true;
                        p.ask_hub = true;
                    }
                }
            }
        }
        self.report_changes.clear();
    }

    /// Whether the list waits (§7.1, paths draft 30): a request owed to a hub, or sent to
    /// one, because another hub's report changed, with no response yet and its 3 seconds
    /// not over. `Some(t)`: until `t` at the latest (`now` for one not sent yet).
    fn list_held(&self, now: u64) -> Option<u64> {
        self.list_held_with(None, now)
    }

    /// [`list_held`](Self::list_held), with `out` (a peer taken out of the map while the
    /// tick works on it) counted as well.
    fn list_held_with(&self, out: Option<&Peer>, now: u64) -> Option<u64> {
        let mut until: Option<u64> = None;
        for q in self.peers.values().chain(out).filter(|q| q.hub) {
            if q.seal_session(Table::Pair).is_none() {
                continue;
            }
            let lanes = q.lanes(Table::Pair);
            let owed = q.pair.paths.iter().any(|p| {
                p.ask_hub && p.lane < lanes && matches!(p.state, State::Validated | State::Suspect)
            });
            if owed {
                return Some(now);
            }
            for r in q.pair.reqs.iter().filter(|r| r.holds) {
                let end = r.sent + OUTSTANDING_MS;
                if now < end {
                    until = Some(until.map_or(end, |u| u.min(end)));
                }
            }
        }
        until
    }

    /// A hub raises the size of its paths to each member (§6, §8) though that session
    /// never has IP traffic: its two sizes bound what it forwards between a pair and the
    /// figure it grants them (Relay §4, §5). Its sessions with other hubs, and a member's
    /// paths to a hub, are not size-probed.
    fn hub_sizes(&self, q: &Peer, t: Table) -> bool {
        self.cfg.hub && !q.hub && t == Table::Pair
    }

    #[allow(clippy::too_many_arguments)]
    fn tick_table(
        &mut self,
        q: &mut Peer,
        t: Table,
        now: u64,
        rng: &mut dyn Random,
        actions: &mut Vec<Action>,
        waiting: &mut Vec<Wait>,
    ) {
        let Some(session) = q.seal_session(t) else {
            return;
        };
        let lanes = q.lanes(t);
        let probing = q.tbl(t).is_some_and(|tb| self.probing_on(q, tb, now));
        let traffic = t == Table::Pair && q.ip_traffic(now);
        let keep_open = traffic || q.hub || self.cfg.hub;
        let raise = traffic || self.hub_sizes(q, t);
        // The path in use (§5, §6) is the one IP packets go on, or would go on. A session
        // has traffic when an IP packet was sent **or received** on it (§6), so a machine
        // that only receives has a path in use too, probed once a second when nothing has
        // authenticated on it in that second. So while there is traffic each lane's choice
        // is made here as a send makes it, whether or not anything is sent.
        if t == Table::Pair && traffic && q.admitted {
            for lane in 0..lanes {
                Self::choose(q, lane, now);
            }
        }
        // Taken for the table's walk, and put back after it: a clone would allocate at
        // every tick.
        let current = std::mem::take(&mut q.current);
        let peer = q.id;
        let lanes_with_hub = q.hub || self.cfg.hub;
        let to_hub = q.hub;
        // A lane-0 direct path that stops being Validated now: if it is the hint's, the
        // hint's age starts again from now (§9: the address it last had Validated).
        let mut left_validated: Option<Addr> = None;
        let locals = &self.locals;
        let max_size = self.cfg.max_size;
        let mut o = Out {
            actions,
            rng,
            counters: &mut self.counters,
        };
        let tb = q.tbl_mut(t).expect("the table");
        // 1. Requests whose rto has passed, and those 3 seconds old.
        let mut judge = Vec::new();
        for r in tb.reqs.iter_mut() {
            if r.judged {
                continue;
            }
            if let Some(p) = tb.paths.iter().find(|p| p.id == r.path)
                && now >= r.sent + p.rtt.rto_ms()
            {
                r.judged = true;
                judge.push(*r);
            }
        }
        tb.reqs
            .retain(|r| now.saturating_sub(r.sent) < OUTSTANDING_MS);
        for r in judge {
            let Some(pi) = tb.paths.iter().position(|p| p.id == r.path) else {
                continue;
            };
            let p = &mut tb.paths[pi];
            match r.purpose {
                Purpose::Live | Purpose::WatchCheck => {
                    if p.state == State::Validated && p.last_auth.is_none_or(|a| a <= r.sent) {
                        // Unanswered, and nothing authenticated since: Suspect (§4).
                        p.state = State::Suspect;
                        p.suspect_since = now;
                        p.suspect_next = now;
                    }
                    if r.purpose == Purpose::WatchCheck {
                        p.mtu.watch_pending = false;
                    }
                }
                Purpose::Watch if p.state != State::Probing => {
                    // Is it the size, or the path? A smallest request says (§8).
                    p.mtu.watch_pending = true;
                    send_req(
                        peer,
                        session,
                        tb,
                        pi,
                        Purpose::WatchCheck,
                        wire::PROBE_WIRE_MIN,
                        now,
                        &mut o,
                    );
                }
                _ => {}
            }
        }
        // 2. Each path's own timers.
        let mut i = 0;
        while i < tb.paths.len() {
            // A kept path on which nothing has authenticated for 30 seconds is erased, and
            // nothing more is sent there (§4, §7.1, d9).
            if tb.paths[i].kept_and_silent(now) {
                let p = tb.paths.remove(i);
                if t == Table::Pair && p.lane == 0 && p.usable() {
                    left_validated = p.remote();
                }
                o.counters.kept_erased += 1;
                continue;
            }
            let lane_ok = tb.paths[i].lane < lanes;
            let in_use = current.contains(&Some(tb.paths[i].id)) && t == Table::Pair;
            let state = tb.paths[i].state;
            match state {
                State::Probing => {
                    // A request owed to a Validated or Suspect path is not owed here.
                    tb.paths[i].ask_now = false;
                    tb.paths[i].ask_hub = false;
                    let p = &tb.paths[i];
                    if probing && lane_ok && now >= p.next_req {
                        let budgeted = p.direct() && !matches!(p.cause, Cause::Roster);
                        if budgeted {
                            waiting.push(Wait {
                                ip: p.remote().expect("direct").ip,
                                since: p.next_req,
                                peer,
                                table: t,
                                path: p.id,
                            });
                        } else {
                            send_req(
                                peer,
                                session,
                                tb,
                                i,
                                Purpose::Schedule,
                                wire::PROBE_WIRE_MIN,
                                now,
                                &mut o,
                            );
                            let p = &mut tb.paths[i];
                            p.sched_n += 1;
                            p.next_req = now + schedule_gap(p.sched_n);
                        }
                    }
                }
                State::Suspect => {
                    let p = &tb.paths[i];
                    let rto = p.rtt.rto_ms();
                    if now >= p.suspect_since + (3 * rto).max(SUSPECT_FOR_MIN_MS) {
                        if t == Table::Pair && p.lane == 0 {
                            left_validated = p.remote();
                        }
                        if p.orphan {
                            tb.paths.remove(i);
                            continue;
                        }
                        if matches!(tb.paths[i].via, Via::Relayed(_)) {
                            o.counters.relayed_to_probing += 1;
                        }
                        tb.paths[i].restart(now);
                        tb.paths[i].ask_now = false;
                        tb.paths[i].ask_hub = false;
                    } else if now >= p.suspect_next
                        || (p.ask_now && (traffic || lanes_with_hub || t != Table::Pair))
                    {
                        tb.paths[i].ask_now = false;
                        send_req(
                            peer,
                            session,
                            tb,
                            i,
                            Purpose::Live,
                            wire::PROBE_WIRE_MIN,
                            now,
                            &mut o,
                        );
                        mark_holds(tb, i);
                        let p = &mut tb.paths[i];
                        p.ask_hub = false;
                        p.suspect_next = now + (rto / 2).max(SUSPECT_GAP_MIN_MS);
                    }
                }
                State::Validated => {
                    if !lane_ok {
                        i += 1;
                        continue;
                    }
                    let p = &tb.paths[i];
                    let needs_keepalive = match p.via {
                        Via::Relayed(_) => true,
                        Via::Direct { .. } => p
                            .observed
                            .is_none_or(|a| !locals.iter().any(|l| l.addr.ip == a.ip)),
                    };
                    let measure_due =
                        traffic && p.last_measure.is_none_or(|m| now >= m + MEASURE_MS);
                    let inuse_due = traffic
                        && in_use
                        && p.last_inuse.is_none_or(|m| now >= m + IN_USE_MS)
                        && p.last_auth.is_none_or(|a| now >= a + IN_USE_MS);
                    // On a path to a hub the 25 seconds count from the last request,
                    // whatever else went there (§6, paths draft 29).
                    let last = if to_hub { p.last_req } else { p.last_sent };
                    let keepalive_due = keep_open
                        && needs_keepalive
                        && last.is_none_or(|s| now >= s + KEEPALIVE_MS);
                    let now_due = (p.probe_now || p.ask_now)
                        && (traffic || lanes_with_hub || t != Table::Pair);
                    let watch_due = traffic && in_use && p.mtu.watch_next.is_some_and(|w| now >= w);
                    let size = p.size;
                    if measure_due || inuse_due || keepalive_due || now_due || watch_due {
                        // One request does for everything due; on the path in use the
                        // 5-second one is at the current size (§8).
                        let watch = in_use && (measure_due || watch_due);
                        let (purpose, len) = if watch {
                            (Purpose::Watch, size)
                        } else {
                            (Purpose::Live, wire::PROBE_WIRE_MIN)
                        };
                        send_req(peer, session, tb, i, purpose, len, now, &mut o);
                        mark_holds(tb, i);
                        let p = &mut tb.paths[i];
                        if measure_due {
                            p.last_measure = Some(now);
                        }
                        if in_use {
                            p.last_inuse = Some(now);
                        }
                        if watch {
                            p.mtu.watch_next = None;
                        }
                    }
                    tb.paths[i].probe_now = false;
                    tb.paths[i].ask_now = false;
                    tb.paths[i].ask_hub = false;
                    // Raising the size (§8), on the pair table while there is traffic, and
                    // at a hub on its paths to members (§6).
                    if raise {
                        let p = &mut tb.paths[i];
                        if p.mtu.trying.is_none() {
                            let next = ladder_above(p.size, max_size.min(p.cap));
                            if let Some(s) = next
                                && !p.mtu.blocked(s, now)
                            {
                                p.mtu.trying = Some(s);
                                p.mtu.tries = 0;
                                p.mtu.next_at = now;
                            }
                        }
                        if let Some(s) = p.mtu.trying
                            && now >= p.mtu.next_at
                        {
                            if p.mtu.tries >= MTU_TRIES {
                                // None of the 3 answered: not again for 10 minutes.
                                p.mtu.block(s, now);
                                p.mtu.trying = None;
                                if s == SMALL_PATH_SIZE
                                    && let Some(addr) = p.remote()
                                    && !p.mtu.small_set
                                {
                                    p.mtu.small_set = true;
                                    o.actions.push(Action::SmallPath {
                                        peer,
                                        addr,
                                        small: true,
                                    });
                                }
                            } else {
                                p.mtu.tries += 1;
                                p.mtu.next_at = now + MTU_RETRY_MS;
                                send_req(peer, session, tb, i, Purpose::Raise(s), s, now, &mut o);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        q.current = current;
        if let Some(addr) = left_validated
            && q.hint.is_some_and(|h| h.hint.addr == addr)
        {
            Self::refresh_hint(q, Some(addr), now, o.actions);
        }
    }

    fn tick_advert(&mut self, q: &mut Peer, now: u64, actions: &mut Vec<Action>) {
        if self.cfg.hub || !q.admitted {
            return;
        }
        // The pair table, then (on a limited session a list goes only to a hub, §7.1)
        // each limited one; by index, since each is changed in turn. Nothing is allocated
        // unless a list is sent: the list is built in place and compared with the last.
        // While the other hubs are asked after a hub's report changed, no list is rebuilt
        // (§7.1, paths draft 30).
        let held = self.list_held_with(Some(q), now).is_some();
        let pair = q.normal().map(|n| (Table::Pair, n.id));
        let limited = if q.hub { q.limited.len() } else { 0 };
        for k in 0..=limited {
            let (t, session) = if k == 0 {
                match pair {
                    Some(x) => x,
                    None => continue,
                }
            } else {
                match q.limited[k - 1].table {
                    Table::Limited(s) => (Table::Limited(s), s),
                    Table::Pair => continue,
                }
            };
            if !self.lists_on(q, t) {
                continue;
            }
            let mut built = [NO_RECORD; wire::CAND_MAX];
            let n = self.list_into(q, t, &mut built);
            let wanted = &built[..n];
            let traffic = t == Table::Pair && q.ip_traffic(now);
            let changed = !q
                .tbl(t)
                .and_then(|tb| tb.advert.as_ref())
                .filter(|a| a.session == session)
                .is_some_and(|a| self.is_sent(q, a.sent.as_deref(), wanted));
            let tb = q.tbl_mut(t).expect("the table");
            let usable = tb.any_usable();
            let a = tb.advert.get_or_insert(Advert {
                session,
                generation: 0,
                sent: None,
                sent_at: 0,
                acked: false,
                resends: 0,
                next_resend: 0,
            });
            if a.session != session {
                *a = Advert {
                    session,
                    generation: 0,
                    sent: None,
                    sent_at: 0,
                    acked: false,
                    resends: 0,
                    next_resend: 0,
                };
            }
            if changed && held {
                continue;
            }
            let may_new = a.sent.is_none() || now >= a.sent_at + CAND_EVERY_MS;
            // Resent 1, 3 and 7 seconds after sending, then every 60 seconds while the
            // session has traffic, until acknowledged (§7.1, d7).
            let resend = !changed
                && !a.acked
                && a.sent.is_some()
                && (a.resends < CAND_RESEND_MS.len() || traffic)
                && now >= a.next_resend;
            if (changed && may_new) || resend {
                if !usable {
                    tb.control_waiting = true;
                    continue;
                }
                let a = tb.advert.as_mut().expect("the advert");
                if changed {
                    a.generation += 1;
                    a.sent = Some(wanted.to_vec());
                    a.sent_at = now;
                    a.acked = false;
                    a.resends = 0;
                    a.next_resend = now + CAND_RESEND_MS[0];
                } else {
                    a.resends += 1;
                    a.next_resend = now
                        + CAND_RESEND_MS
                            .get(a.resends)
                            .copied()
                            .unwrap_or(CAND_RESEND_LATE_MS);
                }
                let body = wire::Cand {
                    generation: a.generation,
                    records: wanted.to_vec(),
                }
                .to_bytes()
                .expect("at most 32 records");
                actions.push(Action::SendControl {
                    peer: q.id,
                    session,
                    ctype: CTYPE_CAND,
                    body,
                });
                // A new list to a hub: its next request re-probes the relayed paths
                // through it (§9, paths draft 29). A resend is not a new list.
                if changed && q.hub {
                    q.list_unasked = true;
                }
            }
        }
    }

    fn tick_report(&mut self, q: &mut Peer, now: u64, actions: &mut Vec<Action>) {
        if self.cfg.hub || q.hub || !q.admitted || !q.ip_traffic(now) || now < q.next_report {
            return;
        }
        let Some(n) = q.normal() else {
            return;
        };
        q.next_report = now + REPORT_EVERY_MS;
        let mut tags: Vec<&TagSeen> = q.tags.iter().collect();
        tags.sort_by_key(|x| {
            (
                std::cmp::Reverse(x.rate(now)),
                std::cmp::Reverse(x.last_named),
            )
        });
        let records: Vec<ReportRecord> = tags
            .iter()
            .take(wire::REPORT_MAX)
            .map(|x| ReportRecord {
                tag: x.tag,
                rx_packets: x.rx_packets,
                rx_bytes: x.rx_bytes,
                rx_rate: u32::try_from(x.rate(now)).unwrap_or(u32::MAX),
            })
            .collect();
        // The lane records are the data loop's to add: it has the replay windows (§7.3).
        let lanes = Vec::new();
        if let Some(body) = (Report { records, lanes }).to_bytes() {
            actions.push(Action::SendControl {
                peer: q.id,
                session: n.id,
                ctype: CTYPE_REPORT,
                body,
            });
        }
    }

    /// The earliest instant something is due without an event, if anything is.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let held = self.list_held(now);
        let mut best: Option<u64> = None;
        let mut at = |t: u64| {
            best = Some(best.map_or(t, |b| b.min(t)));
        };
        for q in self.peers.values() {
            let tables = std::iter::once(&q.pair).chain(q.limited.iter());
            for tb in tables {
                if let Some(l) = tb.list.as_ref()
                    && l.pending.is_some()
                {
                    at(l.applied_at + CAND_EVERY_MS);
                }
                if q.seal_session(tb.table).is_none() {
                    continue;
                }
                let lanes = q.lanes(tb.table);
                let probing = self.probing_on(q, tb, now);
                let traffic = tb.table == Table::Pair && q.ip_traffic(now);
                let keep_open = traffic || q.hub || self.cfg.hub;
                let raise = traffic || self.hub_sizes(q, tb.table);
                for r in &tb.reqs {
                    if !r.judged
                        && let Some(p) = tb.paths.iter().find(|p| p.id == r.path)
                    {
                        at(r.sent + p.rtt.rto_ms());
                    }
                    at(r.sent + OUTSTANDING_MS);
                }
                for p in &tb.paths {
                    let in_use = tb.table == Table::Pair && q.current.contains(&Some(p.id));
                    if p.orphan {
                        at(p.heard_at() + SILENT_MS);
                    }
                    match p.state {
                        State::Probing => {
                            if probing && p.lane < lanes {
                                let budgeted = p.direct() && !matches!(p.cause, Cause::Roster);
                                if budgeted && p.next_req <= now {
                                    let ip = p.remote().expect("direct").ip;
                                    if !self.budget.may_send(&ip, &q.id, now) {
                                        if let Some(c) = self.budget.changes_at(&ip, now) {
                                            at(c);
                                        }
                                        continue;
                                    }
                                }
                                at(p.next_req);
                            }
                        }
                        State::Suspect => {
                            let rto = p.rtt.rto_ms();
                            at(p.suspect_since + (3 * rto).max(SUSPECT_FOR_MIN_MS));
                            at(p.suspect_next);
                            if p.ask_now
                                && (traffic || q.hub || self.cfg.hub || tb.table != Table::Pair)
                            {
                                at(now);
                            }
                        }
                        State::Validated => {
                            if p.lane >= lanes {
                                continue;
                            }
                            let needs_keepalive = match p.via {
                                Via::Relayed(_) => true,
                                Via::Direct { .. } => p
                                    .observed
                                    .is_none_or(|a| !self.locals.iter().any(|l| l.addr.ip == a.ip)),
                            };
                            if traffic {
                                at(p.last_measure.map_or(now, |m| m + MEASURE_MS));
                                if in_use {
                                    let a = p.last_auth.map_or(0, |a| a + IN_USE_MS);
                                    let b = p.last_inuse.map_or(0, |m| m + IN_USE_MS);
                                    at(a.max(b));
                                    if let Some(w) = p.mtu.watch_next {
                                        at(w);
                                    }
                                }
                            }
                            if raise {
                                if p.mtu.trying.is_some() {
                                    at(p.mtu.next_at);
                                } else if let Some(s) =
                                    ladder_above(p.size, self.cfg.max_size.min(p.cap))
                                    && !p.mtu.blocked(s, now)
                                {
                                    at(now);
                                }
                            }
                            if keep_open && needs_keepalive {
                                // To a hub, from the last request (§6, paths draft 29).
                                let last = if q.hub { p.last_req } else { p.last_sent };
                                at(last.map_or(now, |s| s + KEEPALIVE_MS));
                            }
                            if (p.probe_now || p.ask_now)
                                && (traffic || q.hub || self.cfg.hub || tb.table != Table::Pair)
                            {
                                at(now);
                            }
                        }
                    }
                }
            }
            // Lists and reports.
            if !self.cfg.hub && q.admitted {
                // Nothing here allocates: the data loop asks this again whenever a
                // packet may have moved a deadline (`packet`).
                let pair = q.normal().is_some().then_some(Table::Pair);
                let limited = q.limited.iter().filter(|_| q.hub).map(|t| t.table);
                let mut wanted = [NO_RECORD; wire::CAND_MAX];
                for t in pair.into_iter().chain(limited) {
                    if !self.lists_on(q, t) {
                        continue;
                    }
                    let Some(tb) = q.tbl(t) else { continue };
                    // With no path to send on, the advert's time is still due: at it the
                    // list waits for a path (§3), which starts the probing. Once it waits,
                    // the probing's own times are what is due.
                    if !tb.any_usable() && tb.control_waiting {
                        continue;
                    }
                    let n = self.list_into(q, t, &mut wanted);
                    match tb.advert.as_ref() {
                        // A new list waits while the other hubs are asked (§7.1, d30).
                        None => at(held.unwrap_or(now)),
                        Some(a) => {
                            let session_ok = q.seal_session(t) == Some(a.session);
                            if !session_ok || !self.is_sent(q, a.sent.as_deref(), &wanted[..n]) {
                                at(if let Some(h) = held {
                                    h
                                } else if a.sent.is_none() || !session_ok {
                                    now
                                } else {
                                    a.sent_at + CAND_EVERY_MS
                                });
                            } else if !a.acked
                                && (a.resends < CAND_RESEND_MS.len()
                                    || (t == Table::Pair && q.ip_traffic(now)))
                            {
                                at(a.next_resend);
                            }
                        }
                    }
                }
                if !q.hub && q.ip_traffic(now) && q.normal().is_some() && !q.tags.is_empty() {
                    at(q.next_report);
                }
            }
        }
        best
    }
}
