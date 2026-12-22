//! The Prometheus text the metrics endpoint serves, from a [`Snapshot`] of a
//! running data loop: its shared part through an [`Observer`], and each lane's own
//! counters as the lane last published them.
//!
//! Counters end in `_total`. Labels: `peer` (the peer id in hex), `path` (a path's
//! number, lane and remote address), `lane`, `family`. What k5-p does not count apart is
//! said in the help text: a replayed datagram is one of `k5net_dropped_datagrams_total`
//! with every other datagram that failed authentication.

use std::fmt::Write;
use std::net::SocketAddr;

use k5net_path::{PathView, State, Via};

#[cfg(target_os = "linux")]
use k5net_io::linux::UdpStats;
#[cfg(target_os = "macos")]
use k5net_io::macos::UdpStats;

use crate::dataplane::{Observer, PeerView, Stats};
use crate::hex;
use crate::paths::{PathStats, socket_of};
use crate::random::OsEntropy;

/// What one lane last published (on its own thread, at least every 100 ms).
#[derive(Clone, Copy, Debug, Default)]
pub struct LaneSnap {
    /// The lane's number.
    pub lane: u8,
    /// Its own counters.
    pub stats: Stats,
    /// Its IPv4 and IPv6 sockets' counters.
    pub udp: (Option<UdpStats>, Option<UdpStats>),
    /// Its outgoing batch's counters.
    pub tx: k5net_io::batch::TxStats,
    /// The packet buffer it holds now.
    pub pool_bytes: usize,
    /// Its TUN's or utun's system calls, if the device counts them.
    pub calls: Option<k5net_io::DeviceCalls>,
    /// The lane thread's CPU time, in nanoseconds.
    pub cpu_ns: u64,
    /// Its senders' queues now, every peer's added: latency, bulk.
    pub queued: (usize, usize),
    /// Packets of its batch sealed and not sent yet (a full socket's backlog).
    pub unsent: usize,
    /// Where its time went, with `timing on` (all 0 otherwise).
    pub stages: crate::dataplane::Stages,
    /// The length of each table of the loop, the machine's and this lane's
    /// (`Dataplane::table_sizes`), read at most once a second.
    pub tables: crate::dataplane::Tables,
}

/// A path, with its real remote address (none for a relayed one).
pub type PathAt = (PathView, Option<SocketAddr>);

/// Everything the metrics show, read at one time.
pub struct Snapshot {
    /// The loop's clock.
    pub now_ms: u64,
    /// Every counter: the shared part's and each lane's, added.
    pub stats: Stats,
    /// Each lane.
    pub lanes: Vec<LaneSnap>,
    /// The protocol's counters.
    pub endpoint: k5p::endpoint::Counters,
    /// The path manager's and the adapter's.
    pub paths: (k5net_path::Counters, PathStats),
    /// Each peer, with its paths and their real remote addresses.
    pub peers: Vec<(PeerView, Vec<PathAt>)>,
    /// The access rules' drops of each peer's packets, by reason (policy §6).
    pub policy: Vec<([u8; 16], crate::policy::engine::PeerCounts)>,
    /// A hub's relay: its counters and each set's (relay §4, §6); `None` at no hub.
    pub relay_hub: Option<crate::dataplane::RelayHubView>,
    /// Every wrong pair-key tag since the start (K5P §8.6).
    pub wrong_tags: u64,
    /// The alarms of wrong pair-key tags shown now, one for each peer (K5P §8.6).
    pub pair_key_alarms: Vec<crate::pair_key_alarm::PairKeyAlarm>,
}

impl Snapshot {
    /// Reads a snapshot.
    pub fn read(o: &Observer<OsEntropy>, lanes: &[LaneSnap], now_ms: u64) -> Snapshot {
        let stats = lanes.iter().fold(o.stats(), |s, l| s.plus(l.stats));
        let peers = o
            .peers()
            .into_iter()
            .map(|p| {
                let paths = o
                    .paths_of(&p.id, now_ms)
                    .into_iter()
                    .map(|v| {
                        let remote = match v.via {
                            Via::Direct { remote, .. } => Some(o.real_addr(socket_of(remote))),
                            Via::Relayed(_) => None,
                        };
                        (v, remote)
                    })
                    .collect();
                (p, paths)
            })
            .collect();
        Snapshot {
            now_ms,
            stats,
            lanes: lanes.to_vec(),
            endpoint: o.endpoint_counters(),
            paths: o.path_stats(),
            peers,
            policy: o.policy_view().counts,
            relay_hub: o.relay_hub_view(),
            wrong_tags: o.node_counts().pair_key_alarms,
            pair_key_alarms: o.pair_key_alarms(now_ms),
        }
    }
}

/// A label value, escaped as the text format says.
fn label(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            c => o.push(c),
        }
    }
    o
}

/// A path's label: its number, lane and where it goes.
pub fn path_label(v: &PathView, remote: Option<SocketAddr>) -> String {
    match remote {
        Some(r) => format!("{} lane{} {r}", v.id.0, v.lane),
        None => format!("{} lane{} relayed", v.id.0, v.lane),
    }
}

/// A path's state as a word.
pub fn state_name(s: State) -> &'static str {
    match s {
        State::Probing => "probing",
        State::Validated => "validated",
        State::Suspect => "suspect",
    }
}

struct Out(String);

impl Out {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn one(&mut self, name: &str, kind: &str, help: &str, v: u64) {
        self.family(name, kind, help);
        let _ = writeln!(self.0, "{name} {v}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        let _ = write!(self.0, "{name}");
        if !labels.is_empty() {
            self.0.push('{');
            for (i, (k, val)) in labels.iter().enumerate() {
                if i > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{k}=\"{}\"", label(val));
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {v}");
    }
}

/// The text for a tunnel that is down: only `k5net_up 0`.
pub fn render_down() -> String {
    let mut o = Out(String::new());
    o.one("k5net_up", "gauge", "1 while the tunnel is up.", 0);
    o.0
}

/// The text of a snapshot.
pub fn render(s: &Snapshot) -> String {
    let mut o = Out(String::with_capacity(4096));
    let st = &s.stats;
    o.one("k5net_up", "gauge", "1 while the tunnel is up.", 1);
    o.one(
        "k5net_peers",
        "gauge",
        "Peers known to the data loop.",
        s.peers.len() as u64,
    );
    o.one(
        "k5net_lanes",
        "gauge",
        "Lanes running.",
        s.lanes.len() as u64,
    );
    for (name, help, v) in [
        (
            "k5net_tun_packets_total",
            "Inner packets read from the TUN.",
            st.tun_packets,
        ),
        ("k5net_sealed_total", "Inner packets sealed.", st.sealed),
        (
            "k5net_opened_total",
            "Inner packets opened and delivered.",
            st.opened,
        ),
        (
            "k5net_handshakes_total",
            "Sessions established.",
            st.established,
        ),
        (
            "k5net_refused_total",
            "Packets K5P refused to seal.",
            st.refused,
        ),
        (
            "k5net_no_route_total",
            "Inner packets to no peer's address.",
            st.no_route,
        ),
        (
            "k5net_bad_source_total",
            "Opened packets whose source is not their peer's.",
            st.bad_source,
        ),
        (
            "k5net_data_no_lease_total",
            "Opened IP packets dropped because the lease of their kind of path is out.",
            st.data_no_lease,
        ),
        (
            "k5net_held_total",
            "Packets held while a handshake or a path ran.",
            st.held,
        ),
        (
            "k5net_hold_dropped_total",
            "Packets dropped from a full or expired hold queue.",
            st.hold_dropped,
        ),
        (
            "k5net_held_too_big_total",
            "Held packets dropped because their lane's path refused them as too big.",
            st.held_too_big,
        ),
        (
            "k5net_queue_dropped_total",
            "Packets the senders' queues dropped (stale or pushed out).",
            st.traffic_dropped,
        ),
        (
            "k5net_too_big_dropped_total",
            "Inner packets too big for their path, dropped.",
            st.too_big_dropped,
        ),
        (
            "k5net_icmp_sent_total",
            "ICMP too-big messages sent back to the TUN.",
            st.icmp_sent,
        ),
        (
            "k5net_fragments_total",
            "IPv4 fragments made for a path's size.",
            st.fragments,
        ),
        (
            "k5net_latency_packets_total",
            "Packets the senders classed latency.",
            st.latency,
        ),
        (
            "k5net_bulk_packets_total",
            "Packets the senders classed bulk.",
            st.bulk,
        ),
        ("k5net_paced_total", "Trains the pacer held back.", st.paced),
        (
            "k5net_duplicated_total",
            "Failover duplicates sent on a second path.",
            st.duplicated,
        ),
        (
            "k5net_send_failed_total",
            "Single datagrams that could not be sent (the sum of the three kinds).",
            st.send_failed,
        ),
        (
            "k5net_send_failed_handshake_total",
            "Handshake messages with no address to go to.",
            st.send_failed_handshake,
        ),
        (
            "k5net_send_failed_control_total",
            "Control frames not sealed, or that waited for a path in vain.",
            st.send_failed_control,
        ),
        (
            "k5net_send_failed_outbox_total",
            "Datagrams of a lane's outbox its socket did not take.",
            st.send_failed_outbox,
        ),
        (
            "k5net_handshake_out_init_total",
            "INIT messages the endpoint made.",
            st.out_init,
        ),
        (
            "k5net_handshake_out_resp_total",
            "RESP messages the endpoint made.",
            st.out_resp,
        ),
        (
            "k5net_handshake_out_conf_total",
            "CONF messages the endpoint made.",
            st.out_conf,
        ),
        (
            "k5net_handshake_out_cookie_request_total",
            "Cookie requests the endpoint made.",
            st.out_cookie_request,
        ),
        (
            "k5net_handshake_out_cookie_reply_total",
            "Cookie replies the endpoint made.",
            st.out_cookie_reply,
        ),
        (
            "k5net_handshake_out_fragments_total",
            "Handshake fragments the endpoint made.",
            st.out_fragments,
        ),
        (
            "k5net_wants_given_total",
            "Standing wants the loop gave the endpoint for held data.",
            st.wants_given,
        ),
        (
            "k5net_wants_withdrawn_total",
            "Standing wants withdrawn after a minute with nothing held.",
            st.wants_withdrawn,
        ),
        (
            "k5net_probes_in_total",
            "Path probes received.",
            st.probes_in,
        ),
        ("k5net_probes_out_total", "Path probes sent.", st.probes_out),
        (
            "k5net_net_changes_total",
            "Network changes read from the event socket.",
            st.net_changes,
        ),
        (
            "k5net_ticks_total",
            "Calls of the endpoint's timers (at least every 100 ms while lane handles are in use).",
            st.ticks,
        ),
        (
            "k5net_handle_sealed_total",
            "Packets sealed through a lane's own handle, outside the shared lock.",
            st.handle_sealed,
        ),
        (
            "k5net_handle_opened_total",
            "IP packets opened through a lane's own handles, outside the shared lock.",
            st.handle_opened,
        ),
        (
            "k5net_helper_sealed_total",
            "Packets helper threads sealed from blocks of counters (elephant splitting).",
            st.helper_sealed,
        ),
        (
            "k5net_burned_counters_total",
            "Counters of helpers' blocks left unused (counted as sent, never used).",
            st.burned,
        ),
    ] {
        o.one(name, "counter", help, v);
    }
    o.one(
        "k5net_dropped_datagrams_total",
        "counter",
        "Datagrams K5P dropped: malformed, unauthentic, replayed, for no session, or refused by a rule (k5-p does not count replays apart).",
        s.endpoint.dropped,
    );
    o.one(
        "k5net_limited_total",
        "counter",
        "Authentic packets their session may not carry.",
        s.endpoint.limited,
    );
    let (pc, ps) = &s.paths;
    o.one(
        "k5net_path_changes_total",
        "counter",
        "Changes of the path data goes on.",
        ps.path_changes,
    );
    o.one(
        "k5net_path_responses_total",
        "counter",
        "Probe responses accepted.",
        pc.response_accepted,
    );
    o.one(
        "k5net_path_refused_total",
        "counter",
        "Probe requests refused (§2) and responses that failed the address check.",
        pc.request_refused + pc.response_address,
    );

    o.one(
        "k5net_pair_key_wrong_tags_total",
        "counter",
        "Pair-key tags that did not verify (K5P §8.6), every one.",
        s.wrong_tags,
    );
    o.one(
        "k5net_pair_key_alarms",
        "gauge",
        "Alarms of wrong pair-key tags shown (K5P §8.6): one for each peer, for 24 hours after its last.",
        s.pair_key_alarms.len() as u64,
    );
    o.family(
        "k5net_pair_key_alarm",
        "gauge",
        "A peer's alarm of wrong pair-key tags: the wrong tags counted since it was raised, the address the last was counted against, and whether pair-key frames from it are being ignored (K5P §8.6).",
    );
    for a in &s.pair_key_alarms {
        o.sample(
            "k5net_pair_key_alarm",
            &[
                ("peer", &hex::encode(&a.peer)),
                ("address", &a.address_words()),
                ("muted", if a.muted_at(s.now_ms) { "yes" } else { "no" }),
            ],
            a.count,
        );
    }
    if let Some(v) = &s.relay_hub {
        relay_hub(&mut o, v);
    }
    o.family(
        "k5net_policy_dropped_total",
        "counter",
        "A peer's packets the access rules dropped, by reason (policy §6).",
    );
    for (peer, c) in &s.policy {
        for (reason, n) in c.by_reason() {
            o.sample(
                "k5net_policy_dropped_total",
                &[("peer", &hex::encode(peer)), ("reason", reason)],
                n,
            );
        }
    }
    o.family(
        "k5net_peer_tx_bytes_total",
        "counter",
        "K5P bytes of data sealed to a peer.",
    );
    for (p, _) in &s.peers {
        o.sample(
            "k5net_peer_tx_bytes_total",
            &[("peer", &hex::encode(&p.id))],
            p.counts.tx_bytes,
        );
    }
    o.family(
        "k5net_peer_rx_bytes_total",
        "counter",
        "K5P bytes of data opened from a peer.",
    );
    for (p, _) in &s.peers {
        o.sample(
            "k5net_peer_rx_bytes_total",
            &[("peer", &hex::encode(&p.id))],
            p.counts.rx_bytes,
        );
    }
    o.family(
        "k5net_peer_tx_packets_total",
        "counter",
        "Data packets sealed to a peer.",
    );
    for (p, _) in &s.peers {
        o.sample(
            "k5net_peer_tx_packets_total",
            &[("peer", &hex::encode(&p.id))],
            p.counts.tx_packets,
        );
    }
    o.family(
        "k5net_peer_rx_packets_total",
        "counter",
        "Data packets opened from a peer.",
    );
    for (p, _) in &s.peers {
        o.sample(
            "k5net_peer_rx_packets_total",
            &[("peer", &hex::encode(&p.id))],
            p.counts.rx_packets,
        );
    }
    o.family(
        "k5net_peer_handshakes_total",
        "counter",
        "Sessions established with a peer.",
    );
    for (p, _) in &s.peers {
        o.sample(
            "k5net_peer_handshakes_total",
            &[("peer", &hex::encode(&p.id))],
            p.counts.handshakes,
        );
    }
    o.family(
        "k5net_peer_key_updates_total",
        "counter",
        "Key updates seen with a peer: a lane's key phase moved, by direction.",
    );
    for (p, _) in &s.peers {
        let id = hex::encode(&p.id);
        o.sample(
            "k5net_peer_key_updates_total",
            &[("peer", &id), ("direction", "out")],
            p.counts.key_updates_out,
        );
        o.sample(
            "k5net_peer_key_updates_total",
            &[("peer", &id), ("direction", "in")],
            p.counts.key_updates_in,
        );
    }
    o.family(
        "k5net_peer_session",
        "gauge",
        "1 if the peer has a normal session.",
    );
    for (p, _) in &s.peers {
        let normal = matches!(p.session, Some(k5p::session::Kind::Normal));
        o.sample(
            "k5net_peer_session",
            &[("peer", &hex::encode(&p.id))],
            u8::from(normal),
        );
    }
    o.family(
        "k5net_path_srtt_seconds",
        "gauge",
        "A path's smoothed round-trip time, from its probes.",
    );
    for (p, paths) in &s.peers {
        let id = hex::encode(&p.id);
        for (v, r) in paths {
            if let Some(ms) = v.srtt_ms {
                o.sample(
                    "k5net_path_srtt_seconds",
                    &[
                        ("peer", &id),
                        ("path", &path_label(v, *r)),
                        ("state", state_name(v.state)),
                    ],
                    format!("{:.3}", ms as f64 / 1000.0),
                );
            }
        }
    }
    o.family("k5net_path_size_bytes", "gauge", "A path's confirmed size.");
    for (p, paths) in &s.peers {
        let id = hex::encode(&p.id);
        for (v, r) in paths {
            o.sample(
                "k5net_path_size_bytes",
                &[("peer", &id), ("path", &path_label(v, *r))],
                v.size,
            );
        }
    }
    o.family(
        "k5net_path_in_use",
        "gauge",
        "1 for the path data to a peer goes on.",
    );
    for (p, paths) in &s.peers {
        let id = hex::encode(&p.id);
        for (v, r) in paths {
            o.sample(
                "k5net_path_in_use",
                &[("peer", &id), ("path", &path_label(v, *r))],
                u8::from(p.current == Some(v.id)),
            );
        }
    }
    o.family(
        "k5net_udp_sent_total",
        "counter",
        "Datagrams a lane's socket sent.",
    );
    for l in &s.lanes {
        let lane = l.lane.to_string();
        for (fam, u) in [("ipv4", l.udp.0), ("ipv6", l.udp.1)] {
            if let Some(u) = u {
                o.sample(
                    "k5net_udp_sent_total",
                    &[("lane", &lane), ("family", fam)],
                    u.sent,
                );
            }
        }
    }
    o.family(
        "k5net_udp_received_total",
        "counter",
        "Datagrams a lane's socket received.",
    );
    for l in &s.lanes {
        let lane = l.lane.to_string();
        for (fam, u) in [("ipv4", l.udp.0), ("ipv6", l.udp.1)] {
            if let Some(u) = u {
                o.sample(
                    "k5net_udp_received_total",
                    &[("lane", &lane), ("family", fam)],
                    u.received,
                );
            }
        }
    }
    o.family(
        "k5net_udp_send_errors_total",
        "counter",
        "Sends a lane's socket failed.",
    );
    for l in &s.lanes {
        let lane = l.lane.to_string();
        for (fam, u) in [("ipv4", l.udp.0), ("ipv6", l.udp.1)] {
            if let Some(u) = u {
                o.sample(
                    "k5net_udp_send_errors_total",
                    &[("lane", &lane), ("family", fam)],
                    u.send_errors,
                );
            }
        }
    }
    o.family(
        "k5net_pool_bytes",
        "gauge",
        "Packet buffer a lane holds now.",
    );
    for l in &s.lanes {
        o.sample(
            "k5net_pool_bytes",
            &[("lane", &l.lane.to_string())],
            l.pool_bytes,
        );
    }
    o.family(
        "k5net_tun_malformed_total",
        "counter",
        "TUN reads dropped as malformed.",
    );
    for l in &s.lanes {
        o.sample(
            "k5net_tun_malformed_total",
            &[("lane", &l.lane.to_string())],
            l.tx.malformed,
        );
    }
    o.0
}

/// A hub's relay (relay §4 and §6, "counted for status"): its sets, its own drops and
/// refusals, and each set's forwards and drops by step (step 3's are the failed source
/// checks).
fn relay_hub(o: &mut Out, v: &crate::dataplane::RelayHubView) {
    o.one(
        "k5net_relay_sets",
        "gauge",
        "Path sets this hub holds.",
        v.sets.len() as u64,
    );
    o.family(
        "k5net_relay_hub_dropped_total",
        "counter",
        "Envelopes and relay frames this hub dropped before any set: by reason.",
    );
    for (reason, n) in [
        ("malformed", v.counters.malformed),
        ("unknown_id", v.counters.unknown_id),
        ("frame", v.counters.frames_dropped),
    ] {
        o.sample("k5net_relay_hub_dropped_total", &[("reason", reason)], n);
    }
    o.family(
        "k5net_relay_refused_total",
        "counter",
        "RELAY_OPEN refused, by code (relay §3).",
    );
    for (i, n) in v.counters.refused.iter().enumerate() {
        o.sample(
            "k5net_relay_refused_total",
            &[("code", &(i + 1).to_string())],
            n,
        );
    }
    o.family(
        "k5net_relay_link_total",
        "counter",
        "Envelopes this hub queued for its link, sent from that queue, and dropped by its bound (relay §6).",
    );
    let l = &v.loop_counts;
    for (what, n) in [
        ("queued", l.link_queued),
        ("sent", l.link_sent),
        ("dropped", l.link_dropped),
    ] {
        o.sample("k5net_relay_link_total", &[("what", what)], n);
    }
    o.family(
        "k5net_relay_set_forwarded_total",
        "counter",
        "Datagrams a path set forwarded.",
    );
    for set in &v.sets {
        o.sample(
            "k5net_relay_set_forwarded_total",
            &[("lo", &hex::encode(&set.lo)), ("hi", &hex::encode(&set.hi))],
            set.counters.forwarded,
        );
    }
    o.family(
        "k5net_relay_set_dropped_total",
        "counter",
        "Datagrams of a path set dropped, by step: source (the source check), limit, too_long, no_path.",
    );
    for set in &v.sets {
        let c = &set.counters;
        for (reason, n) in [
            ("source", c.source),
            ("limit", c.limit),
            ("too_long", c.too_long),
            ("no_path", c.no_path),
        ] {
            o.sample(
                "k5net_relay_set_dropped_total",
                &[
                    ("lo", &hex::encode(&set.lo)),
                    ("hi", &hex::encode(&set.hi)),
                    ("reason", reason),
                ],
                n,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Policy §6: a peer's drops by reason, one sample for each reason with any.
    #[test]
    fn the_access_rules_drops_by_peer_and_reason() {
        use crate::policy::engine::PeerCounts;
        use crate::policy::form::Drop;
        let mut c = PeerCounts::default();
        let at = |d: Drop| Drop::ALL.iter().position(|x| *x == d).unwrap();
        c.form[at(Drop::BadSource)] = 2;
        c.flow = 3;
        c.table_full = 1;
        let s = Snapshot {
            now_ms: 0,
            stats: Stats::default(),
            lanes: Vec::new(),
            endpoint: k5p::endpoint::Counters::default(),
            paths: Default::default(),
            peers: Vec::new(),
            policy: vec![([0xB2; 16], c)],
            relay_hub: None,
            wrong_tags: 0,
            pair_key_alarms: Vec::new(),
        };
        let text = render(&s);
        let peer = "b2".repeat(16);
        for (reason, n) in [("bad_source", 2), ("flow", 3), ("table_full", 1)] {
            let want =
                format!("k5net_policy_dropped_total{{peer=\"{peer}\",reason=\"{reason}\"}} {n}");
            assert!(text.lines().any(|l| l == want), "{want} in {text}");
        }
        assert!(
            !text.contains("reason=\"not_member\""),
            "no sample of a reason with none"
        );
    }

    /// Relay §4 and §6: a hub's sets and their drops, the failed source checks among
    /// them, in the metrics.
    #[test]
    fn a_hubs_relay_counters() {
        use k5net_relay::frames::SetNo;
        use k5net_relay::hub::{Counters, SetCounters, SetView};
        let s = Snapshot {
            now_ms: 0,
            stats: Stats::default(),
            lanes: Vec::new(),
            endpoint: k5p::endpoint::Counters::default(),
            paths: Default::default(),
            peers: Vec::new(),
            policy: Vec::new(),
            relay_hub: Some(crate::dataplane::RelayHubView {
                config: Default::default(),
                counters: Counters {
                    unknown_id: 2,
                    refused: [0, 4, 0, 0],
                    ..Counters::default()
                },
                sets: vec![SetView {
                    lo: [0xA1; 16],
                    hi: [0xB2; 16],
                    lanes: 1,
                    set_no: SetNo([0x44; 8]),
                    counters: SetCounters {
                        forwarded: 10,
                        source: 7,
                        ..SetCounters::default()
                    },
                    depth: 2_000_000,
                }],
                loop_counts: crate::relay::RelayCounts {
                    link_dropped: 3,
                    ..Default::default()
                },
            }),
            wrong_tags: 0,
            pair_key_alarms: Vec::new(),
        };
        let text = render(&s);
        let (lo, hi) = ("a1".repeat(16), "b2".repeat(16));
        for want in [
            "k5net_relay_sets 1".to_string(),
            "k5net_relay_hub_dropped_total{reason=\"unknown_id\"} 2".to_string(),
            "k5net_relay_refused_total{code=\"2\"} 4".to_string(),
            "k5net_relay_link_total{what=\"dropped\"} 3".to_string(),
            format!("k5net_relay_set_forwarded_total{{lo=\"{lo}\",hi=\"{hi}\"}} 10"),
            format!("k5net_relay_set_dropped_total{{lo=\"{lo}\",hi=\"{hi}\",reason=\"source\"}} 7"),
        ] {
            assert!(text.lines().any(|l| l == want), "{want} in {text}");
        }
    }

    /// K5P §8.6 (draft 104): every wrong tag counted, and each peer's alarm shown with
    /// its count, address and mute.
    #[test]
    fn wrong_pair_key_tags_and_their_alarms() {
        let s = Snapshot {
            now_ms: 70_000,
            stats: Stats::default(),
            lanes: Vec::new(),
            endpoint: k5p::endpoint::Counters::default(),
            paths: Default::default(),
            peers: Vec::new(),
            policy: Vec::new(),
            relay_hub: None,
            wrong_tags: 5,
            pair_key_alarms: vec![crate::pair_key_alarm::PairKeyAlarm {
                peer: [0xC3; 16],
                count: 4,
                last_ms: 60_000,
                address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7],
                muted_until_ms: Some(120_000),
            }],
        };
        let text = render(&s);
        let peer = "c3".repeat(16);
        for want in [
            "k5net_pair_key_wrong_tags_total 5".to_string(),
            "k5net_pair_key_alarms 1".to_string(),
            format!(
                "k5net_pair_key_alarm{{peer=\"{peer}\",address=\"192.0.2.7\",muted=\"yes\"}} 4"
            ),
        ] {
            assert!(text.lines().any(|l| l == want), "{want} in {text}");
        }
    }

    #[test]
    fn labels_are_escaped_and_down_is_one_line() {
        assert_eq!(label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let d = render_down();
        assert!(d.ends_with("k5net_up 0\n"), "{d}");
        assert_eq!(d.lines().filter(|l| !l.starts_with('#')).count(), 1);
    }
}
