//! Counters of what a target reached, per thread. A target that never gets past a
//! check it is meant to get past is clean for no reason; a test reads these after
//! running the seeds, and the driver prints them.

use std::cell::Cell;

/// The things counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Reached {
    /// The responder answered with a RESP.
    Resp,
    /// The responder answered with a cookie reply.
    CookieReply,
    /// The responder created a session from a CONF.
    ResponderSession,
    /// The responder joined an INIT from fragments and answered it.
    FragmentedInit,
    /// A reassembly returned a joined message.
    Joined,
    /// A reassembly entry or a digest was pushed out or refused by a bound.
    SeenAgain,
    /// The lane accepted a packet.
    LaneAccepted,
    /// The lane moved to a later phase.
    LanePhase,
    /// The lane refused a forgery on its tag.
    LaneForgery,
    /// A session handed up an authentic control frame.
    SessionControl,
    /// A session handed up authentic IP.
    SessionIp,
    /// A session refused an authentic packet it may not carry.
    SessionRefused,
    /// An endpoint pair delivered IP.
    PairIp,
    /// An endpoint pair delivered a control message.
    PairControl,
    /// An endpoint of a pair dropped a datagram.
    PairDropped,
    /// The initiator accepted the responder's RESP and sent CONF.
    InitiatorConf,
    /// The initiator took a cookie and sent its INIT again with a mac2 made with it.
    InitiatorCookie,
    /// The initiator refused a RESP whose mac1 was right and whose contents were not.
    InitiatorRefused,
    /// The initiator sent CONF for the responder's RESP with another biscuit in it.
    InitiatorOtherBiscuit,
    /// `k5-net-io`: a packet was copied whole.
    SplitWhole,
    /// `k5-net-io`: a partial checksum was completed.
    SplitChecksum,
    /// `k5-net-io`: a TCP super-packet was cut into segments.
    SplitTcp,
    /// `k5-net-io`: a UDP super-packet was cut into datagrams.
    SplitUdp,
    /// `k5-net-io`: a virtio header or a packet was refused.
    SplitRefused,
    /// `k5-net-io`: packets were coalesced into one.
    Coalesced,
    /// `k5-net-io`: a packet was written on its own.
    CoalesceAlone,
    /// `k5-net-io`: a candidate was refused by the open group of its flow.
    CoalesceRefused,
    /// `k5-net`: the data loop wrote a received packet to the TUN.
    DataplaneWritten,
    /// `k5-net`: the data loop wrote several received packets as one.
    DataplaneCoalesced,
    /// `k5-net`: the data loop dropped a datagram or a packet.
    DataplaneDropped,
    /// `k5-net`: a path probe reached the data loop's path manager.
    DataplaneProbe,
    /// `k5-net`: a frame of the paths range reached the data loop's path manager.
    DataplanePaths,
    /// `k5-net`: a lane above 0 of the data loop wrote a received packet to its TUN.
    DataplaneLane,
    /// `k5-net-path`: a direct path of a pair table was validated.
    PathValidated,
    /// `k5-net-path`: a path went Suspect.
    PathSuspect,
    /// `k5-net-path`: a probe request was answered.
    PathAnswered,
    /// `k5-net-path`: a probe, a list, a report or a record was refused or skipped.
    PathRefused,
    /// `k5-net-path`: a request waited for the budget.
    PathBudget,
    /// `k5-net-path`: a request from the machine's own address was refused (d7 §2).
    PathOwnRefused,
    /// `k5-net-path`: a `REPORT` with lane records parsed and encoded back the same (d10
    /// §7.3).
    PathLaneRecords,
    /// `k5-p`: a lane handle opened an IP packet.
    HandleIp,
    /// `k5-p`: a lane handle sent a datagram to the endpoint, untouched.
    HandleToEndpoint,
    /// `k5-p`: a block of counters was reserved.
    HandleBlock,
    /// `k5-p`: a block refused a packet after its deadline.
    HandleBlockRefused,
    /// `k5-net-io` (macOS layouts): a utun packet's prefix was read.
    UtunPacket,
    /// `k5-net-io` (macOS layouts): a utun read was refused.
    UtunRefused,
    /// `k5-net-io` (macOS layouts): a BSD socket address was read.
    AddrDecoded,
    /// `k5-net-io` (macOS layouts): a BSD socket address was refused.
    AddrRefused,
    /// `k5-net-io` (routing messages): an rtnetlink route was parsed.
    NetlinkRoute,
    /// `k5-net-io` (routing messages): an rtnetlink address was parsed.
    NetlinkAddr,
    /// `k5-net-io` (routing messages): an rtnetlink message was refused.
    NetlinkRefused,
    /// `k5-net-io` (routing messages): a `PF_ROUTE` route was parsed.
    PfRoute,
    /// `k5-net-io` (routing messages): a `PF_ROUTE` address message was parsed.
    PfAddr,
    /// `k5-net-io` (routing messages): a `PF_ROUTE` message was refused.
    PfRefused,
    /// `k5-net-io` (routing messages): an rtnetlink event read skipped a refused message
    /// by its length and still recorded a change.
    NetlinkSkipped,
    /// `k5-net-io` (routing messages): a `PF_ROUTE` event read skipped a refused message
    /// by its length and still recorded a change.
    PfSkipped,
    /// `k5-net-traffic`: a latency packet was sent.
    TrafficLatency,
    /// `k5-net-traffic`: the pacer was on, or held packets back.
    TrafficPaced,
    /// `k5-net-traffic`: a queued packet was dropped (stale or pushed out).
    TrafficDropped,
    /// `k5-net-traffic`: the flow table evicted a flow.
    TrafficEvicted,
    /// `k5-net-traffic`: decapsulation changed an inner ECN field.
    TrafficEcnChanged,
    /// `k5-net`: a configuration file parsed.
    ConfigParsed,
    /// `k5-net`: a configuration file was refused.
    ConfigRefused,
    /// `k5-net-ctl`: a whole frame was cut from the input.
    CtlFrame,
    /// `k5-net-ctl`: a frame decoded as a request.
    CtlRequest,
    /// `k5-net-ctl`: a frame or a request was refused.
    CtlRefused,
    /// `k5-net-ctl`: a frame decoded as a response.
    CtlResponse,
    /// `k5-net-ctl`: a command line made a request.
    CtlArgs,
    /// `k5-net-ctl`: a frame decoded as a version 2 request.
    CtlRequest2,
    /// `k5-net-ctl`: a command line made a version 2 request.
    CtlArgs2,
    /// `k5-net`: an HTTP request head parsed.
    HttpHead,
    /// `k5-net`: an HTTP request head was refused.
    HttpRefused,
    /// `k5-net`: an HTTP request head was not whole yet.
    HttpIncomplete,
    /// `k5-control`: a roster state decoded as well formed.
    ControlState,
    /// `k5-control`: a signed entry decoded.
    ControlEntry,
    /// `k5-control`: an entry's change decoded by its type.
    ControlChange,
    /// `k5-control`: a heartbeat, notice, pass or invite decoded.
    ControlObject,
    /// `k5-control`: a file's messages were read.
    ControlFile,
    /// `k5-control`: a change applied to a state.
    ControlApplied,
    /// `k5-control`: an ML-DSA-65 signature verified here and under the second verifier.
    ControlMldsaAccepted,
    /// `k5-control`: an Ed25519 token signature verified here and under the second verifier.
    ControlTokenEd25519,
    /// `k5-control`: a P-256 token signature verified here and under the second verifier.
    ControlTokenP256,
    /// `k5-control`: a control frame decoded.
    ControlFrame,
    /// `k5-roster`: a machine answered what it was given.
    RosterAnswered,
    /// `k5-roster`: what a machine saves changed (an entry accepted, a notice acted on).
    RosterMoved,
    /// `k5-roster`: the fetch bookkeeping took a part it had asked for.
    RosterFetchTaken,
    /// `k5-signer`: the signer co-signed a submission.
    SignerCosigned,
    /// `k5-net-relay`: an envelope was read.
    RelayEnvelope,
    /// `k5-net-relay`: an envelope was refused.
    RelayRefused,
    /// `k5-net-relay`: a relay frame was decoded.
    RelayFrame,
    /// `k5-net-relay`: a hub forwarded a datagram.
    RelayForwarded,
    /// `k5-net`'s packet policy: the engine passed a packet.
    PolicyPass,
    /// `k5-net`'s packet policy: the engine refused a packet.
    PolicyRefused,
    /// `k5-net`'s packet policy: the form check dropped a packet.
    PolicyFormDrop,
    /// `k5-net`'s packet policy: a later fragment passed by the fragment table.
    PolicyFragmentPassed,
    /// A long-lived receiver's seen-set or reassembly table was full.
    FloodFull,
    /// A long-lived receiver held something, and time and its timer emptied its tables.
    FloodExpired,
    /// A long-lived receiver's honest peer had a normal session with it.
    FloodHonest,
    /// A long-lived receiver delivered an IP packet of its honest peer.
    FloodHonestIp,
}

const N: usize = 99;

thread_local! {
    static COUNTS: [Cell<u64>; N] = const { [const { Cell::new(0) }; N] };
}

/// Counts one.
pub fn hit(what: Reached) {
    COUNTS.with(|c| c[what as usize].set(c[what as usize].get() + 1));
}

/// How often this thread reached `what` since the last reset.
pub fn count(what: Reached) -> u64 {
    COUNTS.with(|c| c[what as usize].get())
}

/// The marks this thread reached since the last reset, one bit each (bit `i` for the
/// `i`th of [`Reached`]): what the driver's kept corpus is chosen by.
pub fn mask() -> u128 {
    const { assert!(N <= 128, "a mark per bit of a u128") };
    COUNTS.with(|c| {
        c.iter()
            .enumerate()
            .filter(|(_, x)| x.get() > 0)
            .fold(0u128, |m, (i, _)| m | (1 << i))
    })
}

/// Sets every counter of this thread to zero.
pub fn reset() {
    COUNTS.with(|c| c.iter().for_each(|x| x.set(0)));
}

/// Every counter that is not zero, by name, for this thread.
pub fn summary() -> String {
    const ALL: [Reached; N] = [
        Reached::Resp,
        Reached::CookieReply,
        Reached::ResponderSession,
        Reached::FragmentedInit,
        Reached::Joined,
        Reached::SeenAgain,
        Reached::LaneAccepted,
        Reached::LanePhase,
        Reached::LaneForgery,
        Reached::SessionControl,
        Reached::SessionIp,
        Reached::SessionRefused,
        Reached::PairIp,
        Reached::PairControl,
        Reached::PairDropped,
        Reached::InitiatorConf,
        Reached::InitiatorCookie,
        Reached::InitiatorRefused,
        Reached::InitiatorOtherBiscuit,
        Reached::SplitWhole,
        Reached::SplitChecksum,
        Reached::SplitTcp,
        Reached::SplitUdp,
        Reached::SplitRefused,
        Reached::Coalesced,
        Reached::CoalesceAlone,
        Reached::CoalesceRefused,
        Reached::DataplaneWritten,
        Reached::DataplaneCoalesced,
        Reached::DataplaneDropped,
        Reached::DataplaneProbe,
        Reached::DataplanePaths,
        Reached::DataplaneLane,
        Reached::PathValidated,
        Reached::PathSuspect,
        Reached::PathAnswered,
        Reached::PathRefused,
        Reached::PathBudget,
        Reached::PathOwnRefused,
        Reached::PathLaneRecords,
        Reached::HandleIp,
        Reached::HandleToEndpoint,
        Reached::HandleBlock,
        Reached::HandleBlockRefused,
        Reached::UtunPacket,
        Reached::UtunRefused,
        Reached::AddrDecoded,
        Reached::AddrRefused,
        Reached::NetlinkRoute,
        Reached::NetlinkAddr,
        Reached::NetlinkRefused,
        Reached::PfRoute,
        Reached::PfAddr,
        Reached::PfRefused,
        Reached::NetlinkSkipped,
        Reached::PfSkipped,
        Reached::TrafficLatency,
        Reached::TrafficPaced,
        Reached::TrafficDropped,
        Reached::TrafficEvicted,
        Reached::TrafficEcnChanged,
        Reached::ConfigParsed,
        Reached::ConfigRefused,
        Reached::CtlFrame,
        Reached::CtlRequest,
        Reached::CtlRefused,
        Reached::CtlResponse,
        Reached::CtlArgs,
        Reached::CtlRequest2,
        Reached::CtlArgs2,
        Reached::HttpHead,
        Reached::HttpRefused,
        Reached::HttpIncomplete,
        Reached::ControlState,
        Reached::ControlEntry,
        Reached::ControlChange,
        Reached::ControlObject,
        Reached::ControlFile,
        Reached::ControlApplied,
        Reached::ControlMldsaAccepted,
        Reached::ControlTokenEd25519,
        Reached::ControlTokenP256,
        Reached::ControlFrame,
        Reached::RosterAnswered,
        Reached::RosterMoved,
        Reached::RosterFetchTaken,
        Reached::SignerCosigned,
        Reached::RelayEnvelope,
        Reached::RelayRefused,
        Reached::RelayFrame,
        Reached::RelayForwarded,
        Reached::PolicyPass,
        Reached::PolicyRefused,
        Reached::PolicyFormDrop,
        Reached::PolicyFragmentPassed,
        Reached::FloodFull,
        Reached::FloodExpired,
        Reached::FloodHonest,
        Reached::FloodHonestIp,
    ];
    ALL.iter()
        .filter(|w| count(**w) > 0)
        .map(|w| format!("{w:?}={}", count(*w)))
        .collect::<Vec<_>>()
        .join(",")
}
