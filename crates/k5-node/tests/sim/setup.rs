//! A time case's world on a simulated machine's disk.

use std::collections::BTreeMap;

use k5node::files::{self, Top};
use k5node::{FileId, PeerId, Role};
use k5roster::reroot::Machine;

use super::{Host, P};
use crate::judge::timecase::Kc;

/// The world of these definitions (the time cases' own lines).
pub fn world(definitions: &[&str]) -> Kc {
    let lines: Vec<String> = definitions.iter().map(|d| d.to_string()).collect();
    Kc::new(&lines)
}

/// A member of the world, by name (`alpha`, `bravo`, `charlie`).
pub fn member(kc: &Kc, name: &str) -> PeerId {
    kc.world.id_in(&kc.world.state, name)
}

/// The disk of a machine that holds the world's chain and, with `time`, a saved `top`
/// and `est`. Its `top` is an accepted heartbeat's, so the `Top` file holds one of that
/// `issued` (by `s1`, naming the head).
pub fn disk(kc: &Kc, time: Option<(u64, u64)>) -> BTreeMap<FileId, Vec<u8>> {
    let machine = Machine::start(&P, kc.world.chain.clone(), None).expect("a machine");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    if let Some((top, est)) = time {
        let hubs = format!("HUBS {}", kc.hubs.len().max(1));
        let held = world(&[&hubs, &format!("HB held s1 {top} 0 on")]);
        let heartbeat = Some(held.objects["held"].0.clone());
        disk.insert(FileId::Top, files::top(&P, &Top { top, heartbeat }));
        disk.insert(FileId::Est, files::est(&P, est));
    }
    disk
}

/// A machine of that role started from that disk.
pub fn started(role: Role, me: PeerId, disk: BTreeMap<FileId, Vec<u8>>) -> Host {
    let mut host = Host::new(role, me, disk);
    host.start();
    host
}
