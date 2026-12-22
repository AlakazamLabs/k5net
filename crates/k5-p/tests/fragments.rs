//! The responder's two tables for INIT fragments (§4.8): the seen-set and the
//! reassembly table, and their bounds.

mod common;

use common::observed_negative;
use k5p::fragments::*;

fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[a, b, c, d]);
    addr
}

fn v6(prefix48: u16, subnet: u16, host: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[0x20, 0x01, 0x00, 0x02]);
    addr[4..6].copy_from_slice(&prefix48.to_be_bytes());
    addr[6..8].copy_from_slice(&subnet.to_be_bytes());
    addr[15] = host;
    addr
}

fn digest(n: u32) -> [u8; 16] {
    let mut d = [0u8; 16];
    d[..4].copy_from_slice(&n.to_le_bytes());
    d
}

fn key(addr: [u8; 16], frag_id: u32, msg_id: u32) -> EntryKey {
    EntryKey {
        addr,
        port: 51820,
        frag_id,
        msg_id,
    }
}

#[test]
fn an_address_is_counted_by_its_ip_and_by_its_prefix() {
    // IPv4: the address whole, and its /24.
    let a = AddressKeys::of(&v4(198, 18, 0, 1));
    let b = AddressKeys::of(&v4(198, 18, 0, 2));
    let c = AddressKeys::of(&v4(198, 18, 1, 1));
    assert_ne!(a.source, b.source);
    assert_eq!(a.prefix, b.prefix);
    assert_ne!(a.prefix, c.prefix);
    // IPv6: the /64 is the source, the /48 the prefix.
    let a = AddressKeys::of(&v6(1, 1, 1));
    let b = AddressKeys::of(&v6(1, 1, 2));
    let c = AddressKeys::of(&v6(1, 2, 1));
    let d = AddressKeys::of(&v6(2, 1, 1));
    assert_eq!(a.source, b.source, "one /64 is one source");
    assert_ne!(a.source, c.source);
    assert_eq!(a.prefix, c.prefix, "one /48 is one prefix");
    assert_ne!(a.prefix, d.prefix);
}

#[test]
fn a_digest_is_seen_once_for_240_seconds() {
    let mut seen = SeenSet::new();
    let addr = v4(198, 18, 0, 1);
    assert!(seen.insert(digest(1), &addr, 0));
    assert!(!seen.insert(digest(1), &addr, 1));
    assert!(
        !seen.insert(digest(1), &v4(198, 18, 9, 9), 239_999),
        "whatever its source"
    );
    assert!(
        seen.insert(digest(1), &addr, 240_000),
        "forgotten after 240 s"
    );
    assert_eq!(seen.len(), 1);
}

#[test]
fn a_full_source_forgets_its_own_oldest_and_nobody_elses() {
    let mut seen = SeenSet::new();
    let noisy = v4(198, 18, 0, 1);
    let quiet = v4(198, 18, 0, 2);
    assert!(seen.insert(digest(1_000_000), &quiet, 0));
    for i in 0..SEEN_PER_SOURCE as u32 {
        assert!(seen.insert(digest(i), &noisy, 0));
    }
    assert_eq!(seen.count_for_source(&noisy), SEEN_PER_SOURCE);
    // One more is still remembered: room is made by forgetting the source's oldest.
    assert!(seen.insert(digest(5_000), &noisy, 0));
    assert_eq!(seen.count_for_source(&noisy), SEEN_PER_SOURCE);
    assert!(
        seen.insert(digest(0), &noisy, 0),
        "its oldest was forgotten, so it is new again"
    );
    assert!(
        !seen.insert(digest(5_000), &noisy, 0),
        "the newest is remembered"
    );
    assert!(
        !seen.insert(digest(1_000_000), &quiet, 0),
        "another source lost nothing"
    );
}

#[test]
fn a_full_prefix_forgets_its_own_oldest() {
    let mut seen = SeenSet::new();
    let other = v4(198, 19, 0, 1);
    assert!(seen.insert(digest(9_000_000), &other, 0));
    // 4,096 digests from one /24, spread over 32 addresses so that no source is full.
    let mut n = 0u32;
    for host in 0..32u8 {
        for _ in 0..SEEN_PER_PREFIX / 32 {
            assert!(seen.insert(digest(n), &v4(198, 18, 0, host), 0));
            n += 1;
        }
    }
    assert_eq!(seen.count_for_prefix(&v4(198, 18, 0, 0)), SEEN_PER_PREFIX);
    assert!(seen.insert(digest(8_000_000), &v4(198, 18, 0, 40), 0));
    assert_eq!(seen.count_for_prefix(&v4(198, 18, 0, 0)), SEEN_PER_PREFIX);
    assert!(
        seen.insert(digest(0), &v4(198, 18, 0, 41), 0),
        "the prefix's oldest was forgotten"
    );
    assert!(
        !seen.insert(digest(9_000_000), &other, 0),
        "another prefix lost nothing"
    );
}

#[test]
fn the_whole_set_is_bounded() {
    let mut seen = SeenSet::new();
    let mut n = 0u32;
    // More than the total, from many prefixes, none of them full.
    for c in 0..=255u8 {
        for b in 18..20u8 {
            for host in 0..200u8 {
                assert!(seen.insert(digest(n), &v4(198, b, c, host), 0));
                n += 1;
            }
        }
    }
    assert!(n as usize > SEEN_TOTAL);
    assert_eq!(seen.len(), SEEN_TOTAL);
    assert!(
        !seen.insert(digest(n - 1), &v4(198, 18, 0, 0), 0),
        "the newest is remembered"
    );
}

#[test]
fn fragments_join_in_any_order_and_the_entry_is_then_gone() {
    let mut table = Reassembly::new();
    let k = key(v4(198, 18, 0, 1), 7, 0);
    assert_eq!(table.add(k, 3, 2, b"cc", 0), None);
    assert_eq!(table.add(k, 3, 0, b"aa", 1), None);
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.add(k, 3, 1, b"bb", 2).as_deref(),
        Some(&b"aabbcc"[..])
    );
    assert!(table.is_empty());
}

#[test]
fn a_second_fragment_for_an_index_or_another_total_is_ignored() {
    let mut table = Reassembly::new();
    let k = key(v4(198, 18, 0, 1), 7, 0);
    assert_eq!(table.add(k, 2, 0, b"first", 0), None);
    assert_eq!(
        table.add(k, 2, 0, b"other", 0),
        None,
        "the index is already filled"
    );
    assert_eq!(
        table.add(k, 3, 1, b"xx", 0),
        None,
        "its total differs from the entry's"
    );
    assert_eq!(table.add(k, 2, 1, b"!", 0).as_deref(), Some(&b"first!"[..]));
    // Totals and indexes outside the format create nothing.
    assert_eq!(table.add(k, 1, 0, b"x", 0), None);
    assert_eq!(table.add(k, 5, 0, b"x", 0), None);
    assert_eq!(table.add(k, 2, 2, b"x", 0), None);
    assert!(table.is_empty());
}

#[test]
fn an_entry_lives_one_second_from_its_first_fragment() {
    let mut table = Reassembly::new();
    let k = key(v4(198, 18, 0, 1), 7, 0);
    assert_eq!(table.add(k, 2, 0, b"a", 0), None);
    // A later fragment doesn't extend it; at 1,000 ms it is gone and index 1 starts anew.
    assert_eq!(table.add(k, 2, 1, b"b", 1_000), None);
    assert_eq!(table.len(), 1);
    assert_eq!(table.add(k, 2, 0, b"a", 1_500).as_deref(), Some(&b"ab"[..]));
}

#[test]
fn a_new_fragment_is_never_the_one_dropped() {
    let mut table = Reassembly::new();
    let noisy = v4(198, 18, 0, 1);
    let quiet = key(v4(198, 18, 0, 2), 1, 0);
    assert_eq!(table.add(quiet, 2, 0, b"q", 0), None);
    for id in 0..ENTRIES_PER_SOURCE as u32 {
        assert_eq!(table.add(key(noisy, id, 0), 2, 0, b"n", 0), None);
    }
    // A fifth from the same source takes the place of that source's oldest.
    assert_eq!(table.add(key(noisy, 100, 0), 2, 0, b"n", 0), None);
    assert_eq!(table.len(), ENTRIES_PER_SOURCE + 1);
    assert_eq!(
        table.add(key(noisy, 100, 0), 2, 1, b"!", 0).as_deref(),
        Some(&b"n!"[..])
    );
    // The oldest (id 0) was erased: its second half starts a new entry and completes nothing.
    assert_eq!(table.add(key(noisy, 0, 0), 2, 1, b"!", 0), None);
    // The other source's entry was not touched.
    assert_eq!(table.add(quiet, 2, 1, b"!", 0).as_deref(), Some(&b"q!"[..]));
}

#[test]
fn a_prefix_holds_sixteen_entries() {
    let mut table = Reassembly::new();
    let outside = key(v4(198, 19, 0, 1), 1, 0);
    assert_eq!(table.add(outside, 2, 0, b"o", 0), None);
    for host in 0..ENTRIES_PER_PREFIX as u8 {
        assert_eq!(
            table.add(key(v4(198, 18, 0, host), 1, 0), 2, 0, b"p", 0),
            None
        );
    }
    assert_eq!(table.len(), ENTRIES_PER_PREFIX + 1);
    assert_eq!(
        table.add(key(v4(198, 18, 0, 200), 1, 0), 2, 0, b"p", 0),
        None
    );
    assert_eq!(
        table.len(),
        ENTRIES_PER_PREFIX + 1,
        "the prefix's oldest made room"
    );
    assert_eq!(
        table.add(key(v4(198, 18, 0, 0), 1, 0), 2, 1, b"!", 0),
        None,
        "host 0's entry was the oldest"
    );
    assert_eq!(
        table.add(outside, 2, 1, b"!", 0).as_deref(),
        Some(&b"o!"[..])
    );
}

/// N20's draft 32 case, as the reference records it (`spec/vectors/n-negatives.json`; a
/// scenario, so its outcome is compared): a 17th entry from one /24 whose sources .1 to
/// .6 hold 3, 3, 3, 3, 3 and 1 entries (ports from 33000), the 17th from .7. The prefix's
/// oldest, 198.18.7.1 port 33000's, is erased, and only it; the new one is kept.
#[test]
fn n20_a_seventeenth_entry_from_one_prefix_erases_the_prefixs_oldest_and_only_it() {
    let at = |host: u8, port: u16| EntryKey {
        addr: v4(198, 18, 7, host),
        port,
        frag_id: u32::from(port),
        msg_id: 0,
    };
    let mut table = Reassembly::new();
    let mut held = Vec::new();
    let mut port = 33_000u16;
    for (host, entries) in [(1u8, 3), (2, 3), (3, 3), (4, 3), (5, 3), (6, 1)] {
        for _ in 0..entries {
            let k = at(host, port);
            assert_eq!(table.add(k, 2, 0, b"a", u64::from(port - 33_000)), None);
            held.push(k);
            port += 1;
        }
    }
    assert_eq!(table.len(), ENTRIES_PER_PREFIX, "sixteen from the prefix");
    let new = at(7, port);
    assert_eq!(table.add(new, 2, 0, b"n", 20), None);
    assert_eq!(
        table.len(),
        ENTRIES_PER_PREFIX,
        "one erased, the new one kept"
    );
    assert_eq!(table.add(new, 2, 1, b"!", 20).as_deref(), Some(&b"n!"[..]));
    for k in &held[1..] {
        assert_eq!(
            table.add(*k, 2, 1, b"!", 20).as_deref(),
            Some(&b"a!"[..]),
            "port {}'s entry was not touched",
            k.port
        );
    }
    assert_eq!(
        table.add(held[0], 2, 1, b"!", 20),
        None,
        "198.18.7.1 port 33000's entry, the prefix's oldest, was erased"
    );
    // The case is words only; for the seventeenth entry it observed exactly this. (Its
    // other two observations, a fifth entry from one source and a 4,097th in the table,
    // are the tests above this one, which do not read the case.)
    assert_eq!(
        observed_negative("N20")
            .get("seventeenth_from_one_prefix")
            .text(),
        "198.18.7.1 port 33000's entry (the prefix's oldest) erased, and only it; the new one kept"
    );
}

/// N20's other two observations (`n-negatives`, words only), each as the reference ran
/// it: a fifth reassembly entry from 192.0.2.1 (ports 30000 to 30004), and a 4,097th
/// entry in the table.
#[test]
fn n20_a_fifth_entry_from_one_source_and_a_4097th_in_the_table() {
    let o = observed_negative("N20");
    // Five from one source: "port 30000's entry erased; the new one kept".
    assert_eq!(
        o.get("fifth_from_one_source").text(),
        "port 30000's entry erased; the new one kept"
    );
    let at = |port: u16| EntryKey {
        addr: v4(192, 0, 2, 1),
        port,
        frag_id: u32::from(port),
        msg_id: 0,
    };
    let mut table = Reassembly::new();
    for port in 30_000..30_004u16 {
        assert_eq!(
            table.add(at(port), 2, 0, b"a", u64::from(port - 30_000)),
            None
        );
    }
    assert_eq!(table.len(), ENTRIES_PER_SOURCE);
    assert_eq!(table.add(at(30_004), 2, 0, b"n", 10), None);
    assert_eq!(
        table.len(),
        ENTRIES_PER_SOURCE,
        "one erased, the new one kept"
    );
    assert_eq!(
        table.add(at(30_004), 2, 1, b"!", 10).as_deref(),
        Some(&b"n!"[..])
    );
    for port in 30_001..30_004u16 {
        assert_eq!(
            table.add(at(port), 2, 1, b"!", 10).as_deref(),
            Some(&b"a!"[..]),
            "port {port}'s entry was not touched"
        );
    }
    assert_eq!(
        table.add(at(30_000), 2, 1, b"!", 10),
        None,
        "port 30000's entry was erased"
    );
    // 4,097 in the table: "the oldest entry in the table erased; the new one kept".
    assert_eq!(
        o.get("table_4097th").text(),
        "the oldest entry in the table erased; the new one kept"
    );
    // One entry a /24, so that no source and no prefix is at its own limit.
    let from = |n: u32| EntryKey {
        addr: v4(10, (n / 256) as u8, (n % 256) as u8, 1),
        port: 40_000,
        frag_id: n,
        msg_id: 0,
    };
    let mut table = Reassembly::new();
    for n in 0..ENTRIES_TOTAL as u32 {
        // All within one entry's life (1 s), the first the oldest.
        assert_eq!(table.add(from(n), 2, 0, b"a", u64::from(n / 8)), None);
    }
    assert_eq!(table.len(), ENTRIES_TOTAL);
    let new = from(ENTRIES_TOTAL as u32);
    assert_eq!(table.add(new, 2, 0, b"n", 600), None);
    assert_eq!(table.len(), ENTRIES_TOTAL, "the table is still 4,096");
    assert_eq!(table.add(new, 2, 1, b"!", 600).as_deref(), Some(&b"n!"[..]));
    assert_eq!(
        table.add(from(0), 2, 1, b"!", 600),
        None,
        "the table's oldest entry was erased"
    );
    assert_eq!(
        table.add(from(1), 2, 1, b"!", 600).as_deref(),
        Some(&b"a!"[..]),
        "the next oldest was not"
    );
}
