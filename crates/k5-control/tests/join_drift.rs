//! This crate keeps its own copy of what a join code gives (`objects::JoinKeys`,
//! `objects::normalize_code`), so that it depends on `k5-p-crypto` alone. K5P's join
//! module (`k5p::join`) has the same derivations for the handshake. The two must never
//! differ: here each is asked, for CV8's code and for codes as people type them, and
//! the answers are compared.

mod common;

use common::{hex, vector};
use k5control::objects::{JoinKeys, normalize_code};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

#[test]
fn the_codes_reading_is_k5ps() {
    let cv8 = vector("tier1/cv8-invite");
    let typed = [
        cv8.get("code").text(),
        "0123456789ABCDEFGHJK",
        "o123-4567 89ab-cdef-ghjk",
        "OIL3456789ABCDEFGHJK",
        "oil3456789abcdefghjk",
        "ABCD-EFGH-JKMN-PQRS-TVWX",
        "abcdefghjkmnpqrstvwx",
        "  0123-4567-89AB-CDEF-GHJK  ",
        "ZZZZZZZZZZZZZZZZZZZZ",
        // Refused by both: too short, too long, a letter outside the alphabet, a sign,
        // a character that is not ASCII, nothing.
        "0123456789ABCDEFGHJ",
        "0123456789ABCDEFGHJKM",
        "U123456789ABCDEFGHJK",
        "u123456789abcdefghjk",
        "0123456789ABCDEFGHJ!",
        "0123456789ABCDEFGHJ_",
        "0123456789ABCDEFGHJé",
        "0O1Il-",
        "",
        "--------------------",
    ];
    let mut read = 0;
    for code in typed {
        let here = normalize_code(code).map(|c| c.to_vec());
        let there = k5p::join::normalize_code(code).map(|c| c.to_vec());
        assert_eq!(here, there, "the reading of {code:?}");
        read += usize::from(here.is_some());
    }
    assert!(read >= 8, "the codes that read are read by both");
}

#[test]
fn invite_id_and_join_psk_are_k5ps() {
    let cv8 = vector("tier1/cv8-invite");
    let derive = &cv8.get("objects").list()[0];
    let invite = cv8.get("objects").list()[1].get("invite").bytes();
    let mut cv8_network = [0u8; 32];
    cv8_network.copy_from_slice(&invite[2..34]);
    let cv8_code = normalize_code(cv8.get("code").text()).expect("CV8's code");

    let mut worlds = vec![(cv8_network, *cv8_code)];
    // Other networks and codes: the two copies agree off the vector too.
    for n in 0..16u8 {
        let mut code = *b"0123456789ABCDEFGHJK";
        code[usize::from(n)] = b'Z';
        worlds.push(([n; 32], code));
    }
    for (network_id, code) in &worlds {
        let here = JoinKeys::derive(&P, network_id, code).expect("derives");
        let id = k5p::join::invite_id(&P, network_id, code);
        let psk = k5p::join::join_psk(&P, network_id, code, &id).expect("derives");
        assert_eq!(hex(&here.invite_id), hex(&id), "invite_id");
        assert_eq!(hex(&here.join_psk[..]), hex(&psk[..]), "join_psk");
    }
    // And for CV8 both are the reference's.
    let here = JoinKeys::derive(&P, &cv8_network, &cv8_code).expect("derives");
    assert_eq!(hex(&here.invite_id), derive.get("invite_id").text());
    assert_eq!(hex(&here.join_psk[..]), derive.get("join_psk").text());
}
