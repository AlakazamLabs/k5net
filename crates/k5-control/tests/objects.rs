//! The heartbeat, notices, the pass and the invite against the reference's bytes (CV4,
//! CV6, CV7, CV8), and the join's check code against the spec-led join case.

mod common;

use common::{Json, hex, vector};
use k5control::objects::{
    CheckInputs, HEARTBEAT_LEN, Heartbeat, INVITE_LEN, Invite, JoinKeys, Notice, Pass, check_code,
    check_commit, normalize_code,
};
use k5control::state::{MEMBER_LEN, Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// The state after CV1's entry 0, and after CV2's e8.
fn states() -> (State, State) {
    let cv1 = vector("tier1/cv1");
    let e0 = State::decode(&P, &object(&cv1, "e0").get("state").bytes()).expect("e0");
    let cv2 = vector("tier1/cv2");
    let e8 = State::decode(&P, &object(&cv2, "e8").get("state").bytes()).expect("e8");
    (e0, e8)
}

#[test]
fn cv4_the_heartbeat() {
    let (_, e8) = states();
    let file = vector("tier1/cv4");
    let hb1 = object(&file, "hb1");
    let bytes = hb1.get("heartbeat").bytes();
    assert_eq!(bytes.len(), HEARTBEAT_LEN);
    let hb = Heartbeat::decode(&bytes).expect("decodes");
    assert_eq!(hex(&hb.encode()), hex(&bytes));
    assert_eq!(hex(&hb.signed_part()), hb1.get("bytes_0_86").text());
    assert_eq!(hex(&hb.sig[..64]), hb1.get("ed25519").text());
    assert_eq!(hex(&hb.sig[64..]), hb1.get("mldsa").text());
    assert_eq!((hb.signer_gen, hb.issued, hb.epoch), (1, 1000, 8));
    hb.verify(&e8.signer).expect("under the active signer key");
    assert!(hb.verify(&e8.standby).is_err());

    let mut later = hb.clone();
    later.issued += 1;
    assert!(later.verify(&e8.signer).is_err(), "issued is signed");
    later.issued = 1 << 61;
    assert_eq!(Heartbeat::decode(&later.encode()), Err(Malformed::Time));
    assert_eq!(
        Heartbeat::decode(&bytes[..HEARTBEAT_LEN - 1]),
        Err(Malformed::Short)
    );
    let mut more = bytes.clone();
    more.push(0);
    assert_eq!(Heartbeat::decode(&more), Err(Malformed::Trailing));
}

#[test]
fn cv6_the_notices() {
    let (e0, _) = states();
    let file = vector("tier1/cv6");
    for (name, n) in [("n1", 1), ("n2", 2)] {
        let o = object(&file, name);
        let bytes = o.get("notice").bytes();
        assert_eq!(bytes.len() as u64, o.get("length").number());
        let notice = Notice::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(hex(&notice.encode()), hex(&bytes), "{name}");
        assert_eq!(hex(&notice.signed_part()), o.get("bytes_0_66").text());
        assert_eq!(hex(&notice.digest(&P)), o.get("digest").text());
        assert_eq!(notice.approvals.len(), n);
        for ((record, sig), want) in notice.approvals.iter().zip(o.get("approvals").list()) {
            assert_eq!(hex(record), want.get("key_record").text());
            assert_eq!(hex(sig), want.get("sig").text());
            assert!(e0.admin.contains(record), "{name}: a token of entry 0");
        }
        notice
            .verify(&P)
            .unwrap_or_else(|_| panic!("{name}: signatures"));
        let mut other = notice.clone();
        other.peer_id[0] ^= 1;
        assert!(other.verify(&P).is_err(), "{name}: the target is signed");
        if n == 2 {
            let mut swapped = notice.clone();
            swapped.approvals.swap(0, 1);
            assert_eq!(Notice::decode(&swapped.encode()), Err(Malformed::Order));
            let mut twice = notice.clone();
            twice.approvals[1] = twice.approvals[0];
            assert_eq!(Notice::decode(&twice.encode()), Err(Malformed::Order));
        }
    }
    // No approval, and three.
    let bytes = object(&file, "n1").get("notice").bytes();
    let mut none = bytes[..67].to_vec();
    none[66] = 0;
    assert_eq!(Notice::decode(&none), Err(Malformed::Count));
    let mut three = bytes.clone();
    three[66] = 3;
    assert_eq!(Notice::decode(&three), Err(Malformed::Count));
}

#[test]
fn cv7_the_pass() {
    let (_, e8) = states();
    let file = vector("tier1/cv7");
    let p1 = object(&file, "p1");
    let bytes = p1.get("pass").bytes();
    assert_eq!(bytes.len() as u64, p1.get("length").number());
    let pass = Pass::decode(&bytes).expect("decodes");
    assert_eq!(hex(&pass.encode()), hex(&bytes));
    assert_eq!(hex(&pass.signed_part()), p1.get("before_approvals").text());
    assert_eq!(hex(&pass.digest(&P)), p1.get("digest").text());
    assert_eq!(pass.dur, 3600);
    for ((index, sig), want) in pass.approvals.iter().zip(p1.get("approvals").list()) {
        assert_eq!(u64::from(*index), want.get("key_index").number());
        assert_eq!(
            hex(&[&[*index][..], sig].concat()),
            want.get("record").text()
        );
    }
    pass.verify_approvals(&P, &e8.admin)
        .expect("two tokens of e8");
    pass.heartbeat
        .verify(&e8.signer)
        .expect("the heartbeat inside");

    let mut longer = pass.clone();
    longer.dur += 1;
    assert!(
        longer.verify_approvals(&P, &e8.admin).is_err(),
        "dur is signed"
    );
    longer.dur = 259_201;
    assert_eq!(Pass::decode(&longer.encode()), Err(Malformed::Time));
    let mut swapped = pass.clone();
    swapped.approvals.swap(0, 1);
    assert_eq!(Pass::decode(&swapped.encode()), Err(Malformed::Order));
    let mut targets = pass.clone();
    targets.targets.push(targets.targets[0]);
    assert_eq!(Pass::decode(&targets.encode()), Err(Malformed::Order));
    targets.targets.clear();
    assert_eq!(Pass::decode(&targets.encode()), Err(Malformed::Count));
}

#[test]
fn cv8_the_invite_and_what_the_code_gives() {
    let (_, e8) = states();
    let file = vector("tier1/cv8-invite");
    let inv1 = object(&file, "inv1");
    let bytes = inv1.get("invite").bytes();
    assert_eq!(bytes.len(), INVITE_LEN);
    let invite = Invite::decode(&bytes).expect("decodes");
    assert_eq!(hex(&invite.encode()), hex(&bytes));
    assert_eq!(hex(&invite.approved_part()), inv1.get("bytes_0_169").text());
    assert_eq!(hex(&invite.digest(&P)), inv1.get("digest").text());
    assert_eq!(
        hex(&[&[invite.approval.0][..], &invite.approval.1].concat()),
        inv1.get("approval").get("record").text()
    );
    assert_eq!(hex(&invite.signer_sig[..]), inv1.get("signer_sig").text());
    invite
        .verify(&P, &e8.admin, &e8.signer)
        .expect("both signatures");
    assert!(invite.verify(&P, &e8.admin, &e8.standby).is_err());
    let mut other = invite.clone();
    other.role ^= 1;
    assert!(
        other.verify(&P, &e8.admin, &e8.signer).is_err(),
        "the role is signed"
    );
    other.life = 601;
    assert_eq!(Invite::decode(&other.encode()), Err(Malformed::Time));

    // The code.
    let derive = object(&file, "derive");
    let code = normalize_code(file.get("code").text()).expect("a code");
    let keys = JoinKeys::derive(&P, &invite.network_id, &code).expect("derives");
    assert_eq!(hex(&keys.invite_id), derive.get("invite_id").text());
    assert_eq!(hex(&keys.join_psk[..]), derive.get("join_psk").text());
    assert_eq!(hex(&keys.check_key[..]), derive.get("check_key").text());
    assert_eq!(hex(&keys.psk_commit(&P)), derive.get("psk_commit").text());
    assert_eq!(keys.invite_id, invite.invite_id);
    assert_eq!(keys.psk_commit(&P), invite.psk_commit);

    // As a person types it: lower case, hyphens, and the letters read as digits.
    let typed = normalize_code("o123-4567 89ab-cdef-ghjk").expect("reads");
    assert_eq!(&typed[..], b"0123456789ABCDEFGHJK");
    assert_eq!(
        &normalize_code("OIL3456789ABCDEFGHJK").expect("reads")[..3],
        b"011"
    );
    assert!(
        normalize_code("0123456789ABCDEFGHJ").is_none(),
        "19 characters"
    );
    assert!(
        normalize_code("0123456789ABCDEFGHJKM").is_none(),
        "21 characters"
    );
    assert!(
        normalize_code("U123456789ABCDEFGHJK").is_none(),
        "U is not in the alphabet"
    );
    assert!(normalize_code("0123456789ABCDEFGHJ!").is_none());

    // The check code of the honest exchange (the spec-led join case's frames).
    let join = vector("spec-led/sl-cn22");
    let frames = join.get("the honest exchange's frames (ctype, body)");
    let hello = frames.get("J_HELLO (0x20)").bytes();
    let proposed = &hello[..MEMBER_LEN];
    let commit = &hello[MEMBER_LEN..MEMBER_LEN + 32];
    let n_j: [u8; 32] = frames.get("J_REVEAL (0x22)").array();
    assert_eq!(
        hex(&check_commit(&P, &n_j, proposed)),
        hex(commit),
        "the commit opens"
    );
    let nonce = frames.get("JOIN_NONCE (0x1C)").bytes();
    assert_eq!(&nonce[..8], &keys.invite_id);
    let n_a: [u8; 32] = nonce[8..40].try_into().unwrap();
    let head: [u8; 32] = nonce[40..72].try_into().unwrap();
    // The completed record: the proposed one with the invite's name, role and addresses.
    let mut completed = proposed.to_vec();
    completed[16..48].copy_from_slice(&invite.name);
    completed[48] = invite.role;
    completed[50..54].copy_from_slice(&invite.v4);
    completed[54..70].copy_from_slice(&invite.v6);
    let code = check_code(
        &P,
        &keys.check_key,
        &CheckInputs {
            network_id: &invite.network_id,
            invite_id: &keys.invite_id,
            n_j: &n_j,
            n_a: &n_a,
            head: &head,
            completed_record: &completed,
        },
    );
    let want = join.get("the honest check code (CLI, joiner)").list()[0].text();
    assert_eq!(format!("{code:06}"), want);
}

#[test]
fn the_join_line_reads_and_writes_and_refuses_what_is_not_one() {
    use k5control::objects::{JoinLine, base32_of};
    // Control §9.2: `k5n1:<code>@<hub address>:<port>/<hub S, base32>/<network_id, base32>`,
    // base32 of RFC 4648 in lower case, without padding.
    let (hub_s, network_id) = ([0x5B; 32], [0xA7; 32]);
    // RFC 4648's own test strings, lower case, give the alphabet and the bit order:
    // "foobar" is "mzxw6ytboi". 32 bytes are 52 characters.
    let mut text = [0u8; 32];
    text[..6].copy_from_slice(b"foobar");
    assert!(base32_of(&text).starts_with("mzxw6ytbo"));
    assert_eq!(base32_of(&hub_s).len(), 52);
    let line = format!(
        "k5n1:0123456789ABCDEFGHJK@198.18.0.1:5000/{}/{}",
        base32_of(&hub_s),
        base32_of(&network_id)
    );
    let read = JoinLine::parse(&line).expect("a join line");
    assert_eq!(&read.code[..], b"0123456789ABCDEFGHJK");
    assert_eq!(read.addr[10..], [0xff, 0xff, 198, 18, 0, 1]);
    assert_eq!(read.addr[..10], [0; 10]);
    assert_eq!(
        (read.port, read.hub_s, read.network_id),
        (5000, hub_s, network_id)
    );
    assert_eq!(read.write(), line, "written as it was read");
    // The code as a person types it (K5P §4.9), and an IPv6 hub in brackets.
    let typed = line.replace("0123456789ABCDEFGHJK", "o123-4567-89ab-cdef-ghjk");
    let read = JoinLine::parse(&typed).expect("reads");
    assert_eq!(&read.code[..], b"0123456789ABCDEFGHJK");
    let v6 = line.replace("198.18.0.1:5000", "[2001:2::1]:5000");
    let read6 = JoinLine::parse(&v6).expect("an IPv6 hub");
    assert_eq!(read6.addr[..4], [0x20, 0x01, 0x00, 0x02]);
    assert_eq!(read6.write(), v6);
    // What is not a join line.
    let upper = line.replace(&base32_of(&hub_s), &base32_of(&hub_s).to_uppercase());
    let short = line.replace(&base32_of(&hub_s), &base32_of(&hub_s)[..51]);
    // The 52nd character carries one bit: with a spare bit set it is another spelling
    // of no value, and is refused.
    let mut spare = base32_of(&hub_s);
    spare.pop();
    spare.push('b');
    let spare = line.replace(&base32_of(&hub_s), &spare);
    for (bad, why) in [
        (line.replace("k5n1:", "k5n2:"), "another prefix"),
        (
            line.replace("0123456789ABCDEFGHJK", "0123456789ABCDEFGHJ"),
            "19 characters",
        ),
        (
            line.replace("0123456789ABCDEFGHJK", "0123456789ABCDEFGHJU"),
            "a U",
        ),
        (line.replace(":5000", ":0"), "port 0"),
        (line.replace(":5000", ""), "no port"),
        (
            line.replace("198.18.0.1", "hub.example"),
            "a name, not an address",
        ),
        (upper, "upper-case base32"),
        (short, "51 characters"),
        (spare, "a spare bit set"),
        (format!("{line}/more"), "a fourth part"),
        // Control draft 81: one spelling of the address and the port.
        (
            line.replace(":5000", ":05000"),
            "a port with a leading zero",
        ),
        (
            line.replace("198.18.0.1", "198.018.0.1"),
            "an IPv4 octet with a leading zero",
        ),
        (
            v6.replace("2001:2::1", "2001:2:0:0:0:0:0:1"),
            "an IPv6 zero run written out",
        ),
        (
            v6.replace("2001:2::1", "2001:0002::1"),
            "an IPv6 group with leading zeros",
        ),
        (v6.replace("2001:2::1", "2001:2::A"), "upper-case IPv6"),
        (
            line.replace("198.18.0.1:5000", "[::ffff:198.18.0.1]:5000"),
            "an IPv4 address as an IPv4-mapped IPv6 one",
        ),
        (line.replace('@', " "), "no @"),
    ] {
        assert!(JoinLine::parse(&bad).is_none(), "{why}: {bad}");
    }
}

#[test]
fn sl_cn156_every_line_of_the_references_join_line_vector() {
    use k5control::objects::JoinLine;
    // The reference's spec-led vector for CN156 (control drafts 80 and 81): each line
    // is refused, or read exactly as the file says and written back as it says.
    let file = vector("spec-led/sl-cn156");
    let steps = file.get("steps").list();
    assert_eq!(steps.len(), 21, "every line of the file");
    let (mut read, mut refused) = (0, 0);
    for step in steps {
        let (what, line) = (step.get("line").text(), step.get("join line").text());
        let got = JoinLine::parse(line);
        if step.get("expect").text() != "read" {
            assert!(
                step.get("expect").text().starts_with("refused"),
                "{what}: an expectation this test does not know"
            );
            assert!(
                got.is_none(),
                "{what}: read, and the reference refuses it: {line}"
            );
            refused += 1;
            continue;
        }
        let got =
            got.unwrap_or_else(|| panic!("{what}: refused, and the reference reads it: {line}"));
        let mine = step.get("mine");
        assert_eq!(
            core::str::from_utf8(&got.code[..]).expect("ASCII"),
            mine.get("code").text(),
            "{what}: the code"
        );
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&got.addr[12..]);
        let address = if got.addr[..10] == [0; 10] && got.addr[10..12] == [0xff, 0xff] {
            core::net::Ipv4Addr::from(v4).to_string()
        } else {
            core::net::Ipv6Addr::from(got.addr).to_string()
        };
        assert_eq!(
            address,
            mine.get("hub address").text(),
            "{what}: the hub address"
        );
        assert_eq!(
            u64::from(got.port),
            mine.get("port").number(),
            "{what}: the port"
        );
        assert_eq!(
            hex(&got.hub_s),
            mine.get("hub S").text(),
            "{what}: the hub S"
        );
        assert_eq!(
            hex(&got.network_id),
            mine.get("network_id").text(),
            "{what}: the network"
        );
        let written = got.write();
        assert_eq!(
            written,
            step.get("written back").text(),
            "{what}: written back"
        );
        let same = matches!(step.get("written back is the line read"), Json::Bool(true));
        assert_eq!(written == line, same, "{what}: whether it is the line read");
        read += 1;
    }
    assert_eq!((read, refused), (4, 17));
}
