//! Files against the reference's bytes (CV11), and large entries in parts.

mod common;

use common::{Json, hex, unhex, vector};
use k5control::entry::{Body, SignedEntry};
use k5control::file::{
    ENTRY, ENTRY_BIG, ENTRY_PART, FileError, MAX_ENTRY, Message, export_entry, import, read, write,
};
use k5control::state::Malformed;
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

fn ctype(o: &Json) -> u8 {
    unhex(o.get("ctype").text().trim_start_matches("0x"))[0]
}

#[test]
fn cv11_the_three_files_read_and_written_byte_for_byte() {
    let cv11 = vector("tier1/cv11");
    let e1 = object(&vector("tier1/cv2"), "e1")
        .get("signed_entry")
        .bytes();
    let n1 = object(&vector("tier1/cv6"), "n1").get("notice").bytes();
    let big = object(&cv11, "big").get("signed_entry").bytes();
    for (name, body) in [("f1", &e1), ("f2", &n1), ("f3", &big)] {
        let o = object(&cv11, name);
        let bytes = o.get("file").bytes();
        assert_eq!(bytes.len() as u64, o.get("length").number(), "{name}");
        let messages = read(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(messages.len(), 1, "{name}");
        assert_eq!(messages[0].ctype, ctype(o), "{name}");
        assert_eq!(hex(&messages[0].body), hex(body), "{name}: the body");
        assert_eq!(
            hex(&write(&messages).expect("writes")),
            hex(&bytes),
            "{name}: written"
        );
        let imported = import(&P, messages.clone()).expect("imports");
        assert_eq!(imported, messages, "{name}: nothing large in it");
    }
    // f3 is four segments, as the reference lists them.
    let f3 = object(&cv11, "f3");
    let bytes = f3.get("file").bytes();
    let mut at = 0;
    for segment in f3.get("segments").list() {
        let header = segment.get("header").bytes();
        assert_eq!(hex(&bytes[at..at + 14]), hex(&header));
        at += 14 + segment.get("len").number() as usize;
    }
    assert_eq!(at, bytes.len());
    assert_eq!(f3.get("seg_total").number(), 4);
}

/// The same message cut at `size` bytes of body: a valid cut no exporter writes.
fn cut(message: &Message, size: usize) -> Vec<u8> {
    let total = message.body.len().div_ceil(size);
    let mut out = Vec::new();
    for (index, part) in message.body.chunks(size).enumerate() {
        out.extend_from_slice(&[0x00, 0x4B, 0x35, 0x43, message.ctype, 0, 0, 0]);
        out.extend_from_slice(&(index as u16).to_le_bytes());
        out.extend_from_slice(&(total as u16).to_le_bytes());
        out.extend_from_slice(&(part.len() as u16).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn cv11_another_valid_cut_is_taken_and_a_broken_container_is_not() {
    let cv11 = vector("tier1/cv11");
    let big = object(&cv11, "big").get("signed_entry").bytes();
    let message = Message {
        ctype: ENTRY,
        body: big.clone(),
    };
    // Cut at 1,200 bytes: the reference gives this file's length, its segment count and
    // its SHA-256.
    let o = object(&cv11, "f3 cut at 1,200 bytes");
    let small = cut(&message, 1200);
    assert_eq!(small.len() as u64, o.get("length").number());
    assert_eq!(big.len().div_ceil(1200) as u64, o.get("seg_total").number());
    assert_eq!(
        hex(&k5p_crypto::Provider::hash(&P, &[&small])),
        o.get("sha256").text()
    );
    assert_eq!(read(&small).expect("reads"), vec![message.clone()]);

    let good = write(&[message.clone(), message.clone()]).expect("two messages");
    assert_eq!(read(&good).expect("reads").len(), 2);
    let broken = |at: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[at] = byte;
        read(&bytes)
    };
    assert_eq!(broken(1, 0x4C), Err(Malformed::Type), "the marker");
    assert_eq!(broken(5, 1), Err(Malformed::Reserved), "the reserved byte");
    assert_eq!(
        broken(6, 1),
        Err(Malformed::Order),
        "msg_no not 0 in the first"
    );
    assert_eq!(broken(8, 1), Err(Malformed::Order), "seg_index not 0 first");
    assert_eq!(
        broken(14 + 32_768 + 4, 0x13),
        Err(Malformed::Type),
        "ctype changes"
    );
    assert_eq!(
        broken(14 + 32_768 + 10, 5),
        Err(Malformed::Type),
        "seg_total changes"
    );
    assert_eq!(read(&good[..good.len() - 1]), Err(Malformed::Short));
    assert_eq!(
        read(&good[..14 + 32_768]),
        Err(Malformed::Short),
        "a message unfinished"
    );
    assert_eq!(read(&[]), Err(Malformed::Short));
    // seg_total 0, and 257.
    let mut none = good.clone();
    none[10] = 0;
    assert_eq!(read(&none), Err(Malformed::Count));
    let mut many = good.clone();
    many[10..12].copy_from_slice(&257u16.to_le_bytes());
    assert_eq!(read(&many), Err(Malformed::Count));
    // A middle segment shorter than the first.
    let mut uneven = cut(&message, 1200);
    uneven[14 + 1200 + 12..14 + 1200 + 14].copy_from_slice(&1199u16.to_le_bytes());
    assert_eq!(read(&uneven), Err(Malformed::Count));
}

#[test]
fn an_entry_of_more_than_196_608_bytes_travels_as_big_and_parts() {
    // A signed entry with nothing but a long change: enough for the container, which
    // judges no signature.
    let entry = SignedEntry {
        body: Body {
            network_id: [7; 32],
            epoch: 9,
            prev: [8; 32],
            change_type: 0x0D,
            change: (0..300_000u32).map(|i| (i % 251) as u8).collect(),
            state_hash: [9; 32],
        },
        approvals: Vec::new(),
        device_sig: None,
        cosign: None,
    };
    let bytes = entry.encode();
    assert!(bytes.len() > MAX_ENTRY);
    let messages = export_entry(&P, &bytes).expect("exports");
    assert_eq!(messages[0].ctype, ENTRY_BIG);
    assert_eq!(messages[0].body.len(), 36);
    assert_eq!(&messages[0].body[..32], &entry.body.entry_id(&P));
    assert_eq!(messages.len(), 1 + bytes.len().div_ceil(32_768));
    assert!(messages[1..].iter().all(|m| m.ctype == ENTRY_PART));
    assert!(
        messages[1..messages.len() - 1]
            .iter()
            .all(|m| m.body.len() == 37 + 32_768)
    );

    // Through a file and back.
    let file = write(&messages).expect("writes");
    let back = import(&P, read(&file).expect("reads")).expect("imports");
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].ctype, ENTRY);
    assert_eq!(hex(&back[0].body), hex(&bytes));

    // An entry that fits goes whole.
    let small = export_entry(&P, &bytes[..1000]).expect("exports");
    assert_eq!((small.len(), small[0].ctype), (1, ENTRY));

    // What is refused.
    let try_with = |change: &dyn Fn(&mut Vec<Message>)| {
        let mut messages = messages.clone();
        change(&mut messages);
        import(&P, messages)
    };
    assert_eq!(
        try_with(&|m| m[3].body[40] ^= 1),
        Err(FileError::Mismatch),
        "a changed byte"
    );
    assert_eq!(
        try_with(&|m| m.swap(2, 3)),
        Err(FileError::Parts),
        "out of order"
    );
    assert_eq!(
        try_with(&|m| drop(m.pop())),
        Err(FileError::Parts),
        "the last part missing"
    );
    assert_eq!(
        try_with(&|m| drop(m.remove(0))),
        Err(FileError::Parts),
        "no announcement"
    );
    assert_eq!(
        try_with(&|m| m[1].body[0] = 0),
        Err(FileError::Parts),
        "an ask, not a part"
    );
    assert_eq!(
        try_with(&|m| m[2].body[1] ^= 1),
        Err(FileError::Parts),
        "another id"
    );
    assert_eq!(
        try_with(&|m| m[1].body.push(0)),
        Err(FileError::Parts),
        "a part too long"
    );
    assert_eq!(
        try_with(&|m| m[1].body.truncate(100)),
        Err(FileError::Parts),
        "a part too short"
    );
    assert_eq!(
        try_with(&|m| m[0].body[32..].copy_from_slice(&1000u32.to_le_bytes())),
        Err(FileError::Parts),
        "a length that needs no parts"
    );
    assert_eq!(
        try_with(&|m| m[0].body[0] ^= 1),
        Err(FileError::Parts),
        "announced under another id: no part is for it"
    );
    // An ENTRY larger than an ENTRY may be.
    let whole = vec![Message {
        ctype: ENTRY,
        body: bytes.clone(),
    }];
    assert_eq!(import(&P, whole), Err(FileError::Parts));
    // And such a body cannot be written as one message at all.
    let huge = Message {
        ctype: ENTRY,
        body: vec![0; 262_145],
    };
    assert_eq!(write(&[huge]), Err(Malformed::Count));
}

#[test]
fn cv11_f4_the_references_large_entry_in_a_file() {
    let cv11 = vector("tier1/cv11");
    let big4 = object(&cv11, "big4");
    let entry = big4.get("signed_entry").bytes();
    assert_eq!(entry.len() as u64, big4.get("signed_entry_length").number());
    assert!(entry.len() > MAX_ENTRY);
    let f4 = object(&cv11, "f4");
    let bytes = f4.get("file").bytes();
    assert_eq!(bytes.len() as u64, f4.get("length").number());
    assert_eq!(
        hex(&k5p_crypto::Provider::hash(&P, &[&bytes])),
        f4.get("sha256").text()
    );

    // Read: ENTRY_BIG and its parts, as the reference lists them.
    let messages = read(&bytes).expect("reads");
    assert_eq!(messages.len() as u64, f4.get("message_count").number());
    assert_eq!(messages[0].ctype, ENTRY_BIG);
    assert_eq!(
        hex(&messages[0].body),
        f4.get("entry_big").get("body").text()
    );
    let parts = f4.get("parts").list();
    assert_eq!(parts.len() as u64, f4.get("part_count").number());
    for (message, part) in messages[1..].iter().zip(parts) {
        assert_eq!(message.ctype, ENTRY_PART);
        assert_eq!(message.body.len() as u64, part.get("body_length").number());
    }
    let mut at = 0;
    let segments = f4.get("segments").list();
    assert_eq!(segments.len() as u64, f4.get("segment_count").number());
    for segment in segments {
        assert_eq!(hex(&bytes[at..at + 14]), segment.get("header").text());
        at += 14 + segment.get("len").number() as usize;
    }
    assert_eq!(at, bytes.len());

    // Imported: one ENTRY, the reference's signed entry, with its entry_id.
    let imported = import(&P, messages).expect("imports");
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].ctype, ENTRY);
    assert_eq!(hex(&imported[0].body), hex(&entry));
    let signed = SignedEntry::decode(&entry).expect("decodes");
    assert_eq!(hex(&signed.body.entry_id(&P)), big4.get("entry_id").text());
    assert_eq!(
        hex(&k5p_crypto::Provider::hash(&P, &[&signed.body.encode()])),
        big4.get("body_sha256").text()
    );

    // Written here from the entry alone: the reference's file, byte for byte.
    let written = write(&export_entry(&P, &entry).expect("exports")).expect("writes");
    assert_eq!(hex(&written), hex(&bytes));
}
