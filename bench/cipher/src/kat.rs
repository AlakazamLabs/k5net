//! One known-answer vector per algorithm, from its standard. Every provider of
//! the algorithm must reproduce the ciphertext and tag exactly, open it back,
//! and reject it with a flipped tag bit.

use crate::providers::{Suite, TAG_LEN};

pub struct Vector {
    pub source: &'static str,
    pub key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
    pub pt: Vec<u8>,
    pub ct: Vec<u8>,
    pub tag: [u8; TAG_LEN],
}

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len() % 2 == 0, "odd-length hex in a test vector");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex in a test vector"))
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn tag(s: &str) -> [u8; TAG_LEN] {
    hex(s).try_into().expect("tag must be 16 bytes")
}

pub fn vector(suite: Suite) -> Vector {
    match suite {
        // NIST CAVP, GCM test vectors (gcmtestvectors.zip), file
        // gcmEncryptExtIV256.rsp, section [Keylen = 256] [IVlen = 96]
        // [PTlen = 408] [AADlen = 160] [Taglen = 128], Count = 0.
        Suite::Aes256Gcm => Vector {
            source: "NIST CAVP gcmEncryptExtIV256.rsp [IVlen=96 PTlen=408 AADlen=160 Taglen=128] Count=0",
            key: hex("24501ad384e473963d476edcfe08205237acfd49b5b8f33857f8114e863fec7f"),
            nonce: hex("9ff18563b978ec281b3f2794"),
            aad: hex("adb5ec720ccf9898500028bf34afccbcaca126ef"),
            pt: hex("27f348f9cdc0c5bd5e66b1ccb63ad920ff2219d14e8d631b3872265cf117ee86757accb158bd9abb3868fdc0d0b074b5f01b2c"),
            ct: hex("eb7cb754c824e8d96f7c6d9b76c7d26fb874ffbf1d65c6f64a698d839b0b06145dae82057ad55994cf59ad7f67c0fa5e85fab8"),
            tag: tag("bc95c532fecc594c36d1550286a7a3f0"),
        },
        // RFC 8439, section 2.8.2, "Example and Test Vector for
        // AEAD_CHACHA20_POLY1305". Nonce = 32-bit constant 07000000 || IV.
        Suite::ChaCha20Poly1305 => Vector {
            source: "RFC 8439 section 2.8.2",
            key: hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
            nonce: hex("070000004041424344454647"),
            aad: hex("50515253c0c1c2c3c4c5c6c7"),
            pt: b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec(),
            ct: hex(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
                 3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
                 92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
                 3ff4def08e4b7a9de576d26586cec64b6116",
            ),
            tag: tag("1ae10b594f09e26a7e902ecbd0600691"),
        },
        // draft-irtf-cfrg-aegis-aead-18, Appendix A.2.4 "Test Vector 3"
        // (AEGIS-128L), 128-bit tag.
        Suite::Aegis128L => Vector {
            source: "draft-irtf-cfrg-aegis-aead-18 A.2.4 (Test Vector 3, tag128)",
            key: hex("10010000000000000000000000000000"),
            nonce: hex("10000200000000000000000000000000"),
            aad: hex("0001020304050607"),
            pt: hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            ct: hex("79d94593d8c2119d7e8fd9b8fc77845c5c077a05b2528b6ac54b563aed8efe84"),
            tag: tag("cc6f3372f6aa1bb82388d695c3962d9a"),
        },
        // draft-irtf-cfrg-aegis-aead-18, Appendix A.3.4 "Test Vector 3"
        // (AEGIS-256), 128-bit tag.
        Suite::Aegis256 => Vector {
            source: "draft-irtf-cfrg-aegis-aead-18 A.3.4 (Test Vector 3, tag128)",
            key: hex("1001000000000000000000000000000000000000000000000000000000000000"),
            nonce: hex("1000020000000000000000000000000000000000000000000000000000000000"),
            aad: hex("0001020304050607"),
            pt: hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            ct: hex("f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711"),
            tag: tag("8d86f91ee606e9ff26a01b64ccbdd91d"),
        },
    }
}
