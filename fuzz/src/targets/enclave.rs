//! Target 44: the frame between the Mac approver and its Enclave helper (k5-enclave's
//! `frame`), on raw bytes, as a request and as an answer. Besides not panicking: what
//! decodes encodes back to exactly the bytes it came from (the encoding is canonical),
//! and `read_frame` reads exactly the frame's bytes and nothing after them.

use k5enclave::frame::{Answer, MAX_BODY, Request, read_frame};

use crate::Target;
use crate::mutate::Shape;

fn frame(d: &[u8]) {
    if let Ok(r) = Request::decode(d) {
        assert_eq!(r.encode().expect("what decoded encodes"), d, "{r:?}");
    }
    if let Ok(a) = Answer::decode(d) {
        assert_eq!(a.encode().expect("what decoded encodes"), d, "{a:?}");
    }
    let mut rest = d;
    if let Ok(f) = read_frame(&mut rest) {
        assert_eq!(&d[..f.len()], &f[..]);
        assert_eq!(rest.len(), d.len() - f.len());
        assert!(f.len() > 4 && f.len() <= 4 + MAX_BODY);
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let mut public = [0x11u8; 65];
    public[0] = 4;
    let requests = [
        Request::Make { access: 0 },
        Request::Whoami,
        Request::Load {
            access: 1,
            expected: public,
            blob: vec![0xaa; 311],
        },
        Request::Sign {
            access: 0,
            expected: public,
            digest: [0x5a; 32],
            blob: vec![0xcc; 311],
            reason: "approve entry 3: add a member".into(),
        },
        Request::Decrypt {
            access: 2,
            expected: public,
            blob: vec![0x01; 311],
            reason: "switch to the standby".into(),
            ciphertext: vec![0x02; 113],
        },
    ];
    let answers = [
        Answer::Made {
            public,
            blob: vec![0xde; 311],
        },
        Answer::Loaded,
        Answer::Signed([0x07; 64]),
        Answer::Decrypted(vec![0x09; 32]),
        Answer::Whoami { uid: 501 },
        Answer::Failed(k5enclave::Error::Refused {
            touch_id: true,
            domain: "com.apple.LocalAuthentication".into(),
            code: -1004,
        }),
        Answer::Failed(k5enclave::Error::Der(k5enclave::der::Refused::Range)),
    ];
    let mut all: Vec<Vec<u8>> = requests.iter().map(|r| r.encode().unwrap()).collect();
    all.extend(answers.iter().map(|a| a.encode().unwrap()));
    all
}

/// Target 44.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "enclave_frame",
        what: "the Enclave helper's frame: what decodes encodes back to the same bytes",
        run: frame,
        seeds,
        shape: Shape {
            fields: &[(0, 4), (4, 1), (5, 1), (6, 1), (7, 2), (72, 2), (104, 2)],
            lengths: &[6, 7, 72, 108, 0, 4, 5],
            max_len: 4 + MAX_BODY + 16,
        },
        max_alloc: 256 * 1024,
    }]
}
