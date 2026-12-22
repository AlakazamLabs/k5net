//! Seeds: every byte string in the specification's test vectors (`spec/vectors/*.json`),
//! which hold each message of each vector in hex. No JSON is parsed: a quoted run of
//! hex digits is a byte string, whatever key it stands under.

use std::path::PathBuf;

fn vectors_dir() -> PathBuf {
    match std::env::var_os("K5P_VECTORS") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors")),
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Every byte string of at least `min_len` bytes found in the vector files, in file and
/// position order, without duplicates. Panics if the directory can't be read or holds no
/// vector: a fuzz run with no seeds must not look like a run.
pub fn all(min_len: usize) -> Vec<Vec<u8>> {
    all_in(&[vectors_dir()], min_len)
}

/// The control plane's seeds: every byte string of at least `min_len` bytes in the
/// reference's vector files (`vectors/control/ref/`), for which `keep` holds. Panics if
/// there is none: a target with no seed must not look like a run.
pub fn control(min_len: usize, keep: impl Fn(&[u8]) -> bool) -> Vec<Vec<u8>> {
    let root = match std::env::var_os("K5P_CONTROL_VECTORS") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/control/ref"
        )),
    };
    let dirs = ["tier1", "tier1-neg", "spec-led"].map(|d| root.join(d));
    let kept: Vec<Vec<u8>> = all_in(&dirs, min_len)
        .into_iter()
        .filter(|b| keep(b))
        .collect();
    assert!(
        !kept.is_empty(),
        "no control seed of this kind in {}",
        root.display()
    );
    kept
}

fn all_in(dirs: &[PathBuf], min_len: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dir in dirs {
        strings_in(dir, min_len, &mut out, &mut seen);
    }
    out
}

fn strings_in(
    dir: &PathBuf,
    min_len: usize,
    out: &mut Vec<Vec<u8>>,
    seen: &mut std::collections::BTreeSet<Vec<u8>>,
) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no vector files in {}", dir.display());
    let before = out.len();
    for file in files {
        let text = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let mut i = 0;
        while i < text.len() {
            if text[i] != b'"' {
                i += 1;
                continue;
            }
            let start = i + 1;
            let mut j = start;
            while j < text.len() && hex(text[j]).is_some() {
                j += 1;
            }
            if j < text.len()
                && text[j] == b'"'
                && (j - start) % 2 == 0
                && (j - start) / 2 >= min_len
            {
                let bytes: Vec<u8> = text[start..j]
                    .chunks(2)
                    .map(|c| hex(c[0]).expect("hex") << 4 | hex(c[1]).expect("hex"))
                    .collect();
                if seen.insert(bytes.clone()) {
                    out.push(bytes);
                }
            }
            // Skip to the closing quote of this string, whatever it holds.
            let mut k = start;
            while k < text.len() && text[k] != b'"' {
                if text[k] == b'\\' {
                    k += 1;
                }
                k += 1;
            }
            i = k + 1;
        }
    }
    assert!(
        out.len() > before || min_len > 0,
        "no byte strings found in {}",
        dir.display()
    );
}

/// The seeds for which `keep` holds; `fallback` if there are none (so that a target
/// always has something to mutate).
pub fn pick(min_len: usize, keep: impl Fn(&[u8]) -> bool, fallback: Vec<u8>) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = all(min_len).into_iter().filter(|b| keep(b)).collect();
    if v.is_empty() {
        v.push(fallback);
    }
    v
}
