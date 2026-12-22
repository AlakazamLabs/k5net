//! Mutations of one input. They know nothing of any message's meaning; a target says
//! where its fields are (offset and length) and which lengths matter to it, and the
//! mutations aim at those as well as at random places.

use crate::rng::Rng;

/// What a target tells the mutator about its inputs.
#[derive(Clone, Copy)]
pub struct Shape {
    /// Fields worth changing as a whole: (offset, length).
    pub fields: &'static [(usize, usize)],
    /// Input lengths that matter (exact message sizes, and sizes just off them).
    pub lengths: &'static [usize],
    /// The longest input worth making.
    pub max_len: usize,
}

const BYTES: [u8; 10] = [0x00, 0x01, 0x02, 0x07, 0x08, 0x7f, 0x80, 0xfe, 0xff, 0x10];

fn place(rng: &mut Rng, len: usize) -> usize {
    if len == 0 { 0 } else { rng.below(len) }
}

/// Applies one mutation to `data`. `other` is another input of the corpus, for splices.
pub fn once(rng: &mut Rng, data: &mut Vec<u8>, other: &[u8], shape: &Shape) {
    match rng.below(16) {
        // One bit.
        0 | 1 if !data.is_empty() => {
            let at = place(rng, data.len());
            data[at] ^= 1 << rng.below(8);
        }
        // One byte to a value that tends to matter, or to anything.
        2 if !data.is_empty() => {
            let at = place(rng, data.len());
            data[at] = BYTES[rng.below(BYTES.len())];
        }
        3 if !data.is_empty() => {
            let at = place(rng, data.len());
            data[at] = rng.byte();
        }
        // A whole field: zeros, ones, random, a small or a huge little-endian number, or
        // the same field of another input.
        4..=7 if !shape.fields.is_empty() => {
            let (off, len) = shape.fields[rng.below(shape.fields.len())];
            if off + len <= data.len() {
                let field = &mut data[off..off + len];
                match rng.below(6) {
                    0 => field.fill(0),
                    1 => field.fill(0xff),
                    2 => rng.fill(field),
                    3 => {
                        field.fill(0);
                        field[0] = BYTES[rng.below(BYTES.len())];
                    }
                    4 => {
                        // add or subtract one, as a little-endian number
                        let up = rng.one_in(2);
                        for b in field.iter_mut() {
                            let (v, carry) = if up {
                                b.overflowing_add(1)
                            } else {
                                b.overflowing_sub(1)
                            };
                            *b = v;
                            if !carry {
                                break;
                            }
                        }
                    }
                    _ => {
                        if off + len <= other.len() {
                            field.copy_from_slice(&other[off..off + len]);
                        }
                    }
                }
            }
        }
        // Cut it short, at a length that matters or anywhere.
        8 => {
            let to = if !shape.lengths.is_empty() && rng.one_in(2) {
                shape.lengths[rng.below(shape.lengths.len())]
            } else {
                place(rng, data.len() + 1)
            };
            if to < data.len() {
                data.truncate(to);
            }
        }
        // Make it longer, to a length that matters or by a little.
        9 => {
            let to = if !shape.lengths.is_empty() && rng.one_in(2) {
                shape.lengths[rng.below(shape.lengths.len())]
            } else {
                data.len() + 1 + rng.below(32)
            };
            let to = to.min(shape.max_len);
            while data.len() < to {
                data.push(if rng.one_in(4) { 0 } else { rng.byte() });
            }
        }
        // The head of this one and the tail of another.
        10 if !other.is_empty() => {
            let at = place(rng, data.len().min(other.len()) + 1);
            data.truncate(at);
            data.extend_from_slice(&other[at.min(other.len())..]);
            data.truncate(shape.max_len);
        }
        // A run of bytes copied from elsewhere in the same input.
        11 if data.len() >= 2 => {
            let from = place(rng, data.len());
            let to = place(rng, data.len());
            let n = (1 + rng.below(32))
                .min(data.len() - from)
                .min(data.len() - to);
            data.copy_within(from..from + n, to);
        }
        // A run of random bytes.
        12 if !data.is_empty() => {
            let at = place(rng, data.len());
            let n = (1 + rng.below(16)).min(data.len() - at);
            rng.fill(&mut data[at..at + n]);
        }
        // Remove a run.
        13 if data.len() >= 2 => {
            let at = place(rng, data.len());
            let n = (1 + rng.below(16)).min(data.len() - at);
            data.drain(at..at + n);
        }
        // Insert a run.
        14 if data.len() < shape.max_len => {
            let at = place(rng, data.len() + 1);
            let n = (1 + rng.below(16)).min(shape.max_len - data.len());
            let mut run = vec![0u8; n];
            if rng.one_in(2) {
                rng.fill(&mut run);
            }
            data.splice(at..at, run);
        }
        // Rarely, something with no relation to any valid input.
        _ => {
            if rng.one_in(8) {
                let len = if !shape.lengths.is_empty() && rng.one_in(2) {
                    shape.lengths[rng.below(shape.lengths.len())]
                } else {
                    rng.below(shape.max_len + 1)
                };
                data.clear();
                data.resize(len.min(shape.max_len), 0);
                rng.fill(data);
            } else if !data.is_empty() {
                let at = place(rng, data.len());
                data[at] = data[at].wrapping_add(1);
            }
        }
    }
}
