//! Control messages: cutting one into segments and joining the segments again
//! (`spec/k5p-v1.md` §8.1).
//!
//! A control frame is one segment, carried as the plaintext of a class 0 packet on lane
//! 0. This layer does not retransmit: each exchange that uses control frames says how
//! it retries.

use std::collections::VecDeque;

use crate::wire::{ControlFrame, WireError};

/// The most unfinished messages held for one session and direction.
pub const MAX_UNFINISHED: usize = 4;
/// The most bytes one message may have.
pub const MAX_MESSAGE_LEN: usize = 256 * 1024;
/// How long an unfinished message is held, from its first segment.
pub const UNFINISHED_MS: u64 = 5_000;
/// The most segments a message may have.
pub const MAX_SEGMENTS: usize = 256;

/// Why a message could not be cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutError {
    /// The segment size is zero or above 65,535.
    SegmentSize,
    /// The body is longer than 256 KB, or needs more than 256 segments of this size.
    TooLong,
}

/// The sending side of one session's control messages: it numbers them.
#[derive(Debug, Default)]
pub struct ControlSender {
    next_msg_no: u16,
}

impl ControlSender {
    /// A sender whose first message is number 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cuts `body` into segments of `segment_len` bytes (the last may be shorter) and
    /// returns each as a padded plaintext, ready to seal. The message takes the next
    /// number, which wraps at 65,536.
    ///
    /// The segment size is the sender's choice; it follows from the path's size.
    pub fn cut(
        &mut self,
        ctype: u8,
        body: &[u8],
        segment_len: usize,
    ) -> Result<Vec<Vec<u8>>, CutError> {
        if segment_len == 0 || segment_len > usize::from(u16::MAX) {
            return Err(CutError::SegmentSize);
        }
        let count = body.len().div_ceil(segment_len).max(1);
        if body.len() > MAX_MESSAGE_LEN || count > MAX_SEGMENTS {
            return Err(CutError::TooLong);
        }
        let msg_no = self.next_msg_no;
        let mut frames = Vec::with_capacity(count);
        for index in 0..count {
            let start = index * segment_len;
            let end = (start + segment_len).min(body.len());
            let frame = ControlFrame {
                ctype,
                msg_no,
                seg_index: index as u16,
                seg_total: count as u16,
                body: &body[start..end],
            };
            // The checks above make every field fit.
            frames.push(frame.encode().map_err(|_| CutError::TooLong)?);
        }
        self.next_msg_no = msg_no.wrapping_add(1);
        Ok(frames)
    }
}

/// A whole control message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlMessage {
    /// The frame type.
    pub ctype: u8,
    /// The message number.
    pub msg_no: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// Why a segment was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentDrop {
    /// Not a well-formed control frame.
    Wire(WireError),
    /// It disagrees with the segments of its message already held: another `ctype` or
    /// `seg_total`, a segment before the last with another length, or a last segment
    /// longer than the others.
    Mismatch,
    /// Its message would be longer than 256 KB.
    TooLong,
}

struct Unfinished {
    msg_no: u16,
    ctype: u8,
    seg_total: u16,
    first_ms: u64,
    /// The length every segment but the last has, once one of them has been seen.
    segment_len: Option<usize>,
    parts: Vec<Option<Vec<u8>>>,
}

/// The receiving side of one session's control messages (one direction).
///
/// At most 4 unfinished messages, each at most 256 KB and at most 5 seconds old; a
/// fifth erases the oldest.
#[derive(Default)]
pub struct ControlReassembly {
    unfinished: VecDeque<Unfinished>,
}

impl ControlReassembly {
    /// Nothing held.
    pub fn new() -> Self {
        Self::default()
    }

    /// The numbers of the unfinished messages held, oldest first.
    pub fn unfinished(&self) -> Vec<u16> {
        self.unfinished.iter().map(|u| u.msg_no).collect()
    }

    /// Takes the plaintext of one control frame. Returns the whole message when this
    /// segment completes it.
    pub fn add(
        &mut self,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Option<ControlMessage>, SegmentDrop> {
        let frame = ControlFrame::parse(plaintext).map_err(SegmentDrop::Wire)?;
        self.unfinished
            .retain(|u| now_ms.saturating_sub(u.first_ms) < UNFINISHED_MS);
        if frame.seg_total == 1 {
            return Ok(Some(ControlMessage {
                ctype: frame.ctype,
                msg_no: frame.msg_no,
                body: frame.body.to_vec(),
            }));
        }
        let total = usize::from(frame.seg_total);
        let index = usize::from(frame.seg_index);
        let is_last = index + 1 == total;
        let at = match self
            .unfinished
            .iter()
            .position(|u| u.msg_no == frame.msg_no)
        {
            Some(at) => at,
            None => {
                if self.unfinished.len() >= MAX_UNFINISHED {
                    self.unfinished.pop_front();
                }
                self.unfinished.push_back(Unfinished {
                    msg_no: frame.msg_no,
                    ctype: frame.ctype,
                    seg_total: frame.seg_total,
                    first_ms: now_ms,
                    segment_len: None,
                    parts: vec![None; total],
                });
                self.unfinished.len() - 1
            }
        };
        let entry = &mut self.unfinished[at];
        if entry.ctype != frame.ctype || entry.seg_total != frame.seg_total {
            return Err(SegmentDrop::Mismatch);
        }
        if entry.parts[index].is_some() {
            // A repeat of a segment already held changes nothing.
            return Ok(None);
        }
        // Every segment but the last has one length, and the last is not longer.
        let last_len = entry.parts[total - 1].as_ref().map(Vec::len);
        if is_last {
            if entry.segment_len.is_some_and(|len| frame.body.len() > len) {
                return Err(SegmentDrop::Mismatch);
            }
        } else {
            if entry.segment_len.is_some_and(|len| frame.body.len() != len) {
                return Err(SegmentDrop::Mismatch);
            }
            if last_len.is_some_and(|last| last > frame.body.len()) {
                return Err(SegmentDrop::Mismatch);
            }
            if frame.body.len() * (total - 1) > MAX_MESSAGE_LEN {
                return Err(SegmentDrop::TooLong);
            }
            entry.segment_len = Some(frame.body.len());
        }
        entry.parts[index] = Some(frame.body.to_vec());
        if entry.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let Some(done) = self.unfinished.remove(at) else {
            return Ok(None);
        };
        let mut body = Vec::new();
        for part in done.parts.into_iter().flatten() {
            body.extend_from_slice(&part);
        }
        if body.len() > MAX_MESSAGE_LEN {
            return Err(SegmentDrop::TooLong);
        }
        Ok(Some(ControlMessage {
            ctype: done.ctype,
            msg_no: done.msg_no,
            body,
        }))
    }
}
