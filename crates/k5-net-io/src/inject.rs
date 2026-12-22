//! Send errors made to order, for soak tests: with the `inject` feature, a socket can be
//! told to fail its next `n` send system calls with one errno (`ENOBUFS`, `EAGAIN`), as
//! if the kernel had refused them, so the data loop's handling of a full socket or
//! interface queue is exercised on loopback, where neither fills. Without the feature
//! nothing can set it, and each send's check is one branch on a zero.

use std::io;

/// The errors still to give, and which (with the `inject` feature; without it, nothing).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Inject {
    #[cfg(feature = "inject")]
    errno: i32,
    #[cfg(feature = "inject")]
    left: u32,
}

impl Inject {
    /// The next send's error, if one is still to be given (counted down).
    #[inline]
    #[cfg_attr(not(feature = "inject"), allow(clippy::unused_self))]
    pub(crate) fn take(&mut self) -> Option<io::Error> {
        #[cfg(feature = "inject")]
        if self.left > 0 {
            self.left -= 1;
            return Some(io::Error::from_raw_os_error(self.errno));
        }
        None
    }

    /// Fails the next `count` sends with `errno` (replacing what was still to give).
    #[cfg(feature = "inject")]
    pub(crate) fn set(&mut self, errno: i32, count: u32) {
        self.errno = errno;
        self.left = count;
    }
}
