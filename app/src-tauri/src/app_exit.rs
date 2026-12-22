//! What quitting the app does, once it has decided to quit (the menu's Quit, ⌘Q, the
//! popover's "Quit (the network stays on)").
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/app_exit.rs` at tag v0.46.19
//! (cb8e62bb), MIT License (`app/NOTICE-K2.md`). K2 ended the process with `_exit(0)` to
//! skip C++ static destructors of a library k5net doesn't link; k5net ends it normally.
//! What it keeps is the rule that quitting is the app's own business: **the daemon is
//! never stopped or told** (design.md §0.7, "Quitting the app never takes the network
//! down"). The app has no way to stop it anyway: its socket is read-only.

/// What quitting does to the daemon, decided by [`on_quit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Quit {
    /// Ask the daemon to stop, or take the tunnel down.
    pub stop_daemon: bool,
}

/// Quitting, from any of its ways in.
pub(crate) fn on_quit() -> Quit {
    Quit { stop_daemon: false }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quitting_never_stops_the_daemon() {
        assert_eq!(on_quit(), Quit { stop_daemon: false });
    }
}
