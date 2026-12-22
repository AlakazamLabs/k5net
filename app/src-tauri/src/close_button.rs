//! What a window's close button (the red dot on macOS) does.
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/close_button.rs` at tag v0.46.19
//! (cb8e62bb), MIT License (`app/NOTICE-K2.md`). K2 decided between hiding the window and
//! quitting by a setting; k5net has no such setting: the network never depends on the
//! app (design.md §0.7), so closing the main window only hides it, and the popover hides
//! too. The app goes on in the menu bar; Quit (the menu, ⌘Q, the popover) ends it, and
//! the daemon is never told anything (`app_exit`).

/// The close button's action, decided by [`action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseAction {
    /// Prevent the close and hide the window. Nothing stops.
    Hide,
}

/// Every k5net window hides on close, on every system.
pub(crate) fn action(_label: &str) -> CloseAction {
    CloseAction::Hide
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_a_window_hides_it_and_stops_nothing() {
        for label in ["main", "popover"] {
            assert_eq!(action(label), CloseAction::Hide);
        }
    }
}
