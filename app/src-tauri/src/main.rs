//! The k5net app's program.
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/main.rs` at tag v0.46.19 (cb8e62bb),
//! MIT License (`app/NOTICE-K2.md`): K2's start-up tuning (file limits, an HTTP pool) has
//! nothing to do here; the app is a window onto one socket.

// No console window on Windows in release (k5net's app is macOS and Linux; kept as K2's).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    k5net_app::run()
}
