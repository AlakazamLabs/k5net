//! The app menu (the macOS menu bar's, a window's on Linux).
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/menu.rs` at tag v0.46.19 (cb8e62bb),
//! MIT License (`app/NOTICE-K2.md`): the shape (an app menu, Edit with the standard
//! items so text fields copy and paste on macOS, Window) and the one-handler pattern.
//! K2's own items (Zen, tickets, new windows) are left out. Quit's label says what
//! quitting leaves behind (design.md §2; glass-theme.md §6.5): "Quit (the network stays
//! on)" or "… stays off)", and "Quit K5 Net" while the app doesn't know (k5net isn't
//! running, or no answer yet). The page says which ([`QUIT_LABELS`]), with the glyph.

use std::sync::{Mutex, PoisonError};

use tauri::menu::{AboutMetadata, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tauri::{AppHandle, Manager, Wry};

/// The menu items' ids.
pub mod ids {
    /// Open the main window.
    pub const OPEN: &str = "k5net.open";
    /// Quit the app (the network stays on).
    pub const QUIT: &str = "k5net.quit";
}

/// Quit's label while the network is on.
pub const QUIT_ON: &str = "Quit (the network stays on)";
/// Quit's label while it is off.
pub const QUIT_OFF: &str = "Quit (the network stays off)";
/// Quit's label while the app doesn't know (k5net isn't running, or no answer yet).
pub const QUIT_PLAIN: &str = "Quit K5 Net";
/// The three; the page names one (`ui/src/lib/words.ts`, `quitLabel`).
pub const QUIT_LABELS: [&str; 3] = [QUIT_ON, QUIT_OFF, QUIT_PLAIN];
/// Quit's label at launch, before the page knows the network's state.
pub const QUIT_LABEL: &str = QUIT_PLAIN;

/// One of [`QUIT_LABELS`], and nothing else.
pub fn quit_label(text: &str) -> Option<&'static str> {
    QUIT_LABELS.into_iter().find(|l| *l == text)
}

/// The tray menu's Quit item (the tray icon doesn't hand its menu back).
#[derive(Default)]
pub struct TrayQuit(Mutex<Option<MenuItem<Wry>>>);

impl TrayQuit {
    /// Keeps the tray's Quit item.
    pub fn keep(&self, item: MenuItem<Wry>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(item);
    }
}

/// Every Quit item (the app menu's and the tray's) takes `label`.
pub fn set_quit_label(app: &AppHandle, label: &str) -> tauri::Result<()> {
    if let Some(menu) = app.menu() {
        for item in menu.items()? {
            if let Some(sub) = item.as_submenu()
                && let Some(quit) = sub.get(ids::QUIT)
                && let Some(quit) = quit.as_menuitem()
            {
                quit.set_text(label)?;
            }
        }
    }
    let kept = app.state::<TrayQuit>();
    let kept = kept.0.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(quit) = kept.as_ref() {
        quit.set_text(label)?;
    }
    Ok(())
}

/// The app menu.
pub fn create_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let about = PredefinedMenuItem::about(
        app,
        Some("About K5 Net"),
        Some(AboutMetadata {
            name: Some("K5 Net".into()),
            version: Some(app.package_info().version.to_string()),
            comments: Some("Key exchange: X25519 with ML-KEM-768 (post-quantum)".into()),
            license: Some("MIT".into()),
            ..Default::default()
        }),
    )?;
    let open = MenuItem::with_id(app, ids::OPEN, "Open K5 Net", true, Some("CmdOrCtrl+O"))?;
    let quit = MenuItem::with_id(app, ids::QUIT, QUIT_LABEL, true, Some("CmdOrCtrl+Q"))?;
    let app_menu = Submenu::with_items(
        app,
        "K5 Net",
        true,
        &[
            &about,
            &PredefinedMenuItem::separator(app)?,
            &open,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;
    let edit = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let window = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&app_menu, &edit, &window])
}

/// One handler for the app menu and the tray's.
pub fn handle_menu_event(app: &AppHandle, event: MenuEvent) {
    match event.id().as_ref() {
        ids::OPEN => crate::show_main(app),
        ids::QUIT => crate::quit(app),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quit_says_what_quitting_leaves_behind_in_three_labels_only() {
        assert_eq!(quit_label("Quit (the network stays on)"), Some(QUIT_ON));
        assert_eq!(quit_label("Quit (the network stays off)"), Some(QUIT_OFF));
        assert_eq!(quit_label("Quit K5 Net"), Some(QUIT_PLAIN));
        for bad in ["", "Quit", "quit k5 net", "Quit K5 Net ", "Quit k5net"] {
            assert_eq!(quit_label(bad), None, "{bad:?}");
        }
        // At launch the app doesn't know yet.
        assert_eq!(QUIT_LABEL, QUIT_PLAIN);
        // The page's words are the same three (ui/src/lib/words.ts).
        let words = include_str!("../../ui/src/lib/words.ts");
        for l in QUIT_LABELS {
            assert!(words.contains(&format!("'{l}'")), "{l} in words.ts");
        }
    }
}
