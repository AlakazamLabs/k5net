//! The drop-down window's own appearance: the palette's scheme, light or dark, whatever
//! the Mac is set to, so macOS's material behind the page matches the palette (K2
//! Design's `k5net-app/glass-theme.md` §5.3).
//!
//! Set on that one `NSWindow`, never with Tauri's `set_theme`: on macOS and Linux that is
//! the whole app's appearance ("Theme is app-wide", its documentation; tao sets
//! `NSApplication`'s). The main window's page reads the Mac's own appearance from
//! `prefers-color-scheme` (§6.3), and an app-wide one would answer it with the palette's:
//! Auto would never see the Mac again. `NSWindow.appearance` is public AppKit, called
//! through its safe bindings.

use tauri::AppHandle;

/// Light or dark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appearance {
    /// Veil's.
    Light,
    /// Obsidian's and Dusk's.
    Dark,
}

impl Appearance {
    /// The page's word: `light` or `dark`, and nothing else.
    pub fn parse(scheme: &str) -> Option<Appearance> {
        match scheme {
            "light" => Some(Appearance::Light),
            "dark" => Some(Appearance::Dark),
            _ => None,
        }
    }

    /// AppKit's name for it (`NSAppearanceNameAqua`, `NSAppearanceNameDarkAqua`).
    pub fn appkit_name(self) -> &'static str {
        match self {
            Appearance::Light => "NSAppearanceNameAqua",
            Appearance::Dark => "NSAppearanceNameDarkAqua",
        }
    }
}

/// Gives the drop-down's window `appearance`, on the main thread, and no other window.
#[cfg(target_os = "macos")]
pub fn set_popover(app: &AppHandle, appearance: Appearance) -> tauri::Result<()> {
    use tauri::Manager;
    let Some(win) = app.get_webview_window("popover") else {
        return Ok(());
    };
    app.run_on_main_thread(move || {
        if !macos::set(&win, appearance) {
            eprintln!("k5net-app: the drop-down's appearance could not be set ({appearance:?})");
        }
    })
}

/// Off macOS there is no material behind the drop-down (and Linux opens a menu, not this
/// window): nothing to match.
#[cfg(not(target_os = "macos"))]
pub fn set_popover(_app: &AppHandle, _appearance: Appearance) -> tauri::Result<()> {
    Ok(())
}

/// The app's own windows through AppKit's safe bindings.
#[cfg(target_os = "macos")]
pub mod macos {
    use std::ffi::c_void;

    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2_app_kit::{NSAppearance, NSAppearanceCustomization, NSApplication, NSWindow};
    use objc2_foundation::NSString;

    /// A window's `NSWindow`, found among the app's own by identity (a pointer
    /// comparison, never a dereference). `None` off the main thread, or for a window
    /// AppKit doesn't list.
    pub fn ns_window(win: &tauri::WebviewWindow) -> Option<Retained<NSWindow>> {
        let target = win.ns_window().ok()?.cast_const();
        let mtm = MainThreadMarker::new()?;
        NSApplication::sharedApplication(mtm)
            .windows()
            .to_vec()
            .into_iter()
            .find(|w| std::ptr::eq(Retained::as_ptr(w).cast::<c_void>(), target))
    }

    /// Whether the window took the appearance.
    pub fn set(win: &tauri::WebviewWindow, appearance: super::Appearance) -> bool {
        let name = NSString::from_str(appearance.appkit_name());
        let Some(look) = NSAppearance::appearanceNamed(&name) else {
            return false;
        };
        let Some(w) = ns_window(win) else {
            return false;
        };
        w.setAppearance(Some(&look));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drop_down_s_appearance_is_light_or_dark_and_nothing_else() {
        assert_eq!(Appearance::parse("light"), Some(Appearance::Light));
        assert_eq!(Appearance::parse("dark"), Some(Appearance::Dark));
        for bad in ["", "auto", "Dark", "system", "light ", "veil", "obsidian"] {
            assert_eq!(Appearance::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Appearance::Light.appkit_name(), "NSAppearanceNameAqua");
        assert_eq!(Appearance::Dark.appkit_name(), "NSAppearanceNameDarkAqua");
    }

    /// Tauri's `set_theme` is app-wide: outside demo mode (which stands in for the Mac's
    /// setting) the shell never calls it, or Auto would follow the palette, not the Mac.
    #[test]
    fn the_app_s_own_appearance_is_never_set() {
        let call = concat!(".set_", "theme(");
        for (file, text) in [
            ("lib.rs", include_str!("lib.rs")),
            ("tray.rs", include_str!("tray.rs")),
            ("window.rs", include_str!("window.rs")),
            ("appearance.rs", include_str!("appearance.rs")),
        ] {
            assert!(!text.contains(call), "{file} calls {call}");
        }
        // The rule reads the real call: demo mode has it.
        assert!(include_str!("demo.rs").contains(call));
    }
}
