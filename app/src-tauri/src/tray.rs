//! The menu-bar icon (macOS) and tray icon (Linux), and the popover it opens.
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/tray.rs` at tag v0.46.19 (cb8e62bb),
//! MIT License (`app/NOTICE-K2.md`): one tray built in code (a tray in the config makes
//! a second one on macOS, tauri #11931), a template image so macOS draws it for a light
//! or dark menu bar, the menu's Quit through the one quit path, and changes made in place.
//! K2's tray showed its daemon's state in a menu row; k5net's opens the popover
//! (design.md §2) and shows its state in the glyph and tooltip (§1).
//!
//! **The glyph** (design.md §1), a monochrome template with no colour and no animation:
//! the triangle of three nodes ("on"), with a badge dot in its empty top-right corner
//! ("note": on, and the network has something to say), or "apart", the three nodes
//! hollow with no lines between them ("off": off, can't reach, or the daemon isn't
//! running). `app/scripts/icons.py` draws them. The page decides which
//! (`ui/src/lib/words.ts`, the one place the state's words are made) and says so with
//! `tray_set`.
//!
//! **A click.** macOS: a left click opens or closes the popover under the icon; the
//! right click shows the menu (Open K5 Net, Quit). Linux: trays show their menu on any
//! click (the system's indicator has no click event), so the menu opens the main window.
//!
//! **The popover's size** (build-1 review, item 1): 340 points wide (design.md §2), and
//! as tall as its content: the page measures it and asks with `popover_fit`
//! ([`fit_popover`]), up to [`POPOVER_MAX_HEIGHT`] or the display's work area; past
//! that, the page's machines list scrolls. It keeps the window's own shadow. On macOS
//! (`tauri.macos.conf.json`, the design's glass-theme.md §5.3) the window is see-through
//! with macOS's popover material behind the page, masked to 16-point corners, and its
//! appearance is the palette's scheme (`popover_appearance` in lib.rs); elsewhere, and
//! with `DROP_DOWN_VIBRANCY` off, its page paints K5's solid float.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, LogicalSize, Manager, PhysicalPosition, PhysicalSize, Rect};

/// The tray's id.
pub const TRAY_ID: &str = "k5net";

/// The popover's width, points (design.md §2; matches tauri.conf.json).
pub const POPOVER_WIDTH: f64 = 340.0;
/// The tallest the popover grows, points; past it the machines list scrolls.
pub const POPOVER_MAX_HEIGHT: f64 = 600.0;
/// The shortest it gets, points (a page that measured nothing yet).
pub const POPOVER_MIN_HEIGHT: f64 = 100.0;

/// Whether the popover's page has sized its window once (demo mode waits for it before
/// it says the windows are up).
#[derive(Debug, Default)]
pub struct PopoverFitted(AtomicBool);

impl PopoverFitted {
    /// The page sized the window.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether it has.
    pub fn get(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

const GLYPH_ON: &[u8] = include_bytes!("../icons/tray-on.png");
const GLYPH_NOTE: &[u8] = include_bytes!("../icons/tray-note.png");
const GLYPH_OFF: &[u8] = include_bytes!("../icons/tray-off.png");

/// The glyph's three states (design.md §1). The fourth, "internet through another
/// machine", comes with the exit node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    /// On the network.
    On,
    /// On, with a note.
    Note,
    /// Off, not connected, or the daemon isn't running.
    Off,
}

impl Glyph {
    /// The page's word for it.
    pub fn parse(word: &str) -> Option<Glyph> {
        match word {
            "on" => Some(Glyph::On),
            "note" => Some(Glyph::Note),
            "off" => Some(Glyph::Off),
            _ => None,
        }
    }

    fn png(self) -> &'static [u8] {
        match self {
            Glyph::On => GLYPH_ON,
            Glyph::Note => GLYPH_NOTE,
            Glyph::Off => GLYPH_OFF,
        }
    }
}

/// A tooltip the page may set: design.md §1's forms ("K5 Net: on as alpha", "K5 Net: on,
/// 1 note", "K5 Net: off"), so at most 80 characters, starting "K5 Net: ", with no control
/// character.
pub fn tooltip_ok(t: &str) -> bool {
    t.starts_with("K5 Net: ") && t.chars().count() <= 80 && !t.chars().any(char::is_control)
}

/// Builds the tray, starting off (the page says otherwise once it has the daemon's state).
pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(
        app,
        crate::menu::ids::OPEN,
        "Open K5 Net",
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(
        app,
        crate::menu::ids::QUIT,
        crate::menu::QUIT_LABEL,
        true,
        None::<&str>,
    )?;
    let menu = Menu::with_items(app, &[&open, &PredefinedMenuItem::separator(app)?, &quit])?;
    app.state::<crate::menu::TrayQuit>().keep(quit.clone());
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(Image::from_bytes(Glyph::Off.png())?)
        .icon_as_template(true)
        .tooltip("K5 Net: off")
        .menu(&menu)
        .show_menu_on_left_click(!cfg!(target_os = "macos"))
        .on_menu_event(crate::menu::handle_menu_event)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                toggle_popover(tray.app_handle(), rect);
            }
        })
        .build(app)?;
    Ok(())
}

/// The page's `tray_set`: the glyph and the tooltip, in place.
pub fn set(app: &AppHandle, glyph: Glyph, tooltip: &str) -> tauri::Result<()> {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        tray.set_icon(Some(Image::from_bytes(glyph.png())?))?;
        tray.set_icon_as_template(true)?;
        tray.set_tooltip(Some(tooltip))?;
    }
    Ok(())
}

/// Where the popover goes: its top centre under the icon, kept on the icon's display
/// (physical pixels).
pub fn popover_position(
    icon_x: f64,
    icon_y: f64,
    icon_w: f64,
    icon_h: f64,
    popover_w: f64,
) -> (i32, i32) {
    let x = icon_x + icon_w / 2.0 - popover_w / 2.0;
    (
        (x.max(0.0)).round() as i32,
        (icon_y + icon_h).round() as i32,
    )
}

/// The popover's height for content `content` points tall: whole points, at least
/// [`POPOVER_MIN_HEIGHT`], at most [`POPOVER_MAX_HEIGHT`] and the display's work area
/// (less a margin) when that is known. `None` for a height that isn't a positive number.
pub fn popover_height(content: f64, work_area: Option<f64>) -> Option<f64> {
    if !content.is_finite() || content <= 0.0 {
        return None;
    }
    let mut cap = POPOVER_MAX_HEIGHT;
    if let Some(w) = work_area
        && w.is_finite()
        && w > 0.0
    {
        cap = cap.min(w - 16.0).max(POPOVER_MIN_HEIGHT);
    }
    Some(content.ceil().clamp(POPOVER_MIN_HEIGHT, cap))
}

/// The page's `popover_fit`: the popover's window takes its content's height. A visible
/// popover keeps its top edge where it is (macOS keeps a window's bottom edge when its
/// size changes).
pub fn fit_popover(app: &AppHandle, content: f64) -> Result<(), String> {
    let Some(pop) = app.get_webview_window("popover") else {
        return Ok(());
    };
    let work = pop
        .current_monitor()
        .ok()
        .flatten()
        .map(|m| f64::from(m.work_area().size.height) / m.scale_factor());
    let height = popover_height(content, work).ok_or("height: a positive number of points")?;
    let visible = pop.is_visible().unwrap_or(false);
    let at = pop.outer_position().ok();
    pop.set_size(LogicalSize::new(POPOVER_WIDTH, height))
        .map_err(|e| e.to_string())?;
    if visible && let Some(at) = at {
        pop.set_position(at).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A click on the icon: the popover shows under it, or hides if it was showing.
fn toggle_popover(app: &AppHandle, rect: Rect) {
    let Some(pop) = app.get_webview_window("popover") else {
        return;
    };
    if pop.is_visible().unwrap_or(false) {
        let _ = pop.hide();
        return;
    }
    show_popover(app, rect, true);
}

/// Shows the popover under the icon whose box is `rect`, as a click does; `focus` false
/// leaves the keyboard where it is (demo mode needs no focus).
pub fn show_popover(app: &AppHandle, rect: Rect, focus: bool) {
    let Some(pop) = app.get_webview_window("popover") else {
        return;
    };
    let scale = pop.scale_factor().unwrap_or(1.0);
    let p: PhysicalPosition<f64> = rect.position.to_physical(scale);
    let s: PhysicalSize<f64> = rect.size.to_physical(scale);
    let width = pop
        .outer_size()
        .map(|o| f64::from(o.width))
        .unwrap_or(340.0 * scale);
    let (x, y) = popover_position(p.x, p.y, s.width, s.height, width);
    let _ = pop.set_position(PhysicalPosition::new(x, y));
    let _ = pop.show();
    if focus {
        let _ = pop.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_s_words_name_the_three_glyphs_and_nothing_else() {
        assert_eq!(Glyph::parse("on"), Some(Glyph::On));
        assert_eq!(Glyph::parse("note"), Some(Glyph::Note));
        assert_eq!(Glyph::parse("off"), Some(Glyph::Off));
        assert_eq!(Glyph::parse("On"), None);
        assert_eq!(Glyph::parse(""), None);
        for g in [Glyph::On, Glyph::Note, Glyph::Off] {
            assert!(Image::from_bytes(g.png()).is_ok(), "{g:?} decodes");
        }
    }

    #[test]
    fn tooltips_have_design_s_form() {
        for t in ["K5 Net: on as alpha", "K5 Net: on, 1 note", "K5 Net: off"] {
            assert!(tooltip_ok(t), "{t}");
        }
        for t in [
            "on",
            "K5 Net:",
            "K5 Net: a\nb",
            &format!("K5 Net: {}", "x".repeat(80)),
        ] {
            assert!(!tooltip_ok(t), "{t}");
        }
    }

    #[test]
    fn the_popover_is_as_tall_as_its_content_up_to_a_cap() {
        // The mock's heights (build-1 review, item 1): 437 for pop-on, 155 for pop-off.
        assert_eq!(popover_height(437.0, None), Some(437.0));
        assert_eq!(popover_height(154.2, Some(945.0)), Some(155.0));
        // Past the cap the list scrolls.
        assert_eq!(popover_height(900.0, None), Some(POPOVER_MAX_HEIGHT));
        // A short display caps it at its work area, less a margin.
        assert_eq!(popover_height(900.0, Some(500.0)), Some(484.0));
        // Never under the minimum, and nothing for a height that isn't one.
        assert_eq!(popover_height(10.0, None), Some(POPOVER_MIN_HEIGHT));
        assert_eq!(popover_height(400.0, Some(50.0)), Some(POPOVER_MIN_HEIGHT));
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(popover_height(bad, None), None, "{bad}");
        }
    }

    /// The popover window (glass-theme.md §5.3): 340 wide, no frame, the window's own
    /// shadow. The base config (every platform) keeps it opaque and square, with no
    /// effects; only macOS's file makes it see-through, with the popover material, kept
    /// lit, under 16-point corners, and changes nothing else about it.
    #[test]
    fn the_popover_window_is_see_through_on_macos_only() {
        let base: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let mac: serde_json::Value = serde_json::from_str(include_str!("../tauri.macos.conf.json"))
            .expect("tauri.macos.conf.json parses");
        let find = |conf: &serde_json::Value, label: &str| {
            conf["app"]["windows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["label"] == label)
                .cloned()
                .unwrap()
        };
        let pop = find(&base, "popover");
        assert_eq!(pop["width"].as_f64(), Some(POPOVER_WIDTH));
        let h = pop["height"].as_f64().unwrap();
        assert!((POPOVER_MIN_HEIGHT..=POPOVER_MAX_HEIGHT).contains(&h));
        assert_eq!(pop["decorations"], false);
        assert_eq!(pop["shadow"], true);
        for w in base["app"]["windows"].as_array().unwrap() {
            assert!(
                w["transparent"].is_null() || w["transparent"] == false,
                "{} is opaque in the base config",
                w["label"]
            );
            assert!(
                w["windowEffects"].is_null(),
                "{} has no effects",
                w["label"]
            );
        }
        let mpop = find(&mac, "popover");
        assert_eq!(mpop["transparent"], true);
        let fx = &mpop["windowEffects"];
        assert_eq!(fx["effects"], serde_json::json!(["popover"]));
        assert_eq!(fx["state"], "active");
        assert_eq!(fx["radius"].as_f64(), Some(16.0));
        assert_eq!(fx.as_object().map(|o| o.len()), Some(3), "{fx}");
        let mut rest = mpop.as_object().unwrap().clone();
        rest.remove("transparent");
        rest.remove("windowEffects");
        assert_eq!(serde_json::Value::Object(rest), pop, "nothing else changes");
        // The main window is never see-through.
        let main = find(&mac, "main");
        assert!(main["transparent"].is_null() || main["transparent"] == false);
        assert!(main["windowEffects"].is_null());
    }

    #[test]
    fn the_popover_goes_under_the_icon() {
        // A 2x menu bar: the icon at 2400,0, 44 by 48 pixels; the popover 680 wide.
        assert_eq!(popover_position(2400.0, 0.0, 44.0, 48.0, 680.0), (2082, 48));
        // Near the left edge it stays on the display.
        assert_eq!(popover_position(20.0, 0.0, 44.0, 48.0, 680.0), (0, 48));
    }
}
