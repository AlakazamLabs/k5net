//! Demo mode, for the design's shots of the real app: `--demo <state>` shows
//! one of the page's fixture states instead of the daemon's, and at launch
//!
//! - **opens the popover under the menu-bar icon**, for every state (the main window's
//!   too), placed as a click places it, without taking the keyboard: nothing needs focus,
//!   and the popover doesn't hide when another window has it;
//! - **`--demo-theme light|dark`** sets the app's own appearance on both windows
//!   (Tauri's `set_theme`), never the system's;
//! - **says where its windows are, once they are up**, in one line on standard output
//!   (macOS only: the numbers are the window server's):
//!
//!   `k5net-demo {"main":<id>,"popover":<id or null>,"icon":[x,y,w,h] or null}`
//!
//!   The ids are `NSWindow.windowNumber`, the CGWindowID `screencapture -l` takes. The
//!   icon's box is in points: logical, with the origin at the top left of the main
//!   display, as `screencapture -R` takes it, rounded outward to whole points.
//!   "popover" is null when the popover could not be shown (no icon box yet), and then
//!   "icon" is null too.
//!
//! "Up" means each page has run (its first watchdog heartbeat) and the popover's page has
//! sized its window, or 6 s have passed; then the icon's box is asked for (the menu bar
//! places it a moment after launch) until the same 6 s run out. the design's capture
//! script waits 10 s for the line.
//!
//! The window numbers are read without unsafe code: the app's own `NSApplication.windows`
//! are matched against Tauri's window by identity (a pointer comparison, never a
//! dereference), with the main-thread marker AppKit asks for.

use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager, Rect};

/// The line's first word.
pub const LINE_PREFIX: &str = "k5net-demo ";

/// How long the demo waits for the windows and the icon, from launch.
const WAIT: Duration = Duration::from_secs(6);

/// `--demo-theme`'s two values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    /// Veil, the light look.
    Light,
    /// Obsidian, the dark look.
    Dark,
}

impl Theme {
    /// `light` or `dark`, and nothing else.
    pub fn parse(word: &str) -> Option<Theme> {
        match word {
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            _ => None,
        }
    }

    /// Tauri's word for it.
    pub fn tauri(self) -> tauri::Theme {
        match self {
            Theme::Light => tauri::Theme::Light,
            Theme::Dark => tauri::Theme::Dark,
        }
    }
}

/// The line's content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Line {
    /// The main window's number.
    pub main: u32,
    /// The popover's number, or null when it isn't shown.
    pub popover: Option<u32>,
    /// The icon's box: x, y, width, height in points (top-left origin).
    pub icon: Option<[i64; 4]>,
}

/// The line as printed: `k5net-demo ` and one JSON object, on one line.
pub fn line(l: &Line) -> String {
    format!(
        "{LINE_PREFIX}{}",
        serde_json::to_string(l).expect("the demo line serialises")
    )
}

/// A display as Tauri gives it: its position and size in physical pixels, and its scale.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Display {
    /// Physical pixels.
    pub x: f64,
    /// Physical pixels.
    pub y: f64,
    /// Physical pixels.
    pub width: f64,
    /// Physical pixels.
    pub height: f64,
    /// Its scale factor.
    pub scale: f64,
}

/// The icon's box in points from the tray's box in physical pixels. The tray reports
/// its box as points times the scale of the display it is on (and Tauri's displays the
/// same way), so the scale is that of the display whose box holds the icon's corner; the
/// first display's when none does. Rounded outward to whole points, so the box holds the
/// whole icon.
pub fn icon_box(x: f64, y: f64, width: f64, height: f64, displays: &[Display]) -> [i64; 4] {
    let scale_of = |d: &Display| {
        if d.scale.is_finite() && d.scale > 0.0 {
            d.scale
        } else {
            1.0
        }
    };
    let holds = |d: &Display| {
        let s = scale_of(d);
        let (px, py) = (x / s, y / s);
        let (dx, dy, dw, dh) = (d.x / s, d.y / s, d.width / s, d.height / s);
        px >= dx && px < dx + dw && py >= dy && py < dy + dh
    };
    let scale = displays
        .iter()
        .find(|d| holds(d))
        .or(displays.first())
        .map(scale_of)
        .unwrap_or(1.0);
    let (left, top) = ((x / scale).floor(), (y / scale).floor());
    let (right, bottom) = (((x + width) / scale).ceil(), ((y + height) / scale).ceil());
    [
        left as i64,
        top as i64,
        (right - left) as i64,
        (bottom - top) as i64,
    ]
}

/// Sets the app's own appearance on both windows (`--demo-theme`).
pub fn apply_theme(app: &AppHandle, theme: Theme) {
    for label in ["main", "popover"] {
        if let Some(w) = app.get_webview_window(label) {
            let _ = w.set_theme(Some(theme.tauri()));
        }
    }
}

/// Opens the popover under the icon once the windows are up, then prints the line.
pub fn spawn_open(app: AppHandle) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("k5net-app-demo".into())
        .spawn(move || {
            let until = Instant::now() + WAIT;
            let up = || {
                crate::webview_watchdog::has_beaten("main")
                    && crate::webview_watchdog::has_beaten("popover")
                    && app.state::<crate::tray::PopoverFitted>().get()
            };
            while !up() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(100));
            }
            let mut rect = icon_rect(&app);
            while rect.is_none() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(100));
                rect = icon_rect(&app);
            }
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || open_and_say(&handle, rect));
        })
        .map(|_| ())
}

/// The tray icon's box, physical pixels, once the menu bar has placed it.
fn icon_rect(app: &AppHandle) -> Option<Rect> {
    let r = app.tray_by_id(crate::tray::TRAY_ID)?.rect().ok()??;
    let s = r.size.to_physical::<f64>(1.0);
    (s.width > 0.0 && s.height > 0.0).then_some(r)
}

fn displays(app: &AppHandle) -> Vec<Display> {
    app.available_monitors()
        .unwrap_or_default()
        .iter()
        .map(|m| Display {
            x: f64::from(m.position().x),
            y: f64::from(m.position().y),
            width: f64::from(m.size().width),
            height: f64::from(m.size().height),
            scale: m.scale_factor(),
        })
        .collect()
}

/// On the main thread: the popover under the icon, then the line.
fn open_and_say(app: &AppHandle, rect: Option<Rect>) {
    let mut icon = None;
    if let Some(r) = rect {
        crate::tray::show_popover(app, r, false);
        let p = r.position.to_physical::<f64>(1.0);
        let s = r.size.to_physical::<f64>(1.0);
        icon = Some(icon_box(p.x, p.y, s.width, s.height, &displays(app)));
    }
    say(app, icon);
}

#[cfg(target_os = "macos")]
fn say(app: &AppHandle, icon: Option<[i64; 4]>) {
    use std::io::Write;
    let number = |label: &str| {
        app.get_webview_window(label)
            .filter(|w| w.is_visible().unwrap_or(false))
            .and_then(|w| window_number(&w))
    };
    let Some(main) = number("main") else {
        eprintln!("k5net-demo: the main window has no window number");
        return;
    };
    let popover = number("popover");
    let l = Line {
        main,
        popover,
        icon: popover.and(icon),
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line(&l));
    let _ = out.flush();
}

/// Off macOS there are no window-server numbers to give: the line is not printed.
#[cfg(not(target_os = "macos"))]
fn say(_app: &AppHandle, _icon: Option<[i64; 4]>) {}

/// A window's `NSWindow.windowNumber` (its CGWindowID). `None` off the main thread, for a
/// window AppKit doesn't list, or one with no window-server window yet (a number of 0 or
/// less).
#[cfg(target_os = "macos")]
fn window_number(win: &tauri::WebviewWindow) -> Option<u32> {
    crate::appearance::macos::ns_window(win)
        .and_then(|w| u32::try_from(w.windowNumber()).ok())
        .filter(|n| *n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_theme_is_light_or_dark() {
        assert_eq!(Theme::parse("light"), Some(Theme::Light));
        assert_eq!(Theme::parse("dark"), Some(Theme::Dark));
        for bad in ["", "Dark", "auto", "system", "light "] {
            assert_eq!(Theme::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Theme::Light.tauri(), tauri::Theme::Light);
        assert_eq!(Theme::Dark.tauri(), tauri::Theme::Dark);
    }

    /// The line parses as the design's capture script reads it: one line, `k5net-demo `,
    /// then a JSON object with exactly main (a number), popover (a number or null) and
    /// icon (four numbers, or null).
    #[test]
    fn the_line_is_the_prefix_and_one_json_object() {
        let l = Line {
            main: 4242,
            popover: Some(4243),
            icon: Some([1310, 0, 30, 24]),
        };
        let text = line(&l);
        assert_eq!(
            text,
            r#"k5net-demo {"main":4242,"popover":4243,"icon":[1310,0,30,24]}"#
        );
        assert!(!text.contains('\n'));
        let json = text.strip_prefix(LINE_PREFIX).expect("the prefix");
        let v: serde_json::Value = serde_json::from_str(json).expect("one JSON object");
        let o = v.as_object().expect("an object");
        let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["icon", "main", "popover"]);
        assert_eq!(o["main"].as_u64(), Some(4242));
        assert_eq!(o["popover"].as_u64(), Some(4243));
        let icon: Vec<i64> = o["icon"]
            .as_array()
            .expect("four numbers")
            .iter()
            .map(|n| n.as_i64().expect("a whole number"))
            .collect();
        assert_eq!(icon, [1310, 0, 30, 24]);

        let none = line(&Line {
            main: 7,
            popover: None,
            icon: None,
        });
        assert_eq!(none, r#"k5net-demo {"main":7,"popover":null,"icon":null}"#);
        let v: serde_json::Value =
            serde_json::from_str(none.strip_prefix(LINE_PREFIX).unwrap()).expect("one JSON object");
        assert!(v["popover"].is_null() && v["icon"].is_null());
    }

    fn retina() -> Display {
        // A 1512 by 982 point display at 2x.
        Display {
            x: 0.0,
            y: 0.0,
            width: 3024.0,
            height: 1964.0,
            scale: 2.0,
        }
    }

    fn external() -> Display {
        // A 2560 by 1440 point display at 1x, to the right.
        Display {
            x: 1512.0,
            y: 0.0,
            width: 2560.0,
            height: 1440.0,
            scale: 1.0,
        }
    }

    #[test]
    fn the_icon_box_is_in_points_with_the_icon_s_own_display_scale() {
        // 2x: the tray says 2620,0 by 60x48 pixels: 1310,0 by 30x24 points.
        assert_eq!(
            icon_box(2620.0, 0.0, 60.0, 48.0, &[retina()]),
            [1310, 0, 30, 24]
        );
        // The same icon on the 1x display beside it stays in its own points.
        assert_eq!(
            icon_box(3800.0, 0.0, 30.0, 24.0, &[retina(), external()]),
            [3800, 0, 30, 24]
        );
        // A half-point edge rounds outward, so the box holds the whole icon.
        assert_eq!(
            icon_box(2621.0, 1.0, 59.0, 46.0, &[retina()]),
            [1310, 0, 30, 24]
        );
        // No display known: points are pixels.
        assert_eq!(icon_box(10.0, 0.0, 30.0, 24.0, &[]), [10, 0, 30, 24]);
    }
}
