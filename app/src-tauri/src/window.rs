//! The main window's frame: its first-launch size and position, and the rules that
//! keep a frame on a current display.
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/window.rs` at tag v0.46.19 (cb8e62bb),
//! MIT License (`app/NOTICE-K2.md`): the frame rules and their tests are K2's. K2 saved
//! and restored the frame through its daemon; k5net's app keeps no state of its own in
//! this slice, so every launch opens at the default (`apply_default_frame`).
//!
//! Saved frames and monitor rects are physical pixels; the size rules (minimum,
//! first-launch default) are logical points, converted with each monitor's scale factor.

use tauri::{Manager, PhysicalPosition, PhysicalSize};

/// Minimum window size, logical points (matches tauri.conf.json).
pub const MIN_WIDTH: u32 = 720;
/// See [`MIN_WIDTH`].
pub const MIN_HEIGHT: u32 = 520;
/// First-launch size, logical points.
pub const DEFAULT_WIDTH: u32 = 960;
/// See [`DEFAULT_WIDTH`].
pub const DEFAULT_HEIGHT: u32 = 680;
/// The default never takes more than this share of the work area.
const DEFAULT_MAX_SHARE: f64 = 0.85;

/// A saved frame (none is saved in this slice; the rules take one).
#[derive(Debug, Clone)]
pub struct WindowState {
    /// Physical pixels.
    pub x: i32,
    /// Physical pixels.
    pub y: i32,
    /// Physical pixels.
    pub width: u32,
    /// Physical pixels.
    pub height: u32,
    /// Whether it was maximized.
    pub is_maximized: bool,
}

/// A display's work area (screen minus menu bar / dock / taskbar), in physical pixels
/// (same space as `outer_position` / `outer_size`), plus the display's scale factor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MonitorRect {
    /// Physical pixels.
    pub x: i32,
    /// Physical pixels.
    pub y: i32,
    /// Physical pixels.
    pub width: u32,
    /// Physical pixels.
    pub height: u32,
    /// The display's scale factor.
    pub scale: f64,
}

/// A window's frame, physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFrame {
    /// Physical pixels.
    pub x: i32,
    /// Physical pixels.
    pub y: i32,
    /// Physical pixels.
    pub width: u32,
    /// Physical pixels.
    pub height: u32,
    /// Whether it is maximized.
    pub is_maximized: bool,
}

/// Puts the main window at its first-launch frame on the primary display.
pub fn apply_default_frame(app: &tauri::AppHandle) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    let frame = resolve_window_frame(None, &monitor_rects(app));
    let _ = win.set_position(PhysicalPosition::new(frame.x, frame.y));
    let _ = win.set_size(PhysicalSize::new(frame.width, frame.height));
}

fn monitor_rects(app: &tauri::AppHandle) -> Vec<MonitorRect> {
    let mut out = Vec::new();
    if let Ok(Some(primary)) = app.primary_monitor() {
        out.push(monitor_to_rect(&primary));
    }
    if let Ok(all) = app.available_monitors() {
        for mon in all {
            let r = monitor_to_rect(&mon);
            if !out.iter().any(|e| e == &r) {
                out.push(r);
            }
        }
    }
    out
}

fn monitor_to_rect(mon: &tauri::Monitor) -> MonitorRect {
    let work = mon.work_area();
    let (pos, size) = if work.size.width > 0 && work.size.height > 0 {
        (work.position, work.size)
    } else {
        (*mon.position(), *mon.size())
    };
    MonitorRect {
        x: pos.x,
        y: pos.y,
        width: size.width,
        height: size.height,
        scale: mon.scale_factor(),
    }
}

/// Minimum on-screen slice, logical points — a title-bar peek at the
/// bezel is a sliver, not a usable restore.
const MIN_VISIBLE_WIDTH: u32 = 400;
const MIN_VISIBLE_HEIGHT: u32 = 300;

fn scale_of(m: &MonitorRect) -> f64 {
    if m.scale.is_finite() && m.scale > 0.0 {
        m.scale
    } else {
        1.0
    }
}

fn to_physical(logical: u32, scale: f64) -> u32 {
    (logical as f64 * scale).round() as u32
}

/// Physical → logical with one point of slack, so a minimum-size window
/// saved on a fractional scale (rounded down a pixel) still counts as
/// minimum size.
fn to_logical_ceil(physical: u32, scale: f64) -> u32 {
    ((physical as f64 + 1.0) / scale).floor() as u32
}

#[allow(clippy::too_many_arguments)]
fn intersection_size(
    ax: i32,
    ay: i32,
    aw: u32,
    ah: u32,
    bx: i32,
    by: i32,
    bw: u32,
    bh: u32,
) -> (u32, u32) {
    let ax2 = ax as i64 + aw as i64;
    let ay2 = ay as i64 + ah as i64;
    let bx2 = bx as i64 + bw as i64;
    let by2 = by as i64 + bh as i64;
    let x1 = (ax as i64).max(bx as i64);
    let y1 = (ay as i64).max(by as i64);
    let x2 = ax2.min(bx2);
    let y2 = ay2.min(by2);
    if x2 <= x1 || y2 <= y1 {
        return (0, 0);
    }
    ((x2 - x1) as u32, (y2 - y1) as u32)
}

/// The monitor holding the largest visible part of the rect, if that
/// part is a real chunk of window (not a few pixels at the edge).
fn usable_monitor(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    monitors: &[MonitorRect],
) -> Option<&MonitorRect> {
    monitors
        .iter()
        .filter_map(|m| {
            let (vw, vh) = intersection_size(x, y, width, height, m.x, m.y, m.width, m.height);
            let s = scale_of(m);
            let enough =
                vw >= to_physical(MIN_VISIBLE_WIDTH, s) && vh >= to_physical(MIN_VISIBLE_HEIGHT, s);
            enough.then_some((m, vw as u64 * vh as u64))
        })
        .max_by_key(|(_, area)| *area)
        .map(|(m, _)| m)
}

/// True when the window is at least the minimum size and a real chunk of
/// it sits on a current display. Sizes compare in logical points.
pub fn frame_is_usable(x: i32, y: i32, width: u32, height: u32, monitors: &[MonitorRect]) -> bool {
    if monitors.is_empty() {
        return width >= MIN_WIDTH && height >= MIN_HEIGHT;
    }
    let Some(m) = usable_monitor(x, y, width, height, monitors) else {
        return false;
    };
    let s = scale_of(m);
    to_logical_ceil(width, s) >= MIN_WIDTH && to_logical_ceil(height, s) >= MIN_HEIGHT
}

/// First-launch / new-window size in logical points for a work area of
/// `work_width`×`work_height` logical points: 960×680, but at most 85%
/// of the work area, and never under the minimum.
pub fn default_logical_size(work_width: f64, work_height: f64) -> (u32, u32) {
    let cap = |work: f64| (work * DEFAULT_MAX_SHARE).floor().max(0.0) as u32;
    let width = DEFAULT_WIDTH.min(cap(work_width)).max(MIN_WIDTH);
    let height = DEFAULT_HEIGHT.min(cap(work_height)).max(MIN_HEIGHT);
    (width, height)
}

fn default_frame(monitors: &[MonitorRect]) -> WindowFrame {
    let Some(m) = monitors.first() else {
        return WindowFrame {
            x: 80,
            y: 60,
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            is_maximized: false,
        };
    };
    let s = scale_of(m);
    let (lw, lh) = default_logical_size(m.width as f64 / s, m.height as f64 / s);
    let width = to_physical(lw, s);
    let height = to_physical(lh, s);
    WindowFrame {
        x: m.x + (m.width as i32 - width as i32) / 2,
        y: m.y + (m.height as i32 - height as i32) / 2,
        width,
        height,
        is_maximized: false,
    }
}

/// Clamp one axis of a window into `[start, start + span)`: shrink to the
/// span, then shift so the whole window is inside.
fn clamp_axis(pos: i32, len: u32, start: i32, span: u32) -> (i32, u32) {
    let len = len.min(span);
    let max_pos = start as i64 + span as i64 - len as i64;
    let pos = (pos as i64).clamp(start as i64, max_pos) as i32;
    (pos, len)
}

/// Pick the main window's frame. No saved frame (first launch) → the
/// centered default. A saved frame keeps its size and position, a small
/// one too, and is pulled into the work area of the display it is on: a
/// size larger than that display is shrunk to fit, an edge hanging off
/// screen is moved back in. A frame that is off every display moves to
/// the primary display. A saved size under the minimum cannot come from
/// a person (the window enforces the minimum), so it gets the default.
pub fn resolve_window_frame(saved: Option<&WindowState>, monitors: &[MonitorRect]) -> WindowFrame {
    let default = default_frame(monitors);
    let Some(saved) = saved else {
        return default;
    };
    let with_max = |mut f: WindowFrame| {
        f.is_maximized = saved.is_maximized;
        f
    };
    let Some(primary) = monitors.first() else {
        if saved.width >= MIN_WIDTH && saved.height >= MIN_HEIGHT {
            return WindowFrame {
                x: saved.x,
                y: saved.y,
                width: saved.width,
                height: saved.height,
                is_maximized: saved.is_maximized,
            };
        }
        return with_max(default);
    };

    let on = usable_monitor(saved.x, saved.y, saved.width, saved.height, monitors);
    let target = on.unwrap_or(primary);
    let s = scale_of(target);
    if to_logical_ceil(saved.width, s) < MIN_WIDTH || to_logical_ceil(saved.height, s) < MIN_HEIGHT
    {
        return with_max(default);
    }

    let (x, y) = match on {
        Some(_) => (saved.x, saved.y),
        // Off every display: center on the primary one.
        None => (
            target.x + (target.width as i32 - saved.width as i32) / 2,
            target.y + (target.height as i32 - saved.height as i32) / 2,
        ),
    };
    let (x, width) = clamp_axis(x, saved.width, target.x, target.width);
    let (y, height) = clamp_axis(y, saved.height, target.y, target.height);
    WindowFrame {
        x,
        y,
        width,
        height,
        is_maximized: saved.is_maximized,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 14" laptop work area at 2x: 1512×945 points under a 37-point menu bar.
    fn retina_laptop() -> MonitorRect {
        MonitorRect {
            x: 0,
            y: 74,
            width: 3024,
            height: 1890,
            scale: 2.0,
        }
    }

    /// 1x laptop work area, 1512×982.
    fn laptop() -> MonitorRect {
        MonitorRect {
            x: 0,
            y: 0,
            width: 1512,
            height: 982,
            scale: 1.0,
        }
    }

    /// 1x external display to the right of `laptop()`.
    fn external() -> MonitorRect {
        MonitorRect {
            x: 1512,
            y: 0,
            width: 2560,
            height: 1440,
            scale: 1.0,
        }
    }

    /// Small 1x display: 1024×700 work area.
    fn small() -> MonitorRect {
        MonitorRect {
            x: 0,
            y: 0,
            width: 1024,
            height: 700,
            scale: 1.0,
        }
    }

    fn saved(x: i32, y: i32, width: u32, height: u32) -> WindowState {
        WindowState {
            x,
            y,
            width,
            height,
            is_maximized: false,
        }
    }

    fn inside(f: &WindowFrame, m: &MonitorRect) -> bool {
        f.x >= m.x
            && f.y >= m.y
            && f.x as i64 + f.width as i64 <= m.x as i64 + m.width as i64
            && f.y as i64 + f.height as i64 <= m.y as i64 + m.height as i64
    }

    #[test]
    fn first_launch_on_retina_opens_comfortable_not_minimum() {
        // Applying the default as physical pixels on a 2x display gave a
        // window half the size in points, which the minimum then clamped.
        let m = retina_laptop();
        let f = resolve_window_frame(None, &[m]);
        assert_eq!(
            (f.width, f.height),
            (960 * 2, 680 * 2),
            "in points, not pixels"
        );
        assert_eq!(f.x, (3024 - 1920) / 2);
        assert_eq!(f.y, 74 + (1890 - 1360) / 2);
        assert!(inside(&f, &m));
        assert!(!f.is_maximized);
    }

    #[test]
    fn first_launch_on_a_large_display_uses_the_full_default() {
        let f = resolve_window_frame(None, &[external()]);
        assert_eq!((f.width, f.height), (DEFAULT_WIDTH, DEFAULT_HEIGHT));
        assert_eq!(f.x, 1512 + (2560 - 960) / 2);
        assert_eq!(f.y, (1440 - 680) / 2);
    }

    #[test]
    fn first_launch_on_a_small_display_takes_85_percent() {
        let f = resolve_window_frame(None, &[small()]);
        assert_eq!((f.width, f.height), (870, 595), "85% of 1024×700");
        assert!(inside(&f, &small()));
        assert_eq!(default_logical_size(1100.0, 900.0), (935, 680));
        assert_eq!(
            default_logical_size(2560.0, 1440.0),
            (DEFAULT_WIDTH, DEFAULT_HEIGHT)
        );
    }

    #[test]
    fn keeps_a_valid_saved_frame() {
        let s = saved(100, 80, 1200, 800);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.x, f.y, f.width, f.height), (100, 80, 1200, 800));
    }

    #[test]
    fn keeps_a_saved_minimum_size_window_on_retina() {
        // 720×520 points, the smallest a person can make it, at 2x.
        let s = saved(200, 300, 1440, 1040);
        let f = resolve_window_frame(Some(&s), &[retina_laptop()]);
        assert_eq!((f.x, f.y, f.width, f.height), (200, 300, 1440, 1040));
        assert!(frame_is_usable(200, 300, 1440, 1040, &[retina_laptop()]));
    }

    #[test]
    fn keeps_a_saved_minimum_size_window_on_1x() {
        let s = saved(40, 40, 720, 520);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.x, f.y, f.width, f.height), (40, 40, 720, 520));
    }

    #[test]
    fn saved_size_under_the_minimum_uses_the_default() {
        let s = saved(10, 10, 200, 120);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!(f, resolve_window_frame(None, &[laptop()]));
        // 1000×700 physical is 500×350 points at 2x: not a size a person can pick.
        let s = saved(10, 80, 1000, 700);
        let f = resolve_window_frame(Some(&s), &[retina_laptop()]);
        assert_eq!(f, resolve_window_frame(None, &[retina_laptop()]));
    }

    #[test]
    fn maximized_only_row_uses_the_default_and_stays_maximized() {
        let s = WindowState {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            is_maximized: true,
        };
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert!(f.is_maximized);
        assert_eq!((f.width, f.height), (DEFAULT_WIDTH, DEFAULT_HEIGHT));
    }

    #[test]
    fn saved_size_larger_than_the_display_is_shrunk_into_view() {
        let s = saved(-200, -50, 2560, 1440);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.x, f.y, f.width, f.height), (0, 0, 1512, 982));
    }

    #[test]
    fn edge_hanging_off_screen_is_moved_back_in() {
        let s = saved(700, 400, 1200, 800);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.width, f.height), (1200, 800));
        assert_eq!((f.x, f.y), (1512 - 1200, 982 - 800));
    }

    #[test]
    fn offscreen_saved_position_recenters_keeping_size() {
        let s = saved(8000, 40, 1200, 800);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.width, f.height), (1200, 800));
        assert_eq!((f.x, f.y), ((1512 - 1200) / 2, (982 - 800) / 2));
    }

    #[test]
    fn unplugged_external_display_recenters_on_laptop() {
        let s = saved(1800, 100, 1400, 900);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.width, f.height), (1400, 900));
        assert!(inside(&f, &laptop()));
    }

    #[test]
    fn dual_display_keeps_window_on_external() {
        let s = saved(1700, 80, 1400, 900);
        let f = resolve_window_frame(Some(&s), &[laptop(), external()]);
        assert_eq!((f.x, f.y, f.width, f.height), (1700, 80, 1400, 900));
    }

    #[test]
    fn sliver_on_the_right_edge_recenters() {
        // 32px of a 1200-wide window on a 1512 display.
        let s = saved(1480, 80, 1200, 800);
        let f = resolve_window_frame(Some(&s), &[laptop()]);
        assert_eq!((f.width, f.height), (1200, 800));
        assert!(inside(&f, &laptop()));
    }

    #[test]
    fn frame_is_usable_rejects_tiny_and_offscreen() {
        let m = [laptop()];
        assert!(!frame_is_usable(10, 10, 200, 100, &m));
        assert!(!frame_is_usable(9000, 10, 1200, 800, &m));
        assert!(frame_is_usable(40, 40, 1200, 800, &m));
        // 1200×800 physical is 600×400 points at 2x: under the minimum.
        assert!(!frame_is_usable(40, 80, 1200, 800, &[retina_laptop()]));
    }

    #[test]
    fn config_sizes_match_the_constants() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json parses");
        let main = &conf["app"]["windows"][0];
        assert_eq!(main["label"], "main");
        assert_eq!(main["width"].as_u64(), Some(DEFAULT_WIDTH as u64));
        assert_eq!(main["height"].as_u64(), Some(DEFAULT_HEIGHT as u64));
        assert_eq!(main["minWidth"].as_u64(), Some(MIN_WIDTH as u64));
        assert_eq!(main["minHeight"].as_u64(), Some(MIN_HEIGHT as u64));
    }
}
