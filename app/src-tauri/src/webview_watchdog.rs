//! The webview watchdog: a window whose page stopped running is reloaded.
//!
//! Adapted from K2 (Alakazam Labs), `src-tauri/src/webview_watchdog.rs` at tag v0.46.19
//! (cb8e62bb), MIT License (`app/NOTICE-K2.md`): the heartbeat, the probe, the decision
//! and the tick, with K2's tests. A WKWebView (or WebKitGTK) page can stop running JS at
//! launch or after the machine sleeps; the page reads as broken, and recovery must come
//! from Rust. Each page calls `renderer_heartbeat` when its bundle runs and every ~3 s;
//! a window silent past the threshold is probed with an eval, and reloaded only when
//! the probe goes unanswered. A hidden window is never reloaded (its timers are
//! throttled), and reloads are capped per episode and per hour.
//!
//! What k5net leaves out of K2's: the re-navigation to a captured app URL and the error
//! sheet (a native reload only; giving up is logged to standard error), and the per-user
//! log file (k5net's app writes nothing under the home directory).
//!
//! Wall-clock millis (SystemTime, not Instant) so a long sleep counts as elapsed time.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// A window's last sign of life: when, and whether the page said it was visible
/// (`document.visibilityState === 'visible'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Beat {
    pub at_ms: u64,
    pub visible: bool,
}

static WINDOW_BEATS: Mutex<Option<HashMap<String, Beat>>> = Mutex::new(None);

fn with_map<V, T>(
    m: &Mutex<Option<HashMap<String, V>>>,
    f: impl FnOnce(&mut HashMap<String, V>) -> T,
) -> T {
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Default::default))
}

fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn stamp_beat(label: &str, visible: bool) {
    with_map(&WINDOW_BEATS, |m| {
        m.insert(
            label.to_string(),
            Beat {
                at_ms: now_unix_millis(),
                visible,
            },
        )
    });
}

/// The page's heartbeat: called when its bundle runs, then every ~3 s and on each
/// visibility change. Stamps the calling window (Tauri passes it).
#[tauri::command]
pub fn renderer_heartbeat(window: tauri::WebviewWindow, visible: Option<bool>) {
    stamp_beat(window.label(), visible.unwrap_or(true));
}

/// Whether the window's page has run (it has sent a heartbeat): demo mode waits for both
/// pages before it says the windows are up (`demo`).
pub(crate) fn has_beaten(label: &str) -> bool {
    with_map(&WINDOW_BEATS, |m| m.contains_key(label))
}

/// The eval probe. The page sets `window.__k5RendererAlive` when its bundle runs, so a
/// page whose bundle never ran answers `k5-no-app` and is still reloaded.
pub(crate) const PROBE_JS: &str =
    "(window.__k5RendererAlive === true ? 'k5-pong:' + document.visibilityState : 'k5-no-app')";

/// The probe's answer as wry hands it back (the JSON of the result; an empty string
/// when the eval failed). `Some(visible)` when the page answered, `None` otherwise.
pub(crate) fn parse_probe_answer(result: &str) -> Option<bool> {
    let s = result.trim();
    let s = s
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s);
    s.strip_prefix("k5-pong:").map(|v| v == "visible")
}

/// The windows the watchdog guards: the main window and the popover.
pub(crate) fn is_watched_window(label: &str) -> bool {
    label == "main" || label == "popover"
}

/// The watchdog's thresholds. One set in production (`LIMITS`); tests pass
/// the same values so the walk-throughs below match the shipped timing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// A visible page silent this long is stale. It beats every ~3 s, so
    /// 9 s tolerates two missed beats of ordinary main-thread jank.
    pub stale_ms: u64,
    /// The same for a page whose last beat said it was hidden: WebKit
    /// throttles a hidden page's timers, so its beats can be far apart.
    pub hidden_stale_ms: u64,
    /// Stale ticks before the probe goes out (the probe itself is the
    /// real confirmation; this absorbs one tick of jitter).
    pub min_stale_streak: u32,
    /// How long an unanswered probe waits before a reload (one tick).
    pub probe_wait_ms: u64,
    /// Reloads per stale episode before giving up (error sheet).
    pub max_reloads: u32,
    /// Reloads per window per rolling hour, whatever the episode.
    pub max_reloads_per_hour: u32,
    /// A gap this long between ticks means the Mac slept (or the shell was
    /// suspended): every window's clock restarts.
    pub wake_gap_ms: u64,
}

pub(crate) const TICK_MS: u64 = 3_000;

pub(crate) const LIMITS: Limits = Limits {
    stale_ms: 9_000,
    hidden_stale_ms: 60_000,
    min_stale_streak: 1,
    probe_wait_ms: 2_500,
    max_reloads: 3,
    max_reloads_per_hour: 6,
    wake_gap_ms: 20_000,
};

const HOUR_MS: u64 = 3_600_000;

/// What to do with one window this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WatchdogAction {
    /// The renderer beat since its clock last restarted — reset, keep
    /// watching.
    Healthy,
    /// No beat since the clock restarted (launch, shown again, woke, just
    /// reloaded), but inside the threshold: wait, and keep the episode's
    /// counts (a grace is not a recovery).
    Grace,
    /// The shell says the window is hidden or minimised: its timers are
    /// throttled, so silence means nothing. Never reloaded.
    Paused,
    /// Stale but not yet confirmed, or a probe is still in flight.
    Watch,
    /// Stale and confirmed — send the eval probe.
    Probe,
    /// Stale, the probe went unanswered, budget remains — reload now.
    Reload,
    /// Stale, probe unanswered, the episode's budget is spent — give up +
    /// error sheet (once per episode).
    GiveUp,
    /// Stale, probe unanswered, but the window already had
    /// `max_reloads_per_hour` reloads this hour — don't reload (said once).
    Capped,
}

/// Everything the decision looks at for one window. Plain values, so the
/// rules are unit-tested without a webview.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WatchInput {
    /// The shell (not the page) says the window is hidden or minimised.
    pub natively_hidden: bool,
    /// The page's last beat said `document.visibilityState` was not visible.
    pub renderer_hidden: bool,
    /// Since the last beat, or since the window's clock restarted (first
    /// seen, shown again, woke from sleep, reloaded), whichever is later.
    pub silent_ms: u64,
    /// The last beat is no older than the clock's restart.
    pub beat_since_clock_restart: bool,
    pub stale_streak: u32,
    /// How long an unanswered probe has been out (None = no probe out, or
    /// it was answered).
    pub probe_pending_ms: Option<u64>,
    pub reloads_in_episode: u32,
    pub reloads_last_hour: u32,
}

/// The watchdog's rules for one window, in order:
/// 1. hidden or minimised (by the shell) → never reload;
/// 2. inside the threshold (9 s; 60 s when the page said it was hidden) →
///    healthy if it beat since its clock restarted, else grace;
/// 3. not stale for `min_stale_streak` ticks yet → watch;
/// 4. no probe out → probe; probe younger than a tick → watch;
/// 5. probe unanswered → reload, unless the episode budget (give up) or
///    the hourly cap is spent.
pub(crate) fn watchdog_decision(i: &WatchInput, l: &Limits) -> WatchdogAction {
    if i.natively_hidden {
        return WatchdogAction::Paused;
    }
    let threshold = if i.renderer_hidden {
        l.hidden_stale_ms
    } else {
        l.stale_ms
    };
    if i.silent_ms <= threshold {
        return if i.beat_since_clock_restart {
            WatchdogAction::Healthy
        } else {
            WatchdogAction::Grace
        };
    }
    if i.stale_streak < l.min_stale_streak {
        return WatchdogAction::Watch;
    }
    match i.probe_pending_ms {
        None => return WatchdogAction::Probe,
        Some(waited) if waited < l.probe_wait_ms => return WatchdogAction::Watch,
        Some(_) => {}
    }
    if i.reloads_in_episode >= l.max_reloads {
        WatchdogAction::GiveUp
    } else if i.reloads_last_hour >= l.max_reloads_per_hour {
        WatchdogAction::Capped
    } else {
        WatchdogAction::Reload
    }
}

/// One window's watchdog state.
#[derive(Debug, Default)]
pub(crate) struct WindowWatch {
    /// Staleness is measured from no earlier than this: when the watchdog
    /// first saw the window (launch grace), when it was last shown again,
    /// the last wake from sleep, or the last reload (the reloaded page gets
    /// the same grace as a launch).
    pub clock_floor_ms: u64,
    natively_hidden: bool,
    stale_streak: u32,
    probe_sent_ms: Option<u64>,
    reloads: u32,
    reload_times: VecDeque<u64>,
    gave_up: bool,
    capped: bool,
}

impl WindowWatch {
    pub(crate) fn new(now: u64) -> Self {
        WindowWatch {
            clock_floor_ms: now,
            ..Default::default()
        }
    }
}

/// An open window as the thread sees it this tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenWindow {
    pub label: String,
    /// `!is_visible() || is_minimized()` from the shell.
    pub natively_hidden: bool,
}

/// What to do with one window this tick.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct WindowTick {
    pub label: String,
    pub action: WatchdogAction,
    /// Reloads in this stale episode before the tick (for the
    /// "recovered after N reloads" line).
    pub reloads_before: u32,
    /// The window's reloads in the last hour, this tick's included.
    pub reloads_last_hour: u32,
}

/// One watchdog tick over every open window. Pure (no webviews): a beating
/// window is never touched while a silent one is probed and then reloaded;
/// closed windows are forgotten; GiveUp and Capped are said once.
/// `woke` = the gap since the last tick says the Mac slept.
pub(crate) fn watchdog_tick(
    now: u64,
    open: &[OpenWindow],
    beats: &HashMap<String, Beat>,
    states: &mut HashMap<String, WindowWatch>,
    woke: bool,
    limits: &Limits,
) -> Vec<WindowTick> {
    states.retain(|label, _| open.iter().any(|w| w.label == *label));
    let mut out = Vec::new();
    for w in open.iter().filter(|w| is_watched_window(&w.label)) {
        let st = states
            .entry(w.label.clone())
            .or_insert_with(|| WindowWatch {
                natively_hidden: w.natively_hidden,
                ..WindowWatch::new(now)
            });
        // Just woke, or just shown again: the page's timers need a moment
        // to come back, so its silence starts counting now.
        if woke || (st.natively_hidden && !w.natively_hidden) {
            st.clock_floor_ms = now;
            st.stale_streak = 0;
            st.probe_sent_ms = None;
        }
        st.natively_hidden = w.natively_hidden;
        while st
            .reload_times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= HOUR_MS)
        {
            st.reload_times.pop_front();
        }
        let beat = beats.get(&w.label).copied();
        let last_beat = beat.map_or(0, |b| b.at_ms);
        let input = WatchInput {
            natively_hidden: w.natively_hidden,
            renderer_hidden: beat.is_some_and(|b| !b.visible),
            silent_ms: now.saturating_sub(last_beat.max(st.clock_floor_ms)),
            beat_since_clock_restart: beat.is_some_and(|b| b.at_ms >= st.clock_floor_ms),
            stale_streak: st.stale_streak,
            probe_pending_ms: st
                .probe_sent_ms
                .filter(|sent| last_beat < *sent)
                .map(|sent| now.saturating_sub(sent)),
            reloads_in_episode: st.reloads,
            reloads_last_hour: st.reload_times.len() as u32,
        };
        let reloads_before = st.reloads;
        let mut action = watchdog_decision(&input, limits);
        match action {
            WatchdogAction::Healthy => {
                st.stale_streak = 0;
                st.probe_sent_ms = None;
                st.reloads = 0;
                st.gave_up = false;
                st.capped = false;
            }
            WatchdogAction::Grace | WatchdogAction::Paused => {
                st.stale_streak = 0;
                st.probe_sent_ms = None;
            }
            WatchdogAction::Watch => st.stale_streak += 1,
            WatchdogAction::Probe => {
                st.stale_streak += 1;
                st.probe_sent_ms = Some(now);
            }
            WatchdogAction::Reload => {
                st.clock_floor_ms = now;
                st.stale_streak = 0;
                st.probe_sent_ms = None;
                st.reloads += 1;
                st.reload_times.push_back(now);
                st.capped = false;
            }
            WatchdogAction::GiveUp => {
                if st.gave_up {
                    action = WatchdogAction::Watch;
                } else {
                    st.gave_up = true;
                }
            }
            WatchdogAction::Capped => {
                if st.capped {
                    action = WatchdogAction::Watch;
                } else {
                    st.capped = true;
                }
            }
        }
        out.push(WindowTick {
            label: w.label.clone(),
            action,
            reloads_before,
            reloads_last_hour: st.reload_times.len() as u32,
        });
    }
    out
}

/// Starts the watchdog thread.
pub(crate) fn spawn(app: &tauri::App) {
    use tauri::Manager;
    let handle = app.handle().clone();
    let mut states: HashMap<String, WindowWatch> = Default::default();
    std::thread::spawn(move || {
        let limits = LIMITS;
        let max_reloads = limits.max_reloads;
        let mut last_tick: Option<u64> = None;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(TICK_MS));
            let windows: Vec<(String, tauri::WebviewWindow)> = handle
                .webview_windows()
                .into_iter()
                .filter(|(label, _)| is_watched_window(label))
                .collect();
            let open: Vec<OpenWindow> = windows
                .iter()
                .map(|(label, win)| OpenWindow {
                    label: label.clone(),
                    // An error reads as visible: watch it.
                    natively_hidden: !win.is_visible().unwrap_or(true)
                        || win.is_minimized().unwrap_or(false),
                })
                .collect();
            let beats = with_map(&WINDOW_BEATS, |m| {
                m.retain(|label, _| open.iter().any(|w| w.label == *label));
                m.clone()
            });
            let now = now_unix_millis();
            let woke = last_tick.is_some_and(|t| now.saturating_sub(t) > limits.wake_gap_ms);
            last_tick = Some(now);
            let plan = watchdog_tick(now, &open, &beats, &mut states, woke, &limits);
            for tick in plan {
                let Some((_, win)) = windows.iter().find(|(l, _)| *l == tick.label) else {
                    continue;
                };
                let label = tick.label.as_str();
                let reloads =
                    tick.reloads_before + u32::from(tick.action == WatchdogAction::Reload);
                match tick.action {
                    WatchdogAction::Healthy => {
                        if tick.reloads_before > 0 {
                            eprintln!(
                                "k5net-app: webview {label}: recovered after {} reload(s)",
                                tick.reloads_before
                            );
                        }
                    }
                    WatchdogAction::Grace | WatchdogAction::Paused | WatchdogAction::Watch => {}
                    WatchdogAction::Probe => {
                        let probe_label = label.to_string();
                        if let Err(e) = win.eval_with_callback(PROBE_JS, move |result| {
                            if let Some(visible) = parse_probe_answer(&result) {
                                stamp_beat(&probe_label, visible);
                            }
                        }) {
                            eprintln!("k5net-app: webview {label}: probe failed: {e}");
                        }
                    }
                    WatchdogAction::Reload => {
                        let outcome = match win.reload() {
                            Ok(()) => "ok".to_string(),
                            Err(e) => format!("err: {e}"),
                        };
                        eprintln!(
                            "k5net-app: webview {label}: silent and the probe unanswered; reload \
                             {reloads}/{max_reloads} ({}/{} this hour) -> {outcome}",
                            tick.reloads_last_hour, limits.max_reloads_per_hour
                        );
                    }
                    WatchdogAction::Capped => eprintln!(
                        "k5net-app: webview {label}: silent, but {} reloads already this hour",
                        limits.max_reloads_per_hour
                    ),
                    WatchdogAction::GiveUp => eprintln!(
                        "k5net-app: webview {label}: still silent after {max_reloads} reloads; \
                         giving up"
                    ),
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use WatchdogAction::*;

    fn win(label: &str) -> OpenWindow {
        OpenWindow {
            label: label.to_string(),
            natively_hidden: false,
        }
    }

    fn hidden_win(label: &str) -> OpenWindow {
        OpenWindow {
            label: label.to_string(),
            natively_hidden: true,
        }
    }

    fn beat(at_ms: u64, visible: bool) -> Beat {
        Beat { at_ms, visible }
    }

    fn action_of(plan: &[WindowTick], label: &str) -> WatchdogAction {
        plan.iter()
            .find(|t| t.label == label)
            .map(|t| t.action)
            .unwrap_or_else(|| panic!("no tick for {label}: {plan:?}"))
    }

    /// `ticks` ticks every TICK_MS from `start` with no new beats; each
    /// tick's action for `label`.
    fn walk(
        label: &str,
        open: &[OpenWindow],
        start: u64,
        ticks: u64,
        states: &mut HashMap<String, WindowWatch>,
        beats: &HashMap<String, Beat>,
    ) -> Vec<WatchdogAction> {
        (0..ticks)
            .map(|i| {
                action_of(
                    &watchdog_tick(start + i * TICK_MS, open, beats, states, false, &LIMITS),
                    label,
                )
            })
            .collect()
    }

    // ── the pure decision ──────────────────────────────────────────────

    fn stale_visible() -> WatchInput {
        WatchInput {
            silent_ms: 30_000,
            stale_streak: 5,
            beat_since_clock_restart: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_natively_hidden_or_minimised_window_is_never_reloaded() {
        for probe in [None, Some(0), Some(60_000)] {
            let i = WatchInput {
                natively_hidden: true,
                probe_pending_ms: probe,
                silent_ms: 10 * HOUR_MS,
                ..stale_visible()
            };
            assert_eq!(watchdog_decision(&i, &LIMITS), Paused, "{i:?}");
        }
    }

    #[test]
    fn a_page_that_said_it_is_hidden_gets_the_long_threshold() {
        let i = WatchInput {
            renderer_hidden: true,
            silent_ms: 59_000,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Healthy);
        let i = WatchInput {
            renderer_hidden: false,
            silent_ms: 59_000,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Probe);
        // Past the long threshold it is probed, not reloaded.
        let i = WatchInput {
            renderer_hidden: true,
            silent_ms: 61_000,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Probe);
    }

    #[test]
    fn visible_and_stale_is_probed_before_any_reload() {
        assert_eq!(watchdog_decision(&stale_visible(), &LIMITS), Probe);
        // A probe younger than a tick: wait for its answer.
        let i = WatchInput {
            probe_pending_ms: Some(1_000),
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Watch);
    }

    #[test]
    fn visible_and_stale_with_an_unanswered_probe_reloads() {
        let i = WatchInput {
            probe_pending_ms: Some(3_000),
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Reload);
    }

    #[test]
    fn stale_below_the_streak_only_watches() {
        for streak in 0..LIMITS.min_stale_streak {
            let i = WatchInput {
                stale_streak: streak,
                ..stale_visible()
            };
            assert_eq!(watchdog_decision(&i, &LIMITS), Watch, "streak {streak}");
        }
    }

    #[test]
    fn fresh_beat_is_healthy_and_grace_is_not_a_recovery() {
        let i = WatchInput {
            silent_ms: 2_000,
            stale_streak: 9,
            probe_pending_ms: Some(9_000),
            reloads_in_episode: 3,
            reloads_last_hour: 6,
            beat_since_clock_restart: true,
            ..Default::default()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Healthy);
        let i = WatchInput {
            beat_since_clock_restart: false,
            ..i
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Grace);
    }

    #[test]
    fn episode_budget_gives_up_and_the_hourly_cap_holds() {
        let i = WatchInput {
            probe_pending_ms: Some(3_000),
            reloads_in_episode: 3,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), GiveUp);
        let i = WatchInput {
            probe_pending_ms: Some(3_000),
            reloads_last_hour: 6,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Capped);
        let i = WatchInput {
            probe_pending_ms: Some(3_000),
            reloads_last_hour: 5,
            ..stale_visible()
        };
        assert_eq!(watchdog_decision(&i, &LIMITS), Reload);
    }

    #[test]
    fn probe_answers_are_parsed_strictly() {
        assert_eq!(parse_probe_answer("\"k5-pong:visible\""), Some(true));
        assert_eq!(parse_probe_answer("k5-pong:visible"), Some(true));
        assert_eq!(parse_probe_answer("\"k5-pong:hidden\""), Some(false));
        // The bundle never ran, the eval failed, or something else answered.
        assert_eq!(parse_probe_answer("\"k5-no-app\""), None);
        assert_eq!(parse_probe_answer(""), None);
        assert_eq!(parse_probe_answer("null"), None);
        assert_eq!(parse_probe_answer("\"pong\""), None);
    }

    // ── whole ticks ────────────────────────────────────────────────────

    /// The field-log pattern: a hidden window whose timers stopped used to
    /// be reloaded every ~15 s for hours. Now it is never touched.
    #[test]
    fn a_natively_hidden_window_silent_for_hours_is_never_reloaded() {
        let mut states = HashMap::new();
        let beats = HashMap::from([("popover".to_string(), beat(0, false))]);
        let seq = walk(
            "popover",
            &[hidden_win("popover")],
            0,
            2_400,
            &mut states,
            &beats,
        );
        assert!(seq.iter().all(|a| *a == Paused), "{:?}", &seq[..10]);
    }

    /// Occluded / other Space: the shell says visible, the page says hidden
    /// and its timers are throttled. It is probed (not reloaded) and the
    /// live renderer answers, so it is never reloaded.
    #[test]
    fn an_occluded_throttled_window_that_answers_the_probe_is_never_reloaded() {
        let mut states = HashMap::new();
        let mut beats = HashMap::from([("main".to_string(), beat(0, false))]);
        let open = [win("main")];
        let mut probes = 0;
        for i in 0..1_200u64 {
            let now = i * TICK_MS;
            let a = action_of(
                &watchdog_tick(now, &open, &beats, &mut states, false, &LIMITS),
                "main",
            );
            assert!(!matches!(a, Reload | GiveUp | Capped), "tick {i}: {a:?}");
            if a == Probe {
                probes += 1;
                // The eval answers before the next tick.
                beats.insert("main".into(), beat(now + 50, false));
            }
        }
        // One hour, a probe about every 66 s: an eval, not a reload.
        assert!((50..=60).contains(&probes), "{probes} probes in an hour");
    }

    /// A visible window whose beats are late (main-thread jank, throttling
    /// the page didn't report) but whose renderer answers is never reloaded.
    #[test]
    fn visible_and_stale_with_a_probe_that_answers_is_not_reloaded() {
        let mut states = HashMap::new();
        let mut beats = HashMap::from([("main".to_string(), beat(0, true))]);
        let open = [win("main")];
        let mut probes = 0;
        for i in 0..200u64 {
            let now = i * TICK_MS;
            let a = action_of(
                &watchdog_tick(now, &open, &beats, &mut states, false, &LIMITS),
                "main",
            );
            assert!(!matches!(a, Reload | GiveUp | Capped), "tick {i}: {a:?}");
            if a == Probe {
                probes += 1;
                beats.insert("main".into(), beat(now + 10, true));
            }
        }
        assert!(probes > 0, "the stale window was probed");
    }

    /// A `while (true)` in a visible window: no beats, no probe answers.
    /// It must still be reloaded: fresh for 9 s, one stale tick, the
    /// probe, the reload; then the reloaded page gets a launch grace.
    #[test]
    fn a_frozen_visible_window_is_still_reloaded() {
        let mut states = HashMap::new();
        let beats = HashMap::from([("main".to_string(), beat(0, true))]);
        let seq = walk("main", &[win("main")], 0, 8, &mut states, &beats);
        assert_eq!(
            seq,
            vec![
                Healthy, Healthy, Healthy, Healthy, Watch, Probe, Reload, Grace
            ],
            "{seq:?}"
        );
    }

    /// The full frozen episode: three reloads, each after an unanswered
    /// probe, then one give-up; a beat re-arms with the counters reset.
    #[test]
    fn a_frozen_episode_reloads_three_times_then_gives_up_once() {
        let mut states = HashMap::new();
        let mut beats = HashMap::from([("main".to_string(), beat(0, true))]);
        let open = [win("main")];
        let seq = walk("main", &open, 0, 40, &mut states, &beats);
        let count = |x: WatchdogAction| seq.iter().filter(|a| **a == x).count();
        assert_eq!(
            (count(Reload), count(GiveUp), count(Capped)),
            (3, 1, 0),
            "{seq:?}"
        );
        // Each reload follows an unanswered probe.
        for (k, a) in seq.iter().enumerate() {
            if *a == Reload {
                assert_eq!(seq[k - 1], Probe, "{seq:?}");
            }
        }
        let now = 40 * TICK_MS;
        beats.insert("main".into(), beat(now - 1, true));
        let plan = watchdog_tick(now, &open, &beats, &mut states, false, &LIMITS);
        assert_eq!(plan[0].action, Healthy);
        assert_eq!(
            plan[0].reloads_before, 3,
            "the recovery line can say how many reloads it took"
        );
        let st = states.get("main").expect("state");
        assert_eq!(
            (st.stale_streak, st.reloads, st.gave_up, st.probe_sent_ms),
            (0, 0, false, None)
        );
    }

    /// A window that freezes, reloads, beats, and freezes again forever:
    /// no more than `max_reloads_per_hour` reloads in any hour.
    #[test]
    fn the_hourly_reload_cap_holds() {
        let mut states = HashMap::new();
        let mut beats = HashMap::from([("main".to_string(), beat(0, true))]);
        let open = [win("main")];
        let mut reload_times = Vec::new();
        let mut capped_said = 0;
        for i in 0..(3 * HOUR_MS / TICK_MS) {
            let now = i * TICK_MS;
            match action_of(
                &watchdog_tick(now, &open, &beats, &mut states, false, &LIMITS),
                "main",
            ) {
                Reload => {
                    reload_times.push(now);
                    // The reloaded page beats once, then freezes again.
                    beats.insert("main".into(), beat(now + 100, true));
                }
                Capped => capped_said += 1,
                GiveUp => panic!("each reload recovered, so no episode runs out"),
                _ => {}
            }
        }
        for (k, t) in reload_times.iter().enumerate() {
            let in_hour = reload_times[k..]
                .iter()
                .take_while(|u| **u - t < HOUR_MS)
                .count();
            assert!(
                in_hour <= LIMITS.max_reloads_per_hour as usize,
                "{in_hour} reloads in the hour from {t}"
            );
        }
        assert!(
            reload_times.len() >= 12,
            "it keeps recovering as old reloads age out: {reload_times:?}"
        );
        assert!(capped_said >= 1, "the cap is logged");
    }

    /// Just after the Mac wakes, every beat is old: nothing is probed or
    /// reloaded, and the clock restarts from the wake.
    #[test]
    fn just_after_wake_nothing_is_reloaded() {
        let mut states = HashMap::new();
        let beats = HashMap::from([
            ("main".to_string(), beat(1_000, true)),
            ("popover".to_string(), beat(1_000, true)),
        ]);
        let open = [win("main"), win("popover")];
        assert!(
            watchdog_tick(1_000, &open, &beats, &mut states, false, &LIMITS)
                .iter()
                .all(|t| t.action == Healthy)
        );
        // Eight hours later, the first tick after wake.
        let wake = 1_000 + 8 * HOUR_MS;
        for i in 0..=3 {
            let plan = watchdog_tick(
                wake + i * TICK_MS,
                &open,
                &beats,
                &mut states,
                i == 0,
                &LIMITS,
            );
            assert!(plan.iter().all(|t| t.action == Grace), "tick {i}: {plan:?}");
        }
        // Without the wake the same tick would already be stale.
        let mut cold = HashMap::new();
        watchdog_tick(1_000, &open, &beats, &mut cold, false, &LIMITS);
        let plan = watchdog_tick(wake, &open, &beats, &mut cold, false, &LIMITS);
        assert!(plan.iter().all(|t| t.action == Watch), "{plan:?}");
        // A renderer that stays dead after the wake is still recovered.
        let seq = walk("main", &open, wake + 4 * TICK_MS, 3, &mut states, &beats);
        assert_eq!(seq, vec![Watch, Probe, Reload], "{seq:?}");
    }

    /// A window shown again after hours hidden gets a fresh clock; if its
    /// renderer is really dead it is then probed and reloaded.
    #[test]
    fn a_window_shown_again_gets_a_fresh_clock_then_is_watched() {
        let mut states = HashMap::new();
        let beats = HashMap::from([("popover".to_string(), beat(0, true))]);
        let hidden = walk(
            "popover",
            &[hidden_win("popover")],
            0,
            100,
            &mut states,
            &beats,
        );
        assert!(hidden.iter().all(|a| *a == Paused), "{hidden:?}");
        let seq = walk(
            "popover",
            &[win("popover")],
            100 * TICK_MS,
            7,
            &mut states,
            &beats,
        );
        assert_eq!(
            seq,
            vec![Grace, Grace, Grace, Grace, Watch, Probe, Reload],
            "{seq:?}"
        );
    }

    /// TUW4.5: window A beating and window B silent → only B is acted on.
    #[test]
    fn per_window_a_beating_b_silent_acts_only_on_b() {
        let mut states = HashMap::new();
        let mut beats = HashMap::from([
            ("main".to_string(), beat(0, true)),
            ("popover".to_string(), beat(0, true)),
        ]);
        let open = [win("main"), win("popover")];
        let mut b = Vec::new();
        for i in 0..7u64 {
            let now = i * TICK_MS;
            beats.insert("main".into(), beat(now, true));
            let plan = watchdog_tick(now, &open, &beats, &mut states, false, &LIMITS);
            assert_eq!(action_of(&plan, "main"), Healthy, "tick {i}");
            b.push(action_of(&plan, "popover"));
        }
        assert_eq!(
            b,
            vec![Healthy, Healthy, Healthy, Healthy, Watch, Probe, Reload],
            "{b:?}"
        );
    }

    #[test]
    fn a_new_window_gets_the_launch_grace_and_closed_windows_are_forgotten() {
        let mut states = HashMap::new();
        let beats = HashMap::new();
        let open = [win("popover")];
        assert_eq!(
            watchdog_tick(100_000, &open, &beats, &mut states, false, &LIMITS)[0].action,
            Grace
        );
        assert_eq!(
            watchdog_tick(109_000, &open, &beats, &mut states, false, &LIMITS)[0].action,
            Grace
        );
        assert_eq!(
            watchdog_tick(109_001, &open, &beats, &mut states, false, &LIMITS)[0].action,
            Watch
        );
        assert!(states.contains_key("popover"));
        assert!(watchdog_tick(110_000, &[], &beats, &mut states, false, &LIMITS).is_empty());
        assert!(states.is_empty(), "a closed window's state is dropped");
    }

    #[test]
    fn only_k5net_windows_are_watched() {
        for l in ["main", "popover"] {
            assert!(is_watched_window(l), "{l}");
        }
        for l in ["browser-1", "Main", "window-1", ""] {
            assert!(!is_watched_window(l), "{l}");
        }
        let mut states = HashMap::new();
        let plan = watchdog_tick(
            1,
            &[win("browser-1"), win("main")],
            &HashMap::new(),
            &mut states,
            false,
            &LIMITS,
        );
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].label, "main");
    }

    #[test]
    fn a_page_has_run_once_it_has_sent_a_heartbeat() {
        // Its own label: the beats are one map for the process.
        assert!(!has_beaten("test-has-beaten"));
        stamp_beat("test-has-beaten", false);
        assert!(has_beaten("test-has-beaten"));
        assert!(!has_beaten("test-has-beaten-2"));
    }
}
