//! The k5net desktop app (macOS and Linux): a window onto the daemon, and its on/off switch.
//!
//! Its shell (the builder, the windows, the menu, the tray, the close button, quitting
//! and the webview watchdog) is adapted from K2's (Alakazam Labs, `src-tauri/src/` at tag
//! v0.46.19, cb8e62bb), under the MIT License: `app/NOTICE-K2.md` holds its text, and
//! each adapted file says what it took and what it left out.
//!
//! - **Data:** all of it comes from the daemon's app socket (`daemon`,
//!   `crates/k5-net-ctl/STATUS-JSON.md`): a thread keeps its stream and hands each status
//!   document to the windows as the event [`STATUS_EVENT`]; the windows ask for the
//!   latest one, and for doctor, by command. The one other thing read is the daemon's
//!   names block in the hosts file, for the names an older daemon leaves `"unknown"`
//!   (`daemon::with_names`). Nothing is sent to the daemon but `status`,
//!   `doctor`, `watch`, and `up` and `down` for the page's one switch, which the daemon
//!   takes only from the person at the screen.
//! - **Windows:** `main` (the Machines list, a machine, Health) and `popover` (the menu
//!   bar's, design.md §2), both built from `ui/` and bundled: no remote content, a strict
//!   CSP, no global Tauri object, and only the commands below allowed to them
//!   (`capabilities/default.json`).
//! - **The look** (K5's Glass, the design's `k5net-app/glass-theme.md`) is the pages'
//!   own; the shell only sets the drop-down window's appearance to the palette's scheme
//!   (`popover_appearance`, `appearance`), never the main window's. On macOS
//!   (`tauri.macos.conf.json`) the main window's title bar is an overlay and the
//!   drop-down is see-through, with macOS's popover material behind its page, while
//!   [`DROP_DOWN_VIBRANCY`] is on; off, it is K5's solid float. That window uses macOS's
//!   private API, so the macOS build is for Developer ID, notarized distribution only; a
//!   Mac App Store build removes `transparent` there and gets the solid fallback. Why,
//!   and why the config's `macOSPrivateApi` still says false: `Cargo.toml`, beside tauri.
//! - **Show in the menu bar at login** (`login`): one file in the person's own Library,
//!   on from the first start.
//! - **Quitting never stops the daemon** (`app_exit`).
//! - **Demo:** `--demo <state>` shows one of the page's fixture states instead of the
//!   daemon's (for the design's shot rounds); the window says "Demo" in its title, the
//!   popover opens under the icon at launch, `--demo-theme light|dark` sets the app's own
//!   look, and one line on standard output says where the windows are (`demo`).

pub mod app_exit;
pub mod appearance;
pub mod close_button;
pub mod daemon;
pub mod demo;
pub mod login;
pub mod menu;
pub mod tray;
pub mod webview_watchdog;
pub mod window;

use std::path::PathBuf;

use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

/// The event each status document (or envelope, `daemon`) is sent as.
pub const STATUS_EVENT: &str = "k5net:status";

/// The drop-down's material: `true`, macOS's popover material behind the see-through
/// page (glass-theme.md §5.3, tier A); `false`, K5's solid float, a raised tile (§5.4).
/// The one switch for falling back (a macOS update breaks the see-through window, or a
/// real Mac reads below Design's contrast floor even at a tint of 0.88): set it to
/// `false`, and the window's effects are cleared at launch and the page paints solid.
pub const DROP_DOWN_VIBRANCY: bool = true;

/// The drop-down's material and shape, as `app_info` tells the page: `native` only with
/// [`DROP_DOWN_VIBRANCY`] on and a see-through window (macOS's config); rounded only
/// on a see-through window (else the page's edge lies on the window's square one).
pub fn drop_down_look(vibrancy: bool, transparent: bool) -> (&'static str, bool) {
    (
        if vibrancy && transparent {
            "native"
        } else {
            "none"
        },
        transparent,
    )
}

/// What the app was started with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Launch {
    /// `--demo <state>`: a fixture state's name (letters, digits and `-`, at most 40).
    pub demo: Option<String>,
    /// `--demo-theme light|dark`: the app's own look on both windows (`demo`).
    pub demo_theme: Option<demo::Theme>,
    /// `--at-login`: started by the login entry (`login`): the icon alone, no window.
    pub at_login: bool,
}

/// Reads the arguments: `--demo <state>`, `--demo-theme light|dark` and `--at-login`, and nothing else
/// (anything else is ignored, as macOS passes its own; a value that isn't one is too).
pub fn launch_args(args: impl IntoIterator<Item = String>) -> Launch {
    let mut it = args.into_iter().skip(1);
    let mut l = Launch::default();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--demo" => {
                if let Some(state) = it.next()
                    && !state.is_empty()
                    && state.len() <= 40
                    && state.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                {
                    l.demo = Some(state);
                }
            }
            login::AT_LOGIN => l.at_login = true,
            "--demo-theme" => {
                if let Some(theme) = it.next() {
                    l.demo_theme = demo::Theme::parse(&theme);
                }
            }
            _ => {}
        }
    }
    l
}

/// What `app_info` tells the page.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AppInfo {
    /// The app's version.
    pub version: String,
    /// `macos` or `linux`.
    pub platform: &'static str,
    /// The demo state, if started with one.
    pub demo: Option<String>,
    /// The drop-down's material: `native` or `none` ([`drop_down_look`]).
    pub vibrancy: &'static str,
    /// Whether the drop-down's window is see-through, so its page draws round corners.
    pub rounded: bool,
}

/// Whether the drop-down's window is see-through (the config this build was made with).
fn popover_transparent(app: &AppHandle) -> bool {
    app.config()
        .app
        .windows
        .iter()
        .any(|w| w.label == "popover" && w.transparent)
}

/// The latest status document (or envelope) the stream gave.
#[tauri::command]
fn daemon_latest(latest: tauri::State<'_, daemon::Latest>) -> String {
    latest.get()
}

/// The daemon's doctor document (or an envelope): asked now, off the main thread.
#[tauri::command]
async fn daemon_doctor() -> String {
    tauri::async_runtime::spawn_blocking(|| daemon::ask(k5net_ctl::local::Command::Doctor))
        .await
        .unwrap_or_else(|e| daemon::envelope("error", &e.to_string()))
}

/// Turns the tunnel on or off, for the person at the screen: the daemon judges who that is
/// and whether the app may (`daemon::switch_from`). Off the main thread: `down` can take
/// some seconds.
#[tauri::command]
async fn daemon_switch(on: bool) -> &'static str {
    tauri::async_runtime::spawn_blocking(move || {
        daemon::switch_from(&daemon::Source::system(), on).word()
    })
    .await
    .unwrap_or(daemon::Switched::Failed.word())
}

/// "Show in the menu bar at login" (`login`): what it is, after turning it on or off when
/// `on` says so. The one file it touches is fixed; the page names none.
#[tauri::command]
fn open_at_login(app: AppHandle, on: Option<bool>) -> Result<&'static str, String> {
    login_entry(&app, on).map(login::State::word)
}

/// The same, at the start of the app: an entry whose app has moved is mended, and the first
/// start turns the setting on (`login::start`).
fn login_start(app: &AppHandle) -> Result<login::State, String> {
    if !cfg!(target_os = "macos") {
        return Ok(login::State::Unavailable);
    }
    let settings = app.path().app_config_dir().map_err(|e| e.to_string())?;
    let (home, exe) = login_places(app)?;
    login::start(&home, &settings, &exe).map_err(|e| e.to_string())
}

/// The person's home folder and this app's program.
fn login_places(app: &AppHandle) -> Result<(PathBuf, PathBuf), String> {
    Ok((
        app.path().home_dir().map_err(|e| e.to_string())?,
        std::env::current_exe().map_err(|e| e.to_string())?,
    ))
}

/// The setting now, after changing it when `on` says so.
fn login_entry(app: &AppHandle, on: Option<bool>) -> Result<login::State, String> {
    if !cfg!(target_os = "macos") {
        return Ok(login::State::Unavailable);
    }
    let (home, exe) = login_places(app)?;
    match on {
        Some(on) => login::set(&home, &exe, on),
        None => login::look(&home, &exe),
    }
    .map_err(|e| e.to_string())
}

/// The app's version, platform and demo state.
#[tauri::command]
fn app_info(app: AppHandle, launch: tauri::State<'_, Launch>) -> AppInfo {
    let (vibrancy, rounded) = drop_down_look(DROP_DOWN_VIBRANCY, popover_transparent(&app));
    AppInfo {
        version: app.package_info().version.to_string(),
        platform: if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        },
        demo: launch.demo.clone(),
        vibrancy,
        rounded,
    }
}

/// The page's glyph and tooltip for the menu bar (`tray`), and the Quit items' label
/// (`menu::QUIT_LABELS`: what quitting leaves behind).
#[tauri::command]
fn tray_set(app: AppHandle, glyph: String, tooltip: String, quit: String) -> Result<(), String> {
    let g = tray::Glyph::parse(&glyph).ok_or("glyph: on, note or off")?;
    if !tray::tooltip_ok(&tooltip) {
        return Err("tooltip: \"K5 Net: …\", at most 80 characters".into());
    }
    let quit = menu::quit_label(&quit).ok_or("quit: one of the three Quit labels")?;
    tray::set(&app, g, &tooltip).map_err(|e| e.to_string())?;
    menu::set_quit_label(&app, quit).map_err(|e| e.to_string())
}

/// The drop-down window's appearance: the palette's scheme, `light` or `dark`, so the
/// material behind its page matches the palette, whatever the Mac is set to
/// (glass-theme.md §5.3). That window's alone, never the app's or the main window's
/// (`appearance`).
#[tauri::command]
fn popover_appearance(app: AppHandle, scheme: String) -> Result<(), String> {
    let a = appearance::Appearance::parse(&scheme).ok_or("scheme: light or dark")?;
    appearance::set_popover(&app, a).map_err(|e| e.to_string())
}

/// Open the main window (the popover's "Open K5 Net", a row's click).
#[tauri::command]
fn open_main(app: AppHandle) {
    show_main(&app);
}

/// Hide the popover.
#[tauri::command]
fn hide_popover(app: AppHandle) {
    if let Some(p) = app.get_webview_window("popover") {
        let _ = p.hide();
    }
}

/// Quit the app; the network stays on.
#[tauri::command]
fn quit_app(app: AppHandle) {
    quit(&app);
}

/// The popover's page: its content's height in points; the window takes it, up to its cap
/// (`tray::fit_popover`).
#[tauri::command]
fn popover_fit(
    app: AppHandle,
    fitted: tauri::State<'_, tray::PopoverFitted>,
    height: f64,
) -> Result<(), String> {
    tray::fit_popover(&app, height)?;
    fitted.set();
    Ok(())
}

/// Brings the main window up.
pub fn show_main(app: &AppHandle) {
    if let Some(p) = app.get_webview_window("popover") {
        let _ = p.hide();
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Quits the app. The daemon is never told (`app_exit`).
pub fn quit(app: &AppHandle) {
    let q = app_exit::on_quit();
    debug_assert!(!q.stop_daemon);
    app.exit(0);
}

/// The app.
pub fn run() {
    let launch = launch_args(std::env::args());
    let demo = launch.demo.is_some();
    let theme = launch.demo_theme;
    let at_login = launch.at_login;
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(launch)
        .manage(daemon::Latest::default())
        .manage(tray::PopoverFitted::default())
        .manage(menu::TrayQuit::default())
        .menu(menu::create_menu)
        .on_menu_event(menu::handle_menu_event)
        .invoke_handler(tauri::generate_handler![
            daemon_latest,
            daemon_doctor,
            daemon_switch,
            open_at_login,
            app_info,
            tray_set,
            open_main,
            hide_popover,
            quit_app,
            popover_fit,
            popover_appearance,
            webview_watchdog::renderer_heartbeat,
        ])
        .on_window_event(move |window, event| match event {
            WindowEvent::CloseRequested { api, .. } => match close_button::action(window.label()) {
                close_button::CloseAction::Hide => {
                    api.prevent_close();
                    let _ = window.hide();
                }
            },
            // The popover goes when it loses focus, as a menu does; in demo mode it stays
            // open for the shots, whichever window has the keyboard.
            WindowEvent::Focused(false) if window.label() == "popover" && !demo => {
                let _ = window.hide();
            }
            _ => {}
        })
        .setup(move |app| {
            window::apply_default_frame(app.handle());
            // The one switch (DROP_DOWN_VIBRANCY): off, the material the macOS config
            // puts behind the drop-down goes, and its page paints solid.
            if !DROP_DOWN_VIBRANCY && let Some(p) = app.get_webview_window("popover") {
                let _ = p.set_effects(None::<tauri::utils::config::WindowEffectsConfig>);
            }
            if demo && let Some(w) = app.get_webview_window("main") {
                let _ = w.set_title("K5 Net (Demo)");
            }
            if let Some(t) = theme {
                demo::apply_theme(app.handle(), t);
            }
            tray::install(app.handle())?;
            // The window is made hidden and shown here, so that at login it never flashes.
            if !at_login {
                show_main(app.handle());
            }
            if !demo && let Err(e) = login_start(app.handle()) {
                eprintln!("k5net-app: the login entry could not be read or made ({e})");
            }
            webview_watchdog::spawn(app);
            if demo {
                demo::spawn_open(app.handle().clone())?;
            }
            if !demo {
                let latest = app.state::<daemon::Latest>().inner().clone();
                let handle = app.handle().clone();
                std::thread::Builder::new()
                    .name("k5net-app-watch".into())
                    .spawn(move || {
                        daemon::watch_forever(daemon::Source::system(), latest, |doc| {
                            let _ = handle.emit(STATUS_EVENT, doc.to_string());
                        })
                    })?;
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("the k5net app could not start");
    // Quitting is the app's own: the daemon is never told (app_exit).
    app.run(|app, event: RunEvent| {
        // Opened again from the Finder or the Dock while it runs (as it does from login,
        // with no window): macOS sends this and starts no second one.
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen {
            has_visible_windows: false,
            ..
        } = event
        {
            show_main(app);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app, event);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_demo_argument_is_a_state_name_and_nothing_else() {
        assert_eq!(launch_args(args("k5net")), Launch::default());
        assert_eq!(
            launch_args(args("k5net --demo pop-note")).demo.as_deref(),
            Some("pop-note")
        );
        for bad in [
            "k5net --demo",
            "k5net --demo ../x",
            "k5net --demo a/b",
            "k5net --demo <script>",
        ] {
            assert_eq!(launch_args(args(bad)).demo, None, "{bad}");
        }
        let long = format!("k5net --demo {}", "a".repeat(41));
        assert_eq!(launch_args(args(&long)).demo, None);
        assert!(launch_args(args("k5net --at-login")).at_login);
        assert!(!launch_args(args("k5net --demo --at-login")).at_login);
        // macOS's own arguments are ignored.
        assert_eq!(
            launch_args(args("k5net -psn_0_12345 --demo off"))
                .demo
                .as_deref(),
            Some("off")
        );
    }

    #[test]
    fn the_demo_theme_is_light_or_dark_and_nothing_else() {
        let l = launch_args(args("k5net --demo win-machines --demo-theme dark"));
        assert_eq!(l.demo.as_deref(), Some("win-machines"));
        assert_eq!(l.demo_theme, Some(demo::Theme::Dark));
        let l = launch_args(args("k5net --demo-theme light --demo pop-on"));
        assert_eq!(l.demo.as_deref(), Some("pop-on"));
        assert_eq!(l.demo_theme, Some(demo::Theme::Light));
        for bad in [
            "k5net --demo pop-on --demo-theme",
            "k5net --demo pop-on --demo-theme auto",
            "k5net --demo pop-on --demo-theme Dark",
        ] {
            assert_eq!(launch_args(args(bad)).demo_theme, None, "{bad}");
        }
        // Without it the app follows the system's look.
        assert_eq!(launch_args(args("k5net --demo pop-on")).demo_theme, None);
    }

    /// The capability file allows exactly the commands the app defines, plus the event
    /// listener, the top strip's drag and double-click zoom (data-tauri-drag-region's two
    /// calls, nothing else of the window's) and the clipboard's write:
    /// nothing else of core's defaults, no shell, file system, opener or updater.
    #[test]
    fn the_capabilities_list_only_what_the_page_uses() {
        let cap: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let perms: Vec<&str> = cap["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().expect("plain permission names"))
            .collect();
        let want = [
            "core:event:allow-listen",
            "core:event:allow-unlisten",
            "core:window:allow-start-dragging",
            "core:window:allow-internal-toggle-maximize",
            "clipboard-manager:allow-write-text",
            "allow-daemon-latest",
            "allow-daemon-doctor",
            "allow-daemon-switch",
            "allow-open-at-login",
            "allow-app-info",
            "allow-tray-set",
            "allow-open-main",
            "allow-hide-popover",
            "allow-quit-app",
            "allow-popover-fit",
            "allow-popover-appearance",
            "allow-renderer-heartbeat",
        ];
        assert_eq!(perms, want);
        let windows: Vec<&str> = cap["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(windows, ["main", "popover"]);
        // build.rs names the same commands (one permission each).
        let build = include_str!("../build.rs");
        for p in want.iter().filter_map(|p| p.strip_prefix("allow-")) {
            assert!(
                build.contains(&format!("\"{}\"", p.replace('-', "_"))),
                "{p} in build.rs"
            );
        }
    }

    /// The release review's lock-down: bundled content only, a strict CSP, no global
    /// Tauri object, no updater; macOS's private API for the see-through drop-down only,
    /// in the macOS build only.
    #[test]
    fn the_configuration_is_locked_down() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let app = &conf["app"];
        assert_eq!(app["withGlobalTauri"], false);
        // Off on every platform, and no such feature of tauri's: macOS's own file makes
        // the drop-down see-through by `transparent` alone (Cargo.toml says why).
        assert_eq!(app["macOSPrivateApi"], false);
        let entries: Vec<&str> = include_str!("../Cargo.toml")
            .lines()
            .filter(|l| l.starts_with("tauri = "))
            .collect();
        assert_eq!(entries.len(), 1, "one tauri entry: {entries:?}");
        for refused in [
            "macos-private-api",
            "devtools",
            "unstable",
            "protocol-asset",
        ] {
            assert!(!entries[0].contains(refused), "{refused}");
        }
        // The main window is made hidden: at login only the icon shows (`login`).
        let main = app["windows"].as_array().unwrap();
        assert_eq!(
            (&main[0]["label"], &main[0]["visible"]),
            (&"main".into(), &false.into())
        );
        let sec = &app["security"];
        assert_eq!(sec["dangerousDisableAssetCspModification"], false);
        assert_eq!(sec["freezePrototype"], true);
        // Only the bundle's own files, and Tauri's IPC (`ipc:` on macOS and Linux; the
        // `http://ipc.localhost` form is the other systems' name for the same thing).
        assert_eq!(
            sec["csp"],
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; \
             font-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        );
        assert!(conf["build"]["devUrl"].is_null(), "no dev server URL");
        assert!(conf["plugins"]["updater"].is_null());
        for w in app["windows"].as_array().unwrap() {
            let url = w["url"].as_str().unwrap();
            assert!(url.ends_with(".html") && !url.contains(':'), "{url}");
        }
        // macOS's file changes the windows only: the main window's title bar becomes
        // an overlay, and the drop-down goes see-through (tray.rs); nothing else.
        let mac: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.macos.conf.json")).unwrap();
        let keys: Vec<&str> = mac
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["$schema", "app"]);
        let mac_app: Vec<&str> = mac["app"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(mac_app, ["windows"]);
        let base_windows = app["windows"].as_array().unwrap();
        let mac_windows = mac["app"]["windows"].as_array().unwrap();
        assert_eq!(mac_windows.len(), base_windows.len());
        for (m, b) in mac_windows.iter().zip(base_windows) {
            let mut m = m.as_object().unwrap().clone();
            let extra: &[&str] = match b["label"].as_str().unwrap() {
                "main" => {
                    assert_eq!(m["titleBarStyle"], "Overlay");
                    assert_eq!(m["hiddenTitle"], true);
                    // K5's Glass place (its traffic-lights.ts: 8 points right and 8 down of
                    // the system's), by Tauri's own setting: x is the first button's left
                    // edge (9 + 8), and y 26 puts the centres 24 from the window's top,
                    // the middle of the 32-point strip under the 8-point inset (app.css
                    // .win-body). Measured on macOS 27.0.1.
                    let at = &m["trafficLightPosition"];
                    let at = (at["x"].as_f64(), at["y"].as_f64());
                    assert_eq!(at, (Some(17.0), Some(26.0)));
                    &["titleBarStyle", "hiddenTitle", "trafficLightPosition"]
                }
                "popover" => &["transparent", "windowEffects"],
                other => panic!("an unknown window {other}"),
            };
            for k in extra {
                assert!(m.remove(*k).is_some(), "{k}");
            }
            assert_eq!(&serde_json::Value::Object(m), b);
        }
    }

    /// The one switch: native material only when it is on and the window is
    /// see-through; round corners only on a see-through window, which macOS's config
    /// makes the drop-down. (The switch itself is free to turn off: nothing else pins it.)
    #[test]
    fn the_drop_down_s_material_follows_the_one_switch() {
        assert_eq!(drop_down_look(true, true), ("native", true));
        assert_eq!(drop_down_look(false, true), ("none", true));
        assert_eq!(drop_down_look(true, false), ("none", false));
        assert_eq!(drop_down_look(false, false), ("none", false));
        let mac: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.macos.conf.json")).unwrap();
        let pop = mac["app"]["windows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["label"] == "popover")
            .unwrap();
        assert_eq!(pop["transparent"], true);
    }
}
