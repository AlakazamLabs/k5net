//! Tauri's build step, with the app's own commands each needing a permission: a window
//! may call only what `capabilities/default.json` lists (the release review's condition).

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "daemon_latest",
            "daemon_doctor",
            "daemon_switch",
            "open_at_login",
            "app_info",
            "tray_set",
            "open_main",
            "hide_popover",
            "quit_app",
            "popover_fit",
            "popover_appearance",
            "renderer_heartbeat",
        ]),
    ))
    .expect("tauri-build");
}
