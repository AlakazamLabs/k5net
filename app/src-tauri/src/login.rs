//! "Show in the menu bar at login" (macOS): one file in the person's own Library,
//! `~/Library/LaunchAgents/dev.k5net.menubar.plist`, which launchd reads when they log in.
//! No plugin and no helper; the app writes it and removes it, and nothing else does.
//!
//! - **On by default, once** ([`start`]): the first start from an Applications folder turns
//!   it on and leaves [`ONCE`] in the app's own settings folder. After that the person's
//!   word holds: turned off, or the file deleted, it stays off. A file someone changed uses
//!   the first time up too, and is left alone; an app that isn't installed doesn't.
//! - **Ours, byte for byte.** The file is one fixed text around the path of the app's
//!   program. A file that is anything else was changed by someone: it is never written
//!   over and never removed, and the setting says so ([`State::Changed`]).
//! - **Never a broken entry.** It names the app where it is installed, and only there: not
//!   a disk image, nor the hidden copy macOS runs a downloaded app from
//!   ([`State::NotInstalled`]). When the app it names is gone, [`look`] writes this one's
//!   path in its place, or removes the file if this one isn't installed either. The app
//!   looks at each start and each time the page asks.
//! - **At login only the menu-bar icon shows** ([`AT_LOGIN`]); opening the app from the
//!   Finder or the Dock brings its window up (`lib.rs`).
//!
//! macOS has its own list too (System Settings, Login Items), where a person can turn the
//! entry off. The app can't see that without a private or a native call: the file stays,
//! and the setting still says on.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The entry's name, and its file's: the app's bundle id (`tauri.conf.json`).
pub const LABEL: &str = "dev.k5net.menubar";
/// The argument the entry starts the app with: no window, only the icon.
pub const AT_LOGIN: &str = "--at-login";
/// The empty file in the app's own settings folder that says the first start has been.
pub const ONCE: &str = "login-first-start-done";
/// More than the file ever is: a longer one isn't ours.
const MAX_FILE: u64 = 8 << 10;

/// The setting, as the page reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The file is there, and names an app that is.
    On,
    /// No file.
    Off,
    /// The file isn't this app's writing: left alone.
    Changed,
    /// This app runs from where it can't stay (a disk image, macOS's hidden copy, a
    /// build's folder): it has to be installed first.
    NotInstalled,
    /// No such setting on this system.
    Unavailable,
}

impl State {
    /// The page's word.
    pub fn word(self) -> &'static str {
        match self {
            State::On => "on",
            State::Off => "off",
            State::Changed => "changed",
            State::NotInstalled => "not_installed",
            State::Unavailable => "unavailable",
        }
    }
}

/// The entry's file under a home folder.
pub fn file(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"))
}

const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>dev.k5net.menubar</string>
	<key>AssociatedBundleIdentifiers</key>
	<string>dev.k5net.menubar</string>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>RunAtLoad</key>
	<true/>
	<key>ProgramArguments</key>
	<array>
		<string>"#;
const TAIL: &str = "</string>\n\t\t<string>--at-login</string>\n\t</array>\n</dict>\n</plist>\n";

/// The file's text for an app's program.
fn entry(exe: &str) -> String {
    let path = exe
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("{HEAD}{path}{TAIL}")
}

/// The program a file names, if the file is this app's writing, byte for byte.
fn named(text: &str) -> Option<PathBuf> {
    let path = text
        .strip_prefix(HEAD)?
        .strip_suffix(TAIL)?
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    (entry(&path) == text).then(|| PathBuf::from(path))
}

/// Whether the app at `exe` is installed where it can stay: a program inside an app's
/// bundle, there now, not on another volume (a disk image is one) and not macOS's hidden
/// copy of a downloaded app.
fn installed(exe: &Path) -> bool {
    let Some(text) = exe.to_str() else {
        return false;
    };
    let in_bundle = exe
        .parent()
        .filter(|p| p.ends_with("Contents/MacOS"))
        .and_then(|p| p.ancestors().nth(2))
        .and_then(Path::extension)
        .is_some_and(|e| e == "app");
    in_bundle
        && exe.is_absolute()
        && !text.chars().any(char::is_control)
        && !text.starts_with("/Volumes/")
        && !text.contains("/AppTranslocation/")
        && exe.is_file()
}

/// Whether it is installed in an Applications folder (the Mac's or the person's own, or a
/// folder in one): where the first start may turn the setting on unasked. From anywhere else
/// (Downloads, a build's folder) only the person does.
fn in_applications(exe: &Path) -> bool {
    installed(exe)
        && exe
            .ancestors()
            .skip(4)
            .any(|d| d.file_name().is_some_and(|n| n == "Applications"))
}

/// What is at the file's path.
enum Found {
    Nothing,
    Ours(PathBuf),
    Other,
}

fn found(path: &Path) -> io::Result<Found> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Nothing),
        Err(e) => return Err(e),
    };
    // A link, a folder, something long, or not text: not this app's writing.
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Ok(Found::Other);
    }
    Ok(match String::from_utf8(fs::read(path)?) {
        Ok(text) => named(&text).map_or(Found::Other, Found::Ours),
        Err(_) => Found::Other,
    })
}

/// Writes the entry for `exe`, whole or not at all: beside it first, then in its place.
fn write(path: &Path, exe: &Path) -> io::Result<()> {
    let text = exe
        .to_str()
        .map(entry)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let new = path.with_extension("plist.new");
    let done = fs::write(&new, text).and_then(|()| fs::rename(&new, path));
    if done.is_err() {
        let _ = fs::remove_file(&new);
    }
    done
}

/// The setting now, for the app running at `exe`; an entry whose app is gone is mended
/// first (written for this one, or removed).
pub fn look(home: &Path, exe: &Path) -> io::Result<State> {
    let path = file(home);
    match found(&path)? {
        Found::Other => Ok(State::Changed),
        Found::Ours(at) if at.is_file() => Ok(State::On),
        Found::Ours(_) if installed(exe) => {
            write(&path, exe)?;
            Ok(State::On)
        }
        Found::Ours(_) => {
            fs::remove_file(&path)?;
            Ok(State::NotInstalled)
        }
        Found::Nothing if installed(exe) => Ok(State::Off),
        Found::Nothing => Ok(State::NotInstalled),
    }
}

/// Turns it on (for the app running at `exe`, wherever the entry pointed before) or off,
/// and says what it is then. A file someone changed is left alone.
pub fn set(home: &Path, exe: &Path, on: bool) -> io::Result<State> {
    let path = file(home);
    match (found(&path)?, on) {
        (Found::Other, _) => {}
        (_, true) if installed(exe) => write(&path, exe)?,
        (Found::Ours(_), false) => fs::remove_file(&path)?,
        _ => {}
    }
    look(home, exe)
}

/// The app started: [`look`], and the one time it turns the setting on by itself.
/// `settings` is the app's own folder for what it remembers.
pub fn start(home: &Path, settings: &Path, exe: &Path) -> io::Result<State> {
    let now = look(home, exe)?;
    let once = settings.join(ONCE);
    if !in_applications(exe) || once.try_exists()? {
        return Ok(now);
    }
    // Remembered before it is turned on: were it the other way round, a settings folder
    // that can't be written would turn it on again at every start, against the person's word.
    fs::create_dir_all(settings)?;
    fs::write(&once, "")?;
    if now != State::Off {
        return Ok(now);
    }
    let done = set(home, exe, true);
    if done.is_err() {
        let _ = fs::remove_file(&once);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A home folder and an app's program in an Applications folder of its own.
    fn world(test: &str) -> (PathBuf, PathBuf) {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "k5net-login-{}-{test}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let exe = app(&d, "Applications/K5 Net.app");
        (d, exe)
    }

    fn app(d: &Path, at: &str) -> PathBuf {
        let dir = d.join(at).join("Contents/MacOS");
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("k5net-app");
        fs::write(&exe, "").unwrap();
        exe
    }

    /// Every file under the home's Library.
    fn library(home: &Path) -> Vec<String> {
        fs::read_dir(home.join("Library/LaunchAgents"))
            .map(|d| {
                d.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn the_first_start_turns_it_on_and_after_that_the_person_s_word_holds() {
        let (home, exe) = world("first");
        let settings = home.join("Library/Application Support/dev.k5net.menubar");
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::On);
        let text = fs::read_to_string(file(&home)).unwrap();
        assert_eq!(named(&text).unwrap(), exe);
        assert!(settings.join(ONCE).is_file());
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::On);
        // Turned off: off across starts.
        assert_eq!(set(&home, &exe, false).unwrap(), State::Off);
        for _ in 0..3 {
            assert_eq!(start(&home, &settings, &exe).unwrap(), State::Off);
        }
        // Turned on by the person and the file deleted by hand: off across starts too.
        assert_eq!(set(&home, &exe, true).unwrap(), State::On);
        fs::remove_file(file(&home)).unwrap();
        for _ in 0..3 {
            assert_eq!(start(&home, &settings, &exe).unwrap(), State::Off);
        }
        assert!(library(&home).is_empty());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_start_from_where_it_is_not_installed_does_nothing_and_keeps_the_first_time() {
        let (home, exe) = world("first-away");
        let settings = home.join("settings");
        let image = PathBuf::from("/Volumes/K5 Net/K5 Net.app/Contents/MacOS/k5net-app");
        for (away, says) in [
            (
                app(&home, "AppTranslocation/1234/d/K5 Net.app"),
                State::NotInstalled,
            ),
            (image, State::NotInstalled),
            // The person may turn it on from here; the app doesn't by itself.
            (app(&home, "Downloads/K5 Net.app"), State::Off),
        ] {
            assert_eq!(start(&home, &settings, &away).unwrap(), says);
            assert!(library(&home).is_empty() && !settings.exists());
        }
        // Installed since: that is the first time.
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::On);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_first_start_leaves_a_changed_file_alone_and_an_entry_that_is_there_as_it_is() {
        let (home, exe) = world("first-changed");
        let settings = home.join("settings");
        fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
        fs::write(file(&home), "theirs").unwrap();
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::Changed);
        assert_eq!(fs::read(file(&home)).unwrap(), b"theirs");
        // Deleted by them: it stays gone.
        fs::remove_file(file(&home)).unwrap();
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::Off);
        assert!(library(&home).is_empty());
        // Turned on in an earlier version, which left no word of a first start: on, and
        // turning it off holds.
        fs::remove_dir_all(&settings).unwrap();
        set(&home, &exe, true).unwrap();
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::On);
        set(&home, &exe, false).unwrap();
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::Off);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_first_start_that_can_t_be_remembered_or_done_changes_nothing() {
        let (home, exe) = world("first-refused");
        // The settings folder can't be made: not turned on, or every start would.
        let settings = home.join("settings");
        fs::write(&settings, "not a folder").unwrap();
        assert!(start(&home, &settings, &exe).is_err());
        assert!(library(&home).is_empty());
        // The entry can't be written: the first time isn't used up.
        fs::remove_file(&settings).unwrap();
        let in_the_way = file(&home).with_extension("plist.new");
        fs::create_dir_all(&in_the_way).unwrap();
        assert!(start(&home, &settings, &exe).is_err());
        assert!(settings.is_dir() && !settings.join(ONCE).exists());
        fs::remove_dir(&in_the_way).unwrap();
        assert_eq!(start(&home, &settings, &exe).unwrap(), State::On);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_look_writes_nothing_then_on_then_off_and_nothing_else_is_left() {
        let (home, exe) = world("onoff");
        assert_eq!(look(&home, &exe).unwrap(), State::Off);
        assert!(!home.join("Library").exists(), "a look writes nothing");
        // Off when it is off already.
        assert_eq!(set(&home, &exe, false).unwrap(), State::Off);
        assert_eq!(set(&home, &exe, true).unwrap(), State::On);
        assert_eq!(library(&home), ["dev.k5net.menubar.plist"]);
        assert_eq!(look(&home, &exe).unwrap(), State::On);
        // On when it is on already: the same file.
        let was = fs::read(file(&home)).unwrap();
        assert_eq!(set(&home, &exe, true).unwrap(), State::On);
        assert_eq!(fs::read(file(&home)).unwrap(), was);
        assert_eq!(set(&home, &exe, false).unwrap(), State::Off);
        assert!(library(&home).is_empty());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn the_entry_starts_this_app_at_login_with_its_icon_alone_and_never_again() {
        let text = entry("/Applications/K5 & <Net>.app/Contents/MacOS/k5net-app");
        assert!(text.contains(
            "<string>/Applications/K5 &amp; &lt;Net&gt;.app/Contents/MacOS/k5net-app</string>"
        ));
        assert!(text.contains(&format!("<string>{AT_LOGIN}</string>")));
        assert_eq!(
            text.matches(&format!("<string>{LABEL}</string>")).count(),
            2
        );
        assert!(text.contains("<key>RunAtLoad</key>\n\t<true/>"));
        // Quitting the app is final: launchd is not asked to keep it up.
        assert!(!text.contains("KeepAlive"));
        assert_eq!(
            named(&text).unwrap(),
            Path::new("/Applications/K5 & <Net>.app/Contents/MacOS/k5net-app")
        );
        // The entry is named as the app's bundle is.
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["identifier"], LABEL);
    }

    #[test]
    fn a_file_someone_else_changed_is_never_written_over_or_removed() {
        let (home, exe) = world("changed");
        set(&home, &exe, true).unwrap();
        let ours = fs::read_to_string(file(&home)).unwrap();
        for theirs in [
            ours.replace("<true/>", "<false/>"),
            format!("{ours}\n"),
            ours.replace("<string>Aqua</string>", "<string>Background</string>"),
            String::new(),
            "x".repeat(MAX_FILE as usize + 1),
        ] {
            fs::write(file(&home), &theirs).unwrap();
            assert_eq!(look(&home, &exe).unwrap(), State::Changed);
            for on in [true, false] {
                assert_eq!(set(&home, &exe, on).unwrap(), State::Changed);
                assert_eq!(fs::read_to_string(file(&home)).unwrap(), theirs);
            }
        }
        // A link is someone's too, wherever it goes.
        let elsewhere = home.join("elsewhere.plist");
        fs::write(&elsewhere, &ours).unwrap();
        fs::remove_file(file(&home)).unwrap();
        symlink(&elsewhere, file(&home)).unwrap();
        assert_eq!(set(&home, &exe, false).unwrap(), State::Changed);
        assert!(file(&home).is_symlink() && elsewhere.exists());
        // Gone again by their hand: the setting works again.
        fs::remove_file(file(&home)).unwrap();
        assert_eq!(set(&home, &exe, true).unwrap(), State::On);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn an_app_that_moved_mends_its_entry_when_it_next_looks() {
        let (home, exe) = world("moved");
        set(&home, &exe, true).unwrap();
        // Moved, and opened from its new place.
        let old = home.join("Applications/K5 Net.app");
        let new = home.join("Tools/K5 Net.app");
        fs::create_dir_all(home.join("Tools")).unwrap();
        fs::rename(&old, &new).unwrap();
        let now = new.join("Contents/MacOS/k5net-app");
        assert_eq!(look(&home, &now).unwrap(), State::On);
        let text = fs::read_to_string(file(&home)).unwrap();
        assert_eq!(named(&text).unwrap(), now);
        assert_eq!(library(&home).len(), 1);
        // A second copy opened while the first is still there takes nothing over by
        // looking; turning the setting on from it does.
        let copy = app(&home, "Applications/K5 Net.app");
        assert_eq!(look(&home, &copy).unwrap(), State::On);
        let named_now = || named(&fs::read_to_string(file(&home)).unwrap()).unwrap();
        assert_eq!(named_now(), now);
        assert_eq!(set(&home, &copy, true).unwrap(), State::On);
        assert_eq!(named_now(), copy);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn an_app_that_is_not_installed_makes_no_entry_and_leaves_no_broken_one() {
        let (home, exe) = world("away");
        let hidden = app(&home, "AppTranslocation/1234/d/K5 Net.app");
        let loose = home.join("target/release/k5net-app");
        fs::create_dir_all(loose.parent().unwrap()).unwrap();
        fs::write(&loose, "").unwrap();
        let gone = home.join("Gone.app/Contents/MacOS/k5net-app");
        let image = PathBuf::from("/Volumes/K5 Net/K5 Net.app/Contents/MacOS/k5net-app");
        for away in [&hidden, &loose, &gone, &image] {
            assert!(!installed(away), "{}", away.display());
            assert_eq!(set(&home, away, true).unwrap(), State::NotInstalled);
            assert!(library(&home).is_empty());
        }
        // Its app deleted, and this one can't take its place: the entry goes.
        set(&home, &exe, true).unwrap();
        fs::remove_dir_all(home.join("Applications")).unwrap();
        assert_eq!(look(&home, &hidden).unwrap(), State::NotInstalled);
        assert!(library(&home).is_empty());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_folder_that_can_t_be_written_is_an_error_and_leaves_nothing_behind() {
        let (home, exe) = world("refused");
        fs::write(home.join("Library"), "not a folder").unwrap();
        assert!(set(&home, &exe, true).is_err());
        assert_eq!(fs::read(home.join("Library")).unwrap(), b"not a folder");
        let _ = fs::remove_dir_all(&home);
    }
}
