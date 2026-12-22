//! The disk thread: the node's files, written as the node asks and reported when they are
//! down (interface §6, rulings A3 to A6).
//!
//! - **FIFO.** One thread does the operations in the order they were handed over, so the
//!   writes of one file land in their order and a `ReadBack` after a `Write` or `Append`
//!   to the same file sees it.
//! - **`Write` is atomic** ([`atomic_write`]): `name.new` made with mode 0600 and
//!   `O_EXCL` (a leftover from a crash removed first), written, `fsync`ed, renamed over
//!   `name`, and the directory `fsync`ed, as the key file is written (`keyfile::save`).
//!   A reader after a crash sees the old file or the new one. `Written` is sent after the
//!   directory's `fsync`.
//! - **Coalescing (A4).** A queued `Write` with a later `Write` of the same file queued
//!   behind it, and no other operation on that file between, is skipped: the later one
//!   replaces the file whole anyway, and its `Written` covers every write of that file up
//!   to it. So a catch-up that changes the state at every entry writes the state as
//!   often as the disk can, not once an entry.
//! - **`Append`** writes at its offset (the file made 0600 if new, and then the directory
//!   `fsync`ed) and `fsync`s the file before `Written`. **`Delete`** unlinks (a file
//!   already gone is not an error) and `fsync`s the directory before `Written`.
//! - **Nothing is retried (A5).** A failure is reported once, as `WriteFailed` with what
//!   the system said, and the node decides.
//! - **The directory** is the configuration's `state_dir`, mode 0700 ([`prepare_dir`]);
//!   every file is 0600 and plain (A14). Before `Start` every leftover fetch file and
//!   every `.new` of a write a crash interrupted is deleted ([`clear_leftovers`]).

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use super::{FETCH_PREFIX, FileId, Missing, ReadId, WriteId};

/// The largest file a `ReadBack` reads (a 4,096-member state is 13.4 MB); a larger one
/// is `Unreadable(InvalidData)`.
pub const MAX_READ: u64 = 64 << 20;

/// What the node asked of the disk.
#[derive(Debug)]
pub enum Op {
    /// Replace a file.
    Write {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// Its contents.
        bytes: Vec<u8>,
    },
    /// Write at an offset.
    Append {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// Where.
        offset: u64,
        /// What.
        bytes: Vec<u8>,
    },
    /// Read a whole file.
    ReadBack {
        /// The read.
        what: ReadId,
        /// The file.
        file: FileId,
    },
    /// Delete a file.
    Delete {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
    },
}

impl Op {
    fn file(&self) -> FileId {
        match self {
            Op::Write { file, .. }
            | Op::Append { file, .. }
            | Op::ReadBack { file, .. }
            | Op::Delete { file, .. } => *file,
        }
    }
}

/// What an operation came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    /// Every write of `file` up to `what` is durable.
    Written {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
    },
    /// A write failed.
    Failed {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// What the system said.
        why: io::ErrorKind,
    },
    /// A read came back.
    Read {
        /// The read.
        what: ReadId,
        /// The file.
        file: FileId,
        /// Its bytes, or why there are none.
        result: Result<Vec<u8>, Missing>,
    },
}

struct Queue {
    ops: VecDeque<Op>,
    running: bool,
    stop: bool,
    paused: bool,
    skipped: u64,
}

/// The queue, shared by the thread and its owner.
pub struct Shared {
    q: Mutex<Queue>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.q.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing queued and nothing running.
    pub fn idle(&self) -> bool {
        let q = self.lock();
        q.ops.is_empty() && !q.running
    }

    /// How many writes were skipped because a later one replaced them.
    pub fn skipped(&self) -> u64 {
        self.lock().skipped
    }

    /// Holds the thread before its next operation (`true`) or lets it go: for tests,
    /// which queue several operations before any runs.
    pub fn pause(&self, on: bool) {
        self.lock().paused = on;
        self.cv.notify_all();
    }
}

/// The disk thread. Dropping it lets it finish what is queued, then joins it.
pub struct Disk {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Disk {
    /// Starts the thread for the files of `dir`, telling `done` what each operation came
    /// to (a skipped write tells nothing: a later `Written` covers it). `paused` starts it
    /// held ([`Shared::pause`]).
    pub fn start(
        dir: PathBuf,
        paused: bool,
        done: impl Fn(Done) + Send + 'static,
    ) -> io::Result<Disk> {
        let shared = Arc::new(Shared {
            q: Mutex::new(Queue {
                ops: VecDeque::new(),
                running: false,
                stop: false,
                paused,
                skipped: 0,
            }),
            cv: Condvar::new(),
        });
        let s2 = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("k5net-disk".into())
            .spawn(move || work(&dir, &s2, &done))?;
        Ok(Disk {
            shared,
            thread: Some(thread),
        })
    }

    /// Queues an operation.
    pub fn submit(&self, op: Op) {
        self.shared.lock().ops.push_back(op);
        self.shared.cv.notify_all();
    }

    /// The queue, for its state.
    pub fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        {
            let mut q = self.shared.lock();
            q.stop = true;
            q.paused = false;
        }
        self.shared.cv.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn work(dir: &Path, s: &Shared, done: &dyn Fn(Done)) {
    loop {
        let op = {
            let mut q = s.lock();
            q.running = false;
            s.cv.notify_all();
            loop {
                if !q.paused && !q.ops.is_empty() {
                    break;
                }
                if q.stop && q.ops.is_empty() {
                    return;
                }
                q = s.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
            }
            let op = q.ops.pop_front().expect("not empty");
            if let Op::Write { file, .. } = &op
                && superseded(&q.ops, *file)
            {
                q.skipped += 1;
                continue;
            }
            q.running = true;
            op
        };
        done(run(dir, op));
    }
}

/// Whether a `Write` of `file` is queued in `ops` before any other operation on `file`.
fn superseded(ops: &VecDeque<Op>, file: FileId) -> bool {
    for o in ops {
        if o.file() == file {
            return matches!(o, Op::Write { .. });
        }
    }
    false
}

fn run(dir: &Path, op: Op) -> Done {
    match op {
        Op::Write { what, file, bytes } => {
            wrote(what, file, atomic_write(dir, &file.name(), &bytes))
        }
        Op::Append {
            what,
            file,
            offset,
            bytes,
        } => wrote(what, file, append(dir, &file.name(), offset, &bytes)),
        Op::Delete { what, file } => wrote(what, file, delete(dir, &file.name())),
        Op::ReadBack { what, file } => Done::Read {
            what,
            file,
            result: read(&dir.join(file.name())),
        },
    }
}

fn wrote(what: WriteId, file: FileId, r: io::Result<()>) -> Done {
    match r {
        Ok(()) => Done::Written { what, file },
        Err(e) => Done::Failed {
            what,
            file,
            why: e.kind(),
        },
    }
}

/// `dir` made if missing, mode 0700.
pub fn prepare_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Deletes every leftover fetch file and every `.new` of an interrupted write among the
/// node's files in `dir` (regular files only). Returns how many.
pub fn clear_leftovers(dir: &Path) -> io::Result<usize> {
    let fixed: Vec<String> = [
        FileId::State,
        FileId::Top,
        FileId::Est,
        FileId::SignerRecord,
        FileId::SignerTime,
        FileId::Binding,
    ]
    .iter()
    .map(|f| format!("{}.new", f.name()))
    .collect();
    let mut n = 0;
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if !e.file_type()?.is_file() {
            continue;
        }
        if name.starts_with(FETCH_PREFIX) || fixed.contains(&name) {
            fs::remove_file(e.path())?;
            n += 1;
        }
    }
    if n > 0 {
        sync_dir(dir)?;
    }
    Ok(n)
}

/// Replaces `dir/name` with `bytes`, atomically (module documentation).
pub fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let new = dir.join(format!("{name}.new"));
    match fs::remove_file(&new) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&new, dir.join(name))?;
    sync_dir(dir)
}

fn append(dir: &Path, name: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
    let path = dir.join(name);
    let existed = path.exists();
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?;
    f.write_all_at(bytes, offset)?;
    f.sync_all()?;
    if !existed {
        sync_dir(dir)?;
    }
    Ok(())
}

fn delete(dir: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    sync_dir(dir)
}

fn read(path: &Path) -> Result<Vec<u8>, Missing> {
    let unreadable = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound => Missing::NotFound,
        k => Missing::Unreadable(k),
    };
    let meta = fs::metadata(path).map_err(unreadable)?;
    if meta.len() > MAX_READ {
        return Err(Missing::Unreadable(io::ErrorKind::InvalidData));
    }
    fs::read(path).map_err(unreadable)
}

/// `fsync` of a directory, so a rename or an unlink in it is on disk.
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}
