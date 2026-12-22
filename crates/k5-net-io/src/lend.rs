//! Helper threads that work on data the caller lends them for one call
//! ([`Helpers::run`]), made once and reused: a call spawns nothing and allocates nothing.
//! What the data loop's elephant splitting needs (`k5-net`'s `elephant`): the packets of
//! one batch sealed by several cores at once, each core a disjoint part of the batch's
//! buffer, while the lane's own thread seals the last part.
//!
//! # Why `unsafe`, and the one promise that makes it sound
//!
//! Safe Rust can hand a borrow only to a thread started for it (`std::thread::scope`),
//! which costs a thread start and allocations at every call: at every batch here. A
//! thread made once can only be handed work that borrows nothing. So [`Helpers::run`]
//! erases the lifetime of each job it hands a helper, and keeps one promise: **it does not
//! return, and does not unwind, until every job it handed out has returned.**
//!
//! - The jobs are `&mut (dyn FnMut() + Send)`: the caller can't touch a job or what it
//!   borrows while `run` holds them, and each may move to another thread.
//! - A guard (`Waiting`) waits for every job posted, in its `Drop` too: so a panic in
//!   the caller's own share (`home`) waits for the helpers before it unwinds past the data
//!   they borrow.
//! - A job that panics is caught on its helper's thread and reported as done; `run`
//!   panics after every job has returned.
//! - A helper thread never exits while a job is posted to it: it leaves only on
//!   [`Helpers`]' `Drop`, which can't run during a `run` (that borrows the `Helpers`).
//! - **One `run` at a time, and no `run` inside a job or `home`:** `run` takes
//!   `&mut self`, so the compiler refuses a second call while one is under way (two at
//!   once could post into a slot whose job is still out, and that job would be lost,
//!   never run, or the call would wait for ever).
//! - A caught panic's payload is dropped inside a second `catch_unwind`, and forgotten if
//!   its `Drop` panics too: nothing a job panics with can end its helper before the job
//!   is reported done.
//!
//! The three `unsafe` items, each with a `// SAFETY:` comment: the lifetime erasure in
//! `run`, the call of the erased job in `work`, and `Send` for the erased pointer. They
//! are exercised by this module's tests (`jobs_borrow_and_change_the_callers_data`,
//! `a_panic_at_home_waits_for_the_helpers`, `a_panicking_job_is_raised_after_the_others`,
//! `a_payload_whose_drop_panics_leaves_the_helper_working`,
//! `jobs_run_on_their_helpers_threads`) and `tests/lend.rs` (no allocation per call).

use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

/// A job whose lifetime `run` erased: valid until its helper reports it done.
type Erased = *mut (dyn FnMut() + Send + 'static);

/// An erased job on its way to a helper.
struct Job(Erased);

// SAFETY: the pointer is to a `dyn FnMut() + Send`, which may be called from another
// thread; `Job` only carries it there, and `run` keeps it alive (and touches it not at
// all) until the helper reports it done.
unsafe impl Send for Job {}

/// One helper's state, under its slot's lock.
enum State {
    /// Nothing to do.
    Idle,
    /// A job waits for the helper.
    Posted(Job),
    /// The helper is running its job.
    Running,
    /// The job returned, or panicked.
    Done {
        /// It panicked.
        panicked: bool,
    },
    /// The helper is to leave (on `Helpers`' drop).
    Quit,
}

/// Where the caller and one helper meet.
struct Slot {
    state: Mutex<State>,
    cv: Condvar,
}

/// Takes the lock whatever a panicking holder left (no code here panics holding it).
fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Helper threads, made once, each running at most one job a [`run`](Self::run). See the
/// module documentation.
pub struct Helpers {
    slots: Vec<Arc<Slot>>,
    threads: Vec<JoinHandle<()>>,
}

impl Helpers {
    /// `n` helper threads, named `{name}{i}` (on Linux a thread's name is cut to 15
    /// bytes), waiting for work.
    pub fn new(n: usize, name: &str) -> io::Result<Helpers> {
        let mut h = Helpers {
            slots: Vec::with_capacity(n),
            threads: Vec::with_capacity(n),
        };
        for i in 0..n {
            let slot = Arc::new(Slot {
                state: Mutex::new(State::Idle),
                cv: Condvar::new(),
            });
            let mine = Arc::clone(&slot);
            // On an error here `h` drops, and the helpers made so far leave.
            let t = std::thread::Builder::new()
                .name(format!("{name}{i}"))
                .spawn(move || work(&mine))?;
            h.slots.push(slot);
            h.threads.push(t);
        }
        Ok(h)
    }

    /// How many helpers there are.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True if there are none.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Runs `jobs[i]` on helper `i` (at most [`len`](Self::len) jobs) and `home` on the
    /// calling thread, at once, and returns when every one of them has returned. If a job
    /// panicked, this panics then (after the others returned). If `home` panics, the
    /// panic goes on once every job has returned.
    ///
    /// It takes `&mut self`: one call at a time, and none from inside a job or `home`
    /// (module documentation).
    pub fn run<'a>(&mut self, jobs: &mut [&mut (dyn FnMut() + Send + 'a)], home: impl FnOnce()) {
        assert!(
            jobs.len() <= self.slots.len(),
            "{} jobs for {} helpers",
            jobs.len(),
            self.slots.len()
        );
        let mut waiting = Waiting {
            slots: &self.slots,
            posted: 0,
            panicked: false,
        };
        for (slot, job) in self.slots.iter().zip(jobs.iter_mut()) {
            let ptr: *mut (dyn FnMut() + Send + 'a) = &mut **job;
            // SAFETY: only the trait object's lifetime bound changes (the same fat
            // pointer, data and vtable). The erased pointer is used by one helper, which
            // reports the job done when its call has returned; `waiting` waits for that
            // before `run` returns or unwinds, so it is never used after `'a`, and while
            // it is used `run` holds the `&mut` it came from, so nothing else uses the
            // job or what it borrows.
            let erased =
                unsafe { std::mem::transmute::<*mut (dyn FnMut() + Send + 'a), Erased>(ptr) };
            *lock(&slot.state) = State::Posted(Job(erased));
            waiting.posted += 1;
            slot.cv.notify_all();
        }
        home();
        waiting.wait_all();
        if waiting.panicked {
            panic!("a helper's job panicked");
        }
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        for slot in &self.slots {
            *lock(&slot.state) = State::Quit;
            slot.cv.notify_all();
        }
        for t in self.threads.drain(..) {
            // A helper catches its jobs' panics, so it ends by `Quit`.
            let _ = t.join();
        }
    }
}

/// Waits for the jobs a `run` posted: by [`wait_all`](Self::wait_all), and again in its
/// `Drop` (a panic in `home`), so `run` never returns or unwinds with a job still out.
struct Waiting<'h> {
    slots: &'h [Arc<Slot>],
    /// Slots `0 .. posted` have a job out.
    posted: usize,
    /// One of them panicked.
    panicked: bool,
}

impl Waiting<'_> {
    fn wait_all(&mut self) {
        for slot in &self.slots[..self.posted] {
            let mut st = lock(&slot.state);
            loop {
                if let State::Done { panicked } = *st {
                    self.panicked |= panicked;
                    *st = State::Idle;
                    break;
                }
                st = slot.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        }
        self.posted = 0;
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.wait_all();
    }
}

/// A helper's thread: runs each job posted to its slot, reports it done, until `Quit`.
fn work(slot: &Slot) {
    let mut st = lock(&slot.state);
    loop {
        match &*st {
            State::Quit => return,
            State::Posted(_) => {
                let State::Posted(job) = std::mem::replace(&mut *st, State::Running) else {
                    unreachable!("matched just above");
                };
                drop(st);
                let r = panic::catch_unwind(AssertUnwindSafe(|| {
                    // SAFETY: `run` posted this pointer from a `&mut` it holds until this
                    // job is reported done (below), and the job and what it borrows
                    // outlive that (module documentation): the pointer is valid, and
                    // nothing else uses the job meanwhile.
                    let f = unsafe { &mut *job.0 };
                    f();
                }));
                let panicked = r.is_err();
                if let Err(payload) = r {
                    // A payload whose `Drop` panics must not end this thread before the
                    // job is reported done: it is dropped under a second catch, and
                    // what that one catches is forgotten, not dropped.
                    let again = panic::catch_unwind(AssertUnwindSafe(move || drop(payload)));
                    if let Err(again) = again {
                        std::mem::forget(again);
                    }
                }
                st = lock(&slot.state);
                *st = State::Done { panicked };
                slot.cv.notify_all();
            }
            State::Idle | State::Running | State::Done { .. } => {
                st = slot.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn jobs_borrow_and_change_the_callers_data() {
        let mut h = Helpers::new(3, "lend-t").unwrap();
        let mut data = vec![0u32; 4000];
        for round in 1..=50u32 {
            let (a, rest) = data.split_at_mut(1000);
            let (b, rest) = rest.split_at_mut(1000);
            let (c, d) = rest.split_at_mut(1000);
            let mut fa = || a.iter_mut().for_each(|x| *x += round);
            let mut fb = || b.iter_mut().for_each(|x| *x += 2 * round);
            let mut fc = || c.iter_mut().for_each(|x| *x += 3 * round);
            let mut jobs: [&mut (dyn FnMut() + Send); 3] = [&mut fa, &mut fb, &mut fc];
            h.run(&mut jobs, || d.iter_mut().for_each(|x| *x += 4 * round));
        }
        let sum: u32 = (1..=50).sum();
        for (i, x) in data.iter().enumerate() {
            assert_eq!(*x, sum * (1 + i as u32 / 1000), "element {i}");
        }
    }

    #[test]
    fn fewer_jobs_than_helpers_and_none_at_all() {
        let mut h = Helpers::new(3, "lend-t").unwrap();
        let mut x = 0;
        let mut f = || x += 1;
        let mut jobs: [&mut (dyn FnMut() + Send); 1] = [&mut f];
        let mut at_home = false;
        h.run(&mut jobs, || at_home = true);
        assert!(at_home);
        let mut none: [&mut (dyn FnMut() + Send); 0] = [];
        h.run(&mut none, || {});
        assert_eq!(x, 1);
    }

    #[test]
    #[should_panic(expected = "2 jobs for 1 helpers")]
    fn more_jobs_than_helpers_is_refused() {
        let mut h = Helpers::new(1, "lend-t").unwrap();
        let (mut f, mut g) = (|| {}, || {});
        let mut jobs: [&mut (dyn FnMut() + Send); 2] = [&mut f, &mut g];
        h.run(&mut jobs, || {});
    }

    #[test]
    fn jobs_run_on_their_helpers_threads() {
        let mut h = Helpers::new(2, "lend-t").unwrap();
        let home = std::thread::current().id();
        let mut ids = [None, None];
        let (a, b) = ids.split_at_mut(1);
        let mut fa = || a[0] = Some(std::thread::current().id());
        let mut fb = || b[0] = Some(std::thread::current().id());
        let mut jobs: [&mut (dyn FnMut() + Send); 2] = [&mut fa, &mut fb];
        h.run(&mut jobs, || {});
        let [Some(x), Some(y)] = ids else {
            panic!("both ran: {ids:?}");
        };
        assert!(x != home && y != home && x != y, "{x:?} {y:?} {home:?}");
    }

    /// A panic in the caller's own share unwinds only after the helpers' jobs returned:
    /// they still wrote to the data they borrowed, which outlives the call.
    #[test]
    fn a_panic_at_home_waits_for_the_helpers() {
        let mut h = Helpers::new(3, "lend-t").unwrap();
        let done = AtomicUsize::new(0);
        let r = panic::catch_unwind(AssertUnwindSafe(|| {
            let slow = || {
                std::thread::sleep(Duration::from_millis(50));
                done.fetch_add(1, Ordering::SeqCst);
            };
            let (mut a, mut b, mut c) = (slow, slow, slow);
            let mut jobs: [&mut (dyn FnMut() + Send); 3] = [&mut a, &mut b, &mut c];
            h.run(&mut jobs, || panic!("at home"));
        }));
        assert!(r.is_err());
        assert_eq!(done.load(Ordering::SeqCst), 3, "every job returned first");
        // And the helpers are still there for the next call.
        let mut n = 0;
        let mut f = || n += 1;
        let mut jobs: [&mut (dyn FnMut() + Send); 1] = [&mut f];
        h.run(&mut jobs, || {});
        assert_eq!(n, 1);
    }

    /// A job that panics is raised by `run` once the other jobs have returned.
    #[test]
    fn a_panicking_job_is_raised_after_the_others() {
        let mut h = Helpers::new(2, "lend-t").unwrap();
        let done = AtomicUsize::new(0);
        let r = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut bad = || panic!("a job");
            let mut slow = || {
                std::thread::sleep(Duration::from_millis(50));
                done.fetch_add(1, Ordering::SeqCst);
            };
            let mut jobs: [&mut (dyn FnMut() + Send); 2] = [&mut bad, &mut slow];
            h.run(&mut jobs, || {});
        }));
        let msg = r.expect_err("run panics");
        assert_eq!(
            msg.downcast_ref::<&str>().copied(),
            Some("a helper's job panicked")
        );
        assert_eq!(
            done.load(Ordering::SeqCst),
            1,
            "the other job returned first"
        );
        let mut n = 0;
        let mut f = || n += 1;
        let mut jobs: [&mut (dyn FnMut() + Send); 1] = [&mut f];
        h.run(&mut jobs, || {});
        assert_eq!(n, 1, "the helper that caught the panic still works");
    }

    /// A job panics with a payload whose own `Drop` panics: the helper still reports the
    /// job done, `run` raises it, and the helper works for the next call.
    #[test]
    fn a_payload_whose_drop_panics_leaves_the_helper_working() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("the payload's drop");
            }
        }
        let mut h = Helpers::new(1, "lend-t").unwrap();
        let r = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut bad = || std::panic::panic_any(Bomb);
            let mut jobs: [&mut (dyn FnMut() + Send); 1] = [&mut bad];
            h.run(&mut jobs, || {});
        }));
        let msg = r.expect_err("run panics");
        assert_eq!(
            msg.downcast_ref::<&str>().copied(),
            Some("a helper's job panicked")
        );
        let mut n = 0;
        let mut f = || n += 1;
        let mut jobs: [&mut (dyn FnMut() + Send); 1] = [&mut f];
        h.run(&mut jobs, || {});
        assert_eq!(n, 1, "the helper is still there");
    }

    #[test]
    fn dropping_the_helpers_joins_their_threads() {
        let h = Helpers::new(4, "lend-t").unwrap();
        assert_eq!(h.len(), 4);
        drop(h);
        assert!(Helpers::new(0, "lend-t").unwrap().is_empty());
    }
}
