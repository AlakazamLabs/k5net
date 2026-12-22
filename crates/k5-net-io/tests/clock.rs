//! The continuous clock (`linux::continuous`, `macos::continuous`): monotonic, and in
//! step with `std::time::Instant` while the machine is awake. That it also counts a real
//! sleep can't be checked here (a compute job can't suspend its machine): the travel test
//! does it (a laptop's lid closed for ten minutes).

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_continuous_clock_is_monotonic_and_keeps_pace_while_awake() {
    #[cfg(target_os = "linux")]
    use k5net_io::linux::continuous;
    #[cfg(target_os = "macos")]
    use k5net_io::macos::continuous;
    use std::time::{Duration, Instant};

    let (c0, i0) = (continuous(), Instant::now());
    assert!(c0 > Duration::ZERO, "the clock counts from the boot");
    let mut last = c0;
    for _ in 0..100_000 {
        let c = continuous();
        assert!(c >= last, "went back: {c:?} after {last:?}");
        last = c;
    }
    std::thread::sleep(Duration::from_millis(300));
    let (c1, i1) = (continuous(), Instant::now());
    let (dc, di) = (c1 - c0, i1 - i0);
    let gap = dc.abs_diff(di);
    assert!(
        dc >= Duration::from_millis(300) && gap < Duration::from_millis(20),
        "continuous moved {dc:?} while Instant moved {di:?}"
    );
}
