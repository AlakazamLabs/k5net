# Soak schedules

Schedules for `tests/soak.rs --schedule FILE` (one event a line, as the soak prints them).

- `q-p-5-restart.txt`: a peer restarts without its pair keys.
 Run with `--machines 2 --lanes 1 --helpers 0
  --until-ms 220000 --sample-log`: no data for about two minutes, and a new restricted
  session about once a second.
- `reorder-macos-1002.txt`, `reorder-linux-1001.txt`: the two 2-hour soaks' schedules up
  to their first unexplained reorder (macOS seed 1002 at 2,360,110 ms; Linux seed 1001 at
  4,414,905 ms), not minimized. Each time, a block of 32 packets of one flow (the hold's
  size) arrived up to 2 s after newer ones. The macOS one reproduced the reorder in 1 of 4
  replays on macOS (`--until-ms 2370000`), and 0 of 3 on Linux.
- `addr-back-in-burst.txt`: seed 1001's events at 22,812,867 and 22,817,175 ms on their
  own (an address of machine 0 gone for 7.7 s, then a burst of loss, duplication and
  reordering on pair 1's first path): the address comes back inside the burst's window.
  Before the window was kept at its latest end (`Checker::disturb`), that set the window
  to end 3 s after the address came back, before the burst's, and the reordering it
  explains was failed (the 50M ms replay: 403 at 22,823,569 ms on). Run with `--machines 3
  --lanes 2 --until-ms 40000`.
