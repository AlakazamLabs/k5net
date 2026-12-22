# Changelog

Changes to `k5-net-traffic`, newest first. Breaking changes are listed first in each version.

## Unreleased

- **Breaking:** lane records by marks (paths draft 14, `spec/k5p-paths-v1.md` §7.3).
  `evidence::Sampler` and its constants (`SETTLE_MIN_MS`, `SETTLE_MAX_MS`, `BELOW_MAX`,
  `SAMPLE_MS`, `SAMPLES`) are gone. `MarkClock` keeps the times of the marks K5P's replay
  window keeps on a lane (`k5p::lane::Mark`, read here as `MarkRead`), and names as
  `settled` the newest mark that is final or was made at least `SETTLE_MS` (250 ms) ago,
  with that mark's count. A lane is marked every `MARK_MS` (50 ms); `MARKS` (8) are kept.
  So a lane of any speed has a record: draft 10's rule gave none above about 33,000
  packets a second.

- **Breaking:** the pacer's evidence is by counter (paths draft 10's lane records,
  `spec/k5p-paths-v1.md` §7.3). `Pacer::on_report` (and `Traffic::on_report`, and
  `Report`) are gone: `on_rate` takes the far side's `rx_rate` for the path in use, and
  `on_interval` an `Interval` (packets put on the wire with counters between two lane
  records, and how many the far side accepted). Nothing in the loss depends on a clock or
  a round trip: the sample ring and `sent_by` are gone, and so are `ReportLog::srtt` and
  `PacerStats::restarts`. **The default paces on the evidence again**
  (`PacerConfig::default()` is `ON`; `LOGGED` stays, for measurement).
- `evidence`: the lane records' parts, sans I/O. `Sampler` (the receiver's `settled`, 250
  to 500 ms old and at most 8191 below the highest), `Ledger` (the counters the sender
  put on the wire, as runs, and where the path in use changed), `Judge` (an interval, or
  why a record is ignored: stale, ahead of what was sent, more than was sent).

- **Breaking:** `PacerConfig::default()` (and `Pacer::new()`) only log the evidence and
  hold nothing back (`PacerConfig::LOGGED`); `PacerConfig::ON` paces on it; `mode()` says
  which. The rate is twice the largest `rx_rate` of the last 10 s
  (`RATE_WINDOW_NS`). An interval with fewer than `MIN_EVIDENCE` (200) packets
  sent is never lossy, and counts as clean.

- The pacer's bucket is 4 ms by default (was 1 ms: a caller whose waits are whole
  milliseconds lost credit at its edge, measured). `PacerConfig` (enabled, bucket),
  `Pacer::with_config`, `set_config`, `evidence_on`, `held`, `log` (`ReportLog`, the last
  32 reports) and more `PacerStats` (`on_ns`, `earned`, `spent`, `forfeited`);
  `Config::pacer`, `Traffic::set_pacer`.

- The latency queue is served round robin by flow (`Config::latency_round_robin`, on by
  default): a flooding latency flow no longer holds it.
- The send side's traffic logic, sans I/O: the flow classifier and its fixed table, the
  latency and bulk queues with the latency token bucket and drop-from-head for stale
  bulk, the burst cap toward relayed paths, the pacer that runs only on loss evidence,
  and RFC 6040 ECN encapsulation and decapsulation.
