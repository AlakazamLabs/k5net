# Changelog

Changes to `k5-net-path`, newest first. Breaking changes are listed first in each version.

## 0.0.1

The first release. Experimental: K5P has not had an outside security review.

- `PathManager`: the path rules of `spec/k5p-paths-v1.md` as a state machine with no I/O:
  candidates and the `CAND`, `CAND_ACK` and `REPORT` frames, probes and path validation,
  the budget per destination IP, path states and two-step failover, round-trip time and
  keepalives, path MTU, changing networks, relayed paths, and getting through NATs with
  no punching protocol.
- `model`: a small world of machines, NATs and an attacker that drives path managers with
  the spec's §12 properties checked as it goes.
- The `paths-monitor` feature, for the repository's own checks: the paths model's walks
  through a real `PathManager`, judged by the model's monitor.
