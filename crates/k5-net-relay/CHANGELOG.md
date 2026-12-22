# Changelog

Changes to `k5-net-relay`, newest first. Breaking changes are listed first in each version.

## 0.0.1

The first release. Experimental: K5P has not had an outside security review.

- The relay of `spec/k5p-relay-v1.md`: the envelope (`envelope`), the relay's control
  frames (`frames`), the names of relayed sources (`name`), and sizes (`size`).
- `Hub`: the hub's path table, `RELAY_OPEN`'s steps, the forwarding rule with its source
  check and limits (`bucket`, `fair`), and when path sets die. A hub forwards K5P
  packets without holding their session keys.
- `Member`: a member's path sets, its opens, grants and closes, and the path an inbound
  envelope names.
