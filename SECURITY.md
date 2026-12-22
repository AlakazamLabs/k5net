# Security policy

> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

K5P, the wire protocol, and k5net, the network built on it, have not had an outside
security review. Neither the protocol design nor the code has been checked by anyone
outside the project.

## Reporting a vulnerability

Report it privately through GitHub private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/AlakazamLabs/k5net/security/advisories/new>).

Never open a public issue, pull request or discussion about a vulnerability.

## What we welcome

- Flaws in the protocol design: the handshake, key schedule, cookies, replay handling,
  key update, relaying, or the control plane. The specifications are in `spec/`.
  Design reports are as welcome as code reports.
- Bugs in any crate under `crates/` or in the `k5net` binary.

`bench/` and `spikes/` hold measurement code that is never shipped; a report about them
is still welcome, but it is not a vulnerability in k5net.

## What to include

- what is affected: the spec section, or the crate and version or commit;
- what an attacker can do, and what they need to do it;
- steps or a test that shows it, if you have one.

## What happens next

We confirm that we received the report, work on a fix in private, and agree with you
when and how it is disclosed. A fix ships with its advisory. Until the advisory is out,
the changelog says only that a release fixes a security issue.
