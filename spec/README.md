> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# Specifications

- `k5p-v1.md`: the K5P protocol (handshake, cookies, transport, key update, pair key).
- `k5p-control-v1.md`: the control plane (roster log, approval policy, signer, heartbeats and the lease, suspensions, passes, joining).
- `k5p-paths-v1.md`: paths (candidates, probes and validation, path choice and failover, MTU, roaming).
- `k5p-relay-v1.md`: the relay (envelope, path sets, the hub's checks and limits).
- `k5net-policy-v1.md`: access policy (rules, the per-packet form check, the flow table).

`vectors/` holds the test vectors the specifications define, made by the reference
implementation in `tools/k5p-ref/`.

## Licence

The text of these specifications and their test vectors is licensed under the
[MIT License](../LICENSE). The names K5, K5P and k5net are Alakazam Labs' trademarks,
which the licence doesn't grant ([TRADEMARKS.md](../TRADEMARKS.md)).
