# Host firewall policies (nftables)

The `nftables` provider (CAP-INF-012) manages a Linux host's firewall over SSH with a pinned
host key. It owns exactly one table, `inet aetherion` by default, and never changes another
table: Docker's, firewalld's or ufw's tables are discovered and named in plans, not edited.

## Connection

```json
{"provider": "nftables", "config": {"host": "10.0.4.12", "port": 22, "user": "aeth",
  "host_key": "ssh-ed25519 AAAA...", "confirm_seconds": 30}, "secret_ref": "..."}
```

The user needs `sudo -n` for `nft`, `sh` and `setsid` (or connect as root with `"sudo": false`).

## A policy

```json
{"operation": "nftables.apply_policy", "params": {
  "policy": {"input": {"policy": "drop", "rules": [
    {"proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"], "action": "accept", "comment": "admin"},
    {"proto": "tcp", "ports": [443, "8000-8100"], "action": "accept"},
    {"proto": "icmp", "action": "accept"}]}},
  "expect": [{"port": 443, "open": true}, {"port": 5432, "open": false}]}}
```

Each chain (`input`, `forward`, `output`) has a default `policy`, accepts established and
related traffic and drops invalid packets unless `allow_established` is false, accepts
loopback on input and output, then evaluates its rules in order. A rule with IPv4 and IPv6
addresses becomes one nft rule per family.

## Safety

- **Plan** renders the whole table, checks it with `nft -c`, and diffs it against the host rule
  by rule: every rule carries a comment `aeth:<fingerprint>`, so additions, removals, rules
  added by hand and reordering are all named.
- **Lockout check**: the plan reads the SSH connection AETHERION is using and refuses a policy
  whose input chain would not accept it. It cannot know other management paths, so a
  default-drop policy also carries a warning.
- **Commit-confirm**: before the change the current table is saved on the host and a timer
  armed. The change is one atomic nft transaction. AETHERION then opens a *new* SSH
  connection to confirm; if that fails within `confirm_seconds`, the host restores the previous
  table by itself and the change fails with that explanation.
- **Verification** reads the table back and compares every chain's policy and rule fingerprints
  with the policy, then runs the `expect` probes from the worker.

Removing the managed table (`nftables.remove_policy`) can only permit more traffic.

## Limits

- Rules in other tables also apply, and a drop there still drops.
- Matching covers protocol, ports and addresses; no interfaces, rate limits, sets or NAT.
- A proxy or port forwarder between the worker and the host (such as `docker-proxy`) answers
  probes on the host's behalf.
- The policy is not written to `/etc/nftables.conf`; after a reboot the host loads its own
  configuration and the next verification reports the drift.

Evidence: `providers/nftables/nftables_test.go#TestLiveFirewall` (open and close a port and
probe it, drift detection, a lockout rolled back by the host, discovery, removal, host key
pinning) and `#TestPolicy` (validation, rendering, lockout evaluation).
