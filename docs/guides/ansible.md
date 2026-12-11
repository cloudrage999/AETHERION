# Ansible playbooks

`providers/ansible` (CAP-INT-016) runs inline Ansible playbooks against a fixed list of hosts
over OpenSSH, through the same plan, approval, apply and verify flow as every other change.

- **Pinned host keys.** The connection lists `hosts` (host or host:port), `user`, `known_hosts`
  and optional `become`. `known_hosts` is required: SSH runs with `StrictHostKeyChecking=yes`,
  so an unknown or changed host key fails the run instead of being trusted on first use. The
  secret is the SSH private key; it is written to a private per-run workspace that is deleted
  afterwards, and it is redacted from any output.
- **Nothing runs on the worker.** Playbooks are parsed before anything executes. Plays may only
  target `all` or the connection's hosts. These are refused anywhere in the playbook:
  `delegate_to`, `local_action`, `connection` and `ansible_*` connection variables, roles,
  includes and imports, `vars_files`, `script`, `fetch`, `synchronize`, `add_host`, lookups and
  `pipe`, and `src` (key or `src=` free-form) unless `remote_src` is true.
- **Plan** runs the playbook in check mode with `--diff` and lists one change per host and task
  that would change, with the diff summary. Tasks whose modules skip check mode (`command`,
  `shell` and so on) are named in a warning and the plan is marked approximate.
- **Apply** runs the playbook. Any failed or unreachable host fails the apply with the host and
  task named.
- **Verification** runs check mode again: verified when nothing would change, failed when
  something would (drift or a task that is not idempotent), inconclusive when the plan was
  approximate.
- **Discovery** gathers facts (distribution, kernel, memory, addresses) for each host.

Results come from a small JSON callback that ships with the provider
(`providers/ansible/plugin/aetherion_json.py`), so no Ansible collection is needed. Install
`ansible-core` on workers that run this provider and set `AETHER_ANSIBLE_BIN_DIR` if it is not on
`PATH`.

Limitations: no WinRM hosts; hosts need Python 3 for most modules; rolling back means running a
playbook that restores the old state. Tested with ansible-core 2.17 against an Ubuntu 24.04 host
over OpenSSH (`scripts/test-targets.sh ansible`, `providers/ansible/ansible_test.go#TestLiveAnsible`),
including a pinned-key mismatch, drift detection and a failing task.
