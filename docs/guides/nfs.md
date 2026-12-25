# NFS shares

The `nfs` provider (CAP-INT-061) talks to an NFSv3 server with the MOUNT and NFS protocols over
TCP, in pure Go. The worker mounts nothing and needs no kernel NFS client, root or extra
packages.

## Connection

| Field | Meaning |
|---|---|
| `host` | Server name or IPv4 address. It is checked against the worker egress policy before any connection |
| `export` | The export path as the server's MOUNT protocol lists it, for example `/srv/share` |
| `uid`, `gid` | The AUTH_SYS identity the provider acts as (default 0:0; the server's root squash applies) |
| `nfs_port`, `mount_port` | Optional: set both to skip the portmapper on port 111 |

There is no secret. NFSv3 with AUTH_SYS trusts the client's address, so restrict the export to
the worker's address on the server.

## Discovery

- `nfs.server` with the address it resolved to.
- `nfs.export` for every export the server lists, with its client list, and for the configured
  export its capacity (FSSTAT: total, free and available bytes and files) and its count of
  top-level files.
- `nfs.directory` for the first 1000 top-level directories of the configured export, with
  owner, group and mode.

## Operations

All run through the change pipeline (plan, policy, approval, apply, verify), and each plan
is exact.

| Operation | What it does | Guard |
|---|---|---|
| `nfs.create_dir` | Creates `path` (and missing parents, mode 0755), then sets its mode and owner | Refuses world-writable modes; refuses an existing directory with other permissions; a match is a no-op |
| `nfs.set_permissions` | Changes mode and, when given, owner and group | The plan records the previous values for rollback |
| `nfs.remove_dir` | Removes an empty directory | Refused when the directory holds anything; contents are never removed |

Paths are relative to the export, at most 16 levels, and each segment must match
`[A-Za-z0-9][A-Za-z0-9._-]*`, so `..` and hidden names are refused. Verification re-reads the
directory over a new connection.

## Limits

- NFSv3 over TCP with AUTH_SYS only. NFSv4, Kerberos (RPCSEC_GSS) and UDP are not supported.
- Exports are discovered, not configured: editing `/etc/exports` or a Ganesha `EXPORT` block is
  out of scope.
- No quotas: NFS has no portable quota protocol.
- Tested against NFS-Ganesha 4.3 (VFS backend) in a container by `TestLiveNFS`, which also
  checks the result with `stat` on the server. Linux knfsd, NetApp and other servers are
  untested.

Start the test server with `bash scripts/test-targets.sh nfs`.
