# Load balancer pools (HAProxy)

The `haproxy` provider (CAP-INF-011) manages HAProxy backends through the Runtime API: take a
server out of rotation before maintenance, shift traffic by weight, and add or remove servers.

## Connection

```json
{"provider": "haproxy", "config": {"address": "10.0.4.20:9999", "allow_unauthenticated": true, "backends": ["app"]}}
```

HAProxy needs a TCP stats socket with `level admin`:

```
global
    stats socket ipv4@10.0.4.20:9999 level admin
```

The Runtime API has no authentication. AETHERION refuses the connection until
`allow_unauthenticated` acknowledges that, and the socket must be reachable only from the
worker's network: bind it to a management address, or run an
[edge agent](edge-agents.md) next to HAProxy. `backends` limits which backends may be changed.

## Operations

| Operation | Plan | Verification |
| --- | --- | --- |
| `haproxy.set_server_state` | `ready`, `drain` (no new connections, existing ones finish) or `maint` (no traffic, no checks); previous state, weight and open sessions; refuses to leave the backend without a ready server unless `allow_empty_backend` | the state; with `wait_seconds`, also that sessions reached zero |
| `haproxy.set_server_weight` | previous and new weight (0-256); weight 0 on the last ready server is refused | the weight |
| `haproxy.add_server` | adds a dynamic server by `ip:port` and enables it; an existing name with another address is refused | present at the address and ready |
| `haproxy.remove_server` | refused while the server has sessions (drain first) or is the last ready server | gone |

Discovery reports frontends, backends with their ready server count, and servers with status,
weight, sessions and health check result.

## Limits

- These are runtime changes. `haproxy.cfg` is not edited; a reload restores the configured
  pool and the next verification reports the difference.
- ACLs, maps, certificates and stick tables are not managed.

Evidence: `providers/haproxy/haproxy_test.go#TestLiveHAProxy` sends real requests through
HAProxy 3.0 and checks that drained servers get no traffic, that a 3:1 weight splits requests
6:2, that an added server receives traffic and a removed one none, and that the last ready
server cannot be taken out.
