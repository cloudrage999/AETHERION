# Out-of-process plugins over gRPC

Capabilities: CAP-PRV-005 (out-of-process plugins over versioned gRPC) and CAP-SEC-015 (external
secret managers via plugins).

A plugin is an executable the **operator** installs; tenants cannot add one. It runs as its own
process and talks to AETHERION over gRPC on a Unix socket. Two services exist, each versioned
in its name:

| Service | Methods | Used for |
|---|---|---|
| `aetherion.plugin.v1.Provider` | Describe, ValidateConfig, Health, Discover, Plan, Apply, Verify | a provider, exactly like a built-in one |
| `aetherion.plugin.v1.SecretStore` | Resolve | `plugin:<name>:<path>` secret references |

Messages are JSON (gRPC content subtype `json`) with the same types as `pkg/provider`, so a
plugin needs no generated code: write the provider in Go and call `plugin.Serve`.

```go
func main() {
	if err := plugin.Serve(plugin.Plugins{Provider: myProvider{}}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
```

Two examples are in `examples/plugins`: `kvfile`, a provider that manages keys in a directory,
and `secretsdir`, a secret store that fronts a directory of secret files (as mounted by
Kubernetes secrets or systemd credentials).

## Installing

List plugins as JSON. Provider plugins go on the control plane **and** every worker; secret-store
plugins go on the control plane, which resolves references for the credential broker.

```
AETHER_PROVIDER_PLUGINS='[{"path":"/opt/aetherion/plugins/kvfile"}]'
AETHER_SECRET_PLUGINS='[{"name":"files","path":"/opt/aetherion/plugins/secretsdir","args":["-root","/run/secrets"]}]'
```

The control plane only reads a provider plugin's capabilities and validates connection config
through it; Discover, Plan, Apply and Verify run on workers, as for built-in providers. A plugin
cannot take the name of a built-in provider or of another plugin. Changes through a plugin go
through the same planning, policy, approval, execution and independent verification.

## The process contract

1. The host starts the executable with an **empty environment** except `AETHER_PLUGIN_MAGIC`,
   `AETHER_PLUGIN_DIR` (a private directory), `PATH`, `HOME` and `TMPDIR`. The plugin inherits
   none of the host's variables, so none of its credentials. A connection's secret reaches the
   plugin only inside the call that needs it.
2. The plugin listens on a Unix socket (mode 0600) inside that directory and prints one line:
   `AETHER_PLUGIN|1|unix|<socket>|<services>`.
3. The host refuses another protocol version, or a socket outside the directory, and connects.
4. Provider errors keep their class (transient, permanent, business) and normalized code
   across the boundary, so retries and messages behave as for built-in providers.
5. If the process dies, the call fails as transient and the next call starts a new process.
   A failed call is never retried automatically, because it may have had an effect.
6. The host stops the plugin by closing its stdin (then kills it after 3 seconds).

Running a plugin by hand prints an explanation and exits.

## How it is tested

- `pkg/plugin` (`TestPluginProcess`, `TestPluginProtocolMismatch`): the test binary runs as a
  real plugin process. Error classes and codes survive, the call's secret arrives, the plugin's
  environment is exactly the five handshake variables (a host variable named
  `AETHER_SECRET_HOST_ONLY` is not there), a crash is restarted, secret lookups work and a
  protocol-2 plugin is refused.
- `TestPlugins` (internal/api) builds both examples and installs them in the control plane and
  worker: a PostgreSQL connection whose password comes from `plugin:files:pg/password`
  discovers a real server; `kvfile` appears in the provider list; its config validation rejects
  a relative directory; a put is planned, applied and verified on disk; an invalid key fails;
  a delete is held for approval because the plugin declares it destructive.

## Limitations

- Plugins run as the same operating-system user as the host; use the operating system (a
  separate user, seccomp, a container) for more isolation.
- Only Unix sockets: plugins run on the same machine as their host.
- No streaming methods (backups and file transfers are not available to plugins yet).
