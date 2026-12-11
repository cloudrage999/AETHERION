# SDKs

AETHERION ships three API clients, all generated from `api/openapi.yaml` by `tools/sdkgen`
(`make sdk`). Every operation in the spec has a unique `operationId`, and each SDK exposes
one method per operation, named after it. CI runs `go run ./tools/sdkgen -check`, so a
route added to the server without regenerating the SDKs fails the build.

| SDK | Location | Dependencies | Capability |
|---|---|---|---|
| Go | `pkg/client` | standard library | CAP-KRN-021 |
| Python | `sdk/python` (package `aetherion`) | standard library, Python 3.9+ | CAP-KRN-022 |
| TypeScript | `sdk/typescript` (package `@aetherion/sdk`) | none; uses `fetch` | CAP-KRN-023 |

Method shape is the same everywhere: path parameters in order, then an optional query, then
an optional JSON body. Errors are typed (`*client.Error`, `AetherionError`) and carry the
HTTP status, the API error code and the request id. Path parameters are URL-escaped.

## Go

```go
c := client.New("https://aetherion.example/api/v1", os.Getenv("AETHER_TOKEN"))
res, err := c.ListChanges(ctx, "acme", url.Values{"status": {"running"}})
var apiErr *client.Error
if errors.As(err, &apiErr) && apiErr.Status == 403 { /* … */ }
var out struct{ Items []map[string]any `json:"items"` }
_ = res.Decode(&out)
```

## Python

```python
from aetherion import Client, AetherionError
c = Client("https://aetherion.example/api/v1", token=os.environ["AETHER_TOKEN"])
for ch in c.list_changes("acme", {"status": "running"})["items"]:
    print(ch["id"], ch["status"])
```

## TypeScript

```ts
import { AetherionClient } from "@aetherion/sdk";
const c = new AetherionClient({ baseUrl: "https://aetherion.example/api/v1", token });
const { items } = await c.listChanges("acme", { status: "running" });
```

The TypeScript source uses only erasable syntax, so Node 22+ can run it directly with
`--experimental-strip-types`, and any bundler can consume it. Interfaces for the spec's
component schemas are exported too.

## Tests

`internal/api/sdk_e2e_test.go` drives all three SDKs against a real control plane and
PostgreSQL: unauthenticated failure as a typed 401, login, organisation and project reads and
writes, and (Go) path escaping. The TypeScript client runs under Node with type stripping and
the Python client under `python3 -I`; each subtest is skipped, and says so, when its runtime is
missing. Response bodies are untyped (`any` / `dict` / `json.RawMessage`) because most API
responses are not yet described by named schemas in the spec.
