# Extensions and marketplace

Extensions add behaviour to AETHERION without touching the control plane. Each one is a signed
WebAssembly module. The worker runs it in a sandbox, either when someone invokes it or when a
platform event or a signed webhook triggers it. The manifest format is described in
[docs/extensions/manifest.md](../extensions/manifest.md).

## Publish

```sh
aeth ext keygen ./keys                         # ext.key (private, 0600) and ext.pub
aeth ext namespace claim acmecorp              # reserved and look-alike names are refused
aeth ext key add acmecorp ./keys/ext.pub       # prints the key id
GOOS=wasip1 GOARCH=wasm go build -o labeler.wasm ./examples/extensions/labeler
aeth ext publish --manifest examples/extensions/labeler/extension.yaml --module labeler.wasm \
  --sbom sbom.json --key ./keys/ext.key --key-id KEY_ID --visibility public
```

Packages are `private` by default and visible only to the publishing organization. `public`
packages make up the marketplace. A new package whose name copies or nearly copies a visible
package in another namespace is refused. For example, `bobco/labe1er` is refused when
`acmecorp/labeler` exists.

## Install and run

```sh
aeth ext search label
aeth ext trust acmecorp/labeler 1.1.0          # score, grade and the evidence behind it
aeth ext install acmecorp/labeler --version ^1.0.0 \
  --config '{"prefix":"x-","token":"local:labeler-token"}' --webhook-secret local:labeler-hook
aeth ext invoke acmecorp/labeler '{"ticket":"T-1"}' --wait
aeth ext invocations acmecorp/labeler
```

### What happens on install

Installing resolves the package and its dependencies, picking the highest versions that satisfy
every constraint and keeping the versions already installed. The result is recorded as a
lockfile on the install, and dependencies become installs of their own.

Each new version then passes admission against the organization's supply-chain policy:

- The module is registered as an artifact, with its SBOM.
- An SBOM is required when the policy says so.
- Licenses of the extension and of its SBOM components are checked.
- Advisories at or above the blocking severity refuse the install.

If any version is refused, nothing is installed.

Secret config fields take secret references only. The worker resolves them for the job it
holds, passes them to the module on stdin, and redacts them from output and logs.

## Upgrades, canaries and safety

| Action | How |
|---|---|
| Upgrade | `aeth ext upgrade acmecorp/labeler --version ~1.2.0` (previous version kept for rollback) |
| Canary | `--canary 20` routes a stable 20% of invocations to the new version |
| Promote | `aeth ext promote acmecorp/labeler` |
| Rollback | `aeth ext rollback acmecorp/labeler` aborts a canary or returns to the previous version |
| Automatic canary rollback | 3 failed canary invocations (of the last 10) roll the canary back |
| Quarantine | 5 consecutive failures of the installed version quarantine the install; it refuses to run until rolled back or re-enabled |
| Disable / enable | `aeth ext disable|enable acmecorp/labeler` |
| Yank | `aeth ext yank NS/NAME VERSION --reason …` hides a version from new resolutions |
| Revoke | `aeth ext revoke NS/NAME VERSION --reason …` (or revoke a key) revokes every install of that version in every organization at once; revoked installs refuse to run and cannot be re-enabled |

## Trust score

`GET …/extensions/registry/{ns}/{name}/versions/{v}/trust` scores a version from 0 to 100.
Missing evidence earns nothing. The signals are:

| Signal | Points | Awarded for |
|---|---|---|
| Signature | 20 | A verified signature (0 if revoked) |
| Publisher | 20 | A verified publisher (set by platform administrators) |
| SBOM | 15 | An attached SBOM |
| License | 15 | The license fits your policy |
| Vulnerabilities | 15 | No open advisories at admission |
| Health | 15 | The share of recent successful invocations in your organization |

## Triggers

- **Events.** List event types, or prefixes such as `incident.*`, under `events`. Each event
  invokes each subscribed active install once. `extension.*` events are never delivered to
  extensions.
- **Webhooks.** Send a POST to `/api/v1/hooks/extensions/{install_id}` with
  `X-Aether-Signature: sha256=<hex HMAC-SHA256 of the body with the webhook secret>`.
  `X-Aether-Delivery` de-duplicates retries.

## Console pages (declarative UI)

An extension can add pages to the console by declaring them under `ui` in its manifest. The
console draws them with its own components; an extension never sends HTML, scripts or styles,
so a page cannot run code in the browser.

```yaml
ui:
  pages:
    - id: suggest
      title: Label suggestions
      placement: navigation          # its own page under Platform → Extension pages
      blocks:
        - {type: text, text: "Labels the fields you fill in."}
        - type: form
          submit: Suggest labels
          fields:
            - {name: team, label: Team, type: select, options: [payments, search], required: true}
            - {name: note, label: Note, type: string, max_length: 200}
        - {type: result, view: list, path: labels}
        - {type: link, url: "https://example.com/labeler", label: Documentation}
    - id: deployment-labels
      title: Deployment labels
      placement: entity              # a panel on inventory entities of these types
      entity_kinds: [k8s.deployment]
      blocks:
        - {type: form, fields: []}
        - {type: result, view: keyvalue}
```

- Blocks: `text` (plain text; blank lines separate paragraphs), `form` (one per page; fields
  of type `string`, `number`, `boolean` or `select`), `result` (`list`, `keyvalue`, `table`
  with `columns`, or `json`, read from the output at `path`) and `link` (https only).
- Publishing rejects anything else: unknown block types, markup in labels, non-https links,
  select fields without options, and more than 10 pages or 20 blocks a page.
- `GET /api/v1/orgs/{org}/extensions/ui` lists the pages of active installs. A disabled or
  revoked install contributes nothing.
- `POST …/extensions/installs/{id}/ui/{page}/submit {"form": {...}, "entity_id": "…"}` checks
  the values against the declared fields (required, type, options, length, no undeclared
  keys) and invokes the extension with trigger `ui` and payload
  `{"page": …, "form": …, "entity": …}`. For an entity panel the entity must be of a listed
  type and only its identity (id, type, name, provider, reference, lifecycle) is passed. It
  needs `ext:invoke` (and `inventory:read` for entity panels).

Tested by `TestExtensionUI` in `internal/api/extui_e2e_test.go`: rejected declarations, page
listing, form validation, a sandboxed run with the result, an entity panel on a discovered
deployment, and a disabled install contributing nothing.

## Discovery sources

A discovery source (CAP-EXT-014) is a connection of the `pkgsource` provider. A worker lists
what the source offers; nothing is installed or published from it. Supported kinds:

| `kind` | Source | What is discovered |
|---|---|---|
| `oci` | An OCI registry (`url` is the registry base; `repositories` when it cannot list them) | Extension artifacts, Helm charts stored as OCI artifacts, container images |
| `helm` | A Helm chart repository (`url` serves `index.yaml`) | Charts with their 20 newest versions, app versions and digests |
| `gitea` | Gitea releases of `repositories` (`owner/name`); the secret is a read token | Releases, and extension bundles attached to them as `*.aext.json` |
| `directory` | A directory on the worker, allowed by the worker's `AETHER_WORKER_PACKAGE_DIRS` (symlinks are resolved first) | Extension bundles (`*.aext.json`) |

An **extension bundle file** is the publish request as one JSON document: `manifest`,
`module` (base64 WebAssembly), optional `sbom`, `signature` and `key_id`. As an **OCI
artifact** it has `artifactType: application/vnd.aetherion.extension.v1`, one layer of
media type `application/wasm` (the module), and a config blob of media type
`application/vnd.aetherion.extension.config.v1+json` holding `manifest`, `sbom`,
`signature` and `key_id`.

Discovery never runs or loads extension code. It reads the manifest, hashes the module and
computes the digest publishers sign. `GET /orgs/{org}/extensions/discovered?kind=extension`
then shows, for each bundle, the registry's assessment:

- `signature`: `valid` against a registered, unrevoked key of the package's namespace;
  otherwise `invalid`, `unknown_key`, `revoked_key` or `key_not_in_namespace`.
- `namespace`: `mine`, `other_owner` or `unclaimed`.
- `published`: `no`, `same_digest`, or `different_digest` (the registry already holds this
  version with other content: do not use that copy).
- `look_alike_of`: registry packages whose names it imitates.
- `publishable`: true only for a new version in your namespace with a valid signature and no
  look-alike. Publish it with `POST /extensions/publish` as usual; all publish checks apply.

Signatures are verified by the control plane over a digest recomputed from the manifest and
the part hashes; the signature itself is not returned.

Not implemented: GitHub, GitLab and Forgejo releases, OpenTofu provider registries and MCP
registries. OCI sources use basic auth only (no token-service challenge). Tested against
Distribution `registry:2`, a Helm 3 index written by Helm's own `repo` package and served over
HTTP, Gitea 1.22 and a worker directory.
