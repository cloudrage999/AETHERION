# Provider lifecycle: conformance, versions and deprecation

This covers CAP-PRV-006 (conformance kit), CAP-PRV-007 (capability matrix) and CAP-PRV-010
(upgrade and deprecation policy).

## Conformance kit

`pkg/provider/providertest` is the conformance kit. Provider tests run against real targets
through its helpers, and each helper both asserts and **records** what it saw:

| Check | Recorded by | Passes when |
| --- | --- | --- |
| `declaration` | `Describe` | name, version, category, contract, tested versions, limitations and catalog ids are present; operations are unique and namespaced and state a description, risk and rollback; deprecations give `since` and a note |
| `auth_failure` | `AuthRefused` | `Health` with bad credentials fails with code `auth` |
| `refuses_invalid` | `Refused` | invalid input fails at plan time with a business or permanent error, so nothing is changed |
| `verified` | `Cycle` | plan, apply and verify reach the expected outcome |
| `idempotent` | `Cycle` | for an operation declared idempotent, planning it again after it ran is a noop, or plans only read-only work |
| `discovery` | `Discover` | there are entities, and each has a type and a unique reference; relationship ends outside the observation are reported |

Recording never fails a test on its own. A test fails on what it asserts; anything else
shows up as a finding in the matrix. With `AETHER_CONFORMANCE_DIR` set, each test writes
`<provider>.<Test>.json` when it ends:

```sh
eval "$(scripts/test-targets.sh up)"
AETHER_CONFORMANCE_DIR=$PWD/docs/conformance go test ./providers/...
go run ./tools/providermatrix
```

## Capability matrix

[`docs/PROVIDER_MATRIX.md`](../PROVIDER_MATRIX.md) is generated from every registered
provider's declaration and the committed reports. A provider without reports is listed as
*no report* and never counts as passing. Findings, meaning failed observations, are listed
under the table. `go run ./tools/providermatrix -check` fails when the document is stale.

## Contract versions

Providers declare the contract version they were built for (`ContractVersion`, currently 1.0).
The registry accepts a provider only if:

- the **major** version matches the host's;
- the **minor** version is not newer than the host's (a 1.0 host refuses a 1.1 provider, which
  may rely on fields the host ignores);
- its name is not already registered.

First-party providers that fail these checks stop the build. `Registry.Add` returns the error
for providers that are loaded later.

Within a major version, the contract only grows: new optional interfaces such as
`ImmutableStore` and `Benchmarker`, and new optional fields. A breaking change needs a new
major version, and hosts run providers of exactly one major version.

## Deprecation

A provider or operation is retired in three steps:

1. **Deprecate.** Set `Deprecated` on the operation (or the provider) with `Since` (the
   provider version), `RemovedIn` (at least one minor provider release later), `Replacement`
   when there is one, and a `Note` saying why. From then on:
   - every change plan that uses it carries a warning that names all four, so reviewers see
     it before they approve;
   - the matrix lists it under *Deprecations*;
   - the API's provider listing returns the `deprecated` object.
2. **Keep it working.** A deprecated operation keeps its tests and keeps passing conformance
   until it is removed. Deprecation is not a way to stop maintaining it early.
3. **Remove** it in the `RemovedIn` release. Mention the removal in the release notes. A
   change request that was created before the upgrade and names a removed operation is
   refused at plan time ("provider does not declare operation"), never run on a guess.

Provider versions follow semantic versioning. A version that removes an operation or changes
what an operation does is a minor version bump at least, and it is a major one while the
provider is below 1.0.
