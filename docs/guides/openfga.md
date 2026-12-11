# OpenFGA (`openfga`, CAP-INT-006)

[OpenFGA](https://openfga.dev) is a relationship-based authorization server. The provider
lets AETHERION manage the stores, authorization models and relationship tuples of your own
applications as reviewed, verified changes, and discover what each store holds.

## Connection

| Field | |
|---|---|
| `url` | HTTP API base URL, for example `https://fga.internal:8080` |
| secret | A pre-shared key or an OIDC access token, sent as a bearer token |
| `allow_http` | Only for local development |

## Operations

**`openfga.create_store` `{name}`** creates a store. Store names must be unique, because
AETHERION addresses stores by name. An existing store makes the plan a noop.

**`openfga.write_model` `{store, model}`** writes a new authorization model as JSON (schema
1.1; the DSL is not parsed). OpenFGA models are immutable, so this creates a new latest version.

- The plan lists the types and relations that are added or removed, and records the previous
  model's id.
- Removing a type or relation is flagged, because it can revoke access.
- An identical model is a noop. Defaults that OpenFGA fills in are ignored when comparing.
- Verification reads the latest model back and compares it.

**`openfga.write_tuples` `{store, writes, deletes}`** adds and removes up to 100 relationships
`{user, relation, object}` in one OpenFGA transaction.

- Tuples that are already present, or already absent, are left out of the plan.
- Deletions are flagged.
- Verification reads every tuple back.

## Discovery

Each store is reported with its latest model id, its number of types, and its tuple count. The
count stops at 1,000 per store and is flagged when it is truncated.

## Limitations

- Conditional tuples are not written.
- Stores are never deleted.
- The DSL form of models is not accepted.
- Tested against OpenFGA 1.23 with the in-memory datastore (`scripts/test-targets.sh infra`).

The test also checks what OpenFGA decides after each change. For example, an owner is a viewer
through a computed userset, and a deleted viewer tuple stops granting access. This confirms that
the written model and tuples behave as intended, not only that they were stored.
