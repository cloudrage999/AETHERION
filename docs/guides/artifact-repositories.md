# Artifact repositories

Delivery keeps container images in OCI registries. An artifact repository ties one
repository on an `oci_registry` connection to delivery: you can see what each image is used
for, import a tag as a supply-chain artifact with the digest the registry reported, and clean
up what nothing needs.

## Register a repository

```
POST /api/v1/orgs/{org}/artifact-repositories
{"name": "shop-api", "connection_id": "…", "repository": "shop/api", "protect_tags": ["latest", "v*"]}
```

`GET …/artifact-repositories/{id}` lists the images from the connection's last discovery, one
entry per digest with its tags, the supply-chain artifact for the digest (if any), the releases
that contain it, the inventory entities whose state names it, and what protects it. Run
discovery on the connection to refresh it; `observed_at` says how old the view is.

## Import a tag

```
POST …/artifact-repositories/{id}/import {"tag": "v1.0.0"}
```

The tag's digest comes from the registry's discovery, never from the caller, and becomes a
supply-chain artifact named `registry/repository:tag`. Releases can then include it. Needs
`supplychain:write`.

## Retention

`GET …/retention` shows the plan; `POST …/retention` requests it. An image is kept when any of
these holds:

- a release contains its digest;
- an inventory entity (other than the registry's own) is observed with the digest in its
  state, for example a deployment running it;
- one of its tags matches a `protect_tags` pattern.

Every other image (at most 50 a run) gets an `oci_registry.delete_manifest` change. The change
plan reads the registry again and lists the tags that disappear with the digest; change policy
and approvals apply as for any destructive change, and verification checks the manifest is
gone. Blobs are reclaimed by the registry's own garbage collection. Requesting retention needs
`delivery:write` and `change:create`.

## Limits

- OCI registries only (tested with CNCF Distribution). The registry must allow deletes (for
  Distribution, `REGISTRY_STORAGE_DELETE_ENABLED=true`).
- There is no age-based rule: registries do not report tag push times without reading image
  configs, which discovery does not do.
- Generic artifact repositories (packages, binaries) are not managed here.

## Tested

`internal/api/artifactrepo_e2e_test.go` (`TestArtifactRepositories`) pushes four images to a
real registry, imports a tag, releases it, marks one image as running (an inventory row
standing in for a discovered deployment), and checks that retention keeps the released,
protected and running images and deletes the fourth, with both of its tags, through the
change pipeline.
