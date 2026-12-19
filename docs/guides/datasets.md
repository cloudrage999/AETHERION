# Datasets

A dataset is a named body of data used for AI or analytics work: a table on a PostgreSQL
connection, or a directory (or object prefix) on any connection with file access (S3, SFTP,
SMB, WebDAV). AETHERION records who owns it, how sensitive it is, its licence and its
retention, and takes **versions**: fingerprints of the exact content at a point in time, so a
model or report can name the data it used and anyone can later check whether that data
changed.

## Register

```json
POST /api/v1/orgs/acme/datasets
{"name": "pets", "description": "Labelled pet samples", "connection_id": "…", "kind": "table",
 "source": {"database": "ml", "schema": "public", "table": "samples"},
 "classification": "internal", "license": "CC-BY-4.0", "retention_days": 30}
```

```json
{"name": "images", "connection_id": "<s3 connection>", "kind": "files", "source": {"path": "lake/images"}}
```

- `classification` is `public`, `internal` (default), `confidential` or `restricted`. A
  dataset with `contains_pii: true` must be `confidential` or `restricted`.
- Restricted datasets are listed and shown only to their owner and organization admins.
- Registering and versioning need `data:manage` (operators and admins); reading needs
  `data:read`. Only the owner or an admin can take versions.

## Versions

`POST /datasets/{id}/versions` (optional body `{"note": "…"}`) starts a version. A worker
computes the fingerprint; the control plane never reads the data.

| Kind | Fingerprint |
|---|---|
| table | SHA-256 over the column list and every row as PostgreSQL COPY text (UTC, ISO dates, hex bytea), ordered by row text, read in one repeatable-read snapshot. Also the row count and columns. |
| files | Every file is read in full and hashed. The version digest is a SHA-256 over the sorted list of path, size and file hash. Up to 10,000 files. |

A ready version carries `digest`, `rows` (files for a file dataset), `bytes`, the manifest
(columns or per-file hashes), an evidence record, and `unchanged_from` when an earlier
version has the same digest. With `retention_days`, each version shows `expires_at`.
Expiry is informational: AETHERION does not delete the data.

One version can be pending at a time (409 otherwise).

## Compare

`GET /datasets/{id}/compare?from=1&to=3` reports whether the digests match, the change in
row or file count, column additions, removals and type changes for tables, and files added,
changed and removed for file datasets. Table versions keep a digest, not the rows, so
individual row changes are not listed.

## Not covered

Datasets on MySQL, MongoDB or other engines, lineage from datasets to the models trained on
them, and access requests for restricted datasets are not implemented.

## Tested

`internal/api/dataset_e2e_test.go#TestDatasets`: a PostgreSQL table dataset with an
unchanged and a changed version (a relabelled row and an added column), comparison,
classification and visibility rules, permissions, and an S3 file dataset (SeaweedFS) with a
changed and an added file.
