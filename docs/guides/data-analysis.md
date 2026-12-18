# Data analysis with DuckDB

Capabilities: CAP-INT-089 (DuckDB), CAP-DAT-013 (data analysis over files and object storage) and
CAP-DAT-014 (DuckDB analytics).

`POST /orgs/{org}/analyses` loads files into DuckDB, profiles them and runs one read-only SQL
query over them. The data never passes through the control plane and never meets the query
outside a sandbox:

1. The control plane validates the request and queues a `data.analyze` job in the `builds` pool.
2. A worker reads each input from a **file store connection** (S3-compatible object storage,
   SFTP, SMB or WebDAV) with that connection's credential, up to `max_input_mb` in total.
3. The worker runs the analysis runner (`internal/jobs/analyze/analyze.py`) in the analytics
   image (`deploy/images/analytics`: DuckDB 1.1.3 and PyArrow 18.1 pinned by checksum, openpyxl)
   in the same Docker sandbox as builds: no network, no credentials, user 65534, read-only root,
   all capabilities dropped, memory, CPU and process limits, a deadline.
4. The runner loads every input as a table, profiles it, **turns off DuckDB's file and network
   access and locks its configuration**, checks that the query is exactly one `SELECT`
   statement, runs it and returns at most `max_rows` rows (up to 10,000).

```json
{
  "source_connection_id": "<s3 connection>",
  "builder_connection_id": "<docker build host>",
  "image": "aetherion/analytics:1",
  "inputs": [
    {"name": "orders", "path": "lake/sales/orders.csv", "format": "csv"},
    {"name": "payments", "path": "lake/sales/payments.parquet", "format": "parquet"},
    {"name": "targets", "path": "lake/sales/targets.xlsx", "format": "xlsx", "sheet": "targets"},
    {"name": "lines", "path": "lake/sales/lines.xml", "format": "xml", "record": "line"}
  ],
  "sql": "SELECT o.region, sum(p.paid) FROM orders o JOIN payments p USING (order_id) GROUP BY 1",
  "max_rows": 1000
}
```

## Formats

| Format | Loaded with |
|---|---|
| `csv`, `tsv` | DuckDB `read_csv` with header and type detection |
| `json` (an array), `jsonl` | DuckDB `read_json` |
| `parquet` | DuckDB `read_parquet` |
| `arrow` | PyArrow IPC (file or stream format) |
| `xlsx` | openpyxl; the first row is the header; `sheet` picks a worksheet |
| `xml` | Python's ElementTree; each record element (`record`, default the root's children) becomes a row of its attributes and leaf children, as text |

## Results

`GET /orgs/{org}/analyses/{id}` returns the result columns with DuckDB types, the rows, whether
they were truncated, and a profile of every input: bytes, rows, and per column its type, nulls and
approximate distinct count. The query, the inputs and the log are saved as `data_analysis`
evidence.

A query that reads a file (`read_csv('/etc/passwd')`), writes one (`COPY ... TO`), installs or
loads an extension, or has more than one statement fails with the reason.

## How it is tested

`TestDataAnalysis` (internal/api) puts eight files in eight formats (the Parquet, Arrow and XLSX
files are written by the image's own PyArrow and openpyxl) in a real S3-compatible bucket
(SeaweedFS), joins all eight in one query and checks every value, every input's row count and a
column's null count. It also checks that reading host files, reading the manifest, `COPY TO`, two
statements, an unknown column and a missing object all fail, and that the S3 secret appears in no
response.

## Limitations

- Inputs come from file stores. Databases, telemetry backends and APIs are not loaded directly;
  export them to files first (the data explorer queries databases in place).
- DuckDB extensions are never downloaded, so formats that need one (for example spatial or Delta
  Lake) are not supported.
- Results come back as JSON rows; there is no result file export yet.
- XML values load as text; cast them in SQL.
